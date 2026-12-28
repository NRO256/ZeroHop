use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use zerohop::app::coordinator::{AppHandle, CoordinatorOptions, spawn_coordinator};
use zerohop::app::state::{AppEvent, UiCommand};
use zerohop::crypto::kdf::{Argon2Params, derive_session_keys_with_params};
use zerohop::domain::model::{
    DeliveryState, InMemoryChatMessage, ReplyReference, ThreadKey, UserStatus,
};
use zerohop::domain::protocol::{
    FileChunkHeader, FrameKind, MAX_FILE_CHUNK_RAW_BYTES, ProtocolError, TCP_PREAMBLE_LEN,
    TcpPayload, decode_tcp_file_chunk_body, validate_tcp_frame_preamble,
};
use zerohop::domain::session_log::SessionLog;
use zerohop::domain::validation::{
    ValidationError, sanitize_filename, sanitize_reply_preview,
    validate_and_normalize_display_name, validate_chat_body, validate_manual_peer_endpoint,
};
use zerohop::network::current_unix_timestamp;
use zerohop::network::tcp_transport::{
    FileChunkSendParams, send_file_chunks_stream, send_tcp_control_frame,
};
use zerohop::storage::cache_wipe::wipe_cache_dir;
use zerohop::storage::config::{
    ConfigLoadResult, ConfigSaveOutcome, LocalConfig, MAX_CONFIG_FILE_BYTES, load_config,
    save_config,
};
use zerohop::storage::paths::AppPaths;

static REG_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_base_dir(name: &str) -> PathBuf {
    let seq = REG_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("zhop_v112_{name}_{}_{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn fast_argon2() -> Argon2Params {
    Argon2Params {
        m_cost_kib: 1024,
        t_cost: 1,
        p_cost: 1,
    }
}

async fn wait_for_event<F>(rx: &Receiver<AppEvent>, timeout: Duration, mut pred: F) -> AppEvent
where
    F: FnMut(&AppEvent) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut seen = Vec::new();
    loop {
        loop {
            match rx.try_recv() {
                Ok(ev) => {
                    if pred(&ev) {
                        return ev;
                    }
                    seen.push(ev);
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    panic!("AppEvent channel disconnected; seen={seen:?}");
                }
            }
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for AppEvent; seen={seen:?}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn spawn_test_node(options: CoordinatorOptions) -> (AppHandle, Receiver<AppEvent>) {
    let (tx, rx) = mpsc::channel();
    let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
    let handle = spawn_coordinator(options, tx, wake);
    (handle, rx)
}

async fn login_node(
    handle: &AppHandle,
    rx: &Receiver<AppEvent>,
    name: &str,
    password: &str,
) -> (String, u16) {
    handle
        .cmd_tx
        .send(UiCommand::LoginRequest {
            display_name: name.to_string(),
            password: Zeroizing::new(password.to_string()),
        })
        .await
        .unwrap();
    match wait_for_event(rx, Duration::from_secs(5), |ev| {
        matches!(
            ev,
            AppEvent::LoginSucceeded { .. } | AppEvent::LoginFailed { .. }
        )
    })
    .await
    {
        AppEvent::LoginSucceeded {
            ephemeral_peer_id,
            tcp_port,
            ..
        } => (ephemeral_peer_id, tcp_port),
        AppEvent::LoginFailed { reason } => panic!("login failed: {reason}"),
        _ => unreachable!(),
    }
}

async fn shutdown_node(handle: AppHandle, rx: &Receiver<AppEvent>) {
    let _ = handle.cmd_tx.send(UiCommand::Shutdown).await;
    let _ = wait_for_event(rx, Duration::from_secs(5), |ev| {
        matches!(ev, AppEvent::ShutdownReady)
    })
    .await;
    handle.join_handle.await.unwrap();
}

#[test]
fn bidi_invisible_format_reserved_device_and_ipv4_mapped_validation() {
    // 1. BiDi / 不可視フォーマット文字除去
    let spoofed = "invoice\u{202E}gpj.exe";
    let safe = sanitize_filename(spoofed).unwrap();
    assert!(!safe.contains('\u{202E}'));
    assert_eq!(safe, "invoicegpj.exe");

    let name = validate_and_normalize_display_name("Ali\u{202E}\u{200B}\u{FEFF}ce").unwrap();
    assert_eq!(name, "Alice");

    let preview = sanitize_reply_preview("hi\u{2066}\u{200B}there\u{2069}");
    assert_eq!(preview, "hithere");

    // チャット本文は BiDi を除去しつつ結合絵文字（ZWJ U+200D）を壊さない
    let family_emoji = "家族:\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{202E}abc";
    let body = validate_chat_body(family_emoji).unwrap();
    assert!(body.contains('\u{200D}'));
    assert!(!body.contains('\u{202E}'));

    // 2. ドット前スペース付き Windows 予約デバイス名の無害化
    assert_eq!(sanitize_filename("CON .txt").unwrap(), "_CON .txt");
    assert_eq!(sanitize_filename("NUL   .log").unwrap(), "_NUL   .log");
    assert_eq!(sanitize_filename("com1 .dat").unwrap(), "_com1 .dat");

    // 3. 手動ピア IP 検証（IPv4 ブロードキャスト・IPv4-mapped IPv6 の不正アドレス拒否）
    for bad in [
        "255.255.255.255",
        "::ffff:255.255.255.255",
        "::ffff:0.0.0.0",
        "::ffff:224.0.0.1",
    ] {
        assert_eq!(
            validate_manual_peer_endpoint(bad, 45101),
            Err(ValidationError::InvalidPeerAddress),
            "expected rejection for {bad}"
        );
    }
    let (norm_ip, port) = validate_manual_peer_endpoint("::ffff:192.168.1.25", 45101).unwrap();
    assert_eq!(norm_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 25)));
    assert_eq!(port, 45101);
}

#[test]
fn broadcast_delivery_target_peers_and_manual_peer_merge() {
    let mut targets = HashSet::new();
    targets.insert("manual:192.168.1.50:45101".to_string());
    targets.insert("peer-b".to_string());

    let mut log = SessionLog::new(1024 * 1024);
    let msg = InMemoryChatMessage::new(
        "bc-1",
        "me",
        "Me",
        "全体メッセージ",
        100,
        DeliveryState::new_broadcast_for(targets),
    );
    log.push_message(ThreadKey::Broadcast, msg).unwrap();

    // 対象外の receiver_id による偽 Ack は拒否される
    assert!(!log.update_delivery_ack(&ThreadKey::Broadcast, "bc-1", "spoofed-peer"));

    // 手動ピア統合で Broadcast 側 target_peers も正式 ID へ移行される
    let _ = log.merge_peer_thread("manual:192.168.1.50:45101", "formal-peer-a");
    assert!(!log.update_delivery_ack(&ThreadKey::Broadcast, "bc-1", "manual:192.168.1.50:45101"));
    assert!(log.update_delivery_ack(&ThreadKey::Broadcast, "bc-1", "formal-peer-a"));
    assert!(log.update_delivery_ack(&ThreadKey::Broadcast, "bc-1", "peer-b"));
    assert_eq!(
        log.get_message(&ThreadKey::Broadcast, 0)
            .unwrap()
            .delivery
            .status_label(),
        "全員到達 (2/2)"
    );
}

#[test]
fn mark_message_deleted_clears_reply_to() {
    let mut log = SessionLog::new(1024 * 1024);
    let msg = InMemoryChatMessage::new(
        "m-1",
        "alice",
        "Alice",
        "削除される本文",
        100,
        DeliveryState::DirectDelivered,
    )
    .with_reply_to(Some(ReplyReference {
        message_id: "orig-1".to_string(),
        sender_name: "Bob".to_string(),
        preview: "機密の返信元プレビュー".to_string(),
    }));
    log.push_message(ThreadKey::Broadcast, msg).unwrap();
    assert!(
        log.get_message(&ThreadKey::Broadcast, 0)
            .unwrap()
            .reply_to
            .is_some()
    );

    assert!(log.mark_message_deleted(&ThreadKey::Broadcast, "m-1", "alice"));
    let deleted = log.get_message(&ThreadKey::Broadcast, 0).unwrap();
    assert!(deleted.is_deleted);
    assert!(deleted.reply_to.is_none());
}

#[test]
fn multi_instance_cache_dir_is_isolated_from_default_cache() {
    let base = temp_base_dir("multi_cache");
    let default_paths = AppPaths::from_base_dir(base.clone());
    let multi_paths = AppPaths::from_base_dir(base.clone()).with_multi_instance_cache();

    assert_ne!(default_paths.cache_dir(), multi_paths.cache_dir());
    assert!(
        multi_paths
            .cache_dir()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("cache_pid_")
    );

    std::fs::create_dir_all(default_paths.transfers_dir()).unwrap();
    std::fs::create_dir_all(multi_paths.transfers_dir()).unwrap();
    let default_file = default_paths.transfers_dir().join("default.enc");
    let multi_file = multi_paths.transfers_dir().join("multi.enc");
    std::fs::write(&default_file, b"default-data").unwrap();
    std::fs::write(&multi_file, b"multi-data").unwrap();

    // 通常起動側のキャッシュ削除が --multi 側のファイルを破壊しないこと
    let _ = wipe_cache_dir(&default_paths).unwrap();
    assert!(!default_file.exists());
    assert!(multi_file.exists());

    let _ = wipe_cache_dir(&multi_paths).unwrap();
    assert!(!multi_file.exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn config_single_open_rejects_oversized_and_roundtrips() {
    let base = temp_base_dir("cfg_toctou");
    let paths = AppPaths::from_base_dir(base.clone());
    let cfg = LocalConfig {
        udp_port: 45400,
        tcp_port: 45401,
        ..LocalConfig::default()
    };
    assert_eq!(save_config(&paths, &cfg).unwrap(), ConfigSaveOutcome::Saved);
    assert_eq!(load_config(&paths), ConfigLoadResult::Loaded(cfg));

    let oversized = vec![b' '; (MAX_CONFIG_FILE_BYTES as usize) + 1];
    std::fs::write(paths.config_path(), oversized).unwrap();
    assert!(matches!(
        load_config(&paths),
        ConfigLoadResult::CorruptedUsingDefault { .. }
    ));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn decode_tcp_file_chunk_body_rejects_raw_payload_exceeding_64kib() {
    let msg_key = [0x33u8; 32];
    let header = FileChunkHeader {
        transfer_id: "tr-over".to_string(),
        sender_id: "sender-1".to_string(),
        chunk_index: 0,
        timestamp: 1_700_000_000,
    };
    let header_json = serde_json::to_vec(&header).unwrap();
    let header_len = u16::try_from(header_json.len()).unwrap();
    let mut plaintext = Vec::new();
    plaintext.extend_from_slice(&header_len.to_be_bytes());
    plaintext.extend_from_slice(&header_json);
    plaintext.extend(std::iter::repeat_n(0xAAu8, MAX_FILE_CHUNK_RAW_BYTES + 1));

    let aad = [0u8, 4u8, FrameKind::FileChunk as u8, 0u8];
    let nonce = zerohop::crypto::aead::generate_nonce();
    let ct = zerohop::crypto::aead::encrypt_aead(&msg_key, &nonce, &aad, &plaintext).unwrap();
    let body_len = 4 + nonce.len() + ct.len();
    let mut preamble = [0u8; TCP_PREAMBLE_LEN];
    preamble[0..4].copy_from_slice(&(body_len as u32).to_be_bytes());
    preamble[4..8].copy_from_slice(&aad);
    let parsed_hdr = validate_tcp_frame_preamble(&preamble).unwrap();

    let mut remaining = Vec::with_capacity(nonce.len() + ct.len());
    remaining.extend_from_slice(&nonce);
    remaining.extend_from_slice(&ct);

    let err = decode_tcp_file_chunk_body(&msg_key, &parsed_hdr, &remaining).unwrap_err();
    assert!(matches!(err, ProtocolError::FrameTooLarge { .. }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn file_send_aborts_immediately_when_file_grows_past_expected_size() {
    let dir = temp_base_dir("grow_send");
    let file_path = dir.join("grown.bin");
    std::fs::write(&file_path, vec![0x42u8; 200 * 1024]).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        let (_s, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });

    let (prog_tx, _prog_rx) = tokio::sync::mpsc::channel(8);
    let res = send_file_chunks_stream(FileChunkSendParams {
        target: addr,
        msg_key: Zeroizing::new([0x55u8; 32]),
        transfer_id: "tr-grow".to_string(),
        sender_id: "sender".to_string(),
        file_path,
        expected_size: 1024, // 実ファイルは 200 KiB なので最初のチャンク読込で即時中断される
        cancel: CancellationToken::new(),
        progress_tx: prog_tx,
    })
    .await;
    assert!(res.is_err());
    let _ = accept_task.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn screen_unlock_backoff_and_early_delete_clears_reply_to() {
    let dir = temp_base_dir("unlock_backoff");
    let pass = "BackoffRoom#2026";
    let (node, rx) = spawn_test_node(CoordinatorOptions::loopback_for_test(
        AppPaths::from_base_dir(dir.clone()),
    ));
    let (_, tcp_port) = login_node(&node, &rx, "Alice", pass).await;

    // 1. 先行削除後に返信付き Chat が届いた場合も reply_to が消去されること
    let keys = derive_session_keys_with_params(pass, fast_argon2()).unwrap();
    let msg_key = keys.with_msg_key(|k| Zeroizing::new(*k)).unwrap();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tcp_port);
    let now = current_unix_timestamp();

    send_tcp_control_frame(
        addr,
        &msg_key,
        &TcpPayload::DeleteMessage {
            message_id: "early-del-1".to_string(),
            sender_id: "peer-remote".to_string(),
            is_broadcast: true,
            timestamp: now,
        },
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    send_tcp_control_frame(
        addr,
        &msg_key,
        &TcpPayload::Chat {
            message_id: "early-del-1".to_string(),
            sender_id: "peer-remote".to_string(),
            sender_name: "Remote".to_string(),
            is_broadcast: true,
            body: "秘密本文".to_string(),
            timestamp: now,
            reply_to_id: Some("orig-1".to_string()),
            reply_to_sender: Some("Bob".to_string()),
            reply_to_preview: Some("機密プレビュー".to_string()),
        },
    )
    .await
    .unwrap();
    wait_for_event(&rx, Duration::from_secs(3), |ev| {
        matches!(
            ev,
            AppEvent::ThreadUpdated {
                thread: ThreadKey::Broadcast,
                new_count: 1,
                ..
            }
        )
    })
    .await;
    node.log_reader
        .with_message(&ThreadKey::Broadcast, 0, |m| {
            assert!(m.is_deleted);
            assert!(m.reply_to.is_none());
        })
        .unwrap();

    // 2. 画面ロック後の 3 回連続失敗バックオフと成功時解除
    node.cmd_tx.send(UiCommand::LockScreen).await.unwrap();
    wait_for_event(&rx, Duration::from_secs(3), |ev| {
        matches!(ev, AppEvent::ScreenLocked)
    })
    .await;

    for expected_retry in [None, None, Some(1u64)] {
        node.cmd_tx
            .send(UiCommand::UnlockScreen {
                password: Zeroizing::new("WrongPass#99".to_string()),
            })
            .await
            .unwrap();
        let ev = wait_for_event(&rx, Duration::from_secs(5), |ev| {
            matches!(ev, AppEvent::ScreenUnlockResult { .. })
        })
        .await;
        assert_eq!(
            ev,
            AppEvent::ScreenUnlockResult {
                ok: false,
                retry_after_secs: expected_retry,
            }
        );
    }

    // バックオフ期間中の即時試行は残り秒数付きで拒否される
    node.cmd_tx
        .send(UiCommand::UnlockScreen {
            password: Zeroizing::new(pass.to_string()),
        })
        .await
        .unwrap();
    match wait_for_event(&rx, Duration::from_secs(3), |ev| {
        matches!(ev, AppEvent::ScreenUnlockResult { .. })
    })
    .await
    {
        AppEvent::ScreenUnlockResult {
            ok: false,
            retry_after_secs: Some(secs),
        } => assert!(secs >= 1),
        other => panic!("expected backoff ScreenUnlockResult, got {other:?}"),
    }

    // 1 秒待機後に正しいパスワードで解除成功
    tokio::time::sleep(Duration::from_millis(1100)).await;
    node.cmd_tx
        .send(UiCommand::UnlockScreen {
            password: Zeroizing::new(pass.to_string()),
        })
        .await
        .unwrap();
    assert_eq!(
        wait_for_event(&rx, Duration::from_secs(5), |ev| {
            matches!(ev, AppEvent::ScreenUnlockResult { .. })
        })
        .await,
        AppEvent::ScreenUnlockResult {
            ok: true,
            retry_after_secs: None,
        }
    );

    shutdown_node(node, &rx).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn file_offer_ttl_sweep_and_transfer_id_collision_rejection() {
    let dir = temp_base_dir("xfer_ttl");
    let pass = "TransferTtl#2026";
    let mut opts = CoordinatorOptions::loopback_for_test(AppPaths::from_base_dir(dir.clone()));
    opts.file_offer_timeout = Duration::from_secs(1);
    let (node, rx) = spawn_test_node(opts);
    let (_, tcp_port) = login_node(&node, &rx, "Receiver", pass).await;

    let keys = derive_session_keys_with_params(pass, fast_argon2()).unwrap();
    let msg_key = keys.with_msg_key(|k| Zeroizing::new(*k)).unwrap();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tcp_port);
    let now = current_unix_timestamp();

    // 2 つのピアを登録
    for (pid, name, port) in [("peer-a", "PeerA", 45501), ("peer-b", "PeerB", 45502)] {
        send_tcp_control_frame(
            addr,
            &msg_key,
            &TcpPayload::Hello {
                sender_id: pid.to_string(),
                sender_name: name.to_string(),
                tcp_port: port,
                status: UserStatus::Online,
                timestamp: now,
                seq: 1,
                advertised_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            },
        )
        .await
        .unwrap();
    }
    wait_for_event(
        &rx,
        Duration::from_secs(3),
        |ev| matches!(ev, AppEvent::PeerListChanged(list) if list.len() == 2),
    )
    .await;

    // peer-a から transfer_id="same-tr-1" のオファーを送信
    send_tcp_control_frame(
        addr,
        &msg_key,
        &TcpPayload::FileOffer {
            transfer_id: "same-tr-1".to_string(),
            sender_id: "peer-a".to_string(),
            filename: "legit.txt".to_string(),
            file_size: 100,
            sha256_hex: "a".repeat(64),
            timestamp: now,
        },
    )
    .await
    .unwrap();
    wait_for_event(&rx, Duration::from_secs(3), |ev| {
        matches!(
            ev,
            AppEvent::FileOfferReceived {
                transfer_id,
                peer_id,
                ..
            } if transfer_id == "same-tr-1" && peer_id == "peer-a"
        )
    })
    .await;

    // peer-b が同じ transfer_id="same-tr-1" で上書きを試みても拒否されること
    send_tcp_control_frame(
        addr,
        &msg_key,
        &TcpPayload::FileOffer {
            transfer_id: "same-tr-1".to_string(),
            sender_id: "peer-b".to_string(),
            filename: "evil.exe".to_string(),
            file_size: 200,
            sha256_hex: "b".repeat(64),
            timestamp: now,
        },
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let drained: Vec<AppEvent> = rx.try_iter().collect();
    assert!(
        !drained.iter().any(
            |ev| matches!(ev, AppEvent::FileOfferReceived { peer_id, .. } if peer_id == "peer-b")
        ),
        "colliding transfer_id from peer-b must be rejected: {drained:?}"
    );

    // 1 秒後の SweepTick で自動タイムアウト回収されること
    match wait_for_event(&rx, Duration::from_secs(4), |ev| {
        matches!(
            ev,
            AppEvent::FileTransferFinished {
                transfer_id,
                ok: false,
                ..
            } if transfer_id == "same-tr-1"
        )
    })
    .await
    {
        AppEvent::FileTransferFinished {
            peer_id, filename, ..
        } => {
            assert_eq!(peer_id, "peer-a");
            assert_eq!(filename, "legit.txt");
        }
        _ => unreachable!(),
    }

    shutdown_node(node, &rx).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn transfer_finalize_failure_shreds_plaintext_staging_file_and_keeps_dest_intact() {
    let base = temp_base_dir("shred_staging");
    let paths = AppPaths::from_base_dir(base.clone());
    let dest = base.join("output.bin");
    std::fs::write(&dest, b"keep-original").unwrap();

    let key = [0x99u8; 32];
    let mut temp = zerohop::storage::transfer_store::EncryptedTransferTempFile::create(
        &paths,
        "tr-shred-check",
    )
    .unwrap();
    temp.append_encrypted_chunk(&key, 0, b"secret-plaintext-chunk")
        .unwrap();

    let res = temp.finalize_and_verify(&key, &dest, 22, &"0".repeat(64));
    assert!(res.is_err());
    assert_eq!(std::fs::read(&dest).unwrap(), b"keep-original");
    assert!(!base.join(".zhop_recv_tr-shred-check.tmp").exists());
    assert!(!paths.cache_dir().exists());
    let _ = std::fs::remove_dir_all(&base);
}

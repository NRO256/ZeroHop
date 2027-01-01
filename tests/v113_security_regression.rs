use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use zerohop::app::coordinator::{AppHandle, CoordinatorOptions, spawn_coordinator};
use zerohop::app::state::{AppEvent, UiCommand};
use zerohop::crypto::kdf::{Argon2Params, derive_session_keys_with_params};
use zerohop::domain::model::{MAX_FILE_TRANSFER_BYTES, ThreadKey, UserStatus};
use zerohop::domain::protocol::{
    FileChunkHeader, MAX_FILE_CHUNK_RAW_BYTES, TcpPayload, UdpPayload, encode_tcp_control_frame,
    encode_tcp_file_chunk_frame, encode_udp_frame,
};
use zerohop::network::current_unix_timestamp;
use zerohop::network::rate_limit::AnomalyRateLimiter;
use zerohop::network::tcp_transport::{
    InboundTcpEvent, InboundTransferRegistry, bind_tcp_listener, send_tcp_control_frame,
    spawn_tcp_listener_task_with_transfer_registry,
};
use zerohop::storage::atomic_write_secret_bytes;
use zerohop::storage::paths::AppPaths;
use zerohop::storage::transfer_store::compute_file_sha256_streaming;

static V113_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_base_dir(name: &str) -> PathBuf {
    let seq = V113_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("zhop_v113_{name}_{}_{seq}", std::process::id()));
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
) -> (String, u16, u16) {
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
            udp_port,
            ..
        } => (ephemeral_peer_id, tcp_port, udp_port),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec001_tcp_file_chunk_rejects_zero_byte_unauthorized_and_over_50mib() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let (listener, port) = bind_tcp_listener(ip, 0).await.unwrap();
    let target = SocketAddr::new(ip, port);

    let key = Zeroizing::new([0x77u8; 32]);
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let limiter = Arc::new(Mutex::new(AnomalyRateLimiter::default_anomaly()));
    let registry = InboundTransferRegistry::new();
    let cancel = CancellationToken::new();

    let handle = spawn_tcp_listener_task_with_transfer_registry(
        listener,
        key.clone(),
        tx,
        limiter,
        Some(registry.clone()),
        cancel.clone(),
    );

    // 1. 未許可転送 ID のチャンクは TCP 層で即切断され、FileChunk も FileStreamClosed も発火しないこと
    {
        let mut s = TcpStream::connect(target).await.unwrap();
        let frame = encode_tcp_file_chunk_frame(
            &key,
            &FileChunkHeader {
                transfer_id: "unauth-tr".to_string(),
                sender_id: "peer-x".to_string(),
                chunk_index: 0,
                timestamp: current_unix_timestamp(),
            },
            b"unauthorized-data",
        )
        .unwrap();
        s.write_all(&frame).await.unwrap();
        s.shutdown().await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        rx.try_recv().is_err(),
        "未許可転送 ID でイベントが発火してはいけません"
    );

    // 2. 許可済み転送でも 0 バイトチャンクは即拒否・切断され FileChunk は届かないこと
    registry.register("zero-tr".to_string(), ip, "peer-z".to_string());
    {
        let mut s = TcpStream::connect(target).await.unwrap();
        let zero_frame = encode_tcp_file_chunk_frame(
            &key,
            &FileChunkHeader {
                transfer_id: "zero-tr".to_string(),
                sender_id: "peer-z".to_string(),
                chunk_index: 0,
                timestamp: current_unix_timestamp(),
            },
            &[],
        )
        .unwrap();
        s.write_all(&zero_frame).await.unwrap();
        s.shutdown().await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    while let Ok(ev) = rx.try_recv() {
        assert!(
            !matches!(ev, InboundTcpEvent::FileChunk(_)),
            "0 バイトチャンクが受理されてはいけません: {ev:?}"
        );
    }
    registry.unregister("zero-tr");

    // 3. 累積 50 MiB を超えるストリームは TCP 層で即切断されること
    registry.register("over-tr".to_string(), ip, "peer-over".to_string());
    let chunk_bytes = vec![0xABu8; MAX_FILE_CHUNK_RAW_BYTES]; // 64 KiB
    let total_chunks_to_exceed = (MAX_FILE_TRANSFER_BYTES as usize / MAX_FILE_CHUNK_RAW_BYTES) + 2; // 802 chunks
    let drain_task = tokio::spawn(async move {
        let mut received_chunks = 0usize;
        let mut received_bytes = 0u64;
        while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await {
            match ev {
                InboundTcpEvent::FileChunk(c) => {
                    received_chunks += 1;
                    received_bytes += c.data.len() as u64;
                }
                InboundTcpEvent::FileStreamClosed { transfer_id, .. }
                    if transfer_id == "over-tr" =>
                {
                    break;
                }
                _ => {}
            }
        }
        (received_chunks, received_bytes)
    });

    let mut s = TcpStream::connect(target).await.unwrap();
    for idx in 0..total_chunks_to_exceed {
        let frame = encode_tcp_file_chunk_frame(
            &key,
            &FileChunkHeader {
                transfer_id: "over-tr".to_string(),
                sender_id: "peer-over".to_string(),
                chunk_index: idx as u64,
                timestamp: current_unix_timestamp(),
            },
            &chunk_bytes,
        )
        .unwrap();
        if s.write_all(&frame).await.is_err() {
            break;
        }
    }
    drop(s);

    let (received_chunks, received_bytes) = drain_task.await.unwrap();
    assert_eq!(received_bytes, MAX_FILE_TRANSFER_BYTES);
    assert_eq!(
        received_chunks,
        MAX_FILE_TRANSFER_BYTES as usize / MAX_FILE_CHUNK_RAW_BYTES
    );

    cancel.cancel();
    handle.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec002_offline_peer_broadcast_delete_spoof_rejected_without_poisoning_replay() {
    let dir = temp_base_dir("sec002_delete_spoof");
    let pass = "Sec002OfflineDelete!";
    let (victim, rx_v) = spawn_test_node(CoordinatorOptions::loopback_for_test(
        AppPaths::from_base_dir(dir.clone()),
    ));
    let (_, v_tcp_port, v_udp_port) = login_node(&victim, &rx_v, "Victim", pass).await;

    let keys = derive_session_keys_with_params(pass, fast_argon2()).unwrap();
    let msg_key = keys.with_msg_key(|k| Zeroizing::new(*k)).unwrap();
    let beacon_key = keys.with_beacon_key(|k| Zeroizing::new(*k)).unwrap();
    let v_tcp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v_tcp_port);
    let v_udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v_udp_port);

    // 1. ピア A (127.0.0.1) が参加して全体チャットへ投稿し、1対1履歴なしのまま Bye で離脱する
    send_tcp_control_frame(
        v_tcp_addr,
        &msg_key,
        &TcpPayload::Hello {
            sender_id: "peer-a".to_string(),
            sender_name: "PeerA".to_string(),
            tcp_port: 45601,
            status: UserStatus::Online,
            timestamp: current_unix_timestamp(),
            seq: 1,
            advertised_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        },
    )
    .await
    .unwrap();
    wait_for_event(
        &rx_v,
        Duration::from_secs(3),
        |ev| matches!(ev, AppEvent::PeerJoined { peer_id, .. } if peer_id == "peer-a"),
    )
    .await;

    send_tcp_control_frame(
        v_tcp_addr,
        &msg_key,
        &TcpPayload::Chat {
            message_id: "bc-msg-a1".to_string(),
            sender_id: "peer-a".to_string(),
            sender_name: "PeerA".to_string(),
            is_broadcast: true,
            body: "ピアAの正規全体メッセージ".to_string(),
            timestamp: current_unix_timestamp(),
            reply_to_id: None,
            reply_to_sender: None,
            reply_to_preview: None,
        },
    )
    .await
    .unwrap();
    wait_for_event(&rx_v, Duration::from_secs(3), |ev| {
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

    // 1対1履歴がない状態で Bye を送信 -> ピア一覧から削除される
    let udp_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bye_frame = encode_udp_frame(
        &beacon_key,
        &UdpPayload::Bye {
            peer_id: "peer-a".to_string(),
            timestamp: current_unix_timestamp(),
            seq: 2,
            advertised_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        },
    )
    .unwrap();
    udp_a.send_to(&bye_frame, v_udp_addr).await.unwrap();
    wait_for_event(
        &rx_v,
        Duration::from_secs(3),
        |ev| matches!(ev, AppEvent::PeerListChanged(list) if list.is_empty()),
    )
    .await;

    // 2. 別 IP (127.0.0.2) のピア B がピア A になりすまして DeleteMessage を送信 -> 拒否されること
    let spoof_sock = TcpSocket::new_v4().unwrap();
    spoof_sock
        .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0))
        .unwrap();
    let mut spoof_stream = spoof_sock.connect(v_tcp_addr).await.unwrap();
    let spoof_del = encode_tcp_control_frame(
        &msg_key,
        &TcpPayload::DeleteMessage {
            message_id: "bc-msg-a1".to_string(),
            sender_id: "peer-a".to_string(),
            is_broadcast: true,
            timestamp: current_unix_timestamp(),
        },
    )
    .unwrap();
    spoof_stream.write_all(&spoof_del).await.unwrap();
    spoof_stream.shutdown().await.unwrap();
    drop(spoof_stream);

    tokio::time::sleep(Duration::from_millis(120)).await;
    victim
        .log_reader
        .with_message(&ThreadKey::Broadcast, 0, |m| {
            assert!(
                !m.is_deleted,
                "オフライン離脱済みピアになりすました別IP削除が通ってはいけません"
            );
            assert_eq!(m.body, "ピアAの正規全体メッセージ");
        })
        .unwrap();

    // 3. 偽削除フレームがリプレイキャッシュを汚染しておらず、直後に正規 IP (127.0.0.1) から
    //    ピア A が同じ message_id を削除すれば正常に削除されること
    send_tcp_control_frame(
        v_tcp_addr,
        &msg_key,
        &TcpPayload::DeleteMessage {
            message_id: "bc-msg-a1".to_string(),
            sender_id: "peer-a".to_string(),
            is_broadcast: true,
            timestamp: current_unix_timestamp(),
        },
    )
    .await
    .unwrap();
    wait_for_event(&rx_v, Duration::from_secs(3), |ev| {
        matches!(
            ev,
            AppEvent::ThreadUpdated {
                thread: ThreadKey::Broadcast,
                ..
            }
        )
    })
    .await;
    victim
        .log_reader
        .with_message(&ThreadKey::Broadcast, 0, |m| {
            assert!(
                m.is_deleted,
                "正規ピアによる後続削除がリプレイ汚染で阻害されてはいけません"
            );
        })
        .unwrap();

    shutdown_node(victim, &rx_v).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bug001_cancel_during_inbound_finalize_preserves_dest_and_cleans_temps() {
    let dir = temp_base_dir("bug001_coord_cancel");
    let work_dir = temp_base_dir("bug001_work");
    let pass = "Bug001CancelFinalize!";
    let (receiver, rx_r) = spawn_test_node(CoordinatorOptions::loopback_for_test(
        AppPaths::from_base_dir(dir.clone()),
    ));
    let (_, r_tcp_port, _) = login_node(&receiver, &rx_r, "Receiver", pass).await;

    let keys = derive_session_keys_with_params(pass, fast_argon2()).unwrap();
    let msg_key = keys.with_msg_key(|k| Zeroizing::new(*k)).unwrap();
    let r_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), r_tcp_port);

    // 正規ピアとして登録
    send_tcp_control_frame(
        r_addr,
        &msg_key,
        &TcpPayload::Hello {
            sender_id: "sender-peer".to_string(),
            sender_name: "Sender".to_string(),
            tcp_port: 45701,
            status: UserStatus::Online,
            timestamp: current_unix_timestamp(),
            seq: 1,
            advertised_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        },
    )
    .await
    .unwrap();
    wait_for_event(
        &rx_r,
        Duration::from_secs(3),
        |ev| matches!(ev, AppEvent::PeerJoined { peer_id, .. } if peer_id == "sender-peer"),
    )
    .await;

    // 2 MiB のテストデータを作成し、2 経路（ユーザー中止・相手 FileCancel）を検証
    let src_file = work_dir.join("src_2m.bin");
    let payload = vec![0x3Eu8; 2 * 1024 * 1024];
    std::fs::write(&src_file, &payload).unwrap();
    let (file_size, sha256_hex) = compute_file_sha256_streaming(&src_file).unwrap();

    for (case_idx, tid) in ["tr-user-cancel", "tr-peer-cancel"].iter().enumerate() {
        let dest_path = work_dir.join(format!("dest_{case_idx}.bin"));
        let sentinel = b"ORIGINAL_MUST_REMAIN_INTACT";
        std::fs::write(&dest_path, sentinel).unwrap();

        send_tcp_control_frame(
            r_addr,
            &msg_key,
            &TcpPayload::FileOffer {
                transfer_id: (*tid).to_string(),
                sender_id: "sender-peer".to_string(),
                filename: format!("dest_{case_idx}.bin"),
                file_size,
                sha256_hex: sha256_hex.clone(),
                timestamp: current_unix_timestamp(),
            },
        )
        .await
        .unwrap();
        wait_for_event(
            &rx_r,
            Duration::from_secs(3),
            |ev| matches!(ev, AppEvent::FileOfferReceived { transfer_id, .. } if transfer_id == tid),
        )
        .await;

        receiver
            .cmd_tx
            .send(UiCommand::RespondFileOffer {
                transfer_id: (*tid).to_string(),
                accept: true,
                save_path: Some(dest_path.clone()),
            })
            .await
            .unwrap();
        wait_for_event(&rx_r, Duration::from_secs(3), |ev| {
            matches!(ev, AppEvent::FileTransferProgress { transfer_id, .. } if transfer_id == tid)
        })
        .await;

        // 半分だけ送った時点で中止コマンド / 相手 FileCancel を投入し、残りを送り切っても保存先が上書きされないこと
        let mut s = TcpStream::connect(r_addr).await.unwrap();
        let half_chunks = (payload.len() / MAX_FILE_CHUNK_RAW_BYTES) / 2;
        for chunk_idx in 0..half_chunks {
            let start = chunk_idx * MAX_FILE_CHUNK_RAW_BYTES;
            let end = (start + MAX_FILE_CHUNK_RAW_BYTES).min(payload.len());
            let frame = encode_tcp_file_chunk_frame(
                &msg_key,
                &FileChunkHeader {
                    transfer_id: (*tid).to_string(),
                    sender_id: "sender-peer".to_string(),
                    chunk_index: chunk_idx as u64,
                    timestamp: current_unix_timestamp(),
                },
                &payload[start..end],
            )
            .unwrap();
            s.write_all(&frame).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        if case_idx == 0 {
            receiver
                .cmd_tx
                .send(UiCommand::CancelFileTransfer {
                    transfer_id: (*tid).to_string(),
                })
                .await
                .unwrap();
        } else {
            send_tcp_control_frame(
                r_addr,
                &msg_key,
                &TcpPayload::FileCancel {
                    transfer_id: (*tid).to_string(),
                    sender_id: "sender-peer".to_string(),
                    timestamp: current_unix_timestamp(),
                },
            )
            .await
            .unwrap();
        }

        wait_for_event(&rx_r, Duration::from_secs(3), |ev| {
            matches!(ev, AppEvent::FileTransferFinished { transfer_id, ok: false, .. } if transfer_id == tid)
        })
        .await;
        drop(s);

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(std::fs::read(&dest_path).unwrap(), sentinel);
        assert!(!work_dir.join(format!(".zhop_recv_{tid}.tmp")).exists());
        assert!(
            !dir.join("cache")
                .join("transfers")
                .join(format!("{tid}.enc"))
                .exists()
        );
    }

    shutdown_node(receiver, &rx_r).await;
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[test]
fn sec005_atomic_write_secret_bytes_replaces_atomically_and_cleans_temp_on_error() {
    let dir = temp_base_dir("sec005_atomic_export");
    let dest = dir.join("chat_log.txt");
    std::fs::write(&dest, b"old-log-content").unwrap();

    // 1. 正常な原子的上書き保存と一時ファイル非残留
    atomic_write_secret_bytes(&dest, "新しい会話ログ\r\n秘密情報".as_bytes()).unwrap();
    assert_eq!(
        std::fs::read_to_string(&dest).unwrap(),
        "新しい会話ログ\r\n秘密情報"
    );
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".zhop_export_"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "一時ファイルが残留しています: {leftovers:?}"
    );

    // 2. リネーム失敗時（保存先が既存ディレクトリ）に一時ファイルが確実に削除され、既存ディレクトリが保全されること
    let occupied_dir = dir.join("cannot_overwrite_dir");
    std::fs::create_dir_all(&occupied_dir).unwrap();
    let sentinel = occupied_dir.join("keep.txt");
    std::fs::write(&sentinel, b"keep").unwrap();

    let err = atomic_write_secret_bytes(&occupied_dir, b"secret-should-not-remain").unwrap_err();
    assert!(err.kind() != std::io::ErrorKind::NotFound);
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"keep");
    let leftovers_after_err: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".zhop_export_"))
        .collect();
    assert!(
        leftovers_after_err.is_empty(),
        "失敗後に一時ファイルが残留しています: {leftovers_after_err:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

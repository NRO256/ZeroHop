use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpSocket, UdpSocket};
use zeroize::Zeroizing;

use zerohop::app::coordinator::{AppHandle, CoordinatorOptions, spawn_coordinator};
use zerohop::app::state::{AppEvent, UiCommand};
use zerohop::crypto::kdf::{Argon2Params, derive_session_keys_with_params};
use zerohop::domain::model::{ThreadKey, UserStatus};
use zerohop::domain::protocol::{
    FileChunkHeader, TcpPayload, UdpPayload, encode_tcp_control_frame, encode_tcp_file_chunk_frame,
    encode_udp_frame,
};
use zerohop::network::current_unix_timestamp;
use zerohop::network::tcp_transport::send_tcp_control_frame;
use zerohop::storage::paths::AppPaths;

static V051_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_base_dir(name: &str) -> PathBuf {
    let seq = V051_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("zhop_v051_{name}_{}_{seq}", std::process::id()));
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

fn spawn_test_node(dir: &Path) -> (AppHandle, Receiver<AppEvent>) {
    let paths = AppPaths::from_base_dir(dir.to_path_buf());
    let (tx, rx) = mpsc::channel();
    let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
    let handle = spawn_coordinator(CoordinatorOptions::loopback_for_test(paths), tx, wake);
    (handle, rx)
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
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn login_node(
    node: &AppHandle,
    rx: &Receiver<AppEvent>,
    name: &str,
    pass: &str,
) -> (String, u16, u16) {
    node.cmd_tx
        .send(UiCommand::LoginRequest {
            display_name: name.to_string(),
            password: Zeroizing::new(pass.to_string()),
        })
        .await
        .unwrap();
    match wait_for_event(rx, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::LoginSucceeded { .. })
    })
    .await
    {
        AppEvent::LoginSucceeded {
            ephemeral_peer_id,
            tcp_port,
            udp_port,
            ..
        } => (ephemeral_peer_id, tcp_port, udp_port),
        _ => unreachable!(),
    }
}

async fn shutdown_node(node: AppHandle, rx: &Receiver<AppEvent>) {
    let _ = node.cmd_tx.send(UiCommand::Shutdown).await;
    wait_for_event(rx, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::ShutdownReady)
    })
    .await;
    let _ = node.join_handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec01_file_offer_with_path_traversal_transfer_id_is_rejected() {
    let dir = temp_base_dir("sec01");
    let (victim, rx_v) = spawn_test_node(&dir);
    let pass = "Sec01TraversalPass!";
    let (_, tcp_port, _) = login_node(&victim, &rx_v, "Victim", pass).await;

    let keys = derive_session_keys_with_params(pass, fast_argon2()).unwrap();
    let msg_key = keys.with_msg_key(|k| Zeroizing::new(*k)).unwrap();
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tcp_port);

    // 正規ピアとして登録させる
    send_tcp_control_frame(
        target,
        &msg_key,
        &TcpPayload::Hello {
            sender_id: "peer-sender".to_string(),
            sender_name: "Sender".to_string(),
            tcp_port: 45199,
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
        |e| matches!(e, AppEvent::PeerJoined { peer_id, .. } if peer_id == "peer-sender"),
    )
    .await;

    // パストラバーサルを含む transfer_id の FileOffer を送信
    for bad_id in ["../../evil", r"..\evil", "sub/evil", "id.dot"] {
        send_tcp_control_frame(
            target,
            &msg_key,
            &TcpPayload::FileOffer {
                transfer_id: bad_id.to_string(),
                sender_id: "peer-sender".to_string(),
                filename: "normal.txt".to_string(),
                file_size: 100,
                sha256_hex: "a".repeat(64),
                timestamp: current_unix_timestamp(),
            },
        )
        .await
        .unwrap();
    }

    tokio::time::sleep(Duration::from_millis(150)).await;
    let events: Vec<AppEvent> = rx_v.try_iter().collect();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::FileOfferReceived { .. })),
        "path traversal FileOffer must be rejected: {events:?}"
    );
    assert!(!dir.join("evil.enc").exists());

    shutdown_node(victim, &rx_v).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sec02_spoofed_stream_closed_and_wrong_ip_cancel_do_not_abort_valid_transfer() {
    let dir_a = temp_base_dir("sec02_a");
    let dir_b = temp_base_dir("sec02_b");
    let work_dir = temp_base_dir("sec02_work");

    let (alice, rx_a) = spawn_test_node(&dir_a);
    let (bob, rx_b) = spawn_test_node(&dir_b);
    let pass = "Sec02SpoofTransfer!";

    let (id_a, _, _) = login_node(&alice, &rx_a, "Alice", pass).await;
    let (id_b, port_b, _) = login_node(&bob, &rx_b, "Bob", pass).await;

    alice
        .cmd_tx
        .send(UiCommand::AddManualPeer {
            host: "127.0.0.1".to_string(),
            tcp_port: port_b,
        })
        .await
        .unwrap();

    wait_for_event(&rx_a, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::PeerListChanged(list) if list.iter().any(|p| p.peer_id == id_b && p.is_online))
    })
    .await;
    wait_for_event(&rx_b, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::PeerListChanged(list) if list.iter().any(|p| p.peer_id == id_a && p.is_online))
    })
    .await;

    // 送信テスト用 256 KiB ファイルを作成
    let src_path = work_dir.join("sec02.bin");
    let payload = vec![0x3Cu8; 256 * 1024];
    std::fs::write(&src_path, &payload).unwrap();

    alice
        .cmd_tx
        .send(UiCommand::SendFile {
            peer_id: id_b.clone(),
            file_path: src_path,
        })
        .await
        .unwrap();

    let offer_id = match wait_for_event(&rx_b, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::FileOfferReceived { .. })
    })
    .await
    {
        AppEvent::FileOfferReceived { transfer_id, .. } => transfer_id,
        _ => unreachable!(),
    };

    // Bob が承諾する前に、同一鍵を持つ第三者（別 sender_id）が偽の FileCancel と
    // 偽の FileChunk 即切断（FileStreamClosed 誘発）を送ってもオファーや受信が破壊されないこと
    let keys = derive_session_keys_with_params(pass, fast_argon2()).unwrap();
    let msg_key = keys.with_msg_key(|k| Zeroizing::new(*k)).unwrap();
    let bob_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b);

    // 1) 別 sender_id で FileCancel
    send_tcp_control_frame(
        bob_addr,
        &msg_key,
        &TcpPayload::FileCancel {
            transfer_id: offer_id.clone(),
            sender_id: "intruder-id".to_string(),
            timestamp: current_unix_timestamp(),
        },
    )
    .await
    .unwrap();

    // 2) 127.0.0.2 から Alice の sender_id を騙った FileCancel（IP不一致で無視されるべき）
    let spoof_sock = TcpSocket::new_v4().unwrap();
    spoof_sock
        .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0))
        .unwrap();
    let mut spoof_stream = spoof_sock.connect(bob_addr).await.unwrap();
    let spoof_cancel_frame = encode_tcp_control_frame(
        &msg_key,
        &TcpPayload::FileCancel {
            transfer_id: offer_id.clone(),
            sender_id: id_a.clone(),
            timestamp: current_unix_timestamp(),
        },
    )
    .unwrap();
    spoof_stream.write_all(&spoof_cancel_frame).await.unwrap();
    spoof_stream.shutdown().await.unwrap();
    drop(spoof_stream);

    // Bob がオファーを承諾
    let dest_path = work_dir.join("sec02_recv.bin");
    bob.cmd_tx
        .send(UiCommand::RespondFileOffer {
            transfer_id: offer_id.clone(),
            accept: true,
            save_path: Some(dest_path.clone()),
        })
        .await
        .unwrap();

    // 3) 127.0.0.2 から Alice の sender_id を騙ったダミー FileChunk を1個送って即切断（偽 FileStreamClosed 誘発）
    //    および別 sender_id で 127.0.0.1 からのダミー FileChunk 即切断を送る
    let spoof_chunk_sock = TcpSocket::new_v4().unwrap();
    spoof_chunk_sock
        .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0))
        .unwrap();
    let mut spoof_chunk_stream = spoof_chunk_sock.connect(bob_addr).await.unwrap();
    let spoof_chunk_frame = encode_tcp_file_chunk_frame(
        &msg_key,
        &FileChunkHeader {
            transfer_id: offer_id.clone(),
            sender_id: id_a.clone(),
            chunk_index: 0,
            timestamp: current_unix_timestamp(),
        },
        b"spoof",
    )
    .unwrap();
    spoof_chunk_stream
        .write_all(&spoof_chunk_frame)
        .await
        .unwrap();
    spoof_chunk_stream.shutdown().await.unwrap();
    drop(spoof_chunk_stream);

    let fake_sender_sock = TcpSocket::new_v4().unwrap();
    let mut fake_sender_stream = fake_sender_sock.connect(bob_addr).await.unwrap();
    let fake_sender_frame = encode_tcp_file_chunk_frame(
        &msg_key,
        &FileChunkHeader {
            transfer_id: offer_id.clone(),
            sender_id: "attacker-sender".to_string(),
            chunk_index: 0,
            timestamp: current_unix_timestamp(),
        },
        b"spoof2",
    )
    .unwrap();
    fake_sender_stream
        .write_all(&fake_sender_frame)
        .await
        .unwrap();
    fake_sender_stream.shutdown().await.unwrap();
    drop(fake_sender_stream);

    // 正規転送が最後まで完了すること
    match wait_for_event(&rx_b, Duration::from_secs(10), |e| {
        matches!(e, AppEvent::FileTransferFinished { .. })
    })
    .await
    {
        AppEvent::FileTransferFinished { ok, .. } => {
            assert!(ok, "偽 FileStreamClosed/FileCancel で転送が失敗しました");
        }
        _ => unreachable!(),
    }
    match wait_for_event(&rx_a, Duration::from_secs(10), |e| {
        matches!(e, AppEvent::FileTransferFinished { .. })
    })
    .await
    {
        AppEvent::FileTransferFinished { ok, .. } => assert!(ok),
        _ => unreachable!(),
    }

    assert_eq!(std::fs::read(&dest_path).unwrap(), payload);

    shutdown_node(alice, &rx_a).await;
    shutdown_node(bob, &rx_b).await;
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec03_spoofed_ip_seq_exhaustion_and_ip_mismatched_chat_are_isolated() {
    let dir = temp_base_dir("sec03");
    let (victim, rx_v) = spawn_test_node(&dir);
    let pass = "Sec03SeqIsolation!";
    let (_, v_tcp_port, v_udp_port) = login_node(&victim, &rx_v, "Victim", pass).await;

    let keys = derive_session_keys_with_params(pass, fast_argon2()).unwrap();
    let msg_key = keys.with_msg_key(|k| Zeroizing::new(*k)).unwrap();
    let beacon_key = keys.with_beacon_key(|k| Zeroizing::new(*k)).unwrap();

    let v_udp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v_udp_port);
    let v_tcp_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v_tcp_port);

    // 1. 第三者 IP (127.0.0.2) が正規ピア "legit-peer" の peer_id で seq = u64::MAX の Beacon を送る
    let spoof_udp = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let max_seq_beacon = encode_udp_frame(
        &beacon_key,
        &UdpPayload::Beacon {
            peer_id: "legit-peer".to_string(),
            display_name: "Spoofer".to_string(),
            tcp_port: 45200,
            status: UserStatus::Online,
            timestamp: current_unix_timestamp(),
            seq: u64::MAX,
            advertised_ip: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
        },
    )
    .unwrap();
    spoof_udp
        .send_to(&max_seq_beacon, v_udp_addr)
        .await
        .unwrap();
    wait_for_event(
        &rx_v,
        Duration::from_secs(3),
        |e| matches!(e, AppEvent::PeerJoined { peer_id, .. } if peer_id == "legit-peer"),
    )
    .await;

    // 127.0.0.2 がオンラインの間は、別 IP (127.0.0.1) から同 peer_id での乗っ取りが拒否され、
    // 一方 127.0.0.1 の正当な別ピア "real-peer" へは別 IP から seq=u64::MAX を送られても影響しないこと
    let legit_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let max_seq_for_real = encode_udp_frame(
        &beacon_key,
        &UdpPayload::Beacon {
            peer_id: "real-peer".to_string(),
            display_name: "SpoofReal".to_string(),
            tcp_port: 45201,
            status: UserStatus::Online,
            timestamp: current_unix_timestamp(),
            seq: u64::MAX,
            advertised_ip: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
        },
    )
    .unwrap();
    // 上記を送る前に real-peer を 127.0.0.1 で参加させ、127.0.0.2 からの u64::MAX 攻撃後に real-peer (127.0.0.1) が継続動作するか検証
    let real_beacon_1 = encode_udp_frame(
        &beacon_key,
        &UdpPayload::Beacon {
            peer_id: "real-peer".to_string(),
            display_name: "RealPeer".to_string(),
            tcp_port: 45202,
            status: UserStatus::Online,
            timestamp: current_unix_timestamp(),
            seq: 1,
            advertised_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        },
    )
    .unwrap();
    legit_udp.send_to(&real_beacon_1, v_udp_addr).await.unwrap();
    wait_for_event(
        &rx_v,
        Duration::from_secs(3),
        |e| matches!(e, AppEvent::PeerJoined { peer_id, .. } if peer_id == "real-peer"),
    )
    .await;

    // 攻撃者が 127.0.0.2 から real-peer を騙って seq = u64::MAX の Beacon と偽 Chat を送信
    spoof_udp
        .send_to(&max_seq_for_real, v_udp_addr)
        .await
        .unwrap();
    let spoof_sock = TcpSocket::new_v4().unwrap();
    spoof_sock
        .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0))
        .unwrap();
    let mut spoof_tcp = spoof_sock.connect(v_tcp_addr).await.unwrap();
    let spoof_chat = encode_tcp_control_frame(
        &msg_key,
        &TcpPayload::Chat {
            message_id: "spoof-chat-1".to_string(),
            sender_id: "real-peer".to_string(),
            sender_name: "RealPeer".to_string(),
            is_broadcast: false,
            body: "別IPからのなりすまし本文".to_string(),
            timestamp: current_unix_timestamp(),
            reply_to_id: None,
            reply_to_sender: None,
            reply_to_preview: None,
        },
    )
    .unwrap();
    spoof_tcp.write_all(&spoof_chat).await.unwrap();
    spoof_tcp.shutdown().await.unwrap();
    drop(spoof_tcp);

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        victim
            .log_reader
            .thread_len(&ThreadKey::Peer("real-peer".to_string())),
        0,
        "別IPからのなりすましチャットは拒否されるべき"
    );

    // 正規ピア (127.0.0.1) からの後続 Beacon (seq=2) と Chat が引き続き受理されること
    let real_beacon_2 = encode_udp_frame(
        &beacon_key,
        &UdpPayload::Beacon {
            peer_id: "real-peer".to_string(),
            display_name: "RealPeer".to_string(),
            tcp_port: 45202,
            status: UserStatus::Away,
            timestamp: current_unix_timestamp(),
            seq: 2,
            advertised_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        },
    )
    .unwrap();
    legit_udp.send_to(&real_beacon_2, v_udp_addr).await.unwrap();
    wait_for_event(&rx_v, Duration::from_secs(3), |e| {
        matches!(e, AppEvent::PeerListChanged(list) if list.iter().any(|p| p.peer_id == "real-peer" && p.status == UserStatus::Away))
    })
    .await;

    send_tcp_control_frame(
        v_tcp_addr,
        &msg_key,
        &TcpPayload::Chat {
            message_id: "real-chat-1".to_string(),
            sender_id: "real-peer".to_string(),
            sender_name: "RealPeer".to_string(),
            is_broadcast: false,
            body: "正規IPからのメッセージ".to_string(),
            timestamp: current_unix_timestamp(),
            reply_to_id: None,
            reply_to_sender: None,
            reply_to_preview: None,
        },
    )
    .await
    .unwrap();
    wait_for_event(&rx_v, Duration::from_secs(3), |e| {
        matches!(e, AppEvent::IncomingMessageReceived { .. })
    })
    .await;
    assert_eq!(
        victim
            .log_reader
            .thread_len(&ThreadKey::Peer("real-peer".to_string())),
        1
    );

    shutdown_node(victim, &rx_v).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bug01_async_file_transfer_does_not_overwrite_existing_dest_on_checksum_mismatch() {
    let dir_a = temp_base_dir("bug01_a");
    let dir_b = temp_base_dir("bug01_b");
    let work_dir = temp_base_dir("bug01_work");

    let (alice, rx_a) = spawn_test_node(&dir_a);
    let (bob, rx_b) = spawn_test_node(&dir_b);
    let pass = "Bug01AsyncPreserve!";

    let (id_a, _, _) = login_node(&alice, &rx_a, "Alice", pass).await;
    let (id_b, port_b, _) = login_node(&bob, &rx_b, "Bob", pass).await;

    alice
        .cmd_tx
        .send(UiCommand::AddManualPeer {
            host: "127.0.0.1".to_string(),
            tcp_port: port_b,
        })
        .await
        .unwrap();

    wait_for_event(&rx_a, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::PeerListChanged(list) if list.iter().any(|p| p.peer_id == id_b && p.is_online))
    })
    .await;
    wait_for_event(&rx_b, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::PeerListChanged(list) if list.iter().any(|p| p.peer_id == id_a && p.is_online))
    })
    .await;

    // 送信元 512 KiB ファイルと、既存の保存先ファイルを用意
    let src_path = work_dir.join("bug01_src.bin");
    std::fs::write(&src_path, vec![0x42u8; 512 * 1024]).unwrap();
    let dest_path = work_dir.join("bug01_dest.bin");
    let original_dest = b"DO_NOT_OVERWRITE_EXISTING_FILE";
    std::fs::write(&dest_path, original_dest).unwrap();

    // 1. 通常の非同期送信・検証フローが既存の保存先ファイルを正しく置換完了できること
    alice
        .cmd_tx
        .send(UiCommand::SendFile {
            peer_id: id_b.clone(),
            file_path: src_path,
        })
        .await
        .unwrap();

    let offer_id = match wait_for_event(&rx_b, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::FileOfferReceived { .. })
    })
    .await
    {
        AppEvent::FileOfferReceived { transfer_id, .. } => transfer_id,
        _ => unreachable!(),
    };

    bob.cmd_tx
        .send(UiCommand::RespondFileOffer {
            transfer_id: offer_id,
            accept: true,
            save_path: Some(dest_path.clone()),
        })
        .await
        .unwrap();

    match wait_for_event(&rx_b, Duration::from_secs(10), |e| {
        matches!(e, AppEvent::FileTransferFinished { .. })
    })
    .await
    {
        AppEvent::FileTransferFinished { ok, .. } => assert!(ok),
        _ => unreachable!(),
    }
    assert_eq!(std::fs::read(&dest_path).unwrap(), vec![0x42u8; 512 * 1024]);

    // 2. 不正な SHA-256 を宣言した FileOffer に対し、検証失敗時に既存 dest_path が破壊されないこと
    let keys = derive_session_keys_with_params(pass, fast_argon2()).unwrap();
    let msg_key = keys.with_msg_key(|k| Zeroizing::new(*k)).unwrap();
    let bob_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b);
    let protected_dest = work_dir.join("protected.bin");
    std::fs::write(&protected_dest, original_dest).unwrap();

    let bad_tid = "tr-bad-sha-preserve".to_string();
    send_tcp_control_frame(
        bob_addr,
        &msg_key,
        &TcpPayload::FileOffer {
            transfer_id: bad_tid.clone(),
            sender_id: id_a.clone(),
            filename: "protected.bin".to_string(),
            file_size: 16,
            sha256_hex: "0".repeat(64),
            timestamp: current_unix_timestamp(),
        },
    )
    .await
    .unwrap();

    wait_for_event(
        &rx_b,
        Duration::from_secs(5),
        |e| matches!(e, AppEvent::FileOfferReceived { transfer_id, .. } if transfer_id == &bad_tid),
    )
    .await;

    bob.cmd_tx
        .send(UiCommand::RespondFileOffer {
            transfer_id: bad_tid.clone(),
            accept: true,
            save_path: Some(protected_dest.clone()),
        })
        .await
        .unwrap();

    wait_for_event(&rx_b, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::FileTransferProgress { transfer_id, .. } if transfer_id == &bad_tid)
    })
    .await;

    let mut stream = tokio::net::TcpStream::connect(bob_addr).await.unwrap();
    let chunk_frame = encode_tcp_file_chunk_frame(
        &msg_key,
        &FileChunkHeader {
            transfer_id: bad_tid.clone(),
            sender_id: id_a,
            chunk_index: 0,
            timestamp: current_unix_timestamp(),
        },
        b"0123456789abcdef",
    )
    .unwrap();
    stream.write_all(&chunk_frame).await.unwrap();
    stream.shutdown().await.unwrap();

    match wait_for_event(&rx_b, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::FileTransferFinished { transfer_id, .. } if transfer_id == &bad_tid)
    })
    .await
    {
        AppEvent::FileTransferFinished { ok, .. } => assert!(!ok),
        _ => unreachable!(),
    }
    assert_eq!(std::fs::read(&protected_dest).unwrap(), original_dest);

    shutdown_node(alice, &rx_a).await;
    shutdown_node(bob, &rx_b).await;
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bug02_cancelled_offer_response_emits_failure_notification() {
    let dir_a = temp_base_dir("bug02_a");
    let dir_b = temp_base_dir("bug02_b");
    let work_dir = temp_base_dir("bug02_work");

    let (alice, rx_a) = spawn_test_node(&dir_a);
    let (bob, rx_b) = spawn_test_node(&dir_b);
    let pass = "Bug02OfferCancel!";

    let (id_a, _, _) = login_node(&alice, &rx_a, "Alice", pass).await;
    let (id_b, port_b, _) = login_node(&bob, &rx_b, "Bob", pass).await;

    alice
        .cmd_tx
        .send(UiCommand::AddManualPeer {
            host: "127.0.0.1".to_string(),
            tcp_port: port_b,
        })
        .await
        .unwrap();

    wait_for_event(&rx_a, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::PeerListChanged(list) if list.iter().any(|p| p.peer_id == id_b && p.is_online))
    })
    .await;
    wait_for_event(&rx_b, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::PeerListChanged(list) if list.iter().any(|p| p.peer_id == id_a && p.is_online))
    })
    .await;

    let src_path = work_dir.join("bug02.bin");
    std::fs::write(&src_path, vec![0x77u8; 64 * 1024]).unwrap();

    alice
        .cmd_tx
        .send(UiCommand::SendFile {
            peer_id: id_b,
            file_path: src_path,
        })
        .await
        .unwrap();

    let offer_id = match wait_for_event(&rx_b, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::FileOfferReceived { .. })
    })
    .await
    {
        AppEvent::FileOfferReceived { transfer_id, .. } => transfer_id,
        _ => unreachable!(),
    };

    // Bob のダイアログ操作完了前に Alice がキャンセル
    alice
        .cmd_tx
        .send(UiCommand::CancelFileTransfer {
            transfer_id: offer_id.clone(),
        })
        .await
        .unwrap();

    wait_for_event(&rx_b, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::FileTransferFinished { transfer_id, ok: false, .. } if transfer_id == &offer_id)
    })
    .await;

    // Bob が遅れて RespondFileOffer(accept: true) を送っても、再度 FileTransferFinished(ok: false) で UI 状態を確定させること
    bob.cmd_tx
        .send(UiCommand::RespondFileOffer {
            transfer_id: offer_id.clone(),
            accept: true,
            save_path: Some(work_dir.join("should_not_create.bin")),
        })
        .await
        .unwrap();

    match wait_for_event(&rx_b, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::FileTransferFinished { transfer_id, .. } if transfer_id == &offer_id)
    })
    .await
    {
        AppEvent::FileTransferFinished { ok, .. } => assert!(!ok),
        _ => unreachable!(),
    }

    shutdown_node(alice, &rx_a).await;
    shutdown_node(bob, &rx_b).await;
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bug03_early_delete_and_pre_hello_direct_chat_are_handled() {
    let dir = temp_base_dir("bug03");
    let (victim, rx_v) = spawn_test_node(&dir);
    let pass = "Bug03MessagingPass!";
    let (_, v_tcp_port, _) = login_node(&victim, &rx_v, "Victim", pass).await;

    let keys = derive_session_keys_with_params(pass, fast_argon2()).unwrap();
    let msg_key = keys.with_msg_key(|k| Zeroizing::new(*k)).unwrap();
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v_tcp_port);

    // 1. Hello 到達前に DeleteMessage が先に届き、直後に Chat が届いた場合 -> 削除済みプレースホルダとなること
    //    かつ Hello 未達のため暫定ピアとして登録され、UI からスレッド参照できること
    send_tcp_control_frame(
        target,
        &msg_key,
        &TcpPayload::DeleteMessage {
            message_id: "early-del-msg".to_string(),
            sender_id: "pre-hello-peer".to_string(),
            is_broadcast: false,
            timestamp: current_unix_timestamp(),
        },
    )
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(60)).await;

    send_tcp_control_frame(
        target,
        &msg_key,
        &TcpPayload::Chat {
            message_id: "early-del-msg".to_string(),
            sender_id: "pre-hello-peer".to_string(),
            sender_name: "PreHello".to_string(),
            is_broadcast: false,
            body: "到達前に削除された本文".to_string(),
            timestamp: current_unix_timestamp(),
            reply_to_id: None,
            reply_to_sender: None,
            reply_to_preview: None,
        },
    )
    .await
    .unwrap();

    wait_for_event(&rx_v, Duration::from_secs(3), |e| {
        matches!(e, AppEvent::PeerListChanged(list) if list.iter().any(|p| p.peer_id == "pre-hello-peer"))
    })
    .await;
    wait_for_event(&rx_v, Duration::from_secs(3), |e| {
        matches!(e, AppEvent::ThreadUpdated { thread: ThreadKey::Peer(pid), new_count: 1, .. } if pid == "pre-hello-peer")
    })
    .await;

    let stored = victim
        .log_reader
        .with_message(&ThreadKey::Peer("pre-hello-peer".to_string()), 0, |m| {
            (m.is_deleted, m.body.clone())
        })
        .unwrap();
    assert!(stored.0, "先行到着した削除が反映されていません");
    assert_eq!(
        stored.1,
        zerohop::domain::model::DELETED_MESSAGE_PLACEHOLDER
    );

    // 2. その後正規 Hello が届いても暫定ピアが正規情報へ更新されスレッドが維持されること
    send_tcp_control_frame(
        target,
        &msg_key,
        &TcpPayload::Hello {
            sender_id: "pre-hello-peer".to_string(),
            sender_name: "PreHelloFormal".to_string(),
            tcp_port: 45210,
            status: UserStatus::Online,
            timestamp: current_unix_timestamp(),
            seq: 1,
            advertised_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        },
    )
    .await
    .unwrap();

    wait_for_event(&rx_v, Duration::from_secs(3), |e| {
        matches!(e, AppEvent::PeerListChanged(list) if list.iter().any(|p| p.peer_id == "pre-hello-peer" && p.display_name == "PreHelloFormal" && p.tcp_port == 45210))
    })
    .await;
    assert_eq!(
        victim
            .log_reader
            .thread_len(&ThreadKey::Peer("pre-hello-peer".to_string())),
        1
    );

    shutdown_node(victim, &rx_v).await;
    let _ = std::fs::remove_dir_all(&dir);
}

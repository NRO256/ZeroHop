use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use zerohop::app::coordinator::{AppHandle, CoordinatorOptions, spawn_coordinator};
use zerohop::app::state::{AppEvent, UiCommand};
use zerohop::crypto::kdf::{Argon2Params, derive_session_keys_with_params};
use zerohop::domain::model::UserStatus;
use zerohop::domain::protocol::{TcpPayload, UdpPayload, encode_udp_frame};
use zerohop::network::current_unix_timestamp;
use zerohop::network::tcp_transport::send_tcp_control_frame;
use zerohop::storage::paths::AppPaths;

static V060_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_base_dir(name: &str) -> PathBuf {
    let seq = V060_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("zhop_v060_{name}_{}_{seq}", std::process::id()));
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

fn spawn_test_node_with_timeout(
    dir: &Path,
    peer_timeout_secs: i64,
) -> (AppHandle, Receiver<AppEvent>) {
    let paths = AppPaths::from_base_dir(dir.to_path_buf());
    let mut opts = CoordinatorOptions::loopback_for_test(paths);
    opts.peer_timeout_secs = peer_timeout_secs;
    let (tx, rx) = mpsc::channel();
    let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
    let handle = spawn_coordinator(opts, tx, wake);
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
async fn locked_state_blocks_refresh_network_and_unlock_restores_it() {
    let dir = temp_base_dir("lock_refresh");
    let (node, rx) = spawn_test_node_with_timeout(&dir, 30);
    let pass = "LockRefreshPass!";
    login_node(&node, &rx, "Alice", pass).await;

    node.cmd_tx.send(UiCommand::LockScreen).await.unwrap();
    wait_for_event(&rx, Duration::from_secs(3), |e| {
        matches!(e, AppEvent::ScreenLocked)
    })
    .await;

    // ロック中の RefreshNetwork は無視されること
    node.cmd_tx.send(UiCommand::RefreshNetwork).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let locked_events: Vec<AppEvent> = rx.try_iter().collect();
    assert!(
        !locked_events
            .iter()
            .any(|e| matches!(e, AppEvent::NetworkRefreshed { .. })),
        "RefreshNetwork must be ignored while locked: {locked_events:?}"
    );

    // ロック解除後は正常に NetworkRefreshed が発行されること
    node.cmd_tx
        .send(UiCommand::UnlockScreen {
            password: Zeroizing::new(pass.to_string()),
        })
        .await
        .unwrap();
    wait_for_event(&rx, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::ScreenUnlockResult { ok: true, .. })
    })
    .await;

    node.cmd_tx.send(UiCommand::RefreshNetwork).await.unwrap();
    wait_for_event(&rx, Duration::from_secs(3), |e| {
        matches!(e, AppEvent::NetworkRefreshed { .. })
    })
    .await;

    shutdown_node(node, &rx).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locked_state_auto_rejects_file_offer_and_completes_inflight_transfer() {
    let dir_a = temp_base_dir("lock_xfer_a");
    let dir_b = temp_base_dir("lock_xfer_b");
    let work = temp_base_dir("lock_xfer_work");
    let (alice, rx_a) = spawn_test_node_with_timeout(&dir_a, 30);
    let (bob, rx_b) = spawn_test_node_with_timeout(&dir_b, 30);
    let pass = "LockTransferPass!";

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

    // 1. Bob をロックした状態で Alice からファイル送信 -> Bob は自動拒否しモーダルを出さない
    bob.cmd_tx.send(UiCommand::LockScreen).await.unwrap();
    wait_for_event(&rx_b, Duration::from_secs(3), |e| {
        matches!(e, AppEvent::ScreenLocked)
    })
    .await;

    let src1 = work.join("file1.bin");
    std::fs::write(&src1, vec![0x11u8; 32 * 1024]).unwrap();
    alice
        .cmd_tx
        .send(UiCommand::SendFile {
            peer_id: id_b.clone(),
            file_path: src1,
        })
        .await
        .unwrap();

    match wait_for_event(&rx_a, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::FileTransferFinished { .. })
    })
    .await
    {
        AppEvent::FileTransferFinished { ok, .. } => assert!(!ok),
        _ => unreachable!(),
    }
    let b_events: Vec<AppEvent> = rx_b.try_iter().collect();
    assert!(
        !b_events
            .iter()
            .any(|e| matches!(e, AppEvent::FileOfferReceived { .. })),
        "locked peer must not emit FileOfferReceived: {b_events:?}"
    );

    // 2. Bob がロック解除し、承諾後にロックしても進行中受信は完了すること
    bob.cmd_tx
        .send(UiCommand::UnlockScreen {
            password: Zeroizing::new(pass.to_string()),
        })
        .await
        .unwrap();
    wait_for_event(&rx_b, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::ScreenUnlockResult { ok: true, .. })
    })
    .await;

    let src2 = work.join("file2.bin");
    let payload2 = vec![0x5Au8; 256 * 1024];
    std::fs::write(&src2, &payload2).unwrap();
    let dest2 = work.join("recv2.bin");

    alice
        .cmd_tx
        .send(UiCommand::SendFile {
            peer_id: id_b,
            file_path: src2,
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
            save_path: Some(dest2.clone()),
        })
        .await
        .unwrap();
    bob.cmd_tx.send(UiCommand::LockScreen).await.unwrap();
    wait_for_event(&rx_b, Duration::from_secs(3), |e| {
        matches!(e, AppEvent::ScreenLocked)
    })
    .await;

    match wait_for_event(&rx_b, Duration::from_secs(10), |e| {
        matches!(e, AppEvent::FileTransferFinished { .. })
    })
    .await
    {
        AppEvent::FileTransferFinished { ok, .. } => assert!(ok),
        _ => unreachable!(),
    }
    assert_eq!(std::fs::read(&dest2).unwrap(), payload2);

    shutdown_node(alice, &rx_a).await;
    shutdown_node(bob, &rx_b).await;
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = std::fs::remove_dir_all(&work);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn locked_state_sweeps_timed_out_peer_and_retains_consistency_after_unlock() {
    let dir = temp_base_dir("lock_sweep");
    let (node, rx) = spawn_test_node_with_timeout(&dir, 1);
    let pass = "LockSweepPass!";
    let (_, tcp_port, udp_port) = login_node(&node, &rx, "Watcher", pass).await;

    let keys = derive_session_keys_with_params(pass, fast_argon2()).unwrap();
    let beacon_key = keys.with_beacon_key(|k| Zeroizing::new(*k)).unwrap();
    let msg_key = keys.with_msg_key(|k| Zeroizing::new(*k)).unwrap();

    // Discovered ピアを UDP Beacon で参加させる
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let beacon = encode_udp_frame(
        &beacon_key,
        &UdpPayload::Beacon {
            peer_id: "ephemeral-guest".to_string(),
            display_name: "Guest".to_string(),
            tcp_port: 45290,
            status: UserStatus::Online,
            timestamp: current_unix_timestamp(),
            seq: 1,
            advertised_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        },
    )
    .unwrap();
    sock.send_to(
        &beacon,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port),
    )
    .await
    .unwrap();
    wait_for_event(
        &rx,
        Duration::from_secs(3),
        |e| matches!(e, AppEvent::PeerJoined { peer_id, .. } if peer_id == "ephemeral-guest"),
    )
    .await;

    // 画面ロック中にタイムアウト掃除 (PeerLeft) が発生し、ロック解除後も通常受信できること
    node.cmd_tx.send(UiCommand::LockScreen).await.unwrap();
    wait_for_event(&rx, Duration::from_secs(3), |e| {
        matches!(e, AppEvent::ScreenLocked)
    })
    .await;

    wait_for_event(
        &rx,
        Duration::from_secs(5),
        |e| matches!(e, AppEvent::PeerLeft { peer_id, .. } if peer_id == "ephemeral-guest"),
    )
    .await;

    node.cmd_tx
        .send(UiCommand::UnlockScreen {
            password: Zeroizing::new(pass.to_string()),
        })
        .await
        .unwrap();
    wait_for_event(&rx, Duration::from_secs(5), |e| {
        matches!(e, AppEvent::ScreenUnlockResult { ok: true, .. })
    })
    .await;

    send_tcp_control_frame(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tcp_port),
        &msg_key,
        &TcpPayload::Chat {
            message_id: "after-unlock-msg".to_string(),
            sender_id: "ephemeral-guest".to_string(),
            sender_name: "Guest".to_string(),
            is_broadcast: true,
            body: "解除後の受信テスト".to_string(),
            timestamp: current_unix_timestamp(),
            reply_to_id: None,
            reply_to_sender: None,
            reply_to_preview: None,
        },
    )
    .await
    .unwrap();
    wait_for_event(&rx, Duration::from_secs(3), |e| {
        matches!(e, AppEvent::IncomingMessageReceived { .. })
    })
    .await;

    shutdown_node(node, &rx).await;
    let _ = std::fs::remove_dir_all(&dir);
}

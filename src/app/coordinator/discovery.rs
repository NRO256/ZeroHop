use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use tokio::sync::mpsc;
use zeroize::{Zeroize, Zeroizing};

use super::{Coordinator, HELLO_REPLY_COOLDOWN, InternalMsg, PEER_SEQ_TTL_SECS, emit_event};
use crate::app::state::AppEvent;
use crate::crypto::replay::{DEFAULT_TIMESTAMP_WINDOW_SECS, check_timestamp_window};
use crate::domain::model::{PeerInfo, PeerOrigin, ThreadKey, UserStatus};
use crate::domain::protocol::TcpPayload;
use crate::domain::validation::{
    validate_and_normalize_display_name, validate_identifier, validate_manual_peer_endpoint,
    validate_port,
};
use crate::network::nic::resolve_active_nic_from_str;
use crate::network::tcp_transport::send_tcp_control_frame;
use crate::network::udp_discovery::{
    UdpDatagramContext, UdpProcessOutcome, normalize_ip, process_udp_datagram,
    send_encrypted_beacon,
};
use crate::network::{current_unix_timestamp, format_user_friendly_network_error};

pub(super) struct InboundHelloArgs<'a> {
    pub(super) peer_ip: IpAddr,
    pub(super) sender_id: &'a str,
    pub(super) sender_name: &'a str,
    pub(super) tcp_port: u16,
    pub(super) status: UserStatus,
    pub(super) timestamp: i64,
    pub(super) seq: u64,
    pub(super) advertised_ip: Option<IpAddr>,
    pub(super) now_unix: i64,
}

const MAX_PEER_SEQ_TRACKED: usize = 512;

fn prune_hello_cooldowns(
    recent_addr: &mut HashMap<SocketAddr, Instant>,
    recent_peer: &mut HashMap<String, Instant>,
    now: Instant,
) {
    recent_addr.retain(|_, ts| now.saturating_duration_since(*ts) < HELLO_REPLY_COOLDOWN);
    recent_peer.retain(|_, ts| now.saturating_duration_since(*ts) < HELLO_REPLY_COOLDOWN);
}

pub(super) struct PeerSeqTracker {
    entries: HashMap<(String, IpAddr), (u64, i64)>,
}

impl PeerSeqTracker {
    pub(super) fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub(super) fn check_and_record(
        &mut self,
        peer_id: &str,
        peer_ip: IpAddr,
        seq: u64,
        now_unix: i64,
    ) -> bool {
        if seq == 0 {
            return false;
        }
        let key = (peer_id.to_string(), normalize_ip(peer_ip));
        if let Some(&(last_seq, _)) = self.entries.get(&key)
            && seq <= last_seq
        {
            return false;
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_PEER_SEQ_TRACKED {
            let mut removed_keys = Vec::new();
            for (k, &(_, ts)) in &self.entries {
                if now_unix.saturating_sub(ts).abs() > PEER_SEQ_TTL_SECS {
                    removed_keys.push(k.clone());
                }
            }
            for (mut k_id, k_ip) in removed_keys {
                self.entries.remove(&(k_id.clone(), k_ip));
                k_id.zeroize();
            }
            if self.entries.len() >= MAX_PEER_SEQ_TRACKED
                && let Some((mut oldest_id, oldest_ip)) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| k.clone())
            {
                self.entries.remove(&(oldest_id.clone(), oldest_ip));
                oldest_id.zeroize();
            }
        }
        self.entries.insert(key, (seq, now_unix));
        true
    }

    pub(super) fn clear(&mut self) {
        for ((mut key_id, _), _) in self.entries.drain() {
            key_id.zeroize();
        }
    }
}

impl Drop for PeerSeqTracker {
    fn drop(&mut self) {
        self.clear();
    }
}

impl Coordinator {
    pub(super) fn send_single_beacon_async(&mut self) {
        let Some(active) = &mut self.active else {
            return;
        };
        let Some(target) = active.udp_target else {
            return;
        };
        let Ok(beacon_key) = active.keys.with_beacon_key(|k| Zeroizing::new(*k)) else {
            return;
        };
        let seq = active.next_udp_seq();
        let advertised_ip = active.advertised_ip_for_target(Some(target.ip()));
        let sock = std::sync::Arc::clone(&active.udp_socket);
        let payload = crate::domain::protocol::UdpPayload::Beacon {
            peer_id: active.ephemeral_peer_id.clone(),
            display_name: active.display_name.clone(),
            tcp_port: active.tcp_port,
            status: active.status,
            timestamp: current_unix_timestamp(),
            seq,
            advertised_ip,
        };
        let cancel = active.cancel.clone();
        active.outbound_tasks.spawn(async move {
            tokio::select! {
                _ = cancel.cancelled() => {},
                _ = send_encrypted_beacon(&sock, target, &beacon_key, &payload) => {},
            }
        });
    }

    pub(super) fn handle_udp_datagram(&mut self, src_addr: SocketAddr, data: &[u8]) {
        let outcome = {
            let Some(active) = &mut self.active else {
                return;
            };
            let Ok(beacon_key) = active.keys.with_beacon_key(|k| Zeroizing::new(*k)) else {
                return;
            };
            let mut anom_guard = match active.anomaly_limiter.try_lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            process_udp_datagram(
                UdpDatagramContext {
                    beacon_key: &beacon_key,
                    self_peer_id: &active.ephemeral_peer_id,
                    src_ip: src_addr.ip(),
                    datagram: data,
                    now_inst: Instant::now(),
                    now_unix: current_unix_timestamp(),
                },
                &mut active.udp_ip_limiter,
                &mut anom_guard,
            )
        };

        let now_unix = current_unix_timestamp();
        match outcome {
            UdpProcessOutcome::Beacon {
                peer_ip,
                peer_id,
                display_name,
                tcp_port,
                status,
                seq,
                ..
            } => {
                let mut events = Vec::new();
                if let Some(active) = &mut self.active {
                    if let Some(existing) = active.peers.get(&peer_id)
                        && existing.is_online
                        && normalize_ip(existing.ip) != normalize_ip(peer_ip)
                    {
                        return;
                    }
                    if !active
                        .udp_seq_tracker
                        .check_and_record(&peer_id, peer_ip, seq, now_unix)
                    {
                        return;
                    }
                    let was_online = active.peers.get(&peer_id).is_some_and(|p| p.is_online);
                    let existing_origin = active.peers.get(&peer_id).map(|p| p.origin);
                    let info = PeerInfo {
                        peer_id: peer_id.clone(),
                        display_name: display_name.clone(),
                        ip: peer_ip,
                        tcp_port,
                        status,
                        is_online: true,
                        origin: existing_origin.unwrap_or(PeerOrigin::Discovered),
                        last_seen_unix: now_unix,
                        unread_count: 0,
                    };
                    let res = {
                        let mut log_guard = self
                            .shared_log
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        active.peers.upsert_online_peer(info, &mut log_guard)
                    };
                    match res {
                        Ok(_) => {
                            if !was_online {
                                events.push(AppEvent::PeerJoined {
                                    peer_id,
                                    display_name,
                                });
                            }
                            events.push(AppEvent::PeerListChanged(active.peers.list_views()));
                        }
                        Err(err) => {
                            events.push(AppEvent::ErrorNotice(err.to_string()));
                        }
                    }
                }
                for ev in events {
                    self.emit(ev);
                }
            }
            UdpProcessOutcome::Bye {
                peer_ip,
                peer_id,
                seq,
                ..
            } => {
                if let Some(active) = &mut self.active {
                    if let Some(existing) = active.peers.get(&peer_id)
                        && normalize_ip(existing.ip) != normalize_ip(peer_ip)
                    {
                        return;
                    }
                    if !active
                        .udp_seq_tracker
                        .check_and_record(&peer_id, peer_ip, seq, now_unix)
                    {
                        return;
                    }
                }
                self.mark_peer_offline_and_emit(&peer_id);
            }
            UdpProcessOutcome::Anomaly(anom) => {
                self.emit_anomaly(anom);
            }
            UdpProcessOutcome::Ignored => {}
        }
    }

    pub(super) fn sweep_timed_out_peers(&mut self) {
        let now_unix = current_unix_timestamp();
        let timeout = self.options.peer_timeout_secs;
        if let Some(active) = &mut self.active {
            prune_hello_cooldowns(
                &mut active.recent_hello_sent,
                &mut active.recent_peer_hello_sent,
                Instant::now(),
            );
        }
        let expired_ids: Vec<String> = {
            let Some(active) = &self.active else {
                return;
            };
            active
                .peers
                .list_views()
                .into_iter()
                .filter(|v| v.is_online)
                .filter_map(|v| {
                    let p = active.peers.get(&v.peer_id)?;
                    if p.origin == PeerOrigin::Discovered
                        && now_unix.saturating_sub(p.last_seen_unix) >= timeout
                    {
                        Some(p.peer_id.clone())
                    } else {
                        None
                    }
                })
                .collect()
        };

        for peer_id in expired_ids {
            self.mark_peer_offline_and_emit(&peer_id);
        }
    }

    pub(super) fn mark_peer_offline_and_emit(&mut self, peer_id: &str) {
        let mut events = Vec::new();
        if let Some(active) = &mut self.active {
            let prev = active
                .peers
                .get(peer_id)
                .filter(|p| p.is_online)
                .map(|p| p.display_name.clone());
            let transition = {
                let log_guard = self
                    .shared_log
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                active.peers.mark_offline(peer_id, &log_guard)
            };
            if matches!(
                transition,
                crate::domain::model::OfflineTransition::RemovedEmpty
                    | crate::domain::model::OfflineTransition::MarkedOffline
            ) {
                if let Some(display_name) = prev {
                    events.push(AppEvent::PeerLeft {
                        peer_id: peer_id.to_string(),
                        display_name,
                    });
                }
                events.push(AppEvent::PeerListChanged(active.peers.list_views()));
            }
        }
        for ev in events {
            self.emit(ev);
        }
    }

    pub(super) fn handle_inbound_hello(&mut self, args: InboundHelloArgs<'_>) {
        let InboundHelloArgs {
            peer_ip,
            sender_id,
            sender_name,
            tcp_port,
            status,
            timestamp,
            seq,
            advertised_ip,
            now_unix,
        } = args;
        if validate_identifier(sender_id).is_err() || validate_port(tcp_port).is_err() || seq == 0 {
            return;
        }
        if let Some(adv) = advertised_ip
            && !adv.is_unspecified()
            && normalize_ip(adv) != normalize_ip(peer_ip)
        {
            if self.allow_anomaly_now(peer_ip) {
                self.emit(AppEvent::AdvertisedIpMismatch {
                    peer_ip,
                    advertised_ip: adv,
                });
            }
            return;
        }
        if let Err(skew_seconds) =
            check_timestamp_window(timestamp, now_unix, DEFAULT_TIMESTAMP_WINDOW_SECS)
        {
            if let Some(active) = &self.active {
                super::report_clock_skew_if_allowed(
                    active,
                    peer_ip,
                    skew_seconds,
                    &self.event_tx,
                    &self.wake_ui,
                );
            }
            return;
        }
        let Ok(clean_name) = validate_and_normalize_display_name(sender_name) else {
            return;
        };

        let mut events = Vec::new();
        if let Some(active) = &mut self.active {
            if sender_id == active.ephemeral_peer_id {
                return;
            }
            if let Some(existing) = active.peers.get(sender_id)
                && existing.is_online
                && normalize_ip(existing.ip) != normalize_ip(peer_ip)
            {
                return;
            }
            if !active
                .hello_seq_tracker
                .check_and_record(sender_id, peer_ip, seq, now_unix)
            {
                return;
            }
            let remote_addr = SocketAddr::new(peer_ip, tcp_port);
            let default_temp_id = format!("manual:{peer_ip}:{tcp_port}");
            let temp_id = active
                .manual_pending_endpoints
                .remove(&remote_addr)
                .or_else(|| {
                    active
                        .peers
                        .get(&default_temp_id)
                        .map(|_| default_temp_id.clone())
                });

            let existing_origin = active.peers.get(sender_id).map(|p| p.origin);
            let origin = if temp_id.is_some() {
                PeerOrigin::Manual
            } else {
                existing_origin.unwrap_or(PeerOrigin::Discovered)
            };
            let was_online = active.peers.get(sender_id).is_some_and(|p| p.is_online);
            let formal = PeerInfo {
                peer_id: sender_id.to_string(),
                display_name: clean_name.clone(),
                ip: peer_ip,
                tcp_port,
                status,
                is_online: true,
                origin,
                last_seen_unix: now_unix,
                unread_count: 0,
            };

            let (upsert_res, merged_thread_len, total_log_bytes) = {
                let mut log_guard = self
                    .shared_log
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let res = if let Some(tid) = temp_id.as_deref() {
                    active.peers.merge_manual_peer(tid, formal, &mut log_guard)
                } else {
                    active.peers.upsert_online_peer(formal, &mut log_guard)
                };
                let tlen = log_guard.thread_len(&ThreadKey::Peer(sender_id.to_string()));
                let total_bytes = log_guard.current_total_bytes();
                (res, tlen, total_bytes)
            };

            match upsert_res {
                Ok(_) => {
                    if !was_online {
                        events.push(AppEvent::PeerJoined {
                            peer_id: sender_id.to_string(),
                            display_name: clean_name,
                        });
                    }
                    if temp_id.is_some() && merged_thread_len > 0 {
                        events.push(AppEvent::ThreadUpdated {
                            thread: ThreadKey::Peer(sender_id.to_string()),
                            new_count: merged_thread_len,
                            total_log_bytes,
                        });
                    }
                    events.push(AppEvent::PeerListChanged(active.peers.list_views()));

                    // 無限ピンポン防止: 直近5秒以内に送信済みでなければ Hello を1回返信
                    let now_inst = Instant::now();
                    prune_hello_cooldowns(
                        &mut active.recent_hello_sent,
                        &mut active.recent_peer_hello_sent,
                        now_inst,
                    );
                    let sent_to_peer = active.recent_peer_hello_sent.contains_key(sender_id);
                    let sent_to_addr = active.recent_hello_sent.contains_key(&remote_addr);
                    if !sent_to_peer
                        && !sent_to_addr
                        && let Ok(msg_key) = active.keys.with_msg_key(|k| Zeroizing::new(*k))
                    {
                        active
                            .recent_peer_hello_sent
                            .insert(sender_id.to_string(), now_inst);
                        active.recent_hello_sent.insert(remote_addr, now_inst);
                        let reply_seq = active.next_hello_seq();
                        let reply_adv_ip = active.advertised_ip_for_target(Some(remote_addr.ip()));
                        let reply = TcpPayload::Hello {
                            sender_id: active.ephemeral_peer_id.clone(),
                            sender_name: active.display_name.clone(),
                            tcp_port: active.tcp_port,
                            status: active.status,
                            timestamp: current_unix_timestamp(),
                            seq: reply_seq,
                            advertised_ip: reply_adv_ip,
                        };
                        let cancel = active.cancel.clone();
                        active.outbound_tasks.spawn(async move {
                            tokio::select! {
                                _ = cancel.cancelled() => {},
                                _ = send_tcp_control_frame(remote_addr, &msg_key, &reply) => {},
                            }
                        });
                    }
                }
                Err(err) => {
                    events.push(AppEvent::ErrorNotice(err.to_string()));
                }
            }
        }
        for ev in events {
            self.emit(ev);
        }
    }

    pub(super) fn handle_add_manual_peer(
        &mut self,
        host: &str,
        tcp_port: u16,
        internal_tx: &mpsc::Sender<InternalMsg>,
    ) {
        let (ip, port) = match validate_manual_peer_endpoint(host, tcp_port) {
            Ok(pair) => pair,
            Err(err) => {
                self.emit(AppEvent::ErrorNotice(err.to_string()));
                return;
            }
        };
        let target_addr = SocketAddr::new(ip, port);

        let Some(active) = &mut self.active else {
            return;
        };
        if active.is_self_endpoint(ip, port) {
            emit_event(
                &self.event_tx,
                &self.wake_ui,
                AppEvent::ErrorNotice("自分自身のアドレスは手動追加できません。".to_string()),
            );
            return;
        }

        let existing_formal_id = active
            .peers
            .list_views()
            .into_iter()
            .find(|v| {
                !v.peer_id.starts_with("manual:")
                    && v.tcp_port == port
                    && v.ip_text == ip.to_string()
            })
            .map(|v| v.peer_id);

        let temp_id = existing_formal_id.unwrap_or_else(|| format!("manual:{ip}:{port}"));
        let is_temp = temp_id.starts_with("manual:");

        if is_temp {
            let temp_peer = PeerInfo {
                peer_id: temp_id.clone(),
                display_name: format!("{ip}:{port}"),
                ip,
                tcp_port: port,
                status: UserStatus::Online,
                is_online: true,
                origin: PeerOrigin::Manual,
                last_seen_unix: current_unix_timestamp(),
                unread_count: 0,
            };
            let res = {
                let mut log_guard = self
                    .shared_log
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                active.peers.upsert_online_peer(temp_peer, &mut log_guard)
            };
            if let Err(err) = res {
                emit_event(
                    &self.event_tx,
                    &self.wake_ui,
                    AppEvent::ErrorNotice(err.to_string()),
                );
                return;
            }
            active
                .manual_pending_endpoints
                .insert(target_addr, temp_id.clone());
            emit_event(
                &self.event_tx,
                &self.wake_ui,
                AppEvent::PeerListChanged(active.peers.list_views()),
            );
        }

        let Ok(msg_key) = active.keys.with_msg_key(|k| Zeroizing::new(*k)) else {
            return;
        };
        active.recent_hello_sent.insert(target_addr, Instant::now());
        let hello_seq = active.next_hello_seq();
        let advertised_ip = active.advertised_ip_for_target(Some(target_addr.ip()));
        let hello = TcpPayload::Hello {
            sender_id: active.ephemeral_peer_id.clone(),
            sender_name: active.display_name.clone(),
            tcp_port: active.tcp_port,
            status: active.status,
            timestamp: current_unix_timestamp(),
            seq: hello_seq,
            advertised_ip,
        };
        let tx = internal_tx.clone();
        let cancel = active.cancel.clone();
        active.outbound_tasks.spawn(async move {
            tokio::select! {
                _ = cancel.cancelled() => {},
                res = send_tcp_control_frame(target_addr, &msg_key, &hello) => {
                    let mapped = res.map_err(|e| format_user_friendly_network_error(&e));
                    let _ = tx.send(InternalMsg::ManualHelloFinished {
                        target_addr,
                        temp_id,
                        result: mapped,
                    }).await;
                }
            }
        });
    }

    pub(super) fn handle_refresh_network(&mut self) {
        let Some(active) = &mut self.active else {
            return;
        };
        let (nic_info, tcp_port, udp_port) = if self.options.bind_ip_override.is_none() {
            let next_nic = resolve_active_nic_from_str(self.config.preferred_nic_ip.as_deref());
            if self.options.udp_target_override.is_none() {
                active.udp_target = next_nic
                    .as_ref()
                    .map(|nic| SocketAddr::new(IpAddr::V4(nic.broadcast), self.config.udp_port));
            }
            active.nic_info = next_nic.clone();
            (next_nic, active.tcp_port, active.udp_port)
        } else {
            (active.nic_info.clone(), active.tcp_port, active.udp_port)
        };

        self.emit(AppEvent::NetworkRefreshed {
            nic_info,
            tcp_port,
            udp_port,
        });
        self.send_single_beacon_async();
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::PeerSeqTracker;

    #[test]
    fn peer_seq_tracker_isolates_by_normalized_ip() {
        let mut tracker = PeerSeqTracker::new();
        let legit_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let spoof_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99));

        assert!(tracker.check_and_record("peer-1", legit_ip, 5, 1_700_000_000));
        // 別IPから同peer_idで u64::MAX を送っても正規IP側の追跡を阻害しない
        assert!(tracker.check_and_record("peer-1", spoof_ip, u64::MAX, 1_700_000_001));
        assert!(tracker.check_and_record("peer-1", legit_ip, 6, 1_700_000_002));
        // 正規IP側でのリプレイ (seq=6) は引き続き拒否される
        assert!(!tracker.check_and_record("peer-1", legit_ip, 6, 1_700_000_003));
        // IPv4-mapped IPv6 も同一IPとして正規化される
        let mapped_legit: IpAddr = "::ffff:192.168.1.10".parse().unwrap();
        assert!(!tracker.check_and_record("peer-1", mapped_legit, 6, 1_700_000_004));
        assert!(tracker.check_and_record("peer-1", mapped_legit, 7, 1_700_000_005));
    }
}

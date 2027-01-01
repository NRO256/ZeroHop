use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::{ActiveSession, Coordinator, InternalMsg, emit_event};
use crate::app::state::{AppEvent, AppStateKind};
use crate::crypto::replay::{DEFAULT_TIMESTAMP_WINDOW_SECS, check_timestamp_window};
use crate::domain::model::{DeliveryState, InMemoryChatMessage, ThreadKey};
use crate::domain::protocol::TcpPayload;
use crate::domain::validation::{
    sanitize_filename, validate_file_size, validate_identifier, validate_sha256_hex,
    validate_transfer_id,
};
use crate::network::tcp_transport::{
    FileChunkSendParams, InboundTcpFileChunk, send_file_chunks_stream, send_tcp_control_frame,
};
use crate::network::udp_discovery::normalize_ip;
use crate::network::{current_unix_timestamp, format_user_friendly_network_error};
use crate::storage::transfer_store::{
    EncryptedTransferTempFile, compute_file_sha256_streaming, format_user_friendly_transfer_error,
};

const MAX_PENDING_FILE_OFFERS: usize = 16;
const MAX_CONCURRENT_FILE_TRANSFERS: usize = 4;
pub(super) const DEFAULT_FILE_OFFER_TIMEOUT: Duration = Duration::from_secs(120);
pub(super) const DEFAULT_FILE_TRANSFER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) struct InboundFileOfferArgs<'a> {
    pub(super) peer_ip: IpAddr,
    pub(super) transfer_id: &'a str,
    pub(super) sender_id: &'a str,
    pub(super) filename: &'a str,
    pub(super) file_size: u64,
    pub(super) sha256_hex: &'a str,
    pub(super) timestamp: i64,
    pub(super) now_unix: i64,
}

pub(super) struct InboundFileResponseArgs<'a> {
    pub(super) peer_ip: IpAddr,
    pub(super) transfer_id: &'a str,
    pub(super) sender_id: &'a str,
    pub(super) accepted: bool,
    pub(super) timestamp: i64,
    pub(super) now_unix: i64,
}

pub(super) struct OutboundTransferState {
    pub peer_id: String,
    pub peer_addr: SocketAddr,
    pub filename: String,
    pub file_path: PathBuf,
    pub file_size: u64,
    pub preparing: bool,
    pub accepted: bool,
    pub last_activity: Instant,
    pub cancel_token: CancellationToken,
}

impl Drop for OutboundTransferState {
    fn drop(&mut self) {
        self.peer_id.zeroize();
        self.filename.zeroize();
    }
}

pub(super) struct PendingInboundOffer {
    pub peer_id: String,
    pub peer_addr: SocketAddr,
    pub filename: String,
    pub file_size: u64,
    pub sha256_hex: String,
    pub last_activity: Instant,
}

impl Drop for PendingInboundOffer {
    fn drop(&mut self) {
        self.peer_id.zeroize();
        self.filename.zeroize();
        self.sha256_hex.zeroize();
    }
}

pub(super) struct ActiveInboundTransfer {
    pub peer_id: String,
    pub peer_addr: SocketAddr,
    pub filename: String,
    pub expected_size: u64,
    pub expected_sha256_hex: String,
    pub save_path: PathBuf,
    pub temp_file: Option<EncryptedTransferTempFile>,
    pub last_reported_bytes: u64,
    pub last_activity: Instant,
    pub cancel_token: CancellationToken,
}

impl Drop for ActiveInboundTransfer {
    fn drop(&mut self) {
        self.peer_id.zeroize();
        self.filename.zeroize();
        self.expected_sha256_hex.zeroize();
    }
}

fn spawn_file_response_async(
    active: &mut ActiveSession,
    peer_addr: SocketAddr,
    transfer_id: String,
    accepted: bool,
) {
    let Ok(msg_key) = active.keys.with_msg_key(|k| Zeroizing::new(*k)) else {
        return;
    };
    let response = TcpPayload::FileResponse {
        transfer_id,
        sender_id: active.ephemeral_peer_id.clone(),
        accepted,
        timestamp: current_unix_timestamp(),
    };
    let cancel = active.cancel.clone();
    active.outbound_tasks.spawn(async move {
        tokio::select! {
            _ = cancel.cancelled() => {},
            _ = send_tcp_control_frame(peer_addr, &msg_key, &response) => {},
        }
    });
}

fn spawn_file_cancel_async(active: &mut ActiveSession, peer_addr: SocketAddr, transfer_id: String) {
    let Ok(msg_key) = active.keys.with_msg_key(|k| Zeroizing::new(*k)) else {
        return;
    };
    let cancel_msg = TcpPayload::FileCancel {
        transfer_id,
        sender_id: active.ephemeral_peer_id.clone(),
        timestamp: current_unix_timestamp(),
    };
    let cancel = active.cancel.clone();
    active.outbound_tasks.spawn(async move {
        tokio::select! {
            _ = cancel.cancelled() => {},
            _ = send_tcp_control_frame(peer_addr, &msg_key, &cancel_msg) => {},
        }
    });
}

impl Coordinator {
    fn append_transfer_system_note(&self, peer_id: &str, body: String) {
        let Some(active) = &self.active else {
            return;
        };
        let thread = ThreadKey::Peer(peer_id.to_string());
        let msg = InMemoryChatMessage::new(
            Uuid::new_v4().to_string(),
            active.ephemeral_peer_id.clone(),
            "システム",
            body,
            current_unix_timestamp(),
            DeliveryState::Received,
        );
        let new_count = {
            let mut guard = self
                .shared_log
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.push_message(thread.clone(), msg).is_ok() {
                Some(guard.thread_len(&thread))
            } else {
                None
            }
        };
        if let Some(count) = new_count {
            self.emit(AppEvent::ThreadUpdated {
                thread,
                new_count: count,
                total_log_bytes: self.current_log_bytes(),
            });
        }
    }

    pub(super) fn handle_send_file(
        &mut self,
        peer_id: String,
        file_path: PathBuf,
        internal_tx: &mpsc::Sender<InternalMsg>,
    ) {
        let sanitized_name = match file_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(crate::domain::validation::ValidationError::InvalidFilename)
            .and_then(sanitize_filename)
        {
            Ok(name) => name,
            Err(err) => {
                self.emit(AppEvent::ErrorNotice(err.to_string()));
                return;
            }
        };

        let Some(active) = &mut self.active else {
            return;
        };
        if active.outbound_transfers.len() >= MAX_CONCURRENT_FILE_TRANSFERS {
            self.emit(AppEvent::ErrorNotice(
                "同時に送信できるファイル転送数の上限に達しています。完了または中止後に再度お試しください。".to_string(),
            ));
            return;
        }
        let Some(peer) = active.peers.get(&peer_id).filter(|p| p.is_online) else {
            self.emit(AppEvent::ErrorNotice(
                "相手がオフラインまたは見つからないためファイルを送信できません。".to_string(),
            ));
            return;
        };
        let peer_addr = SocketAddr::new(peer.ip, peer.tcp_port);

        let transfer_id = Uuid::new_v4().to_string();
        let cancel_token = active.cancel.child_token();
        active.outbound_transfers.insert(
            transfer_id.clone(),
            OutboundTransferState {
                peer_id,
                peer_addr,
                filename: sanitized_name,
                file_path: file_path.clone(),
                file_size: 0,
                preparing: true,
                accepted: false,
                last_activity: Instant::now(),
                cancel_token: cancel_token.clone(),
            },
        );

        let tx = internal_tx.clone();
        active.outbound_tasks.spawn(async move {
            let hash_res = tokio::task::spawn_blocking(move || {
                compute_file_sha256_streaming(&file_path)
                    .map_err(|e| format_user_friendly_transfer_error(&e))
            })
            .await
            .unwrap_or_else(|_| {
                Err(
                    "送信ファイルの読み込み準備中に問題が発生しました。ファイルが開ける状態か確認のうえ再度お試しください。"
                        .to_string(),
                )
            });

            tokio::select! {
                _ = cancel_token.cancelled() => {},
                _ = tx.send(InternalMsg::FileOfferPrepared {
                    transfer_id,
                    result: hash_res,
                }) => {},
            }
        });
    }

    pub(super) fn handle_file_offer_prepared(
        &mut self,
        transfer_id: &str,
        result: Result<(u64, String), String>,
        internal_tx: &mpsc::Sender<InternalMsg>,
    ) {
        let Some(active) = &mut self.active else {
            return;
        };
        let (peer_addr, payload, cancel_token, msg_key) = {
            let Some(tr) = active.outbound_transfers.get_mut(transfer_id) else {
                return;
            };
            if tr.cancel_token.is_cancelled() {
                active.outbound_transfers.remove(transfer_id);
                return;
            }
            let (file_size, sha256_hex) = match result {
                Ok(pair) => pair,
                Err(err_msg) => {
                    active.outbound_transfers.remove(transfer_id);
                    self.emit(AppEvent::ErrorNotice(err_msg));
                    return;
                }
            };
            tr.file_size = file_size;
            tr.preparing = false;
            tr.last_activity = Instant::now();

            let Ok(msg_key) = active.keys.with_msg_key(|k| Zeroizing::new(*k)) else {
                active.outbound_transfers.remove(transfer_id);
                return;
            };
            let payload = TcpPayload::FileOffer {
                transfer_id: transfer_id.to_string(),
                sender_id: active.ephemeral_peer_id.clone(),
                filename: tr.filename.clone(),
                file_size,
                sha256_hex,
                timestamp: current_unix_timestamp(),
            };
            (tr.peer_addr, payload, tr.cancel_token.clone(), msg_key)
        };

        let tx = internal_tx.clone();
        let tid = transfer_id.to_string();
        active.outbound_tasks.spawn(async move {
            tokio::select! {
                _ = cancel_token.cancelled() => {},
                res = send_tcp_control_frame(peer_addr, &msg_key, &payload) => {
                    let mapped = res.map_err(|e| format_user_friendly_network_error(&e));
                    let _ = tx
                        .send(InternalMsg::FileOfferSendFinished {
                            transfer_id: tid,
                            result: mapped,
                        })
                        .await;
                }
            }
        });
    }

    pub(super) fn handle_respond_file_offer(
        &mut self,
        transfer_id: String,
        accept: bool,
        save_path: Option<PathBuf>,
    ) {
        let Some(active) = &mut self.active else {
            return;
        };
        let Some(offer) = active.pending_inbound_offers.remove(&transfer_id) else {
            if accept {
                self.emit(AppEvent::FileTransferFinished {
                    transfer_id,
                    peer_id: String::new(),
                    filename: String::new(),
                    is_sending: false,
                    ok: false,
                    message: "送信側により取り消されたか、応答期限を過ぎたため受信できません。"
                        .to_string(),
                });
            }
            return;
        };

        let offer_peer_id = offer.peer_id.clone();
        let offer_peer_addr = offer.peer_addr;
        let offer_filename = offer.filename.clone();
        let offer_file_size = offer.file_size;
        let offer_sha256_hex = offer.sha256_hex.clone();
        drop(offer);

        let mut accepted = false;
        let mut create_err: Option<String> = None;
        if accept && let Some(dest_path) = save_path {
            if active.active_inbound_transfers.len() >= MAX_CONCURRENT_FILE_TRANSFERS {
                create_err = Some(
                    "同時に受信できるファイル転送数の上限に達しています。完了または中止後に再度お試しください。"
                        .to_string(),
                );
            } else {
                match EncryptedTransferTempFile::create(&self.options.paths, &transfer_id) {
                    Ok(temp_file) => {
                        active.inbound_transfer_registry.register(
                            transfer_id.clone(),
                            offer_peer_addr.ip(),
                            offer_peer_id.clone(),
                        );
                        active.active_inbound_transfers.insert(
                            transfer_id.clone(),
                            ActiveInboundTransfer {
                                peer_id: offer_peer_id.clone(),
                                peer_addr: offer_peer_addr,
                                filename: offer_filename.clone(),
                                expected_size: offer_file_size,
                                expected_sha256_hex: offer_sha256_hex,
                                save_path: dest_path,
                                temp_file: Some(temp_file),
                                last_reported_bytes: 0,
                                last_activity: Instant::now(),
                                cancel_token: active.cancel.child_token(),
                            },
                        );
                        accepted = true;
                    }
                    Err(err) => {
                        create_err = Some(format!(
                            "受信用の暗号化一時ファイルを作成できませんでした。{}",
                            format_user_friendly_transfer_error(&err)
                        ));
                    }
                }
            }
        }
        if let Some(msg) = create_err {
            emit_event(&self.event_tx, &self.wake_ui, AppEvent::ErrorNotice(msg));
        }

        spawn_file_response_async(active, offer_peer_addr, transfer_id.clone(), accepted);

        if !accepted {
            self.emit(AppEvent::FileTransferFinished {
                transfer_id,
                peer_id: offer_peer_id,
                filename: offer_filename,
                is_sending: false,
                ok: false,
                message: "ファイルの受信を拒否しました。".to_string(),
            });
        } else {
            self.emit(AppEvent::FileTransferProgress {
                transfer_id,
                peer_id: offer_peer_id,
                filename: offer_filename,
                is_sending: false,
                transferred_bytes: 0,
                total_bytes: offer_file_size,
            });
        }
    }

    pub(super) fn handle_cancel_file_transfer(&mut self, transfer_id: &str) {
        let Some(active) = &mut self.active else {
            return;
        };
        if let Some(tr) = active.outbound_transfers.remove(transfer_id) {
            let peer_id = tr.peer_id.clone();
            let peer_addr = tr.peer_addr;
            let filename = tr.filename.clone();
            let preparing = tr.preparing;
            tr.cancel_token.cancel();
            drop(tr);
            if !preparing {
                spawn_file_cancel_async(active, peer_addr, transfer_id.to_string());
            }
            self.emit(AppEvent::FileTransferFinished {
                transfer_id: transfer_id.to_string(),
                peer_id,
                filename,
                is_sending: true,
                ok: false,
                message: "ファイル送信を中止しました。".to_string(),
            });
            return;
        }
        if let Some(tr) = active.active_inbound_transfers.remove(transfer_id) {
            active.inbound_transfer_registry.unregister(transfer_id);
            let peer_id = tr.peer_id.clone();
            let peer_addr = tr.peer_addr;
            let filename = tr.filename.clone();
            tr.cancel_token.cancel();
            drop(tr);
            spawn_file_cancel_async(active, peer_addr, transfer_id.to_string());
            self.emit(AppEvent::FileTransferFinished {
                transfer_id: transfer_id.to_string(),
                peer_id,
                filename,
                is_sending: false,
                ok: false,
                message: "ファイル受信を中止しました。".to_string(),
            });
        }
    }

    pub(super) fn handle_inbound_file_offer(&mut self, args: InboundFileOfferArgs<'_>) {
        let InboundFileOfferArgs {
            peer_ip,
            transfer_id,
            sender_id,
            filename,
            file_size,
            sha256_hex,
            timestamp,
            now_unix,
        } = args;
        let Ok(clean_filename) = sanitize_filename(filename) else {
            return;
        };
        let Ok(clean_sha256) = validate_sha256_hex(sha256_hex) else {
            return;
        };
        if validate_transfer_id(transfer_id).is_err()
            || validate_identifier(sender_id).is_err()
            || validate_file_size(file_size).is_err()
        {
            return;
        }

        let Some(active) = &mut self.active else {
            return;
        };
        if sender_id == active.ephemeral_peer_id {
            return;
        }
        let Some(peer) = active.peers.get(sender_id).cloned() else {
            return;
        };
        if normalize_ip(peer.ip) != normalize_ip(peer_ip) {
            return;
        }
        if super::check_replay_or_report(
            active,
            super::ReplayCheckContext {
                peer_ip,
                sender_id,
                key: transfer_id,
                timestamp,
                now_unix,
            },
            &self.event_tx,
            &self.wake_ui,
        )
        .is_err()
        {
            return;
        }

        // 既存マップに同一 transfer_id が存在する場合は上書き衝突を防止するため拒否
        if active.pending_inbound_offers.contains_key(transfer_id)
            || active.active_inbound_transfers.contains_key(transfer_id)
            || active.outbound_transfers.contains_key(transfer_id)
        {
            return;
        }

        let peer_addr = SocketAddr::new(peer.ip, peer.tcp_port);

        // 画面ロック中等、未承諾オファー上限、または同時受信上限超過時は自動拒否してUIモーダルを出さない
        if self.state != AppStateKind::LoggedIn
            || active.pending_inbound_offers.len() >= MAX_PENDING_FILE_OFFERS
            || active.active_inbound_transfers.len() >= MAX_CONCURRENT_FILE_TRANSFERS
        {
            spawn_file_response_async(active, peer_addr, transfer_id.to_string(), false);
            return;
        }

        active.pending_inbound_offers.insert(
            transfer_id.to_string(),
            PendingInboundOffer {
                peer_id: peer.peer_id.clone(),
                peer_addr,
                filename: clean_filename.clone(),
                file_size,
                sha256_hex: clean_sha256.clone(),
                last_activity: Instant::now(),
            },
        );

        self.emit(AppEvent::FileOfferReceived {
            transfer_id: transfer_id.to_string(),
            peer_id: peer.peer_id.clone(),
            peer_name: peer.display_name.clone(),
            filename: clean_filename,
            file_size,
            sha256_hex: clean_sha256,
        });
    }

    pub(super) fn handle_inbound_file_cancel(
        &mut self,
        peer_ip: IpAddr,
        transfer_id: &str,
        sender_id: &str,
        timestamp: i64,
        now_unix: i64,
    ) {
        if validate_transfer_id(transfer_id).is_err() || validate_identifier(sender_id).is_err() {
            return;
        }
        let Some(active) = &mut self.active else {
            return;
        };
        let norm_ip = normalize_ip(peer_ip);
        let matched_kind = if active
            .outbound_transfers
            .get(transfer_id)
            .is_some_and(|tr| tr.peer_id == sender_id && normalize_ip(tr.peer_addr.ip()) == norm_ip)
        {
            Some(0u8)
        } else if active
            .active_inbound_transfers
            .get(transfer_id)
            .is_some_and(|tr| tr.peer_id == sender_id && normalize_ip(tr.peer_addr.ip()) == norm_ip)
        {
            Some(1u8)
        } else if active
            .pending_inbound_offers
            .get(transfer_id)
            .is_some_and(|o| o.peer_id == sender_id && normalize_ip(o.peer_addr.ip()) == norm_ip)
        {
            Some(2u8)
        } else {
            None
        };
        let Some(kind) = matched_kind else {
            return;
        };

        let replay_key = format!("fcancel:{transfer_id}");
        if super::check_replay_or_report(
            active,
            super::ReplayCheckContext {
                peer_ip,
                sender_id,
                key: &replay_key,
                timestamp,
                now_unix,
            },
            &self.event_tx,
            &self.wake_ui,
        )
        .is_err()
        {
            return;
        }

        match kind {
            0 => {
                if let Some(removed) = active.outbound_transfers.remove(transfer_id) {
                    let peer_id = removed.peer_id.clone();
                    let filename = removed.filename.clone();
                    removed.cancel_token.cancel();
                    drop(removed);
                    self.emit(AppEvent::FileTransferFinished {
                        transfer_id: transfer_id.to_string(),
                        peer_id,
                        filename,
                        is_sending: true,
                        ok: false,
                        message: "相手側によりファイル転送が中止されました。".to_string(),
                    });
                }
            }
            1 => {
                if let Some(removed) = active.active_inbound_transfers.remove(transfer_id) {
                    active.inbound_transfer_registry.unregister(transfer_id);
                    let peer_id = removed.peer_id.clone();
                    let filename = removed.filename.clone();
                    removed.cancel_token.cancel();
                    drop(removed);
                    self.emit(AppEvent::FileTransferFinished {
                        transfer_id: transfer_id.to_string(),
                        peer_id,
                        filename,
                        is_sending: false,
                        ok: false,
                        message: "送信側によりファイル転送が中止されました。".to_string(),
                    });
                }
            }
            _ => {
                if let Some(removed) = active.pending_inbound_offers.remove(transfer_id) {
                    let peer_id = removed.peer_id.clone();
                    let filename = removed.filename.clone();
                    drop(removed);
                    self.emit(AppEvent::FileTransferFinished {
                        transfer_id: transfer_id.to_string(),
                        peer_id,
                        filename,
                        is_sending: false,
                        ok: false,
                        message: "送信側によりファイル送信要求が取り消されました。".to_string(),
                    });
                }
            }
        }
    }

    pub(super) fn handle_inbound_file_response(
        &mut self,
        args: InboundFileResponseArgs<'_>,
        internal_tx: &mpsc::Sender<InternalMsg>,
    ) {
        let InboundFileResponseArgs {
            peer_ip,
            transfer_id,
            sender_id,
            accepted,
            timestamp,
            now_unix,
        } = args;
        if validate_transfer_id(transfer_id).is_err() || validate_identifier(sender_id).is_err() {
            return;
        }
        let Some(active) = &mut self.active else {
            return;
        };
        let norm_ip = normalize_ip(peer_ip);
        let valid_target = active
            .outbound_transfers
            .get(transfer_id)
            .is_some_and(|tr| {
                tr.peer_id == sender_id
                    && normalize_ip(tr.peer_addr.ip()) == norm_ip
                    && !tr.preparing
                    && !tr.accepted
            });
        if !valid_target {
            return;
        }

        let replay_key = format!("fresp:{transfer_id}");
        if super::check_replay_or_report(
            active,
            super::ReplayCheckContext {
                peer_ip,
                sender_id,
                key: &replay_key,
                timestamp,
                now_unix,
            },
            &self.event_tx,
            &self.wake_ui,
        )
        .is_err()
        {
            return;
        }

        let Some(tr) = active.outbound_transfers.get_mut(transfer_id) else {
            return;
        };

        if !accepted {
            let removed = active.outbound_transfers.remove(transfer_id);
            if let Some(r) = removed {
                let peer_id = r.peer_id.clone();
                let filename = r.filename.clone();
                drop(r);
                self.emit(AppEvent::FileTransferFinished {
                    transfer_id: transfer_id.to_string(),
                    peer_id,
                    filename,
                    is_sending: true,
                    ok: false,
                    message: "相手がファイルの受信を拒否しました。".to_string(),
                });
            }
            return;
        }

        tr.accepted = true;
        tr.last_activity = Instant::now();
        let peer_id = tr.peer_id.clone();
        let peer_addr = tr.peer_addr;
        let filename = tr.filename.clone();
        let file_path = tr.file_path.clone();
        let file_size = tr.file_size;
        let cancel_token = tr.cancel_token.clone();
        let my_id = active.ephemeral_peer_id.clone();
        let Ok(msg_key) = active.keys.with_msg_key(|k| Zeroizing::new(*k)) else {
            return;
        };
        let init_tid = transfer_id.to_string();

        let (prog_tx, mut prog_rx) = mpsc::channel::<u64>(16);
        let tx_prog = internal_tx.clone();
        let tid_prog = transfer_id.to_string();
        active.outbound_tasks.spawn(async move {
            let mut last_sent = 0u64;
            while let Some(bytes) = prog_rx.recv().await {
                if bytes.saturating_sub(last_sent) >= 256 * 1024 || bytes == file_size {
                    last_sent = bytes;
                    let _ = tx_prog
                        .send(InternalMsg::FileStreamProgress {
                            transfer_id: tid_prog.clone(),
                            transferred_bytes: bytes,
                        })
                        .await;
                }
            }
        });

        let tx_done = internal_tx.clone();
        let tid_done = transfer_id.to_string();
        active.outbound_tasks.spawn(async move {
            let res = send_file_chunks_stream(FileChunkSendParams {
                target: peer_addr,
                msg_key,
                transfer_id: tid_done.clone(),
                sender_id: my_id,
                file_path,
                expected_size: file_size,
                cancel: cancel_token,
                progress_tx: prog_tx,
            })
            .await
            .map_err(|e| format_user_friendly_network_error(&e));
            let _ = tx_done
                .send(InternalMsg::FileStreamSendFinished {
                    transfer_id: tid_done,
                    result: res,
                })
                .await;
        });

        self.emit(AppEvent::FileTransferProgress {
            transfer_id: init_tid,
            peer_id,
            filename,
            is_sending: true,
            transferred_bytes: 0,
            total_bytes: file_size,
        });
    }

    pub(super) fn handle_inbound_file_chunk(
        &mut self,
        chunk: InboundTcpFileChunk,
        internal_tx: &mpsc::Sender<InternalMsg>,
    ) {
        let transfer_id = chunk.header.transfer_id.clone();
        if validate_transfer_id(&transfer_id).is_err()
            || validate_identifier(&chunk.header.sender_id).is_err()
        {
            return;
        }
        let now_unix = current_unix_timestamp();
        let Some(active) = &mut self.active else {
            return;
        };
        if let Err(skew_seconds) = check_timestamp_window(
            chunk.header.timestamp,
            now_unix,
            DEFAULT_TIMESTAMP_WINDOW_SECS,
        ) {
            super::report_clock_skew_if_allowed(
                active,
                chunk.peer_ip,
                skew_seconds,
                &self.event_tx,
                &self.wake_ui,
            );
            return;
        }
        let Ok(temp_disk_key) = active.keys.with_temp_disk_key(|k| Zeroizing::new(*k)) else {
            return;
        };
        let Some(tr) = active.active_inbound_transfers.get_mut(&transfer_id) else {
            return;
        };
        if tr.peer_id != chunk.header.sender_id
            || normalize_ip(tr.peer_addr.ip()) != normalize_ip(chunk.peer_ip)
        {
            return;
        }
        let Some(temp_file) = tr.temp_file.as_mut() else {
            return;
        };
        if temp_file
            .total_plain_bytes()
            .saturating_add(chunk.data.len() as u64)
            > tr.expected_size
        {
            active.inbound_transfer_registry.unregister(&transfer_id);
            let removed = active.active_inbound_transfers.remove(&transfer_id);
            if let Some(r) = removed {
                let peer_id = r.peer_id.clone();
                let filename = r.filename.clone();
                drop(r);
                self.emit(AppEvent::FileTransferFinished {
                    transfer_id,
                    peer_id,
                    filename,
                    is_sending: false,
                    ok: false,
                    message: "受信データが宣言サイズを超過したため中断しました。".to_string(),
                });
            }
            return;
        }
        if let Err(err) =
            temp_file.append_encrypted_chunk(&temp_disk_key, chunk.header.chunk_index, &chunk.data)
        {
            active.inbound_transfer_registry.unregister(&transfer_id);
            let removed = active.active_inbound_transfers.remove(&transfer_id);
            if let Some(r) = removed {
                let peer_id = r.peer_id.clone();
                let filename = r.filename.clone();
                drop(r);
                let msg = format!(
                    "ファイル受信中にエラーが発生しました。{}",
                    format_user_friendly_transfer_error(&err)
                );
                self.emit(AppEvent::FileTransferFinished {
                    transfer_id,
                    peer_id,
                    filename,
                    is_sending: false,
                    ok: false,
                    message: msg,
                });
            }
            return;
        }

        let cur = temp_file.total_plain_bytes();
        let total = tr.expected_size;
        tr.last_activity = Instant::now();
        if cur >= total {
            let Some(temp_file_owned) = tr.temp_file.take() else {
                return;
            };
            active.inbound_transfer_registry.unregister(&transfer_id);
            let save_path = tr.save_path.clone();
            let expected_size = tr.expected_size;
            let expected_sha256_hex = tr.expected_sha256_hex.clone();
            let tx_fin = internal_tx.clone();
            let cancel_token = tr.cancel_token.clone();
            let blocking_cancel = cancel_token.clone();
            let tid = transfer_id;
            active.outbound_tasks.spawn(async move {
                let res = tokio::task::spawn_blocking(move || {
                    temp_file_owned
                        .finalize_and_verify_cancellable(
                            &temp_disk_key,
                            &save_path,
                            expected_size,
                            &expected_sha256_hex,
                            || blocking_cancel.is_cancelled(),
                        )
                        .map_err(|e| format_user_friendly_transfer_error(&e))
                })
                .await
                .unwrap_or_else(|_| {
                    Err(
                        "受信ファイルの検証処理中に問題が発生しました。再度送信をお試しください。"
                            .to_string(),
                    )
                });

                tokio::select! {
                    _ = cancel_token.cancelled() => {},
                    _ = tx_fin.send(InternalMsg::FileFinalizeFinished {
                        transfer_id: tid,
                        result: res,
                    }) => {},
                }
            });
        } else if cur.saturating_sub(tr.last_reported_bytes) >= 256 * 1024 {
            tr.last_reported_bytes = cur;
            let ev = AppEvent::FileTransferProgress {
                transfer_id,
                peer_id: tr.peer_id.clone(),
                filename: tr.filename.clone(),
                is_sending: false,
                transferred_bytes: cur,
                total_bytes: total,
            };
            self.emit(ev);
        }
    }

    pub(super) fn handle_file_finalize_finished(
        &mut self,
        transfer_id: &str,
        result: Result<(), String>,
    ) {
        let removed = if let Some(active) = &mut self.active {
            active.inbound_transfer_registry.unregister(transfer_id);
            active.active_inbound_transfers.remove(transfer_id)
        } else {
            None
        };
        let Some(tr) = removed else {
            return;
        };
        let peer_id = tr.peer_id.clone();
        let filename = tr.filename.clone();
        let expected_size = tr.expected_size;
        drop(tr);
        match result {
            Ok(()) => {
                self.append_transfer_system_note(
                    &peer_id,
                    format!("[ファイル受信完了] {filename} ({expected_size} B)"),
                );
                self.emit(AppEvent::FileTransferFinished {
                    transfer_id: transfer_id.to_string(),
                    peer_id,
                    filename,
                    is_sending: false,
                    ok: true,
                    message: "ファイルを受信・検証して保存しました。".to_string(),
                });
            }
            Err(err_msg) => {
                self.emit(AppEvent::FileTransferFinished {
                    transfer_id: transfer_id.to_string(),
                    peer_id,
                    filename,
                    is_sending: false,
                    ok: false,
                    message: format!("ファイルの検証または保存に失敗しました。{err_msg}"),
                });
            }
        }
    }

    pub(super) fn handle_inbound_file_stream_closed(
        &mut self,
        peer_ip: IpAddr,
        sender_id: &str,
        transfer_id: &str,
    ) {
        if validate_transfer_id(transfer_id).is_err() || validate_identifier(sender_id).is_err() {
            return;
        }
        let norm_ip = normalize_ip(peer_ip);
        let removed = if let Some(active) = &mut self.active
            && active
                .active_inbound_transfers
                .get(transfer_id)
                .is_some_and(|tr| {
                    tr.temp_file.is_some()
                        && tr.peer_id == sender_id
                        && normalize_ip(tr.peer_addr.ip()) == norm_ip
                }) {
            active.inbound_transfer_registry.unregister(transfer_id);
            active.active_inbound_transfers.remove(transfer_id)
        } else {
            None
        };
        if let Some(tr) = removed {
            let peer_id = tr.peer_id.clone();
            let filename = tr.filename.clone();
            tr.cancel_token.cancel();
            drop(tr);
            self.emit(AppEvent::FileTransferFinished {
                transfer_id: transfer_id.to_string(),
                peer_id,
                filename,
                is_sending: false,
                ok: false,
                message: "送信側によりファイル転送が中断されました。".to_string(),
            });
        }
    }

    pub(super) fn finish_outbound_transfer_with_error(
        &mut self,
        transfer_id: &str,
        message: String,
    ) {
        let removed = if let Some(active) = &mut self.active {
            active.outbound_transfers.remove(transfer_id)
        } else {
            None
        };
        if let Some(tr) = removed {
            let peer_id = tr.peer_id.clone();
            let filename = tr.filename.clone();
            tr.cancel_token.cancel();
            drop(tr);
            self.emit(AppEvent::FileTransferFinished {
                transfer_id: transfer_id.to_string(),
                peer_id,
                filename,
                is_sending: true,
                ok: false,
                message,
            });
        }
    }

    pub(super) fn handle_file_stream_send_finished(
        &mut self,
        transfer_id: &str,
        result: Result<(), String>,
    ) {
        let removed = if let Some(active) = &mut self.active {
            active.outbound_transfers.remove(transfer_id)
        } else {
            None
        };
        let Some(tr) = removed else {
            return;
        };
        let peer_id = tr.peer_id.clone();
        let filename = tr.filename.clone();
        let file_size = tr.file_size;
        drop(tr);
        match result {
            Ok(()) => {
                self.append_transfer_system_note(
                    &peer_id,
                    format!("[ファイル送信完了] {filename} ({file_size} B)"),
                );
                self.emit(AppEvent::FileTransferFinished {
                    transfer_id: transfer_id.to_string(),
                    peer_id,
                    filename,
                    is_sending: true,
                    ok: true,
                    message: "ファイル送信が完了しました。".to_string(),
                });
            }
            Err(reason) => {
                self.emit(AppEvent::FileTransferFinished {
                    transfer_id: transfer_id.to_string(),
                    peer_id,
                    filename,
                    is_sending: true,
                    ok: false,
                    message: format!("ファイル送信に失敗しました。{reason}"),
                });
            }
        }
    }

    /// 応答待ち・無通信状態のファイル転送をタイムアウト回収する。
    /// 送信ハッシュ計算中（`preparing`）と受信検証中（`temp_file.is_none()`）は除外する。
    pub(super) fn sweep_timed_out_transfers(&mut self) {
        let now = Instant::now();
        let offer_ttl = self.options.file_offer_timeout;
        let idle_ttl = self.options.file_transfer_idle_timeout;
        let mut events = Vec::new();

        if let Some(active) = &mut self.active {
            // 1. 未承諾の受信オファー
            let expired_offers: Vec<String> = active
                .pending_inbound_offers
                .iter()
                .filter(|(_, o)| now.saturating_duration_since(o.last_activity) >= offer_ttl)
                .map(|(tid, _)| tid.clone())
                .collect();
            for tid in expired_offers {
                if let Some(o) = active.pending_inbound_offers.remove(&tid) {
                    let peer_id = o.peer_id.clone();
                    let peer_addr = o.peer_addr;
                    let filename = o.filename.clone();
                    drop(o);
                    spawn_file_response_async(active, peer_addr, tid.clone(), false);
                    events.push(AppEvent::FileTransferFinished {
                        transfer_id: tid,
                        peer_id,
                        filename,
                        is_sending: false,
                        ok: false,
                        message: "ファイル受信の応答期限を過ぎたため取り消されました。".to_string(),
                    });
                }
            }

            // 2. 送信中・応答待ちの送信転送（ハッシュ計算中は除外）
            let expired_outbound: Vec<String> = active
                .outbound_transfers
                .iter()
                .filter(|(_, tr)| {
                    if tr.preparing {
                        return false;
                    }
                    let limit = if tr.accepted { idle_ttl } else { offer_ttl };
                    now.saturating_duration_since(tr.last_activity) >= limit
                })
                .map(|(tid, _)| tid.clone())
                .collect();
            for tid in expired_outbound {
                if let Some(tr) = active.outbound_transfers.remove(&tid) {
                    let peer_id = tr.peer_id.clone();
                    let peer_addr = tr.peer_addr;
                    let filename = tr.filename.clone();
                    tr.cancel_token.cancel();
                    drop(tr);
                    spawn_file_cancel_async(active, peer_addr, tid.clone());
                    events.push(AppEvent::FileTransferFinished {
                        transfer_id: tid,
                        peer_id,
                        filename,
                        is_sending: true,
                        ok: false,
                        message:
                            "応答がないか通信が途絶えたためファイル送信をタイムアウト中止しました。"
                                .to_string(),
                    });
                }
            }

            // 3. 進行中の受信転送（finalize_and_verify 実行中は除外）
            let expired_inbound: Vec<String> = active
                .active_inbound_transfers
                .iter()
                .filter(|(_, tr)| {
                    tr.temp_file.is_some()
                        && now.saturating_duration_since(tr.last_activity) >= idle_ttl
                })
                .map(|(tid, _)| tid.clone())
                .collect();
            for tid in expired_inbound {
                if let Some(tr) = active.active_inbound_transfers.remove(&tid) {
                    active.inbound_transfer_registry.unregister(&tid);
                    let peer_id = tr.peer_id.clone();
                    let peer_addr = tr.peer_addr;
                    let filename = tr.filename.clone();
                    tr.cancel_token.cancel();
                    drop(tr);
                    spawn_file_cancel_async(active, peer_addr, tid.clone());
                    events.push(AppEvent::FileTransferFinished {
                        transfer_id: tid,
                        peer_id,
                        filename,
                        is_sending: false,
                        ok: false,
                        message: "通信が途絶えたためファイル受信をタイムアウト中止しました。"
                            .to_string(),
                    });
                }
            }
        }

        for ev in events {
            self.emit(ev);
        }
    }
}

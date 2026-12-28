//! AppEvent 受信処理・トレイバルーン通知。

use std::ptr::null_mut;
use std::time::Instant;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::Controls::EM_SETSEL;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_NOSOUND, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyWindow, FLASHW_TIMERNOFG, FLASHW_TRAY, FLASHWINFO, FlashWindowEx, GetForegroundWindow,
    HICON, ICON_SMALL, IDI_APPLICATION, IsIconic, KillTimer, LoadIconW, SendMessageW, SetMenu,
    SetTimer, SetWindowTextW, WM_GETICON,
};

use zerohop::app::state::{AppEvent, AppStateKind};
use zerohop::domain::model::ThreadKey;

use super::a11y::focus_control;
use super::lock_view::show_lock_controls;
use super::login_view::{
    reset_login_form, set_authenticating_ui, set_login_status_message, show_login_controls,
};
use super::main_view::{
    LvSyncArgs, apply_clear_main_controls, apply_virtual_listview_sync, clear_unread_for_thread,
    extract_clear_main_args, prepare_virtual_listview_sync, refresh_peer_list, set_notice_text,
    show_main_controls, update_status_bar,
};
use super::menu_bar::{sync_menu_enabled_state, sync_option_menu_checks, sync_status_menu_check};
use super::sound::{SoundEvent, play_logout_on_exit_sync, play_sound_if_allowed};
use super::state_helpers::{
    ActiveUiTransfer, PendingUiFileOffer, with_state, with_state_mut, with_ui_and_state_mut,
};
use super::transfer_ui::{process_pending_file_offers, sync_file_transfer_button};
use super::uia_notify::{announce_uia_alert, announce_uia_notification};
use super::{
    DELIVERY_DEBOUNCE_MS, TIMER_DELIVERY_DEBOUNCE, TIMER_LV_CONTENDED_RETRY, WM_APP_TRAY_CALLBACK,
    format_bytes_human, to_wide, write_utf16_buf,
};

const TRAY_ICON_ID: u32 = 1;

pub(crate) fn is_window_foreground(hwnd: HWND) -> bool {
    unsafe { GetForegroundWindow() == hwnd && IsIconic(hwnd) == 0 }
}

pub(crate) fn remove_tray_icon(hwnd: HWND, tray_icon_added: &mut bool) {
    if !*tray_icon_added || hwnd.is_null() {
        return;
    }
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_ICON_ID;
    unsafe {
        Shell_NotifyIconW(NIM_DELETE, &raw const nid);
    }
    *tray_icon_added = false;
}

fn show_balloon_notification(hwnd: HWND, tray_icon_added: &mut bool, title: &str, body: &str) {
    if hwnd.is_null() {
        return;
    }
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_ICON_ID;
    nid.uCallbackMessage = WM_APP_TRAY_CALLBACK;

    if !*tray_icon_added {
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        let win_icon = unsafe { SendMessageW(hwnd, WM_GETICON, ICON_SMALL as usize, 0) as HICON };
        nid.hIcon = if !win_icon.is_null() {
            win_icon
        } else {
            unsafe { LoadIconW(null_mut(), IDI_APPLICATION) }
        };
        write_utf16_buf(nid.szTip.as_mut_ptr(), nid.szTip.len() as i32, "ZeroHop");
        unsafe {
            if Shell_NotifyIconW(NIM_ADD, &raw const nid) != 0 {
                *tray_icon_added = true;
            }
        }
    }

    if *tray_icon_added {
        nid.uFlags = NIF_INFO;
        nid.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND;
        write_utf16_buf(
            nid.szInfoTitle.as_mut_ptr(),
            nid.szInfoTitle.len() as i32,
            title,
        );
        write_utf16_buf(nid.szInfo.as_mut_ptr(), nid.szInfo.len() as i32, body);
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &raw const nid);
        }
    }

    let fw = FLASHWINFO {
        cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
        hwnd,
        dwFlags: FLASHW_TRAY | FLASHW_TIMERNOFG,
        uCount: 3,
        dwTimeout: 0,
    };
    unsafe {
        FlashWindowEx(&raw const fw);
    }
}

fn set_logged_in_notice_and_announce(hwnd: HWND, msg: &str) {
    let uia_text = with_ui_and_state_mut(|handles, state| {
        if state.app_state != AppStateKind::LoggedIn {
            return None;
        }
        set_notice_text(handles, state, msg);
        (state.config.uia_announce_incoming
            && state.uia_alert_limiter.should_announce(msg, Instant::now()))
        .then(|| msg.to_string())
    })
    .flatten();
    if let Some(text) = uia_text {
        announce_uia_alert(hwnd, &text);
    }
}

fn handle_login_succeeded(
    hwnd: HWND,
    display_name: String,
    room_code: String,
    ephemeral_peer_id: String,
    tcp_port: u16,
    udp_port: u16,
    nic_info: Option<zerohop::network::nic::NicInfo>,
) {
    let post = with_ui_and_state_mut(|handles, state| {
        state.app_state = AppStateKind::LoggedIn;
        state.display_name = display_name;
        state.room_code = room_code;
        state.ephemeral_peer_id = ephemeral_peer_id;
        state.tcp_port = tcp_port;
        state.udp_port = udp_port;
        state.nic_info = nic_info;
        state.status = zerohop::domain::model::UserStatus::Online;
        state.active_thread = ThreadKey::Broadcast;
        state.peers.clear();
        state.active_transfers.clear();
        state.logout_initiated_while_locked = false;
        state.total_log_bytes = 0;
        state.last_lv_count = 0;

        set_authenticating_ui(handles, false);
        reset_login_form(handles, false);
        show_login_controls(handles, false);
        show_lock_controls(handles, false);
        sync_menu_enabled_state(handles.hmenu_main, AppStateKind::LoggedIn);
        sync_status_menu_check(handles.hmenu_status, state.status);
        sync_option_menu_checks(handles.hmenu_main, &state.config);
        show_main_controls(handles, true);
        refresh_peer_list(handles, state);
        sync_file_transfer_button(handles, state);
        let lv = prepare_virtual_listview_sync(handles, state, true);
        set_notice_text(handles, state, "");
        state.last_focus = handles.main_input_edit;
        state.pending_reply = None;
        state.sound.mark_login_at(Instant::now());
        play_sound_if_allowed(&mut state.sound, SoundEvent::Login, &state.config, false);
        (handles.hmenu_main, lv, handles.main_input_edit)
    });
    if let Some((hmenu_main, lv, focus_target)) = post {
        unsafe {
            SetMenu(hwnd, hmenu_main);
            windows_sys::Win32::UI::WindowsAndMessaging::DrawMenuBar(hwnd);
        }
        super::relayout_all_views(hwnd);
        apply_virtual_listview_sync(lv);
        focus_control(focus_target);
    }
}

fn handle_peer_list_changed(new_peers: Vec<zerohop::domain::model::PeerView>) {
    let lv_opt = with_ui_and_state_mut(|handles, state| {
        if !matches!(
            state.app_state,
            AppStateKind::LoggedIn | AppStateKind::Locked
        ) || state.peers == new_peers
        {
            return None;
        }
        state.peers = new_peers;
        if state.app_state == AppStateKind::Locked {
            return None;
        }
        let thread_changed = refresh_peer_list(handles, state);
        sync_file_transfer_button(handles, state);
        if thread_changed {
            state.last_lv_count = 0;
            Some(prepare_virtual_listview_sync(handles, state, true))
        } else {
            None
        }
    })
    .flatten();
    if let Some(lv) = lv_opt {
        apply_virtual_listview_sync(lv);
    }
}

fn handle_incoming_message_received(
    hwnd: HWND,
    thread: ThreadKey,
    sender_name: String,
    preview: String,
    is_mentioned: bool,
) {
    let uia_text = with_ui_and_state_mut(|handles, state| {
        if !matches!(
            state.app_state,
            AppStateKind::LoggedIn | AppStateKind::Locked
        ) {
            return None;
        }
        let is_locked = state.app_state == AppStateKind::Locked;
        let fg = !is_locked && is_window_foreground(hwnd);
        let is_active_fg = fg && state.active_thread == thread;

        if !is_active_fg {
            match &thread {
                ThreadKey::Broadcast => {
                    state.broadcast_unread_count = state.broadcast_unread_count.saturating_add(1);
                }
                ThreadKey::Peer(pid) => {
                    let cnt = state.unread_by_peer.entry(pid.clone()).or_insert(0);
                    *cnt = cnt.saturating_add(1);
                }
            }
        }

        if !is_locked {
            refresh_peer_list(handles, state);
            play_sound_if_allowed(
                &mut state.sound,
                SoundEvent::MessageReceived,
                &state.config,
                false,
            );
            if !fg {
                let (title, body) = if state.config.hide_notification_preview {
                    (
                        "ZeroHop".to_string(),
                        if is_mentioned {
                            "あなた宛のメンションがあります".to_string()
                        } else {
                            "新着メッセージがあります".to_string()
                        },
                    )
                } else if is_mentioned {
                    (
                        format!("{sender_name} があなたをメンション"),
                        format!("{sender_name} があなたをメンション: {preview}"),
                    )
                } else {
                    (format!("新着メッセージ: {sender_name}"), preview.clone())
                };
                show_balloon_notification(hwnd, &mut state.tray_icon_added, &title, &body);
            }
            if state.config.uia_announce_incoming {
                return Some(if state.config.hide_notification_preview {
                    if is_mentioned {
                        "あなた宛のメンションがあります".to_string()
                    } else {
                        "新着メッセージがあります".to_string()
                    }
                } else if is_mentioned {
                    format!("{sender_name} があなたをメンション: {preview}")
                } else {
                    format!("{sender_name}: {preview}")
                });
            }
        }
        None
    })
    .flatten();
    if let Some(text) = uia_text {
        announce_uia_notification(hwnd, &text);
    }
}

fn handle_screen_locked(hwnd: HWND) {
    let post = with_ui_and_state_mut(|handles, state| {
        state.app_state = AppStateKind::Locked;
        state.locked_at = Some(Instant::now());
        state.auto_logout_sent = false;
        let kill_debounce = state.delivery_debounce_timer_active;
        let kill_contended = state.lv_contended_timer_active;
        state.pending_delivery_sync = false;
        state.delivery_debounce_timer_active = false;
        state.lv_contended_timer_active = false;
        remove_tray_icon(hwnd, &mut state.tray_icon_added);
        show_main_controls(handles, false);
        sync_menu_enabled_state(handles.hmenu_main, AppStateKind::Locked);
        unsafe {
            let empty = to_wide("");
            SetWindowTextW(handles.lock_pass_edit, empty.as_ptr());
            SetWindowTextW(handles.lock_status, empty.as_ptr());
            EnableWindow(handles.lock_pass_edit, 1);
            EnableWindow(handles.lock_unlock_btn, 1);
            EnableWindow(handles.lock_logout_btn, 1);
        }
        show_lock_controls(handles, true);
        state.last_lv_count = 0;
        state.pending_reply = None;
        state.last_focus = handles.lock_pass_edit;
        (
            LvSyncArgs {
                hwnd_lv: handles.main_chat_list,
                prev_count: 0,
                new_count: 0,
                allow_autoscroll: false,
            },
            handles.lock_pass_edit,
            kill_debounce,
            kill_contended,
        )
    });
    if let Some((lv, focus_target, kill_debounce, kill_contended)) = post {
        if kill_debounce {
            unsafe {
                KillTimer(hwnd, TIMER_DELIVERY_DEBOUNCE);
            }
        }
        if kill_contended {
            unsafe {
                KillTimer(hwnd, TIMER_LV_CONTENDED_RETRY);
            }
        }
        apply_virtual_listview_sync(lv);
        focus_control(focus_target);
    }
}

fn handle_screen_unlock_result(hwnd: HWND, ok: bool, retry_after_secs: Option<u64>) {
    if ok {
        let post = with_ui_and_state_mut(|handles, state| {
            state.app_state = AppStateKind::LoggedIn;
            state.locked_at = None;
            state.auto_logout_sent = false;
            unsafe {
                let empty = to_wide("");
                SetWindowTextW(handles.lock_pass_edit, empty.as_ptr());
                SetWindowTextW(handles.lock_status, empty.as_ptr());
            }
            show_lock_controls(handles, false);
            sync_menu_enabled_state(handles.hmenu_main, AppStateKind::LoggedIn);
            show_main_controls(handles, true);
            let saved_notice = state.notice_text.clone();
            set_notice_text(handles, state, &saved_notice);
            let active_clone = state.active_thread.clone();
            clear_unread_for_thread(state, &active_clone);
            state.total_log_bytes = state.log_reader.total_bytes();
            refresh_peer_list(handles, state);
            sync_file_transfer_button(handles, state);
            let lv = prepare_virtual_listview_sync(handles, state, true);
            state.last_focus = handles.main_input_edit;
            (lv, handles.main_input_edit)
        });
        if let Some((lv, focus_target)) = post {
            super::relayout_all_views(hwnd);
            apply_virtual_listview_sync(lv);
            focus_control(focus_target);
        }
        process_pending_file_offers(hwnd);
    } else {
        let target = with_ui_and_state_mut(|handles, state| {
            if state.app_state != AppStateKind::Locked {
                return None;
            }
            let msg_text = match retry_after_secs {
                Some(sec) => format!(
                    "連続で失敗しました。{sec} 秒後に再入力するか「ログアウトして全消去」を選択してください。"
                ),
                None => "パスワードが一致しません。再入力するか「ログアウトして全消去」を選択してください。"
                    .to_string(),
            };
            let msg = to_wide(&msg_text);
            unsafe {
                EnableWindow(handles.lock_pass_edit, 1);
                EnableWindow(handles.lock_unlock_btn, 1);
                EnableWindow(handles.lock_logout_btn, 1);
                SetWindowTextW(handles.lock_status, msg.as_ptr());
                SendMessageW(handles.lock_pass_edit, EM_SETSEL, 0, -1);
            }
            Some(handles.lock_pass_edit)
        })
        .flatten();
        if let Some(hwnd_pass) = target {
            focus_control(hwnd_pass);
        }
    }
}

fn handle_thread_updated(thread: ThreadKey, total_log_bytes: usize) {
    let lv_opt = with_ui_and_state_mut(|handles, state| {
        if state.app_state != AppStateKind::LoggedIn {
            return None;
        }
        state.total_log_bytes = total_log_bytes;
        let actual_len = state.log_reader.thread_len(&state.active_thread);
        let lv = if state.active_thread == thread || actual_len != state.last_lv_count {
            Some(prepare_virtual_listview_sync(
                handles,
                state,
                state.active_thread == thread,
            ))
        } else {
            None
        };
        update_status_bar(handles, state);
        lv
    })
    .flatten();
    if let Some(lv) = lv_opt {
        apply_virtual_listview_sync(lv);
    }
}

fn handle_delivery_updated(hwnd: HWND, thread: ThreadKey) {
    let start_timer = with_ui_and_state_mut(|handles, state| {
        if state.app_state != AppStateKind::LoggedIn {
            return false;
        }
        state.total_log_bytes = state.log_reader.total_bytes();
        if state.active_thread == thread {
            state.pending_delivery_sync = true;
        }
        update_status_bar(handles, state);
        if state.pending_delivery_sync && !state.delivery_debounce_timer_active {
            state.delivery_debounce_timer_active = true;
            true
        } else {
            false
        }
    })
    .unwrap_or(false);
    if start_timer {
        unsafe {
            SetTimer(hwnd, TIMER_DELIVERY_DEBOUNCE, DELIVERY_DEBOUNCE_MS, None);
        }
    }
}

fn handle_file_transfer_progress(
    transfer_id: String,
    peer_id: String,
    filename: String,
    is_sending: bool,
    transferred_bytes: u64,
    total_bytes: u64,
) {
    with_ui_and_state_mut(|handles, state| {
        if state.app_state != AppStateKind::LoggedIn {
            return;
        }
        if !state
            .active_transfers
            .iter()
            .any(|t| t.transfer_id == transfer_id)
        {
            state.active_transfers.push(ActiveUiTransfer {
                transfer_id,
                peer_id,
                filename: filename.clone(),
                is_sending,
            });
        }
        let pct = transferred_bytes
            .saturating_mul(100)
            .checked_div(total_bytes)
            .unwrap_or(0)
            .min(100);
        let verb = if is_sending { "送信中" } else { "受信中" };
        let cur_h = format_bytes_human(transferred_bytes as usize);
        let tot_h = format_bytes_human(total_bytes as usize);
        set_notice_text(
            handles,
            state,
            &format!("[{verb}] {filename}: {pct}% ({cur_h} / {tot_h})"),
        );
        sync_file_transfer_button(handles, state);
    });
}

fn handle_file_transfer_finished(
    hwnd: HWND,
    transfer_id: String,
    filename: String,
    ok: bool,
    message: String,
) {
    let uia_text = with_ui_and_state_mut(|handles, state| {
        state
            .active_transfers
            .retain(|t| t.transfer_id != transfer_id);
        state
            .pending_file_offers
            .retain(|o| o.transfer_id != transfer_id);
        if state.app_state == AppStateKind::LoggedIn {
            let prefix = if ok { "完了" } else { "中断" };
            let text = if filename.is_empty() {
                format!("[ファイル{prefix}] {message}")
            } else {
                format!("[ファイル{prefix}] {filename}: {message}")
            };
            set_notice_text(handles, state, &text);
            sync_file_transfer_button(handles, state);
            if state.config.uia_announce_incoming
                && state
                    .uia_alert_limiter
                    .should_announce(&text, Instant::now())
            {
                return Some(text);
            }
        }
        None
    })
    .flatten();
    if let Some(text) = uia_text {
        announce_uia_alert(hwnd, &text);
    }
}

fn prepare_session_teardown(
    hwnd: HWND,
    handles: &mut super::state_helpers::UiHandles,
    state: &mut super::state_helpers::UiState,
    next_state: AppStateKind,
) -> (super::main_view::ClearMainControlsArgs, bool, bool, bool) {
    let was_locked = state.app_state == AppStateKind::Locked || state.logout_initiated_while_locked;
    let kill_debounce = state.delivery_debounce_timer_active;
    let kill_contended = state.lv_contended_timer_active;
    remove_tray_icon(hwnd, &mut state.tray_icon_added);
    state.app_state = next_state;
    let clear_args = extract_clear_main_args(handles, state);
    state.clear_session_fields();
    (clear_args, was_locked, kill_debounce, kill_contended)
}

fn apply_session_teardown_post(
    hwnd: HWND,
    clear_args: super::main_view::ClearMainControlsArgs,
    kill_debounce: bool,
    kill_contended: bool,
) {
    if kill_debounce {
        unsafe {
            KillTimer(hwnd, TIMER_DELIVERY_DEBOUNCE);
        }
    }
    if kill_contended {
        unsafe {
            KillTimer(hwnd, TIMER_LV_CONTENDED_RETRY);
        }
    }
    apply_clear_main_controls(clear_args);
}

fn handle_logout_completed(hwnd: HWND) {
    let post = with_ui_and_state_mut(|handles, state| {
        let (clear_args, was_locked, kill_debounce, kill_contended) =
            prepare_session_teardown(hwnd, handles, state, AppStateKind::LoggedOut);
        play_sound_if_allowed(
            &mut state.sound,
            SoundEvent::Logout,
            &state.config,
            was_locked,
        );
        unsafe {
            let empty = to_wide("");
            SetWindowTextW(handles.lock_pass_edit, empty.as_ptr());
            SetWindowTextW(handles.lock_status, empty.as_ptr());
        }
        sync_menu_enabled_state(handles.hmenu_main, AppStateKind::LoggedOut);
        show_lock_controls(handles, false);
        show_main_controls(handles, false);
        show_login_controls(handles, true);
        set_authenticating_ui(handles, false);
        reset_login_form(handles, false);
        state.last_focus = handles.login_name_edit;
        (
            clear_args,
            handles.login_name_edit,
            kill_debounce,
            kill_contended,
        )
    });
    if let Some((clear_args, focus_target, kill_debounce, kill_contended)) = post {
        unsafe {
            SetMenu(hwnd, null_mut());
            windows_sys::Win32::UI::WindowsAndMessaging::DrawMenuBar(hwnd);
        }
        super::relayout_all_views(hwnd);
        apply_session_teardown_post(hwnd, clear_args, kill_debounce, kill_contended);
        focus_control(focus_target);
    }
}

fn handle_shutdown_ready(hwnd: HWND) {
    let exit_info = with_ui_and_state_mut(|handles, state| {
        let cfg = state.config.clone();
        let (args, was_locked, kill_debounce, kill_contended) =
            prepare_session_teardown(hwnd, handles, state, AppStateKind::Exiting);
        (args, cfg, was_locked, kill_debounce, kill_contended)
    });
    if let Some((args, cfg, was_locked, kill_debounce, kill_contended)) = exit_info {
        apply_session_teardown_post(hwnd, args, kill_debounce, kill_contended);
        play_logout_on_exit_sync(&cfg, was_locked);
    }
    unsafe {
        DestroyWindow(hwnd);
    }
}

pub(crate) fn drain_app_events(hwnd: HWND) {
    let events: Vec<AppEvent> =
        with_state(|state| state.event_rx.try_iter().collect()).unwrap_or_default();
    for ev in events {
        match ev {
            AppEvent::LoginSucceeded {
                display_name,
                room_code,
                ephemeral_peer_id,
                tcp_port,
                udp_port,
                nic_info,
            } => handle_login_succeeded(
                hwnd,
                display_name,
                room_code,
                ephemeral_peer_id,
                tcp_port,
                udp_port,
                nic_info,
            ),
            AppEvent::LoginFailed { reason } => {
                let focus_target = with_ui_and_state_mut(|handles, state| {
                    state.app_state = AppStateKind::LoggedOut;
                    set_authenticating_ui(handles, false);
                    set_login_status_message(handles, &reason);
                    handles.login_pass_edit
                });
                if let Some(target) = focus_target {
                    focus_control(target);
                }
            }
            AppEvent::PeerListChanged(new_peers) => handle_peer_list_changed(new_peers),
            AppEvent::PeerJoined { .. } => {
                with_state_mut(|state| {
                    let is_locked = state.app_state == AppStateKind::Locked;
                    play_sound_if_allowed(
                        &mut state.sound,
                        SoundEvent::PeerJoined,
                        &state.config,
                        is_locked,
                    );
                });
            }
            AppEvent::PeerLeft { .. } => {
                with_state_mut(|state| {
                    let is_locked = state.app_state == AppStateKind::Locked;
                    play_sound_if_allowed(
                        &mut state.sound,
                        SoundEvent::PeerLeft,
                        &state.config,
                        is_locked,
                    );
                });
            }
            AppEvent::IncomingMessageReceived {
                thread,
                sender_name,
                preview,
                is_mentioned,
            } => handle_incoming_message_received(hwnd, thread, sender_name, preview, is_mentioned),
            AppEvent::ScreenLocked => handle_screen_locked(hwnd),
            AppEvent::ScreenUnlockResult {
                ok,
                retry_after_secs,
            } => handle_screen_unlock_result(hwnd, ok, retry_after_secs),
            AppEvent::ThreadUpdated {
                thread,
                total_log_bytes,
                ..
            } => handle_thread_updated(thread, total_log_bytes),
            AppEvent::DeliveryUpdated { thread, .. } => handle_delivery_updated(hwnd, thread),
            AppEvent::NetworkRefreshed {
                nic_info,
                tcp_port,
                udp_port,
            } => {
                with_ui_and_state_mut(|handles, state| {
                    if !matches!(
                        state.app_state,
                        AppStateKind::LoggedIn | AppStateKind::Locked
                    ) {
                        return;
                    }
                    state.nic_info = nic_info;
                    state.tcp_port = tcp_port;
                    state.udp_port = udp_port;
                    if state.app_state == AppStateKind::LoggedIn {
                        update_status_bar(handles, state);
                        set_notice_text(handles, state, "ネットワークアダプタ情報を更新しました。");
                    }
                });
            }
            AppEvent::StatusChanged(next_status) => {
                with_ui_and_state_mut(|handles, state| {
                    if state.app_state != AppStateKind::LoggedIn {
                        return;
                    }
                    state.status = next_status;
                    sync_status_menu_check(handles.hmenu_status, next_status);
                    update_status_bar(handles, state);
                });
            }
            AppEvent::KeyMismatchDetected { peer_ip } => set_logged_in_notice_and_announce(
                hwnd,
                &format!(
                    "【鍵不一致】{peer_ip} からの通信を復号できませんでした。同じルームパスワードを入力しているかご確認ください。"
                ),
            ),
            AppEvent::ClockSkewDetected {
                peer_ip,
                skew_seconds,
            } => set_logged_in_notice_and_announce(
                hwnd,
                &format!(
                    "【時刻ズレ】{peer_ip} との時刻差が許容範囲（±5分）を超えています（差: {skew_seconds}秒）。双方の PC の時刻が合っているかご確認ください。"
                ),
            ),
            AppEvent::ProtocolVersionMismatch {
                peer_ip,
                received_version,
            } => set_logged_in_notice_and_announce(
                hwnd,
                &format!(
                    "【版数不一致】{peer_ip} から異なるプロトコルバージョン（v{received_version}）の通信を受信しました。双方の ZeroHop を同じバージョンへ揃えてください。"
                ),
            ),
            AppEvent::AdvertisedIpMismatch {
                peer_ip,
                advertised_ip,
            } => set_logged_in_notice_and_announce(
                hwnd,
                &format!(
                    "【IP不一致警告】{peer_ip} からの Hello で異なる通知IP ({advertised_ip}) を検出したため破棄しました。相手側の NIC 設定をご確認ください。"
                ),
            ),
            AppEvent::FileOfferReceived {
                transfer_id,
                peer_id: _,
                peer_name,
                filename,
                file_size,
                sha256_hex,
            } => {
                let should_process = with_state_mut(|state| {
                    if state.app_state != AppStateKind::LoggedIn {
                        return false;
                    }
                    state.pending_file_offers.push_back(PendingUiFileOffer {
                        transfer_id,
                        peer_name,
                        filename,
                        file_size,
                        sha256_hex,
                    });
                    !state.modal_open
                })
                .unwrap_or(false);
                if should_process {
                    process_pending_file_offers(hwnd);
                }
            }
            AppEvent::FileTransferProgress {
                transfer_id,
                peer_id,
                filename,
                is_sending,
                transferred_bytes,
                total_bytes,
            } => handle_file_transfer_progress(
                transfer_id,
                peer_id,
                filename,
                is_sending,
                transferred_bytes,
                total_bytes,
            ),
            AppEvent::FileTransferFinished {
                transfer_id,
                peer_id: _,
                filename,
                is_sending: _,
                ok,
                message,
            } => handle_file_transfer_finished(hwnd, transfer_id, filename, ok, message),
            AppEvent::ErrorNotice(msg) => {
                let uia_text = with_ui_and_state_mut(|handles, state| match state.app_state {
                    AppStateKind::LoggedIn => {
                        set_notice_text(handles, state, &msg);
                        (state.config.uia_announce_incoming
                            && state
                                .uia_alert_limiter
                                .should_announce(&msg, Instant::now()))
                        .then(|| msg.clone())
                    }
                    AppStateKind::LoggedOut | AppStateKind::Authenticating => {
                        set_login_status_message(handles, &msg);
                        None
                    }
                    AppStateKind::Locked | AppStateKind::LoggingOut | AppStateKind::Exiting => None,
                })
                .flatten();
                if let Some(text) = uia_text {
                    announce_uia_alert(hwnd, &text);
                }
            }
            AppEvent::LogoutCompleted => handle_logout_completed(hwnd),
            AppEvent::ShutdownReady => handle_shutdown_ready(hwnd),
        }
    }
}

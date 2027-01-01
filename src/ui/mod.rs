//! Win32 Presentation 層エントリ・定数・純粋変換ヘルパー・メインウィンドウ調停。

pub mod a11y;
pub mod dialogs;
pub mod events;
pub mod formats;
pub mod lock_view;
pub mod login_view;
pub mod main_view;
pub mod menu_bar;
pub mod shortcuts;
pub mod sound;
pub mod state_helpers;
pub mod theme;
pub mod transfer_ui;
pub mod uia_notify;

use std::collections::{HashMap, VecDeque};
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::mpsc::error::TrySendError;
use windows_sys::Win32::Foundation::{
    GetLastError, HANDLE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    COLOR_BTNFACE, FillRect, GetMonitorInfoW, GetSysColor, GetSysColorBrush, HDC, HFONT,
    MONITOR_DEFAULTTONEAREST, MONITOR_DEFAULTTONULL, MONITORINFO, MonitorFromRect,
    MonitorFromWindow, RDW_ALLCHILDREN, RDW_ERASE, RDW_INVALIDATE, RedrawWindow, ScreenToClient,
    SetBkColor, SetTextColor,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetFocus, GetKeyState, GetLastInputInfo, LASTINPUTINFO, ReleaseCapture, SetCapture, SetFocus,
    VK_CONTROL, VK_MENU, VK_SHIFT, VK_TAB,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BN_CLICKED, CREATESTRUCTW, CS_HREDRAW, CS_VREDRAW, CreateWindowExW, DefWindowProcW,
    DestroyMenu, DestroyWindow, DispatchMessageW, EN_CHANGE, GetClientRect, GetCursorPos,
    GetMessageW, GetNextDlgTabItem, GetWindowPlacement, GetWindowRect, HTCLIENT, IDC_ARROW,
    IDC_SIZEWE, IsDialogMessageW, KillTimer, LBN_SELCHANGE, LoadCursorW, MB_ICONERROR, MB_OK,
    MINMAXINFO, MSG, MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassExW, SW_SHOW,
    SW_SHOWMAXIMIZED, SW_SHOWMINIMIZED, SW_SHOWNORMAL, SWP_NOACTIVATE, SWP_NOZORDER, SendMessageW,
    SetCursor, SetMenu, SetTimer, SetWindowPos, ShowWindow, TranslateMessage, WA_INACTIVE,
    WINDOWPLACEMENT, WM_ACTIVATE, WM_APP, WM_CAPTURECHANGED, WM_CHAR, WM_CLOSE, WM_COMMAND,
    WM_CONTEXTMENU, WM_CREATE, WM_CTLCOLORBTN, WM_CTLCOLOREDIT, WM_CTLCOLORLISTBOX,
    WM_CTLCOLORSTATIC, WM_DESTROY, WM_DPICHANGED, WM_ERASEBKGND, WM_GETMINMAXINFO, WM_KEYDOWN,
    WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_NOTIFY, WM_SETCURSOR, WM_SETFONT,
    WM_SETTINGCHANGE, WM_SIZE, WM_SYSCOLORCHANGE, WM_THEMECHANGED, WM_TIMER, WNDCLASSEXW,
    WPF_RESTORETOMAXIMIZED, WS_CLIPCHILDREN, WS_EX_CONTROLPARENT, WS_OVERLAPPEDWINDOW,
};
use zeroize::{Zeroize, Zeroizing};

use zerohop::app::coordinator::{CoordinatorOptions, spawn_coordinator};
use zerohop::app::state::{AppStateKind, UiCommand};
use zerohop::domain::model::{ThreadKey, UserStatus};
use zerohop::storage::config::{LocalConfig, save_config};
use zerohop::storage::paths::AppPaths;

use a11y::focus_control;
use dialogs::{
    confirm_logout_or_exit, show_about_dialog, show_add_manual_peer_dialog,
    show_connection_info_dialog, show_options_dialog, show_search_dialog, show_shortcuts_dialog,
};
use events::{drain_app_events, remove_tray_icon};
pub(crate) use formats::{
    build_connection_info_text, default_chat_log_filename, format_bytes_human,
    format_chat_log_export_text, format_unix_datetime, format_unix_time_hms, is_message_retryable,
    normalize_crlf, resolve_migrated_thread, summarize_message_body,
};
use lock_view::{create_lock_controls, layout_lock_controls, show_lock_controls, submit_unlock};
use login_view::{
    create_login_controls, layout_login_controls, reset_login_form, set_authenticating_ui,
    set_login_status_message, show_login_controls, submit_login, toggle_password_visibility,
    update_password_guide,
};
use main_view::{
    apply_clear_main_controls, apply_virtual_listview_sync, clear_pending_reply_and_relayout,
    clear_unread_for_thread, compute_peer_pane_bounds, create_main_controls,
    export_current_chat_log, extract_clear_main_args, handle_lv_customdraw, handle_lv_getdispinfo,
    handle_peer_list_selchange, jump_to_search_hit, layout_main_controls,
    open_selected_message_detail, prepare_virtual_listview_sync, refresh_peer_list,
    remove_main_subclasses, retry_selected_message, send_current_input, set_notice_text,
    show_chat_list_context_menu, show_main_controls, show_mention_picker_menu,
    show_peer_list_context_menu, update_status_bar,
};
use menu_bar::{
    create_main_menu_bar, sync_menu_enabled_state, sync_option_menu_checks, sync_status_menu_check,
};
use shortcuts::handle_global_shortcut;
use sound::SoundController;
use state_helpers::{
    UiHandles, UiState, clear_thread_locals, guard_wnd_proc, init_thread_locals, with_state,
    with_state_mut, with_ui, with_ui_and_state, with_ui_and_state_mut,
};
use theme::{
    ThemeResources, apply_check_or_group_dark_theme, apply_control_dark_theme,
    apply_listview_explorer_theme, apply_window_dwm_attributes, center_rect_on_cursor_monitor,
    is_dark_mode, is_high_contrast, scale_dpi,
};
use transfer_ui::{
    cancel_active_file_transfer, handle_file_button_clicked, process_pending_file_offers,
    start_send_file_flow,
};

pub(crate) const APP_NAME: &str = "ZeroHop";
pub(crate) const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const PORTAL_URL: &str = "https://nro256.github.io/portal/";
pub(crate) const RELEASES_URL: &str = "https://github.com/NRO256/ZeroHop/releases";

pub(crate) const WM_APP_EVENT: u32 = WM_APP + 1;
pub(crate) const WM_APP_OPEN_DETAIL: u32 = WM_APP + 2;
pub(crate) const WM_APP_TRAY_CALLBACK: u32 = WM_APP + 3;

pub(crate) const TIMER_AUTO_AWAY: usize = 1;
pub(crate) const TIMER_DELIVERY_DEBOUNCE: usize = 2;
pub(crate) const DELIVERY_DEBOUNCE_MS: u32 = 250;
pub(crate) const TIMER_LV_CONTENDED_RETRY: usize = 3;
pub(crate) const LV_CONTENDED_RETRY_MS: u32 = 30;

pub(crate) fn should_auto_logout_on_lock(
    app_state: AppStateKind,
    locked_at: Option<Instant>,
    timeout_minutes: u16,
    auto_logout_sent: bool,
    modal_open: bool,
    now: Instant,
) -> bool {
    if app_state != AppStateKind::Locked || auto_logout_sent || modal_open || timeout_minutes == 0 {
        return false;
    }
    let Some(since) = locked_at else {
        return false;
    };
    let threshold = Duration::from_secs(u64::from(timeout_minutes).saturating_mul(60));
    now.saturating_duration_since(since) >= threshold
}

pub(crate) fn try_auto_logout_if_due(state: &mut UiState, now: Instant) {
    if should_auto_logout_on_lock(
        state.app_state,
        state.locked_at,
        state.config.auto_logout_on_lock_minutes,
        state.auto_logout_sent,
        state.modal_open,
        now,
    ) {
        state.auto_logout_sent = true;
        state.logout_initiated_while_locked = true;
        if state.cmd_tx.try_send(UiCommand::Logout).is_ok() {
            state.app_state = AppStateKind::LoggingOut;
        } else {
            state.auto_logout_sent = false;
            state.logout_initiated_while_locked = false;
        }
    }
}

// メニューコマンド ID (Phase 1〜2)
pub(crate) const IDM_STATUS_ONLINE: usize = 1001;
pub(crate) const IDM_STATUS_AWAY: usize = 1002;
pub(crate) const IDM_STATUS_BUSY: usize = 1003;
pub(crate) const IDM_LOGOUT: usize = 1004;
pub(crate) const IDM_EXIT: usize = 1005;
pub(crate) const IDM_SHOW_DETAIL: usize = 1006;
pub(crate) const IDM_RETRY_SELECTED: usize = 1007;
pub(crate) const IDM_CLEAR_CURRENT: usize = 1008;
pub(crate) const IDM_CLEAR_ALL: usize = 1009;
pub(crate) const IDM_ADD_MANUAL_PEER: usize = 1010;
pub(crate) const IDM_REFRESH_NETWORK: usize = 1011;
pub(crate) const IDM_CONN_INFO: usize = 1012;
pub(crate) const IDM_OPTIONS: usize = 1013;
pub(crate) const IDM_SHORTCUTS: usize = 1014;
pub(crate) const IDM_ABOUT: usize = 1015;
pub(crate) const IDM_LOCK_SCREEN: usize = 1016;
pub(crate) const IDM_SEARCH: usize = 1017;
pub(crate) const IDM_TOGGLE_SOUND: usize = 1018;
pub(crate) const IDM_SEND_FILE: usize = 1020;
pub(crate) const IDM_CANCEL_FILE_TRANSFER: usize = 1021;
pub(crate) const IDM_EXPORT_CHAT_LOG: usize = 1022;
pub(crate) const IDM_INSERT_MENTION: usize = 1023;
pub(crate) const IDM_OPEN_PORTAL: usize = 1024;
pub(crate) const IDM_OPEN_RELEASES: usize = 1025;

// ログイン画面コントロール ID
pub(crate) const IDC_LOGIN_TITLE: usize = 2001;
pub(crate) const IDC_LOGIN_SUBTITLE: usize = 2002;
pub(crate) const IDC_LOGIN_NAME_LABEL: usize = 2003;
pub(crate) const IDC_LOGIN_NAME_EDIT: usize = 2004;
pub(crate) const IDC_LOGIN_PASS_LABEL: usize = 2005;
pub(crate) const IDC_LOGIN_PASS_EDIT: usize = 2006;
pub(crate) const IDC_LOGIN_PASS_GUIDE: usize = 2007;
pub(crate) const IDC_LOGIN_SHOW_PASS: usize = 2008;
pub(crate) const IDC_LOGIN_SUBMIT: usize = 2009;
pub(crate) const IDC_LOGIN_CANCEL: usize = 2010;
pub(crate) const IDC_LOGIN_OPTIONS: usize = 2011;
pub(crate) const IDC_LOGIN_STATUS: usize = 2012;
pub(crate) const IDC_LOGIN_CARD: usize = 2013;

// メイン画面コントロール ID
pub(crate) const IDC_MAIN_PEER_LABEL: usize = 3001;
pub(crate) const IDC_MAIN_PEER_LIST: usize = 3002;
pub(crate) const IDC_MAIN_THREAD_HEADER: usize = 3003;
pub(crate) const IDC_MAIN_NOTICE: usize = 3004;
pub(crate) const IDC_MAIN_CHAT_LIST: usize = 3005;
pub(crate) const IDC_MAIN_INPUT_EDIT: usize = 3007;
pub(crate) const IDC_MAIN_SEND_BTN: usize = 3008;
pub(crate) const IDC_MAIN_STATUSBAR: usize = 3009;
pub(crate) const IDC_MAIN_FILE_BTN: usize = 3010;
pub(crate) const IDC_MAIN_REPLY_LABEL: usize = 3011;
pub(crate) const IDC_MAIN_REPLY_CLEAR_BTN: usize = 3012;
pub(crate) const IDC_MAIN_NOTICE_CLOSE_BTN: usize = 3013;
pub(crate) const IDC_MAIN_INPUT_HINT: usize = 3014;

// ロック画面コントロール ID (Phase 2)
pub(crate) const IDC_LOCK_TITLE: usize = 4001;
pub(crate) const IDC_LOCK_GUIDE: usize = 4002;
pub(crate) const IDC_LOCK_PASS_LABEL: usize = 4003;
pub(crate) const IDC_LOCK_PASS_EDIT: usize = 4004;
pub(crate) const IDC_LOCK_UNLOCK_BTN: usize = 4005;
pub(crate) const IDC_LOCK_LOGOUT_BTN: usize = 4006;
pub(crate) const IDC_LOCK_STATUS: usize = 4007;
pub(crate) const IDC_LOCK_CARD: usize = 4008;

pub(crate) fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) enum ControlClass<'a> {
    Str(&'a str),
    Wide(*const u16),
}

pub(crate) struct ChildControlSpec<'a> {
    pub parent: HWND,
    pub hinst: HANDLE,
    pub class: ControlClass<'a>,
    pub text: &'a str,
    pub ex_style: u32,
    pub style: u32,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub id: usize,
    pub font: HFONT,
}

impl<'a> ChildControlSpec<'a> {
    pub(crate) fn new(
        parent: HWND,
        hinst: HANDLE,
        class: ControlClass<'a>,
        text: &'a str,
        style: u32,
        id: usize,
        font: HFONT,
    ) -> Self {
        Self {
            parent,
            hinst,
            class,
            text,
            ex_style: 0,
            style,
            x: 0,
            y: 0,
            w: 100,
            h: 24,
            id,
            font,
        }
    }

    pub(crate) fn with_ex_style(mut self, ex_style: u32) -> Self {
        self.ex_style = ex_style;
        self
    }

    pub(crate) fn with_bounds(mut self, (x, y, w, h): (i32, i32, i32, i32)) -> Self {
        self.x = x;
        self.y = y;
        self.w = w;
        self.h = h;
        self
    }
}

pub(crate) fn create_child_control(spec: &ChildControlSpec<'_>) -> HWND {
    let cls_buf = match spec.class {
        ControlClass::Str(s) => Some(to_wide(s)),
        ControlClass::Wide(_) => None,
    };
    let cls_ptr = match spec.class {
        ControlClass::Str(_) => cls_buf.as_ref().map_or(null(), |v| v.as_ptr()),
        ControlClass::Wide(p) => p,
    };
    let txt_w = to_wide(spec.text);
    unsafe {
        let hwnd = CreateWindowExW(
            spec.ex_style,
            cls_ptr,
            txt_w.as_ptr(),
            spec.style,
            spec.x,
            spec.y,
            spec.w,
            spec.h,
            spec.parent,
            spec.id as _,
            spec.hinst,
            null_mut(),
        );
        SendMessageW(hwnd, WM_SETFONT, spec.font as usize, 1);
        hwnd
    }
}

pub(crate) fn write_utf16_buf(dst: *mut u16, cap: i32, text: &str) {
    if dst.is_null() || cap <= 0 {
        return;
    }
    let max_units = (cap as usize).saturating_sub(1);
    let mut written = 0usize;
    let mut unit_buf = [0u16; 2];
    for ch in text.chars() {
        let encoded = ch.encode_utf16(&mut unit_buf);
        if written + encoded.len() > max_units {
            break;
        }
        for &u in encoded.iter() {
            unsafe {
                *dst.add(written) = u;
            }
            written += 1;
        }
    }
    unsafe {
        *dst.add(written) = 0;
    }
    unit_buf.zeroize();
}

pub(crate) fn read_window_text(hwnd: HWND) -> String {
    if hwnd.is_null() {
        return String::new();
    }
    unsafe {
        let len = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len as usize) + 1];
        let max_len = buf.len().min(i32::MAX as usize) as i32;
        let copied = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextW(
            hwnd,
            buf.as_mut_ptr(),
            max_len,
        );
        if copied <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..copied as usize])
    }
}

pub(crate) fn read_window_text_zeroizing(hwnd: HWND) -> Zeroizing<String> {
    if hwnd.is_null() {
        return Zeroizing::new(String::new());
    }
    unsafe {
        let len = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return Zeroizing::new(String::new());
        }
        let mut buf = vec![0u16; (len as usize) + 1];
        let max_len = buf.len().min(i32::MAX as usize) as i32;
        let copied = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextW(
            hwnd,
            buf.as_mut_ptr(),
            max_len,
        );
        let mut text = String::new();
        if copied > 0 {
            let used = (copied as usize).min(buf.len());
            text.reserve(used.saturating_mul(3));
            for res in char::decode_utf16(buf[..used].iter().copied()) {
                text.push(res.unwrap_or('\u{FFFD}'));
            }
        }
        buf.zeroize();
        Zeroizing::new(text)
    }
}

struct PendingWindowInit {
    paths: AppPaths,
    config: LocalConfig,
    multi_instance: bool,
    window_alive: Arc<AtomicBool>,
    runtime_handle: tokio::runtime::Handle,
    join_slot: Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

fn run_guarded_modal<Snap, Res, Post>(
    hwnd: HWND,
    prepare: impl FnOnce(&mut UiState) -> Option<Snap>,
    show: impl FnOnce(Snap) -> Res,
    finish: impl FnOnce(&mut UiHandles, &mut UiState, Res) -> Post,
    after: impl FnOnce(Post),
) {
    let Some(snap) = with_state_mut(|s| {
        if s.modal_open {
            return None;
        }
        let snap = prepare(s)?;
        s.modal_open = true;
        Some(snap)
    })
    .flatten() else {
        return;
    };

    let res = show(snap);
    let post = with_ui_and_state_mut(|handles, state| {
        state.modal_open = false;
        let out = finish(handles, state, res);
        try_auto_logout_if_due(state, Instant::now());
        out
    });
    if let Some(p) = post {
        after(p);
    }
    process_pending_file_offers(hwnd);
}

fn handle_options_modal(hwnd: HWND) {
    run_guarded_modal(
        hwnd,
        |s| {
            matches!(
                s.app_state,
                AppStateKind::LoggedOut | AppStateKind::LoggedIn
            )
            .then(|| (s.config.clone(), s.paths.clone(), s.dpi))
        },
        |(cfg, paths, dpi)| show_options_dialog(hwnd, &cfg, &paths, dpi),
        |handles, state, updated| {
            let new_cfg = updated?;
            let port_or_nic_changed = new_cfg.udp_port != state.config.udp_port
                || new_cfg.tcp_port != state.config.tcp_port
                || new_cfg.preferred_nic_ip != state.config.preferred_nic_ip;
            state.config = new_cfg.clone();
            sync_option_menu_checks(handles.hmenu_main, &state.config);
            let sent = state
                .cmd_tx
                .try_send(UiCommand::UpdateConfig(new_cfg))
                .is_ok();
            if state.app_state == AppStateKind::LoggedIn {
                if !sent {
                    set_notice_text(
                        handles,
                        state,
                        "設定の保存要求を送信できませんでした。少し待ってから再度お試しください。",
                    );
                } else if port_or_nic_changed {
                    set_notice_text(
                        handles,
                        state,
                        "設定を保存しました。ポート変更は次回ログイン時、NIC設定は「ネットワーク再検出」で反映されます。",
                    );
                } else {
                    set_notice_text(handles, state, "オプション設定を反映しました。");
                }
                Some(handles.main_input_edit)
            } else {
                if sent {
                    set_login_status_message(handles, "オプション設定を更新しました。");
                } else {
                    set_login_status_message(
                        handles,
                        "設定の保存要求を送信できませんでした。再度お試しください。",
                    );
                }
                Some(handles.login_name_edit)
            }
        },
        |target_opt| {
            if let Some(target) = target_opt {
                focus_control(target);
            }
        },
    );
}

fn handle_manual_peer_modal(hwnd: HWND) {
    run_guarded_modal(
        hwnd,
        |s| (s.app_state == AppStateKind::LoggedIn).then_some((s.config.tcp_port, s.dpi)),
        |(def_port, dpi)| show_add_manual_peer_dialog(hwnd, def_port, dpi),
        |handles, state, res| {
            if let Some((host, tcp_port)) = res
                && state.app_state == AppStateKind::LoggedIn
            {
                if state
                    .cmd_tx
                    .try_send(UiCommand::AddManualPeer {
                        host: host.clone(),
                        tcp_port,
                    })
                    .is_err()
                {
                    set_notice_text(
                        handles,
                        state,
                        "手動ピア追加要求の送信に失敗しました。再度お試しください。",
                    );
                } else {
                    set_notice_text(
                        handles,
                        state,
                        &format!("{host}:{tcp_port} へ手動ピア接続を試行しています..."),
                    );
                }
            }
            (state.app_state == AppStateKind::LoggedIn).then_some(handles.main_peer_list)
        },
        |target_opt| {
            if let Some(target) = target_opt {
                focus_control(target);
            }
        },
    );
}

fn handle_search_modal(hwnd: HWND) {
    run_guarded_modal(
        hwnd,
        |s| {
            (s.app_state == AppStateKind::LoggedIn).then(|| {
                (
                    s.log_reader.clone(),
                    s.active_thread.clone(),
                    s.peers.clone(),
                    s.last_search_query.clone(),
                    s.dpi,
                )
            })
        },
        |(log_reader, active_thread, peers, last_query, dpi)| {
            show_search_dialog(hwnd, log_reader, active_thread, &peers, &last_query, dpi)
        },
        |_, state, mut res| {
            if state.app_state == AppStateKind::LoggedIn {
                state.last_search_query = std::mem::take(&mut res.last_query);
            }
            res.jump_target.take()
        },
        |jump_opt| {
            if let Some((thread, index)) = jump_opt {
                jump_to_search_hit(thread, index);
            }
        },
    );
}

pub(crate) fn relayout_all_views(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    let mut rc: RECT = unsafe { zeroed() };
    if unsafe { GetClientRect(hwnd, &raw mut rc) } == 0 {
        return;
    }
    let cw = rc.right - rc.left;
    let ch = rc.bottom - rc.top;
    with_ui_and_state(|handles, state| {
        layout_login_controls(handles, cw, ch, state.dpi);
        layout_main_controls(handles, cw, ch, state.dpi, state.peer_pane_width_96);
        layout_lock_controls(handles, cw, ch, state.dpi);
    });
}

fn handle_logout_request(hwnd: HWND) {
    let snapshot = with_state_mut(|s| {
        if s.modal_open || !matches!(s.app_state, AppStateKind::LoggedIn | AppStateKind::Locked) {
            return None;
        }
        s.modal_open = true;
        Some(s.dpi)
    })
    .flatten();
    let Some(dpi) = snapshot else {
        return;
    };

    let confirmed = confirm_logout_or_exit(hwnd, false, dpi);
    let post = with_ui_and_state_mut(|handles, state| {
        state.modal_open = false;
        if !confirmed
            || !matches!(
                state.app_state,
                AppStateKind::LoggedIn | AppStateKind::Locked
            )
        {
            try_auto_logout_if_due(state, Instant::now());
            return None;
        }
        let was_locked = state.app_state == AppStateKind::Locked;
        match state.cmd_tx.try_send(UiCommand::Logout) {
            Ok(()) => {
                state.logout_initiated_while_locked = was_locked;
                state.app_state = AppStateKind::LoggingOut;
                Some((extract_clear_main_args(handles, state), None, false))
            }
            Err(TrySendError::Full(_)) => {
                set_notice_text(
                    handles,
                    state,
                    "ログアウト指示の送信に失敗しました（送信キュー混雑）。再度お試しください。",
                );
                None
            }
            Err(TrySendError::Closed(_)) => {
                let clear_args = extract_clear_main_args(handles, state);
                state.app_state = AppStateKind::LoggedOut;
                remove_tray_icon(hwnd, &mut state.tray_icon_added);
                state.clear_session_fields();
                menu_bar::sync_menu_enabled_state(handles.hmenu_main, AppStateKind::LoggedOut);
                show_lock_controls(handles, false);
                show_main_controls(handles, false);
                show_login_controls(handles, true);
                set_authenticating_ui(handles, false);
                reset_login_form(handles, false);
                set_login_status_message(handles, "バックエンド終了に伴い強制ログアウトしました。");
                state.last_focus = handles.login_name_edit;
                Some((clear_args, Some(handles.login_name_edit), true))
            }
        }
    })
    .flatten();

    if let Some((clear_args, focus_target, detach_menu)) = post {
        if detach_menu {
            unsafe {
                SetMenu(hwnd, null_mut());
                windows_sys::Win32::UI::WindowsAndMessaging::DrawMenuBar(hwnd);
            }
            relayout_all_views(hwnd);
        }
        apply_clear_main_controls(clear_args);
        if let Some(target) = focus_target {
            focus_control(target);
        }
    }
}

fn handle_exit_request(hwnd: HWND) {
    let snapshot = with_state(|s| (s.app_state, s.dpi, s.modal_open));
    let Some((app_state, dpi, modal_open)) = snapshot else {
        unsafe { DestroyWindow(hwnd) };
        return;
    };
    if modal_open {
        return;
    }

    match app_state {
        AppStateKind::LoggedOut | AppStateKind::Authenticating => {
            let send_err =
                with_state(|s| s.cmd_tx.try_send(UiCommand::Shutdown).is_err()).unwrap_or(true);
            if send_err {
                unsafe { DestroyWindow(hwnd) };
            }
        }
        AppStateKind::LoggedIn | AppStateKind::Locked => {
            let reserved = with_state_mut(|s| {
                if s.modal_open
                    || !matches!(s.app_state, AppStateKind::LoggedIn | AppStateKind::Locked)
                {
                    return false;
                }
                s.modal_open = true;
                true
            })
            .unwrap_or(false);
            if !reserved {
                return;
            }
            let confirmed = confirm_logout_or_exit(hwnd, true, dpi);
            let post = with_ui_and_state_mut(|handles, state| {
                state.modal_open = false;
                if !confirmed
                    || !matches!(
                        state.app_state,
                        AppStateKind::LoggedIn | AppStateKind::Locked
                    )
                {
                    try_auto_logout_if_due(state, Instant::now());
                    return None;
                }
                let was_locked = state.app_state == AppStateKind::Locked;
                match state.cmd_tx.try_send(UiCommand::Shutdown) {
                    Ok(()) => {
                        state.logout_initiated_while_locked = was_locked;
                        state.app_state = AppStateKind::LoggingOut;
                        Some((extract_clear_main_args(handles, state), false))
                    }
                    Err(_) => {
                        let args = extract_clear_main_args(handles, state);
                        state.app_state = AppStateKind::Exiting;
                        remove_tray_icon(hwnd, &mut state.tray_icon_added);
                        state.clear_session_fields();
                        Some((args, true))
                    }
                }
            })
            .flatten();
            if let Some((clear_args, destroy_now)) = post {
                apply_clear_main_controls(clear_args);
                if destroy_now {
                    unsafe { DestroyWindow(hwnd) };
                }
            }
        }
        AppStateKind::LoggingOut | AppStateKind::Exiting => {}
    }
}

fn apply_dpi_change(hwnd: HWND, new_dpi: u32, suggested: &RECT) {
    with_ui_and_state_mut(|handles, state| {
        state.dpi = new_dpi;
        handles.theme.rebuild_icons_for_dpi(hwnd, new_dpi);
        let old_fonts = handles.theme.rebuild_fonts_for_dpi(new_dpi);
        unsafe {
            SendMessageW(
                handles.login_title,
                WM_SETFONT,
                handles.theme.bold_font as usize,
                1,
            );
            SendMessageW(
                handles.main_thread_header,
                WM_SETFONT,
                handles.theme.bold_font as usize,
                1,
            );
            SendMessageW(
                handles.lock_title,
                WM_SETFONT,
                handles.theme.bold_font as usize,
                1,
            );
            for ctrl in handles.all_ui_font_controls() {
                SendMessageW(ctrl, WM_SETFONT, handles.theme.ui_font as usize, 1);
            }
            ThemeResources::delete_fonts(old_fonts);
            SetWindowPos(
                hwnd,
                null_mut(),
                suggested.left,
                suggested.top,
                suggested.right - suggested.left,
                suggested.bottom - suggested.top,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        let mut rc: RECT = unsafe { zeroed() };
        unsafe { GetClientRect(hwnd, &raw mut rc) };
        let cw = rc.right - rc.left;
        let ch = rc.bottom - rc.top;
        layout_login_controls(handles, cw, ch, new_dpi);
        layout_main_controls(handles, cw, ch, new_dpi, state.peer_pane_width_96);
        layout_lock_controls(handles, cw, ch, new_dpi);
    });
}

fn apply_theme_to_main_controls(handles: &UiHandles, high_contrast: bool, dark_mode: bool) {
    apply_listview_explorer_theme(handles.main_chat_list, high_contrast, dark_mode);
    for ctrl in [
        handles.login_name_edit,
        handles.login_pass_edit,
        handles.lock_pass_edit,
        handles.main_notice,
        handles.main_peer_list,
        handles.main_input_edit,
        handles.login_submit,
        handles.login_cancel,
        handles.login_options,
        handles.main_send_btn,
        handles.main_file_btn,
        handles.main_reply_clear_btn,
        handles.main_notice_close_btn,
        handles.lock_unlock_btn,
        handles.lock_logout_btn,
    ] {
        apply_control_dark_theme(ctrl, high_contrast, dark_mode);
    }
    for ctrl in [
        handles.login_show_pass,
        handles.login_card,
        handles.lock_card,
    ] {
        apply_check_or_group_dark_theme(ctrl, high_contrast, dark_mode);
    }
}

unsafe fn handle_wm_create(hwnd: HWND, lparam: LPARAM) -> LRESULT {
    if lparam == 0 {
        return -1;
    }
    let cs = unsafe { &*(lparam as *const CREATESTRUCTW) };
    if cs.lpCreateParams.is_null() {
        return -1;
    }
    let pending_slot = unsafe { &mut *(cs.lpCreateParams as *mut Option<PendingWindowInit>) };
    let Some(init_box) = pending_slot.take() else {
        return -1;
    };
    let hinst = unsafe { GetModuleHandleW(null()) };
    let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
    let high_contrast = is_high_contrast();
    let dark_mode = is_dark_mode(high_contrast);

    let theme = ThemeResources::new(dpi, dark_mode);
    theme.apply_icons_to_window(hwnd);
    apply_window_dwm_attributes(hwnd, dark_mode);

    let menu = create_main_menu_bar();
    sync_menu_enabled_state(menu.bar, AppStateKind::LoggedOut);
    sync_option_menu_checks(menu.bar, &init_box.config);

    let login_ctrls = create_login_controls(hwnd, hinst, theme.ui_font, theme.bold_font);
    let main_ctrls = create_main_controls(
        hwnd,
        hinst,
        theme.ui_font,
        theme.bold_font,
        high_contrast,
        dark_mode,
    );
    let lock_ctrls = create_lock_controls(hwnd, hinst, theme.ui_font, theme.bold_font);

    let (event_tx, event_rx) = std::sync::mpsc::channel();
    let hwnd_raw = hwnd as usize;
    let alive_flag = Arc::clone(&init_box.window_alive);
    let wake_ui: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if alive_flag.load(Ordering::SeqCst) {
            let _ = unsafe { PostMessageW(hwnd_raw as HWND, WM_APP_EVENT, 0, 0) };
        }
    });
    let app_handle = {
        let _enter = init_box.runtime_handle.enter();
        spawn_coordinator(
            CoordinatorOptions::production(init_box.paths.clone()),
            event_tx,
            wake_ui,
        )
    };

    let handles = UiHandles {
        hmenu_main: menu.bar,
        hmenu_status: menu.status_sub,
        theme,
        login_card: login_ctrls.card,
        login_title: login_ctrls.title,
        login_subtitle: login_ctrls.subtitle,
        login_name_label: login_ctrls.name_label,
        login_name_edit: login_ctrls.name_edit,
        login_pass_label: login_ctrls.pass_label,
        login_pass_edit: login_ctrls.pass_edit,
        login_pass_guide: login_ctrls.pass_guide,
        login_show_pass: login_ctrls.show_pass,
        login_submit: login_ctrls.submit,
        login_cancel: login_ctrls.cancel,
        login_options: login_ctrls.options,
        login_status: login_ctrls.status,
        main_peer_label: main_ctrls.peer_label,
        main_peer_list: main_ctrls.peer_list,
        main_thread_header: main_ctrls.thread_header,
        main_notice: main_ctrls.notice,
        main_notice_close_btn: main_ctrls.notice_close_btn,
        main_chat_list: main_ctrls.chat_list,
        main_reply_label: main_ctrls.reply_label,
        main_reply_clear_btn: main_ctrls.reply_clear_btn,
        main_input_hint: main_ctrls.input_hint,
        main_input_edit: main_ctrls.input_edit,
        main_send_btn: main_ctrls.send_btn,
        main_file_btn: main_ctrls.file_btn,
        main_statusbar: main_ctrls.statusbar,
        lock_card: lock_ctrls.card,
        lock_title: lock_ctrls.title,
        lock_guide: lock_ctrls.guide,
        lock_pass_label: lock_ctrls.pass_label,
        lock_pass_edit: lock_ctrls.pass_edit,
        lock_unlock_btn: lock_ctrls.unlock_btn,
        lock_logout_btn: lock_ctrls.logout_btn,
        lock_status: lock_ctrls.status,
    };
    let initial_peer_pane_w = init_box
        .config
        .peer_pane_width
        .unwrap_or(240)
        .clamp(160, 600);
    let state = UiState {
        app_state: AppStateKind::LoggedOut,
        paths: init_box.paths,
        config: init_box.config,
        cmd_tx: app_handle.cmd_tx,
        log_reader: app_handle.log_reader,
        event_rx,
        active_thread: ThreadKey::Broadcast,
        peers: Vec::new(),
        display_name: String::new(),
        room_code: String::new(),
        ephemeral_peer_id: String::new(),
        tcp_port: 0,
        udp_port: 0,
        nic_info: None,
        status: UserStatus::Online,
        total_log_bytes: 0,
        last_lv_count: 0,
        notice_text: String::new(),
        dpi,
        high_contrast,
        dark_mode,
        modal_open: false,
        last_focus: handles.login_name_edit,
        window_alive: init_box.window_alive,
        multi_instance: init_box.multi_instance,
        sound: SoundController::new(),
        broadcast_unread_count: 0,
        unread_by_peer: HashMap::new(),
        last_search_query: Zeroizing::new(String::new()),
        auto_away_triggered: false,
        tray_icon_added: false,
        active_transfers: Vec::new(),
        pending_file_offers: VecDeque::new(),
        locked_at: None,
        auto_logout_sent: false,
        logout_initiated_while_locked: false,
        pending_delivery_sync: false,
        delivery_debounce_timer_active: false,
        lv_contended_timer_active: false,
        last_peer_list_labels: Vec::new(),
        last_peer_list_sel: None,
        uia_alert_limiter: uia_notify::UiaAlertLimiter::new(),
        pending_reply: None,
        peer_pane_width_96: initial_peer_pane_w,
        splitter_dragging: false,
    };
    if let Ok(mut slot) = init_box.join_slot.lock() {
        *slot = Some(app_handle.join_handle);
    }

    apply_theme_to_main_controls(&handles, high_contrast, dark_mode);
    let mut rc: RECT = unsafe { zeroed() };
    unsafe { GetClientRect(hwnd, &raw mut rc) };
    layout_login_controls(&handles, rc.right - rc.left, rc.bottom - rc.top, dpi);
    layout_main_controls(
        &handles,
        rc.right - rc.left,
        rc.bottom - rc.top,
        dpi,
        initial_peer_pane_w,
    );
    layout_lock_controls(&handles, rc.right - rc.left, rc.bottom - rc.top, dpi);
    show_main_controls(&handles, false);
    show_lock_controls(&handles, false);
    show_login_controls(&handles, true);
    init_thread_locals(handles, state);
    unsafe { SetTimer(hwnd, TIMER_AUTO_AWAY, 10_000, None) };
    0
}

unsafe fn handle_wm_timer(hwnd: HWND, wparam: WPARAM) -> LRESULT {
    if wparam == TIMER_AUTO_AWAY {
        let mut lii = LASTINPUTINFO {
            cbSize: size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        let idle_ms = if unsafe { GetLastInputInfo(&raw mut lii) } != 0 {
            Some(unsafe { GetTickCount() }.wrapping_sub(lii.dwTime))
        } else {
            None
        };
        let now = Instant::now();
        with_ui_and_state_mut(|handles, state| {
            if state.app_state == AppStateKind::Locked {
                try_auto_logout_if_due(state, now);
                return;
            }
            if state.app_state != AppStateKind::LoggedIn {
                return;
            }
            let Some(idle_ms) = idle_ms else {
                return;
            };
            let mins = state.config.auto_away_minutes;
            if mins == 0 {
                return;
            }
            let threshold_ms = u32::from(mins).saturating_mul(60_000);
            if idle_ms >= threshold_ms && state.status == UserStatus::Online {
                state.auto_away_triggered = true;
                state.status = UserStatus::Away;
                sync_status_menu_check(handles.hmenu_status, UserStatus::Away);
                update_status_bar(handles, state);
                let _ = state
                    .cmd_tx
                    .try_send(UiCommand::ChangeStatus(UserStatus::Away));
            } else if idle_ms < 15_000
                && state.auto_away_triggered
                && state.status == UserStatus::Away
            {
                state.auto_away_triggered = false;
                state.status = UserStatus::Online;
                sync_status_menu_check(handles.hmenu_status, UserStatus::Online);
                update_status_bar(handles, state);
                let _ = state
                    .cmd_tx
                    .try_send(UiCommand::ChangeStatus(UserStatus::Online));
            }
        });
    } else if wparam == TIMER_DELIVERY_DEBOUNCE {
        unsafe { KillTimer(hwnd, TIMER_DELIVERY_DEBOUNCE) };
        let lv_opt = with_ui_and_state_mut(|handles, state| {
            state.delivery_debounce_timer_active = false;
            if state.app_state == AppStateKind::LoggedIn && state.pending_delivery_sync {
                state.pending_delivery_sync = false;
                Some(prepare_virtual_listview_sync(handles, state, false))
            } else {
                state.pending_delivery_sync = false;
                None
            }
        })
        .flatten();
        if let Some(lv) = lv_opt {
            apply_virtual_listview_sync(lv);
        }
    } else if wparam == TIMER_LV_CONTENDED_RETRY {
        unsafe { KillTimer(hwnd, TIMER_LV_CONTENDED_RETRY) };
        let lv_opt = with_ui_and_state_mut(|handles, state| {
            state.lv_contended_timer_active = false;
            if state.app_state == AppStateKind::LoggedIn {
                Some(prepare_virtual_listview_sync(handles, state, false))
            } else {
                None
            }
        })
        .flatten();
        if let Some(lv) = lv_opt {
            apply_virtual_listview_sync(lv);
        }
    }
    0
}

unsafe fn handle_wm_activate(hwnd: HWND, wparam: WPARAM) -> LRESULT {
    if (wparam & 0xFFFF) as u32 != WA_INACTIVE {
        let focus_target = with_ui_and_state_mut(|handles, state| {
            if state.modal_open {
                return None;
            }
            if state.app_state == AppStateKind::LoggedIn {
                let active = state.active_thread.clone();
                if clear_unread_for_thread(state, &active) {
                    refresh_peer_list(handles, state);
                }
            }
            let cur = unsafe { GetFocus() };
            if cur.is_null() || cur == hwnd {
                Some(match state.app_state {
                    AppStateKind::LoggedOut => handles.login_name_edit,
                    AppStateKind::Authenticating => handles.login_cancel,
                    AppStateKind::LoggedIn => {
                        if !state.last_focus.is_null() {
                            state.last_focus
                        } else {
                            handles.main_input_edit
                        }
                    }
                    AppStateKind::Locked => handles.lock_pass_edit,
                    AppStateKind::LoggingOut | AppStateKind::Exiting => null_mut(),
                })
            } else {
                None
            }
        })
        .flatten();
        if let Some(target) = focus_target {
            focus_control(target);
        }
    }
    0
}

fn clear_window_text_if_nonempty(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    unsafe {
        if windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextLengthW(hwnd) > 0 {
            let empty = to_wide("");
            windows_sys::Win32::UI::WindowsAndMessaging::SetWindowTextW(hwnd, empty.as_ptr());
        }
    }
}

fn is_safe_external_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    !rest.is_empty() && !url.chars().any(|ch| ch.is_control() || ch.is_whitespace())
}

fn open_external_url(hwnd: HWND, url: &str, err_title: &str) {
    if !is_safe_external_https_url(url) {
        return;
    }
    if with_state(|s| s.modal_open).unwrap_or(true) {
        return;
    }
    let op_w = to_wide("open");
    let url_w = to_wide(url);
    let ret = unsafe {
        ShellExecuteW(
            hwnd,
            op_w.as_ptr(),
            url_w.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if (ret as isize) <= 32 {
        let entered = with_state_mut(|s| {
            if s.modal_open {
                return false;
            }
            s.modal_open = true;
            true
        })
        .unwrap_or(false);
        if !entered {
            return;
        }
        let title_w = to_wide(err_title);
        let msg_w = to_wide(&format!(
            "ブラウザで URL を開けませんでした (コード: {})。\n{url}",
            ret as isize
        ));
        unsafe {
            MessageBoxW(hwnd, msg_w.as_ptr(), title_w.as_ptr(), MB_OK | MB_ICONERROR);
        }
        with_state_mut(|s| {
            s.modal_open = false;
            try_auto_logout_if_due(s, Instant::now());
        });
        process_pending_file_offers(hwnd);
    }
}

fn handle_wm_command(hwnd: HWND, wparam: WPARAM) -> Option<LRESULT> {
    let id = wparam & 0xFFFF;
    let code = ((wparam >> 16) & 0xFFFF) as u32;
    match id {
        IDC_LOGIN_NAME_EDIT if code == EN_CHANGE => {
            with_ui_and_state(|handles, state| {
                if state.app_state == AppStateKind::LoggedOut {
                    clear_window_text_if_nonempty(handles.login_status);
                }
            });
        }
        IDC_LOGIN_PASS_EDIT if code == EN_CHANGE => {
            with_ui_and_state(|handles, state| {
                update_password_guide(handles);
                if state.app_state == AppStateKind::LoggedOut {
                    clear_window_text_if_nonempty(handles.login_status);
                }
            });
        }
        IDC_LOGIN_SHOW_PASS if code == BN_CLICKED => {
            with_ui(toggle_password_visibility);
        }
        IDC_LOGIN_SUBMIT if code == BN_CLICKED => submit_login(),
        IDC_LOGIN_CANCEL if code == BN_CLICKED => {
            with_ui_and_state_mut(|handles, state| {
                if state.app_state == AppStateKind::Authenticating {
                    let _ = state.cmd_tx.try_send(UiCommand::CancelLogin);
                    set_login_status_message(handles, "ログインをキャンセルしています...");
                }
            });
        }
        IDC_LOGIN_OPTIONS | IDM_OPTIONS => handle_options_modal(hwnd),
        IDC_MAIN_PEER_LIST if code == LBN_SELCHANGE => handle_peer_list_selchange(),
        IDC_MAIN_SEND_BTN if code == BN_CLICKED => send_current_input(),
        IDC_MAIN_FILE_BTN if code == BN_CLICKED => handle_file_button_clicked(hwnd),
        IDC_MAIN_REPLY_CLEAR_BTN if code == BN_CLICKED => clear_pending_reply_and_relayout(hwnd),
        IDC_MAIN_NOTICE_CLOSE_BTN if code == BN_CLICKED => {
            with_ui_and_state_mut(|handles, state| {
                set_notice_text(handles, state, "");
            });
        }
        IDC_LOCK_PASS_EDIT if code == EN_CHANGE => {
            with_ui_and_state(|handles, state| {
                if state.app_state == AppStateKind::Locked {
                    clear_window_text_if_nonempty(handles.lock_status);
                }
            });
        }
        IDC_LOCK_UNLOCK_BTN if code == BN_CLICKED => submit_unlock(),
        IDC_LOCK_LOGOUT_BTN if code == BN_CLICKED => handle_logout_request(hwnd),
        IDM_STATUS_ONLINE | IDM_STATUS_AWAY | IDM_STATUS_BUSY => {
            let next_status = match id {
                IDM_STATUS_AWAY => UserStatus::Away,
                IDM_STATUS_BUSY => UserStatus::Busy,
                _ => UserStatus::Online,
            };
            with_ui_and_state_mut(|handles, state| {
                if state.app_state == AppStateKind::LoggedIn && !state.modal_open {
                    state.auto_away_triggered = false;
                    state.status = next_status;
                    sync_status_menu_check(handles.hmenu_status, next_status);
                    update_status_bar(handles, state);
                    let _ = state.cmd_tx.try_send(UiCommand::ChangeStatus(next_status));
                }
            });
        }
        IDM_LOCK_SCREEN => {
            with_state(|state| {
                if state.app_state == AppStateKind::LoggedIn && !state.modal_open {
                    let _ = state.cmd_tx.try_send(UiCommand::LockScreen);
                }
            });
        }
        IDM_SEARCH => handle_search_modal(hwnd),
        IDM_TOGGLE_SOUND => {
            with_ui_and_state_mut(|handles, state| {
                if state.modal_open
                    || !matches!(
                        state.app_state,
                        AppStateKind::LoggedOut | AppStateKind::LoggedIn
                    )
                {
                    return;
                }
                state.config.sound_enabled = !state.config.sound_enabled;
                let next = state.config.clone();
                sync_option_menu_checks(handles.hmenu_main, &next);
                let _ = state.cmd_tx.try_send(UiCommand::UpdateConfig(next));
                if state.app_state == AppStateKind::LoggedIn {
                    let msg = if state.config.sound_enabled {
                        "効果音・通知音を有効にしました。"
                    } else {
                        "効果音・通知音を無効にしました。"
                    };
                    set_notice_text(handles, state, msg);
                }
            });
        }
        IDM_LOGOUT => handle_logout_request(hwnd),
        IDM_EXIT => handle_exit_request(hwnd),
        IDM_SHOW_DETAIL => open_selected_message_detail(hwnd),
        IDM_RETRY_SELECTED => {
            let blocked = with_state(|s| s.modal_open).unwrap_or(true);
            if !blocked {
                retry_selected_message();
            }
        }
        IDM_EXPORT_CHAT_LOG => export_current_chat_log(hwnd),
        IDM_INSERT_MENTION => show_mention_picker_menu(hwnd),
        IDM_CLEAR_CURRENT => {
            with_ui_and_state_mut(|handles, state| {
                if state.app_state == AppStateKind::LoggedIn && !state.modal_open {
                    let thread = state.active_thread.clone();
                    if state
                        .cmd_tx
                        .try_send(UiCommand::ClearSessionChat {
                            thread: Some(thread),
                        })
                        .is_ok()
                    {
                        set_notice_text(handles, state, "現在表示中の会話ログを消去しました。");
                    } else {
                        set_notice_text(
                            handles,
                            state,
                            "会話ログの消去要求を送信できませんでした。少し待ってから再度お試しください。",
                        );
                    }
                }
            });
        }
        IDM_CLEAR_ALL => {
            with_ui_and_state_mut(|handles, state| {
                if state.app_state == AppStateKind::LoggedIn && !state.modal_open {
                    if state
                        .cmd_tx
                        .try_send(UiCommand::ClearSessionChat { thread: None })
                        .is_ok()
                    {
                        set_notice_text(handles, state, "全スレッドの会話ログを消去しました。");
                    } else {
                        set_notice_text(
                            handles,
                            state,
                            "全会話ログの消去要求を送信できませんでした。少し待ってから再度お試しください。",
                        );
                    }
                }
            });
        }
        IDM_SEND_FILE => start_send_file_flow(hwnd),
        IDM_CANCEL_FILE_TRANSFER => {
            let blocked = with_state(|s| s.modal_open).unwrap_or(true);
            if !blocked {
                cancel_active_file_transfer();
            }
        }
        IDM_ADD_MANUAL_PEER => handle_manual_peer_modal(hwnd),
        IDM_REFRESH_NETWORK => {
            with_state(|state| {
                if state.app_state == AppStateKind::LoggedIn && !state.modal_open {
                    let _ = state.cmd_tx.try_send(UiCommand::RefreshNetwork);
                }
            });
        }
        IDM_CONN_INFO => {
            run_guarded_modal(
                hwnd,
                |s| {
                    (s.app_state == AppStateKind::LoggedIn)
                        .then(|| (build_connection_info_text(s), s.dpi))
                },
                |(text, dpi)| show_connection_info_dialog(hwnd, &text, dpi),
                |_, _, _| {},
                |()| {},
            );
        }
        IDM_SHORTCUTS => {
            run_guarded_modal(
                hwnd,
                |s| Some(s.dpi),
                |dpi| show_shortcuts_dialog(hwnd, dpi),
                |_, _, _| {},
                |()| {},
            );
        }
        IDM_OPEN_PORTAL => {
            open_external_url(hwnd, PORTAL_URL, "公開ポータルサイトを開けませんでした");
        }
        IDM_OPEN_RELEASES => {
            open_external_url(
                hwnd,
                RELEASES_URL,
                "ダウンロード・リリースページを開けませんでした",
            );
        }
        IDM_ABOUT => {
            run_guarded_modal(
                hwnd,
                |s| Some(s.dpi),
                |dpi| show_about_dialog(hwnd, dpi),
                |_, _, _| {},
                |()| {},
            );
        }
        _ => return None,
    }
    Some(0)
}

unsafe fn handle_wm_notify(hwnd: HWND, lparam: LPARAM) -> Option<LRESULT> {
    if lparam == 0 {
        return None;
    }
    let hdr = unsafe { &*(lparam as *const windows_sys::Win32::UI::Controls::NMHDR) };
    if hdr.idFrom == IDC_MAIN_CHAT_LIST {
        if hdr.code == windows_sys::Win32::UI::Controls::LVN_GETDISPINFOW {
            let contended =
                with_state(|state| handle_lv_getdispinfo(lparam, state)).unwrap_or(false);
            if contended {
                let start_retry = with_state_mut(|state| {
                    if state.app_state == AppStateKind::LoggedIn && !state.lv_contended_timer_active
                    {
                        state.lv_contended_timer_active = true;
                        true
                    } else {
                        false
                    }
                })
                .unwrap_or(false);
                if start_retry {
                    unsafe {
                        SetTimer(hwnd, TIMER_LV_CONTENDED_RETRY, LV_CONTENDED_RETRY_MS, None);
                    }
                }
            }
            return Some(0);
        }
        if hdr.code == windows_sys::Win32::UI::Controls::NM_CUSTOMDRAW {
            let res = with_state(|state| handle_lv_customdraw(lparam, state)).unwrap_or(0);
            return Some(res);
        }
        if hdr.code == windows_sys::Win32::UI::Controls::LVN_ITEMACTIVATE {
            let act =
                unsafe { &*(lparam as *const windows_sys::Win32::UI::Controls::NMITEMACTIVATE) };
            if act.iItem >= 0 {
                unsafe { PostMessageW(hwnd, WM_APP_OPEN_DETAIL, 0, 0) };
            }
            return Some(0);
        }
    }
    None
}

fn handle_wm_contextmenu(hwnd: HWND, wparam: WPARAM, lparam: LPARAM) -> Option<LRESULT> {
    let target = with_ui(|handles| {
        let src = wparam as HWND;
        if !handles.main_chat_list.is_null() && src == handles.main_chat_list {
            Some(1)
        } else if !handles.main_peer_list.is_null() && src == handles.main_peer_list {
            Some(2)
        } else {
            None
        }
    })
    .flatten();
    match target {
        Some(1) => {
            show_chat_list_context_menu(hwnd, lparam);
            Some(0)
        }
        Some(2) => {
            show_peer_list_context_menu(hwnd, lparam);
            Some(0)
        }
        _ => None,
    }
}

fn is_window_placement_maximized(show_cmd: u32, flags: u32) -> bool {
    show_cmd == SW_SHOWMAXIMIZED as u32
        || (show_cmd == SW_SHOWMINIMIZED as u32 && (flags & WPF_RESTORETOMAXIMIZED) != 0)
}

/// `GetWindowPlacement.rcNormalPosition`（ワークスペース座標）へ
/// 上・左タスクバー由来のオフセット `(rcWork - rcMonitor)` を加算してスクリーン座標へ変換する。
pub(crate) fn workspace_rect_to_screen_rect(
    rc_normal: RECT,
    rc_work: RECT,
    rc_monitor: RECT,
) -> RECT {
    let dx = rc_work.left - rc_monitor.left;
    let dy = rc_work.top - rc_monitor.top;
    RECT {
        left: rc_normal.left.saturating_add(dx),
        top: rc_normal.top.saturating_add(dy),
        right: rc_normal.right.saturating_add(dx),
        bottom: rc_normal.bottom.saturating_add(dy),
    }
}

/// 保存済みウィンドウ矩形を対象モニタのワークエリアと DPI へ安全にクランプする（高 DPI 狭小モニタでもパニックしない）。
pub(crate) fn clamp_restored_window_rect(
    sx: i32,
    sy: i32,
    sw: i32,
    sh: i32,
    wa: RECT,
    sys_dpi: u32,
) -> (i32, i32, i32, i32) {
    let max_w = (wa.right - wa.left).max(320);
    let max_h = (wa.bottom - wa.top).max(240);
    let min_w = scale_dpi(720, sys_dpi).min(max_w);
    let min_h = scale_dpi(500, sys_dpi).min(max_h);
    let w = sw.clamp(min_w, max_w);
    let h = sh.clamp(min_h, max_h);
    let x = sx.clamp(wa.left, (wa.right - w).max(wa.left));
    let y = sy.clamp(wa.top, (wa.bottom - h).max(wa.top));
    (x, y, w, h)
}

fn should_handle_setting_change(lparam: LPARAM) -> bool {
    if lparam == 0 {
        return true;
    }
    let ptr = lparam as *const u16;
    let mut len = 0usize;
    const MAX_LEN: usize = 64;
    while len < MAX_LEN {
        let ch = unsafe { *ptr.add(len) };
        if ch == 0 {
            break;
        }
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    let name = String::from_utf16_lossy(slice);
    name.eq_ignore_ascii_case("ImmersiveColorSet")
        || name.eq_ignore_ascii_case("HighContrast")
        || name.eq_ignore_ascii_case("WindowsThemeElement")
        || name.eq_ignore_ascii_case("Policy")
}

fn apply_system_theme_refresh(hwnd: HWND) {
    let hc = is_high_contrast();
    let dm = is_dark_mode(hc);
    with_ui_and_state_mut(|handles, state| {
        state.high_contrast = hc;
        state.dark_mode = dm;
        handles.theme.update_dark_mode(dm);
        apply_window_dwm_attributes(hwnd, dm);
        apply_theme_to_main_controls(handles, hc, dm);
        unsafe {
            let _ = RedrawWindow(
                hwnd,
                null(),
                null_mut(),
                RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN,
            );
        }
    });
}

unsafe fn handle_wm_destroy(hwnd: HWND) -> LRESULT {
    unsafe {
        KillTimer(hwnd, TIMER_AUTO_AWAY);
        KillTimer(hwnd, TIMER_DELIVERY_DEBOUNCE);
        KillTimer(hwnd, TIMER_LV_CONTENDED_RETRY);
    }
    let mut wp: WINDOWPLACEMENT = unsafe { zeroed() };
    wp.length = size_of::<WINDOWPLACEMENT>() as u32;
    let has_wp = unsafe { GetWindowPlacement(hwnd, &raw mut wp) } != 0;
    let saved_rect = if has_wp {
        if wp.showCmd == SW_SHOWNORMAL as u32 {
            let mut wr: RECT = unsafe { zeroed() };
            if unsafe { GetWindowRect(hwnd, &raw mut wr) } != 0 {
                Some(wr)
            } else {
                Some(wp.rcNormalPosition)
            }
        } else {
            let hmon = if wp.showCmd == SW_SHOWMAXIMIZED as u32 {
                unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) }
            } else {
                unsafe { MonitorFromRect(&raw const wp.rcNormalPosition, MONITOR_DEFAULTTONEAREST) }
            };
            let mut mi: MONITORINFO = unsafe { zeroed() };
            mi.cbSize = size_of::<MONITORINFO>() as u32;
            if !hmon.is_null() && unsafe { GetMonitorInfoW(hmon, &raw mut mi) } != 0 {
                Some(workspace_rect_to_screen_rect(
                    wp.rcNormalPosition,
                    mi.rcWork,
                    mi.rcMonitor,
                ))
            } else {
                Some(wp.rcNormalPosition)
            }
        }
    } else {
        None
    };
    with_ui_and_state_mut(|handles, state| {
        if !state.multi_instance
            && let Some(rc) = saved_rect
        {
            let w = rc.right - rc.left;
            let h = rc.bottom - rc.top;
            if w >= 320 && h >= 240 {
                state.config.window_x = Some(rc.left);
                state.config.window_y = Some(rc.top);
                state.config.window_width = Some(w);
                state.config.window_height = Some(h);
                state.config.window_maximized = is_window_placement_maximized(wp.showCmd, wp.flags);
                state.config.peer_pane_width = Some(state.peer_pane_width_96);
                let _ = save_config(&state.paths, &state.config);
            }
        }
        state.window_alive.store(false, Ordering::SeqCst);
        remove_tray_icon(hwnd, &mut state.tray_icon_added);
        remove_main_subclasses(handles);
        unsafe {
            SetMenu(hwnd, null_mut());
            if !handles.hmenu_main.is_null() {
                DestroyMenu(handles.hmenu_main);
                handles.hmenu_main = null_mut();
            }
        }
    });
    clear_thread_locals();
    unsafe { PostQuitMessage(0) };
    0
}

fn is_point_on_splitter(hwnd: HWND, pt: POINT) -> bool {
    let mut rc: RECT = unsafe { zeroed() };
    if unsafe { GetClientRect(hwnd, &raw mut rc) } == 0 {
        return false;
    }
    with_state(|state| {
        if state.app_state != AppStateKind::LoggedIn {
            return false;
        }
        let (x0, x1, y0, y1) = compute_peer_pane_bounds(
            rc.right - rc.left,
            rc.bottom - rc.top,
            state.dpi,
            state.peer_pane_width_96,
        );
        pt.x >= x0 && pt.x <= x1 && pt.y >= y0 && pt.y <= y1
    })
    .unwrap_or(false)
}

unsafe extern "system" fn main_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    guard_wnd_proc(0, || unsafe {
        match msg {
            WM_CREATE => handle_wm_create(hwnd, lparam),
            WM_SIZE => {
                let cw = (lparam & 0xFFFF) as i16 as i32;
                let ch = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                with_ui_and_state(|handles, state| {
                    layout_login_controls(handles, cw, ch, state.dpi);
                    layout_main_controls(handles, cw, ch, state.dpi, state.peer_pane_width_96);
                    layout_lock_controls(handles, cw, ch, state.dpi);
                });
                0
            }
            WM_SETCURSOR => {
                if (lparam & 0xFFFF) as u32 == HTCLIENT {
                    let dragging = with_state(|s| s.splitter_dragging).unwrap_or(false);
                    let mut pt: POINT = zeroed();
                    let on_split = dragging
                        || (GetCursorPos(&raw mut pt) != 0
                            && ScreenToClient(hwnd, &raw mut pt) != 0
                            && is_point_on_splitter(hwnd, pt));
                    if on_split {
                        SetCursor(LoadCursorW(null_mut(), IDC_SIZEWE));
                        return 1;
                    }
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_LBUTTONDOWN => {
                let pt = POINT {
                    x: (lparam & 0xFFFF) as i16 as i32,
                    y: ((lparam >> 16) & 0xFFFF) as i16 as i32,
                };
                if is_point_on_splitter(hwnd, pt) {
                    with_state_mut(|s| {
                        s.splitter_dragging = true;
                    });
                    SetCapture(hwnd);
                    return 0;
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_MOUSEMOVE => {
                let dragging = with_state(|s| s.splitter_dragging).unwrap_or(false);
                if dragging {
                    let x = (lparam & 0xFFFF) as i16 as i32;
                    let mut rc: RECT = zeroed();
                    if GetClientRect(hwnd, &raw mut rc) != 0 {
                        let cw = rc.right - rc.left;
                        let ch = rc.bottom - rc.top;
                        with_ui_and_state_mut(|handles, state| {
                            let dpi = state.dpi.max(96) as i32;
                            let pad = scale_dpi(10, state.dpi);
                            let raw_px = (x - pad).clamp(
                                scale_dpi(160, state.dpi),
                                (cw / 2).max(scale_dpi(160, state.dpi)),
                            );
                            let w96 = ((raw_px * 96 + dpi / 2) / dpi).clamp(160, 600);
                            if w96 != state.peer_pane_width_96 {
                                state.peer_pane_width_96 = w96;
                                layout_main_controls(handles, cw, ch, state.dpi, w96);
                            }
                        });
                    }
                    return 0;
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_LBUTTONUP | WM_CAPTURECHANGED => {
                let was_dragging = with_state_mut(|s| {
                    let prev = s.splitter_dragging;
                    s.splitter_dragging = false;
                    if prev {
                        s.config.peer_pane_width = Some(s.peer_pane_width_96);
                    }
                    prev
                })
                .unwrap_or(false);
                if was_dragging && msg == WM_LBUTTONUP {
                    let _ = ReleaseCapture();
                    return 0;
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_TIMER => handle_wm_timer(hwnd, wparam),
            WM_GETMINMAXINFO => {
                if lparam == 0 {
                    return 0;
                }
                let dpi = with_state(|s| s.dpi).unwrap_or(96);
                let mmi = &mut *(lparam as *mut MINMAXINFO);
                let mut min_w = scale_dpi(720, dpi);
                let mut min_h = scale_dpi(500, dpi);
                let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
                let mut mi: MONITORINFO = zeroed();
                mi.cbSize = size_of::<MONITORINFO>() as u32;
                if !hmon.is_null() && GetMonitorInfoW(hmon, &raw mut mi) != 0 {
                    let max_w = (mi.rcWork.right - mi.rcWork.left).max(320);
                    let max_h = (mi.rcWork.bottom - mi.rcWork.top).max(240);
                    min_w = min_w.min(max_w);
                    min_h = min_h.min(max_h);
                }
                mmi.ptMinTrackSize.x = min_w;
                mmi.ptMinTrackSize.y = min_h;
                0
            }
            WM_DPICHANGED => {
                if lparam == 0 {
                    return 0;
                }
                let new_dpi = (wparam & 0xFFFF) as u32;
                let suggested = &*(lparam as *const RECT);
                apply_dpi_change(hwnd, new_dpi.max(96), suggested);
                0
            }
            WM_SETTINGCHANGE => {
                if should_handle_setting_change(lparam) {
                    apply_system_theme_refresh(hwnd);
                }
                0
            }
            WM_THEMECHANGED | WM_SYSCOLORCHANGE => {
                apply_system_theme_refresh(hwnd);
                0
            }
            WM_ERASEBKGND => {
                let handled = with_ui_and_state(|handles, state| {
                    if state.dark_mode && !state.high_contrast && !handles.theme.bg_brush.is_null()
                    {
                        let hdc = wparam as HDC;
                        let mut rc: RECT = zeroed();
                        if GetClientRect(hwnd, &raw mut rc) != 0 {
                            FillRect(hdc, &raw const rc, handles.theme.bg_brush);
                            return true;
                        }
                    }
                    false
                })
                .unwrap_or(false);
                if handled {
                    1
                } else {
                    DefWindowProcW(hwnd, msg, wparam, lparam)
                }
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
                let target = lparam as HWND;
                let custom = with_ui_and_state(|handles, state| {
                    if state.high_contrast {
                        return None;
                    }
                    let hdc = wparam as HDC;
                    if target == handles.main_notice && !state.notice_text.is_empty() {
                        SetTextColor(hdc, handles.theme.palette.notice_text_color);
                        SetBkColor(hdc, handles.theme.palette.notice_bg_color);
                        return Some(handles.theme.notice_bg_brush as LRESULT);
                    }
                    if target == handles.main_input_hint {
                        SetTextColor(hdc, handles.theme.palette.muted_text_color);
                        if state.dark_mode {
                            SetBkColor(hdc, handles.theme.palette.bg_color);
                            return Some(handles.theme.bg_brush as LRESULT);
                        }
                        SetBkColor(hdc, GetSysColor(COLOR_BTNFACE));
                        return Some(GetSysColorBrush(COLOR_BTNFACE) as LRESULT);
                    }
                    if state.dark_mode {
                        SetTextColor(hdc, handles.theme.palette.text_color);
                        SetBkColor(hdc, handles.theme.palette.bg_color);
                        return Some(handles.theme.bg_brush as LRESULT);
                    }
                    None
                })
                .flatten();
                custom.unwrap_or_else(|| DefWindowProcW(hwnd, msg, wparam, lparam))
            }
            WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => {
                let custom = with_ui_and_state(|handles, state| {
                    if state.dark_mode && !state.high_contrast {
                        let hdc = wparam as HDC;
                        SetTextColor(hdc, handles.theme.palette.text_color);
                        SetBkColor(hdc, handles.theme.palette.surface_color);
                        Some(handles.theme.surface_brush as LRESULT)
                    } else {
                        None
                    }
                })
                .flatten();
                custom.unwrap_or_else(|| DefWindowProcW(hwnd, msg, wparam, lparam))
            }
            WM_ACTIVATE => handle_wm_activate(hwnd, wparam),
            WM_COMMAND => handle_wm_command(hwnd, wparam)
                .unwrap_or_else(|| DefWindowProcW(hwnd, msg, wparam, lparam)),
            WM_NOTIFY => handle_wm_notify(hwnd, lparam)
                .unwrap_or_else(|| DefWindowProcW(hwnd, msg, wparam, lparam)),
            WM_CONTEXTMENU => handle_wm_contextmenu(hwnd, wparam, lparam)
                .unwrap_or_else(|| DefWindowProcW(hwnd, msg, wparam, lparam)),
            WM_APP_EVENT => {
                drain_app_events(hwnd);
                0
            }
            WM_APP_OPEN_DETAIL => {
                open_selected_message_detail(hwnd);
                0
            }
            WM_CLOSE => {
                handle_exit_request(hwnd);
                0
            }
            WM_DESTROY => handle_wm_destroy(hwnd),
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    })
}

fn handle_main_input_tab_escape(hwnd: HWND, msg: &MSG) -> bool {
    if msg.message != WM_KEYDOWN && msg.message != WM_CHAR {
        return false;
    }
    let input_edit = with_ui_and_state(|handles, state| {
        (state.app_state == AppStateKind::LoggedIn).then_some(handles.main_input_edit)
    })
    .flatten();
    let Some(input_edit) = input_edit else {
        return false;
    };
    let focus = unsafe { GetFocus() };
    if focus != input_edit && msg.hwnd != input_edit {
        return false;
    }

    let ctrl = (unsafe { GetKeyState(i32::from(VK_CONTROL)) } as u16 & 0x8000) != 0;
    let shift = (unsafe { GetKeyState(i32::from(VK_SHIFT)) } as u16 & 0x8000) != 0;
    let alt = (unsafe { GetKeyState(i32::from(VK_MENU)) } as u16 & 0x8000) != 0;
    let is_composing = main_view::is_input_ime_composing();

    if msg.message == WM_KEYDOWN
        && msg.wParam == usize::from(VK_TAB)
        && let main_view::InputTabAction::MoveFocus { shift } =
            main_view::classify_input_tab_key(ctrl, shift, alt, is_composing)
    {
        unsafe {
            let next = GetNextDlgTabItem(hwnd, input_edit, i32::from(shift));
            if !next.is_null() {
                SetFocus(next);
            }
        }
        return true;
    }
    msg.message == WM_CHAR && msg.wParam == 0x09 && !ctrl && !alt && !is_composing
}

pub(crate) fn run_app(
    paths: AppPaths,
    initial_config: LocalConfig,
    multi_instance: bool,
    startup_notice: Option<String>,
    runtime: &tokio::runtime::Runtime,
) -> i32 {
    let class_name = to_wide("ZeroHopMainWindowClass");
    let hinst = unsafe { GetModuleHandleW(null()) };

    let mut wc: WNDCLASSEXW = unsafe { zeroed() };
    wc.cbSize = size_of::<WNDCLASSEXW>() as u32;
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = Some(main_wnd_proc);
    wc.hInstance = hinst;
    wc.hCursor = unsafe { LoadCursorW(null_mut(), IDC_ARROW) };
    wc.hbrBackground = unsafe { GetSysColorBrush(COLOR_BTNFACE) };
    wc.lpszClassName = class_name.as_ptr();
    unsafe {
        if RegisterClassExW(&raw const wc) == 0 && GetLastError() != 0 {
            return 1;
        }
    }

    let initial_maximized = !multi_instance && initial_config.window_maximized;
    let saved_win_rect = (
        initial_config.window_x,
        initial_config.window_y,
        initial_config.window_width,
        initial_config.window_height,
    );
    let window_alive = Arc::new(AtomicBool::new(true));
    let join_slot = Arc::new(std::sync::Mutex::new(None));
    let mut pending = Some(PendingWindowInit {
        paths,
        config: initial_config,
        multi_instance,
        window_alive: Arc::clone(&window_alive),
        runtime_handle: runtime.handle().clone(),
        join_slot: Arc::clone(&join_slot),
    });

    let sys_dpi = unsafe { windows_sys::Win32::UI::HiDpi::GetDpiForSystem() }.max(96);
    let default_w = scale_dpi(960, sys_dpi);
    let default_h = scale_dpi(660, sys_dpi);
    let (pos_x, pos_y, init_w, init_h) =
        if !multi_instance && let (Some(sx), Some(sy), Some(sw), Some(sh)) = saved_win_rect {
            let rc = RECT {
                left: sx,
                top: sy,
                right: sx.saturating_add(sw),
                bottom: sy.saturating_add(sh),
            };
            let hmon = unsafe { MonitorFromRect(&raw const rc, MONITOR_DEFAULTTONULL) };
            if !hmon.is_null() {
                let mut mi: MONITORINFO = unsafe { zeroed() };
                mi.cbSize = size_of::<MONITORINFO>() as u32;
                if unsafe { GetMonitorInfoW(hmon, &raw mut mi) } != 0 {
                    clamp_restored_window_rect(sx, sy, sw, sh, mi.rcWork, sys_dpi)
                } else {
                    let (cx, cy) = center_rect_on_cursor_monitor(default_w, default_h);
                    (cx, cy, default_w, default_h)
                }
            } else {
                let (cx, cy) = center_rect_on_cursor_monitor(default_w, default_h);
                (cx, cy, default_w, default_h)
            }
        } else {
            let (cx, cy) = center_rect_on_cursor_monitor(default_w, default_h);
            (cx, cy, default_w, default_h)
        };
    let title = if multi_instance {
        to_wide("ZeroHop [マルチ起動]")
    } else {
        to_wide("ZeroHop")
    };

    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_CONTROLPARENT,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            pos_x,
            pos_y,
            init_w,
            init_h,
            null_mut(),
            null_mut(),
            hinst,
            (&raw mut pending).cast(),
        )
    };
    drop(pending);
    if hwnd.is_null() {
        return 1;
    }

    if let Some(msg_text) = startup_notice {
        with_ui(|handles| set_login_status_message(handles, &msg_text));
    }

    unsafe {
        ShowWindow(
            hwnd,
            if initial_maximized {
                SW_SHOWMAXIMIZED
            } else {
                SW_SHOW
            },
        );
        with_ui(|handles| focus_control(handles.login_name_edit));

        let mut msg: MSG = zeroed();
        while GetMessageW(&raw mut msg, null_mut(), 0, 0) > 0 {
            if !handle_main_input_tab_escape(hwnd, &msg)
                && !handle_global_shortcut(hwnd, &msg)
                && IsDialogMessageW(hwnd, &raw const msg) == 0
            {
                TranslateMessage(&raw const msg);
                DispatchMessageW(&raw const msg);
            }
            with_ui_and_state_mut(|handles, state| {
                let focus = GetFocus();
                if state.app_state == AppStateKind::LoggedIn
                    && (focus == handles.main_peer_list
                        || focus == handles.main_chat_list
                        || focus == handles.main_input_edit)
                {
                    state.last_focus = focus;
                }
            });
        }
    }

    window_alive.store(false, Ordering::SeqCst);
    clear_thread_locals();
    let pending_join = join_slot.lock().ok().and_then(|mut g| g.take());
    if let Some(jh) = pending_join {
        let _ = runtime.block_on(jh);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_auto_logout_on_lock_checks_state_timeout_and_once_guard() {
        let base = Instant::now();
        assert!(!should_auto_logout_on_lock(
            AppStateKind::LoggedIn,
            Some(base),
            30,
            false,
            false,
            base + Duration::from_secs(3600),
        ));
        assert!(!should_auto_logout_on_lock(
            AppStateKind::Locked,
            Some(base),
            0,
            false,
            false,
            base + Duration::from_secs(3600),
        ));
        assert!(!should_auto_logout_on_lock(
            AppStateKind::Locked,
            Some(base),
            30,
            false,
            false,
            base + Duration::from_secs(29 * 60 + 59),
        ));
        assert!(should_auto_logout_on_lock(
            AppStateKind::Locked,
            Some(base),
            30,
            false,
            false,
            base + Duration::from_secs(30 * 60),
        ));
        assert!(!should_auto_logout_on_lock(
            AppStateKind::Locked,
            Some(base),
            30,
            false,
            true,
            base + Duration::from_secs(30 * 60),
        ));
        assert!(!should_auto_logout_on_lock(
            AppStateKind::Locked,
            Some(base),
            30,
            true,
            false,
            base + Duration::from_secs(30 * 60),
        ));
    }

    #[test]
    fn write_utf16_buf_writes_safely_without_splitting_surrogate_pairs() {
        let mut buf = [0xFFFFu16; 4];
        // "A😀B" = 'A' (1 unit) + '😀' (2 units) + 'B' (1 unit), cap=4 => max_units=3 -> "A😀\0"
        write_utf16_buf(buf.as_mut_ptr(), 4, "A😀B");
        assert_eq!(buf[0], b'A' as u16);
        assert!(buf[1] >= 0xD800 && buf[1] <= 0xDBFF);
        assert!(buf[2] >= 0xDC00 && buf[2] <= 0xDFFF);
        assert_eq!(buf[3], 0);

        // cap=3 => max_units=2 -> '😀' は2ユニット必要なため分断せず "A\0" で打ち切る
        let mut small = [0xFFFFu16; 3];
        write_utf16_buf(small.as_mut_ptr(), 3, "A😀B");
        assert_eq!(small[0], b'A' as u16);
        assert_eq!(small[1], 0);

        // cap=1 => 空文字列のみ
        let mut tiny = [0xFFFFu16; 1];
        write_utf16_buf(tiny.as_mut_ptr(), 1, "abc");
        assert_eq!(tiny[0], 0);
    }

    #[test]
    fn is_window_placement_maximized_preserves_state_when_minimized_from_maximized() {
        assert!(is_window_placement_maximized(SW_SHOWMAXIMIZED as u32, 0));
        assert!(is_window_placement_maximized(
            SW_SHOWMINIMIZED as u32,
            WPF_RESTORETOMAXIMIZED
        ));
        assert!(!is_window_placement_maximized(SW_SHOWMINIMIZED as u32, 0));
        assert!(!is_window_placement_maximized(SW_SHOWNORMAL as u32, 0));
    }

    #[test]
    fn clamp_restored_window_rect_does_not_panic_on_high_dpi_narrow_monitor() {
        // 200% DPI (192) で scale_dpi(720, 192)=1440 > 狭小ワークエリア幅 1280 でもパニックしない
        let wa = RECT {
            left: 0,
            top: 40,
            right: 1280,
            bottom: 720,
        };
        let (x, y, w, h) = clamp_restored_window_rect(-100, 0, 1600, 1000, wa, 192);
        assert_eq!(w, 1280);
        assert_eq!(h, 680);
        assert_eq!(x, 0);
        assert_eq!(y, 40);
    }

    #[test]
    fn workspace_rect_to_screen_rect_compensates_top_and_left_taskbar() {
        let rc_normal = RECT {
            left: 100,
            top: 50,
            right: 900,
            bottom: 650,
        };
        let rc_monitor = RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        let rc_work = RECT {
            left: 60,
            top: 40,
            right: 1920,
            bottom: 1080,
        };
        let screen = workspace_rect_to_screen_rect(rc_normal, rc_work, rc_monitor);
        assert_eq!(screen.left, 160);
        assert_eq!(screen.top, 90);
        assert_eq!(screen.right, 960);
        assert_eq!(screen.bottom, 690);
    }

    #[test]
    fn is_safe_external_https_url_rejects_empty_scheme_whitespace_and_control_chars() {
        assert!(is_safe_external_https_url(
            "https://nro256.github.io/portal/"
        ));
        assert!(!is_safe_external_https_url("https://"));
        assert!(!is_safe_external_https_url("http://example.com/"));
        assert!(!is_safe_external_https_url("https://example.com/a b"));
        assert!(!is_safe_external_https_url("https://example.com/\tpath"));
        assert!(!is_safe_external_https_url("https://example.com/\r\n"));
        assert!(!is_safe_external_https_url("https://example.com/\0evil"));
        assert!(!is_safe_external_https_url("javascript:alert(1)"));
    }
}

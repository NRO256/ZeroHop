//! メイン画面（接続先リスト・仮想 ListView 会話一覧・入力欄・4区画ステータスバー・詳細表示・再送）。

mod actions;
mod chat_list;
mod context_menu;
mod layout;

use std::ptr::null;

use windows_sys::Win32::Foundation::{HWND, LPARAM, RECT};
use windows_sys::Win32::Graphics::Gdi::InvalidateRect;
use windows_sys::Win32::UI::Controls::SB_SETTEXTW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetFocus, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetClientRect, GetParent, SW_HIDE, SW_SHOW, SendMessageW, SetWindowTextW, ShowWindow,
};

use zerohop::app::state::AppStateKind;
use zerohop::domain::model::ThreadKey;

use super::state_helpers::{UiHandles, UiState};
use super::to_wide;

pub(crate) use actions::{
    export_current_chat_log, open_selected_message_detail, retry_selected_message,
    send_current_input,
};
pub(crate) use chat_list::{
    apply_virtual_listview_sync, handle_lv_customdraw, handle_lv_getdispinfo,
    handle_peer_list_selchange, jump_to_search_hit, prepare_virtual_listview_sync,
    refresh_peer_list,
};
pub(crate) use context_menu::{
    show_chat_list_context_menu, show_mention_picker_menu, show_peer_list_context_menu,
};
pub(crate) use layout::{
    ClearMainControlsArgs, InputTabAction, apply_clear_main_controls, classify_input_tab_key,
    clear_pending_reply_and_relayout, compute_peer_pane_bounds, create_main_controls,
    extract_clear_main_args, is_input_ime_composing, layout_main_controls, remove_main_subclasses,
    show_main_controls, sync_reply_bar,
};

pub(crate) struct LvSyncArgs {
    pub hwnd_lv: HWND,
    pub prev_count: usize,
    pub new_count: usize,
    pub allow_autoscroll: bool,
}

pub(crate) fn set_notice_text(handles: &UiHandles, state: &mut UiState, text: &str) {
    state.notice_text = text.to_string();
    let w = to_wide(text);
    let show = state.app_state == AppStateKind::LoggedIn && !text.trim().is_empty();
    unsafe {
        SetWindowTextW(handles.main_notice, w.as_ptr());
        if !show {
            let focused = GetFocus();
            if focused == handles.main_notice || focused == handles.main_notice_close_btn {
                SetFocus(handles.main_input_edit);
            }
        }
        let cmd = if show { SW_SHOW } else { SW_HIDE };
        ShowWindow(handles.main_notice, cmd);
        ShowWindow(handles.main_notice_close_btn, cmd);
        let parent = GetParent(handles.main_notice);
        if !parent.is_null() {
            let mut rc: RECT = std::mem::zeroed();
            if GetClientRect(parent, &raw mut rc) != 0 {
                layout_main_controls(
                    handles,
                    rc.right,
                    rc.bottom,
                    state.dpi,
                    state.peer_pane_width_96,
                );
            }
        }
        let _ = InvalidateRect(handles.main_notice, null(), 1);
    }
}

pub(crate) fn update_thread_header(handles: &UiHandles, state: &UiState) {
    let text = match &state.active_thread {
        ThreadKey::Broadcast => {
            let online = state.peers.iter().filter(|p| p.is_online).count();
            format!("全体チャット（全員 / 他オンライン {online}人）")
        }
        ThreadKey::Peer(peer_id) => {
            if let Some(peer) = state.peers.iter().find(|p| &p.peer_id == peer_id) {
                let st = if peer.is_online {
                    peer.status.label_ja()
                } else {
                    "オフライン"
                };
                format!(
                    "1対1チャット: {} [{}] ({}:{}) — {}",
                    peer.display_name, st, peer.ip_text, peer.tcp_port, peer.short_id
                )
            } else {
                "全体チャット（全員）".to_string()
            }
        }
    };
    let w = to_wide(&text);
    unsafe {
        SetWindowTextW(handles.main_thread_header, w.as_ptr());
    }
}

pub(crate) fn update_status_bar(handles: &UiHandles, state: &UiState) {
    let part0 = if state.display_name.is_empty() {
        "未ログイン".to_string()
    } else {
        format!("{} [{}]", state.display_name, state.status.label_ja())
    };
    let part1 = if state.room_code.is_empty() {
        "CODE: ------".to_string()
    } else {
        format!("CODE: {}", state.room_code)
    };
    let online_peers = state.peers.iter().filter(|p| p.is_online).count();
    let part2 = format!(
        "オンライン: {}人",
        online_peers + usize::from(state.app_state == AppStateKind::LoggedIn),
    );
    let part3 = match &state.nic_info {
        Some(nic) => format!("{} ({}:{})", nic.friendly_name, nic.ip, state.tcp_port),
        None if state.tcp_port > 0 => format!("TCP:{} / UDP:{}", state.tcp_port, state.udp_port),
        None => "NIC未接続".to_string(),
    };

    for (idx, text) in [part0, part1, part2, part3].iter().enumerate() {
        let w = to_wide(text);
        unsafe {
            SendMessageW(
                handles.main_statusbar,
                SB_SETTEXTW,
                idx,
                w.as_ptr() as LPARAM,
            );
        }
    }
}

pub(crate) fn clear_unread_for_thread(state: &mut UiState, thread: &ThreadKey) -> bool {
    match thread {
        ThreadKey::Broadcast => {
            let had = state.broadcast_unread_count > 0;
            state.broadcast_unread_count = 0;
            had
        }
        ThreadKey::Peer(pid) => {
            let removed = state.unread_by_peer.remove(pid).unwrap_or(0) > 0;
            for p in &mut state.peers {
                if &p.peer_id == pid {
                    p.unread_count = 0;
                }
            }
            removed
        }
    }
}

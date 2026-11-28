//! 接続先リストおよび仮想 ListView 会話一覧の同期・描画・スレッド切替。

use std::ptr::null;

use windows_sys::Win32::Foundation::LPARAM;
use windows_sys::Win32::Graphics::Gdi::InvalidateRect;
use windows_sys::Win32::UI::Controls::{
    LVIF_TEXT, LVM_ENSUREVISIBLE, LVM_REDRAWITEMS, LVM_SETITEMCOUNT, LVSICF_NOSCROLL, NMLVDISPINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetParent, LB_ADDSTRING, LB_GETCURSEL, LB_RESETCONTENT, LB_SETCURSEL, SendMessageW,
};
use zeroize::Zeroizing;

use zerohop::app::coordinator::TryReadMessage;
use zerohop::app::state::AppStateKind;
use zerohop::domain::model::{DeliveryState, ThreadKey};
use zerohop::domain::validation::contains_mention;

use super::super::a11y::{focus_control, focus_listview_item, get_selected_listview_index};
use super::super::state_helpers::{UiHandles, UiState, with_ui_and_state_mut};
use super::super::transfer_ui::sync_file_transfer_button;
use super::super::{
    format_unix_time_hms, resolve_migrated_thread, summarize_message_body, to_wide, write_utf16_buf,
};
use super::{
    LvSyncArgs, clear_unread_for_thread, sync_reply_bar, update_status_bar, update_thread_header,
};

pub(crate) fn refresh_peer_list(handles: &UiHandles, state: &mut UiState) -> bool {
    let migrated = resolve_migrated_thread(&state.active_thread, &state.peers);
    let thread_changed = migrated != state.active_thread;
    if thread_changed
        && let ThreadKey::Peer(old_pid) = &state.active_thread
        && let ThreadKey::Peer(new_pid) = &migrated
        && let Some(cnt) = state.unread_by_peer.remove(old_pid)
    {
        *state.unread_by_peer.entry(new_pid.clone()).or_insert(0) += cnt;
    }
    state.active_thread = migrated;

    state
        .unread_by_peer
        .retain(|pid, _| state.peers.iter().any(|p| &p.peer_id == pid));
    for p in &mut state.peers {
        p.unread_count = state.unread_by_peer.get(&p.peer_id).copied().unwrap_or(0);
    }

    unsafe {
        SendMessageW(handles.main_peer_list, LB_RESETCONTENT, 0, 0);
        let broadcast_text = if state.broadcast_unread_count > 0 {
            format!("全体チャット（全員） ({})", state.broadcast_unread_count)
        } else {
            "全体チャット（全員）".to_string()
        };
        let broadcast_label = to_wide(&broadcast_text);
        SendMessageW(
            handles.main_peer_list,
            LB_ADDSTRING,
            0,
            broadcast_label.as_ptr() as LPARAM,
        );
        let mut sel_idx: usize = 0;
        for (i, peer) in state.peers.iter().enumerate() {
            let label_w = to_wide(&peer.format_list_label());
            SendMessageW(
                handles.main_peer_list,
                LB_ADDSTRING,
                0,
                label_w.as_ptr() as LPARAM,
            );
            if state.active_thread == ThreadKey::Peer(peer.peer_id.clone()) {
                sel_idx = i + 1;
            }
        }
        SendMessageW(handles.main_peer_list, LB_SETCURSEL, sel_idx, 0);
    }

    update_thread_header(handles, state);
    update_status_bar(handles, state);
    thread_changed
}

pub(crate) fn prepare_virtual_listview_sync(
    handles: &UiHandles,
    state: &mut UiState,
    allow_autoscroll: bool,
) -> LvSyncArgs {
    let prev_count = state.last_lv_count;
    let new_count = state.log_reader.thread_len(&state.active_thread);
    state.last_lv_count = new_count;
    LvSyncArgs {
        hwnd_lv: handles.main_chat_list,
        prev_count,
        new_count,
        allow_autoscroll,
    }
}

pub(crate) fn should_autoscroll_to_tail(
    prev_count: usize,
    new_count: usize,
    prev_sel: Option<usize>,
    allow_autoscroll: bool,
) -> bool {
    if !allow_autoscroll || new_count == 0 {
        return false;
    }
    let at_tail = prev_count > 0 && prev_sel == Some(prev_count - 1);
    prev_sel.is_none() || at_tail || prev_sel >= Some(new_count)
}

/// RefCell 借用解放後に呼び出し、同期 LVN_GETDISPINFOW 再入によるスキップを防止する。
pub(crate) fn apply_virtual_listview_sync(args: LvSyncArgs) {
    if args.hwnd_lv.is_null() {
        return;
    }
    let prev_sel = get_selected_listview_index(args.hwnd_lv);
    unsafe {
        SendMessageW(
            args.hwnd_lv,
            LVM_SETITEMCOUNT,
            args.new_count,
            LVSICF_NOSCROLL as isize,
        );
        if args.new_count > 0 {
            SendMessageW(
                args.hwnd_lv,
                LVM_REDRAWITEMS,
                0,
                (args.new_count - 1) as isize,
            );
            if should_autoscroll_to_tail(
                args.prev_count,
                args.new_count,
                prev_sel,
                args.allow_autoscroll,
            ) {
                SendMessageW(args.hwnd_lv, LVM_ENSUREVISIBLE, args.new_count - 1, 0);
            }
        }
    }
}

pub(crate) fn handle_lv_getdispinfo(lparam: LPARAM, state: &UiState) {
    if lparam == 0 {
        return;
    }
    let di = unsafe { &mut *(lparam as *mut NMLVDISPINFOW) };
    if (di.item.mask & LVIF_TEXT) == 0 || di.item.iItem < 0 {
        return;
    }
    let row = di.item.iItem as usize;
    let col = di.item.iSubItem;
    let hwnd_lv = di.hdr.hwndFrom;
    match state
        .log_reader
        .try_with_message(&state.active_thread, row, |m| {
            Zeroizing::new(match col {
                0 => m.sender_name.clone(),
                1 => {
                    let mention_prefix = if !m.is_deleted
                        && matches!(m.delivery, DeliveryState::Received)
                        && contains_mention(&m.body, &state.display_name)
                    {
                        "[自分宛] "
                    } else {
                        ""
                    };
                    if !m.is_deleted
                        && let Some(reply) = &m.reply_to
                    {
                        format!(
                            "{mention_prefix}[返信: {}] {}",
                            reply.sender_name,
                            summarize_message_body(&m.body, 55)
                        )
                    } else {
                        format!("{mention_prefix}{}", summarize_message_body(&m.body, 70))
                    }
                }
                2 => format_unix_time_hms(m.timestamp),
                3 => m.delivery.status_label(),
                _ => String::new(),
            })
        }) {
        TryReadMessage::Hit(text) => write_utf16_buf(di.item.pszText, di.item.cchTextMax, &text),
        TryReadMessage::Empty => write_utf16_buf(di.item.pszText, di.item.cchTextMax, ""),
        TryReadMessage::Contended => {
            write_utf16_buf(di.item.pszText, di.item.cchTextMax, "");
            if !hwnd_lv.is_null() {
                unsafe {
                    let _ = InvalidateRect(hwnd_lv, null(), 0);
                }
            }
        }
    }
}

pub(crate) fn handle_peer_list_selchange() {
    let sync_args = with_ui_and_state_mut(|handles, state| {
        if state.app_state != AppStateKind::LoggedIn {
            return None;
        }
        let sel = unsafe { SendMessageW(handles.main_peer_list, LB_GETCURSEL, 0, 0) };
        let next_thread = if sel > 0 {
            state
                .peers
                .get((sel as usize) - 1)
                .map_or(ThreadKey::Broadcast, |p| ThreadKey::Peer(p.peer_id.clone()))
        } else {
            ThreadKey::Broadcast
        };
        let cleared = clear_unread_for_thread(state, &next_thread);
        if next_thread != state.active_thread {
            state.active_thread = next_thread;
            state.last_lv_count = 0;
            state.pending_reply = None;
            let parent = unsafe { GetParent(handles.main_input_edit) };
            sync_reply_bar(parent, handles, state);
            refresh_peer_list(handles, state);
            sync_file_transfer_button(handles, state);
            Some(prepare_virtual_listview_sync(handles, state, true))
        } else if cleared {
            refresh_peer_list(handles, state);
            sync_file_transfer_button(handles, state);
            None
        } else {
            sync_file_transfer_button(handles, state);
            None
        }
    })
    .flatten();

    if let Some(args) = sync_args {
        apply_virtual_listview_sync(args);
    }
}

pub(crate) fn jump_to_search_hit(thread: ThreadKey, index: usize) {
    let post = with_ui_and_state_mut(|handles, state| {
        if state.app_state != AppStateKind::LoggedIn {
            return None;
        }
        clear_unread_for_thread(state, &thread);
        if state.active_thread != thread {
            state.active_thread = thread;
            state.last_lv_count = 0;
        }
        refresh_peer_list(handles, state);
        sync_file_transfer_button(handles, state);
        let lv = prepare_virtual_listview_sync(handles, state, false);
        Some((lv, handles.main_chat_list))
    })
    .flatten();

    if let Some((lv, hwnd_lv)) = post {
        apply_virtual_listview_sync(lv);
        focus_control(hwnd_lv);
        focus_listview_item(hwnd_lv, index);
    }
}

#[cfg(test)]
mod tests {
    use super::should_autoscroll_to_tail;

    #[test]
    fn autoscroll_follows_tail_on_append_and_memory_eviction() {
        assert!(should_autoscroll_to_tail(0, 5, None, true));
        assert!(should_autoscroll_to_tail(10, 11, None, true));
        assert!(should_autoscroll_to_tail(10, 11, Some(9), true));
        // メモリ上限退避により件数が維持・減少した場合でも末尾追従する
        assert!(should_autoscroll_to_tail(50, 50, Some(49), true));
        assert!(should_autoscroll_to_tail(50, 48, Some(49), true));
        assert!(should_autoscroll_to_tail(50, 48, None, true));
        // 過去メッセージ閲覧中は追従しない
        assert!(!should_autoscroll_to_tail(50, 51, Some(10), true));
        assert!(!should_autoscroll_to_tail(50, 48, Some(10), true));
        // 自動スクロール不許可・空スレッドは追従しない
        assert!(!should_autoscroll_to_tail(10, 11, None, false));
        assert!(!should_autoscroll_to_tail(5, 0, Some(4), true));
    }
}

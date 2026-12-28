//! 接続先リストおよび仮想 ListView 会話一覧の同期・描画・スレッド切替。

use std::ptr::null;

use windows_sys::Win32::Foundation::{LPARAM, LRESULT};
use windows_sys::Win32::Graphics::Gdi::InvalidateRect;
use windows_sys::Win32::UI::Controls::{
    CDDS_ITEMPREPAINT, CDDS_PREPAINT, CDDS_SUBITEM, CDRF_DODEFAULT, CDRF_NEWFONT,
    CDRF_NOTIFYITEMDRAW, CDRF_NOTIFYSUBITEMDRAW, LVIF_TEXT, LVM_ENSUREVISIBLE, LVM_GETCOUNTPERPAGE,
    LVM_GETTOPINDEX, LVM_REDRAWITEMS, LVM_SETITEMCOUNT, LVSICF_NOSCROLL, NMLVCUSTOMDRAW,
    NMLVDISPINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetParent, LB_ADDSTRING, LB_GETCURSEL, LB_RESETCONTENT, LB_SETCURSEL, SendMessageW,
    WM_SETREDRAW,
};
use zeroize::{Zeroize, Zeroizing};

use zerohop::app::coordinator::TryReadMessage;
use zerohop::app::state::AppStateKind;
use zerohop::domain::model::{DeliveryState, ThreadKey};
use zerohop::domain::validation::contains_mention;

use super::super::a11y::{focus_control, focus_listview_item, get_selected_listview_index};
use super::super::state_helpers::{UiHandles, UiState, with_ui_and_state_mut};
use super::super::theme::ThemePalette;
use super::super::transfer_ui::sync_file_transfer_button;
use super::super::{
    format_unix_time_hms, resolve_migrated_thread, summarize_message_body, to_wide, write_utf16_buf,
};
use super::{
    LvSyncArgs, clear_unread_for_thread, sync_reply_bar, update_status_bar, update_thread_header,
};

/// 前回表示した接続先一覧ラベルと今回の一覧に差分があるかを判定する。
pub(crate) fn peer_list_needs_rebuild(prev: &[String], next: &[String]) -> bool {
    prev != next
}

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

    let broadcast_text = if state.broadcast_unread_count > 0 {
        format!("全体チャット（全員） ({})", state.broadcast_unread_count)
    } else {
        "全体チャット（全員）".to_string()
    };
    let mut new_labels = Vec::with_capacity(state.peers.len() + 1);
    new_labels.push(broadcast_text);
    let mut sel_idx: usize = 0;
    for (i, peer) in state.peers.iter().enumerate() {
        new_labels.push(peer.format_list_label());
        if state.active_thread == ThreadKey::Peer(peer.peer_id.clone()) {
            sel_idx = i + 1;
        }
    }

    let rebuild = peer_list_needs_rebuild(&state.last_peer_list_labels, &new_labels);
    let sel_changed = state.last_peer_list_sel != Some(sel_idx);

    if rebuild {
        unsafe {
            SendMessageW(handles.main_peer_list, WM_SETREDRAW, 0, 0);
            SendMessageW(handles.main_peer_list, LB_RESETCONTENT, 0, 0);
            for label in &new_labels {
                let label_w = to_wide(label);
                SendMessageW(
                    handles.main_peer_list,
                    LB_ADDSTRING,
                    0,
                    label_w.as_ptr() as LPARAM,
                );
            }
            SendMessageW(handles.main_peer_list, LB_SETCURSEL, sel_idx, 0);
            SendMessageW(handles.main_peer_list, WM_SETREDRAW, 1, 0);
            let _ = InvalidateRect(handles.main_peer_list, null(), 1);
        }
        for mut old in state.last_peer_list_labels.drain(..) {
            old.zeroize();
        }
        state.last_peer_list_labels = new_labels;
        state.last_peer_list_sel = Some(sel_idx);
    } else {
        for mut unused in new_labels {
            unused.zeroize();
        }
        if sel_changed {
            unsafe {
                SendMessageW(handles.main_peer_list, LB_SETCURSEL, sel_idx, 0);
            }
            state.last_peer_list_sel = Some(sel_idx);
        }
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

/// 仮想 ListView の現在可視範囲（末尾 +1 行余裕）の再描画範囲 `(first, last)` を算出する。
pub(crate) fn compute_visible_redraw_range(
    total_count: usize,
    top_index: isize,
    count_per_page: isize,
) -> Option<(usize, usize)> {
    if total_count == 0 {
        return None;
    }
    let last_valid = total_count - 1;
    let start = if top_index < 0 {
        0
    } else {
        (top_index as usize).min(last_valid)
    };
    let visible = if count_per_page <= 0 {
        1
    } else {
        count_per_page as usize
    };
    let end = start.saturating_add(visible).min(last_valid);
    Some((start, end))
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
            if should_autoscroll_to_tail(
                args.prev_count,
                args.new_count,
                prev_sel,
                args.allow_autoscroll,
            ) {
                SendMessageW(args.hwnd_lv, LVM_ENSUREVISIBLE, args.new_count - 1, 0);
            }
            let top = SendMessageW(args.hwnd_lv, LVM_GETTOPINDEX, 0, 0);
            let per_page = SendMessageW(args.hwnd_lv, LVM_GETCOUNTPERPAGE, 0, 0);
            if let Some((first, last)) = compute_visible_redraw_range(args.new_count, top, per_page)
            {
                SendMessageW(args.hwnd_lv, LVM_REDRAWITEMS, first, last as isize);
            }
        }
    }
}

/// 仮想 ListView セル文字列を供給し、ロック競合 (`Contended`) の場合のみ `true` を返す。
pub(crate) fn handle_lv_getdispinfo(lparam: LPARAM, state: &UiState) -> bool {
    if lparam == 0 {
        return false;
    }
    let di = unsafe { &mut *(lparam as *mut NMLVDISPINFOW) };
    if (di.item.mask & LVIF_TEXT) == 0 || di.item.iItem < 0 {
        return false;
    }
    let row = di.item.iItem as usize;
    let col = di.item.iSubItem;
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
        TryReadMessage::Hit(text) => {
            write_utf16_buf(di.item.pszText, di.item.cchTextMax, &text);
            false
        }
        TryReadMessage::Empty => {
            write_utf16_buf(di.item.pszText, di.item.cchTextMax, "");
            false
        }
        TryReadMessage::Contended => {
            write_utf16_buf(di.item.pszText, di.item.cchTextMax, "");
            true
        }
    }
}

/// 仮想 ListView のカスタム描画（ゼブラストライプ・自分／相手色分け・メンション強調・状態色）。
pub(crate) fn handle_lv_customdraw(lparam: LPARAM, state: &UiState) -> LRESULT {
    if lparam == 0 || state.high_contrast {
        return CDRF_DODEFAULT as LRESULT;
    }
    let cd = unsafe { &mut *(lparam as *mut NMLVCUSTOMDRAW) };
    let stage = cd.nmcd.dwDrawStage;
    if stage == CDDS_PREPAINT {
        return CDRF_NOTIFYITEMDRAW as LRESULT;
    }
    if stage == CDDS_ITEMPREPAINT {
        return CDRF_NOTIFYSUBITEMDRAW as LRESULT;
    }
    if stage == (CDDS_ITEMPREPAINT | CDDS_SUBITEM) {
        let row = cd.nmcd.dwItemSpec;
        let col = cd.iSubItem;
        let palette = ThemePalette::for_mode(state.dark_mode);
        let base_bg = if row.is_multiple_of(2) {
            palette.lv_row_even
        } else {
            palette.lv_row_odd
        };
        let mut bg = base_bg;
        let mut fg = palette.text_color;

        if let TryReadMessage::Hit((is_self, is_mentioned, is_deleted, is_err, is_ok)) = state
            .log_reader
            .try_with_message(&state.active_thread, row, |m| {
                let is_self = !matches!(m.delivery, DeliveryState::Received);
                let is_mentioned = !m.is_deleted
                    && matches!(m.delivery, DeliveryState::Received)
                    && contains_mention(&m.body, &state.display_name);
                let is_err = matches!(
                    &m.delivery,
                    DeliveryState::DirectFailed
                        | DeliveryState::Broadcast {
                            target_count: 0,
                            ..
                        }
                ) || matches!(
                    &m.delivery,
                    DeliveryState::Broadcast { failed_peers, .. } if !failed_peers.is_empty()
                );
                let is_ok = matches!(&m.delivery, DeliveryState::DirectDelivered)
                    || matches!(
                        &m.delivery,
                        DeliveryState::Broadcast {
                            target_count,
                            acked_peers,
                            failed_peers,
                            ..
                        } if *target_count > 0
                            && failed_peers.is_empty()
                            && acked_peers.len() >= *target_count
                    );
                (is_self, is_mentioned, m.is_deleted, is_err, is_ok)
            })
        {
            if is_mentioned {
                bg = palette.lv_mention_bg;
            }
            if is_deleted {
                fg = palette.muted_text_color;
            } else {
                match col {
                    0 if is_self => fg = palette.lv_self_sender,
                    2 => fg = palette.muted_text_color,
                    3 if is_err => fg = palette.lv_status_err,
                    3 if is_ok => fg = palette.lv_status_ok,
                    3 => fg = palette.muted_text_color,
                    _ => {}
                }
            }
        }
        cd.clrTextBk = bg;
        cd.clrText = fg;
        return CDRF_NEWFONT as LRESULT;
    }
    CDRF_DODEFAULT as LRESULT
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
    use super::{compute_visible_redraw_range, peer_list_needs_rebuild, should_autoscroll_to_tail};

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

    #[test]
    fn compute_visible_redraw_range_clamps_to_viewport_and_bounds() {
        assert_eq!(compute_visible_redraw_range(0, 0, 20), None);
        assert_eq!(compute_visible_redraw_range(1, 0, 20), Some((0, 0)));
        assert_eq!(compute_visible_redraw_range(100, 0, 20), Some((0, 20)));
        assert_eq!(compute_visible_redraw_range(100, 50, 20), Some((50, 70)));
        assert_eq!(compute_visible_redraw_range(100, 90, 20), Some((90, 99)));
        assert_eq!(compute_visible_redraw_range(100, -5, 10), Some((0, 10)));
        assert_eq!(compute_visible_redraw_range(100, 150, 10), Some((99, 99)));
        assert_eq!(compute_visible_redraw_range(100, 10, 0), Some((10, 11)));
    }

    #[test]
    fn peer_list_needs_rebuild_detects_exact_match_and_diffs() {
        let a = vec![
            "全体チャット（全員）".to_string(),
            "Alice [オンライン] — a1".to_string(),
        ];
        let b = a.clone();
        assert!(!peer_list_needs_rebuild(&a, &b));

        let c = vec![
            "全体チャット（全員）".to_string(),
            "Alice [オンライン] (1) — a1".to_string(),
        ];
        assert!(peer_list_needs_rebuild(&a, &c));

        let d = vec!["全体チャット（全員）".to_string()];
        assert!(peer_list_needs_rebuild(&a, &d));
    }
}

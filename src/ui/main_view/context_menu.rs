//! 会話一覧・接続先一覧コンテキストメニューおよびメンション候補メニュー。

use std::ptr::null;
use std::time::Instant;

use windows_sys::Win32::Foundation::{HWND, LPARAM, POINT, RECT};
use windows_sys::Win32::Graphics::Gdi::ClientToScreen;
use windows_sys::Win32::UI::Controls::{
    EM_REPLACESEL, LVIR_BOUNDS, LVM_ENSUREVISIBLE, LVM_GETITEMRECT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyMenu, GetClientRect, GetWindowRect, HMENU, LB_GETCURSEL,
    MF_GRAYED, MF_SEPARATOR, MF_STRING, SendMessageW, TPM_LEFTALIGN, TPM_RETURNCMD, TPM_TOPALIGN,
    TrackPopupMenu,
};
use zeroize::Zeroizing;

use zerohop::app::state::{AppStateKind, UiCommand};
use zerohop::domain::model::{DeliveryState, ReplyReference};
use zerohop::domain::validation::sanitize_reply_preview;

use super::super::a11y::{focus_control, get_selected_listview_index};
use super::super::dialogs::{confirm_delete_message, copy_text_to_clipboard};
use super::super::state_helpers::{with_state_mut, with_ui_and_state_mut};
use super::super::transfer_ui::process_pending_file_offers;
use super::super::{is_message_retryable, to_wide, try_auto_logout_if_due};
use super::{
    open_selected_message_detail, retry_selected_message, set_notice_text, sync_reply_bar,
};

fn escape_menu_ampersand(text: &str) -> String {
    text.replace('&', "&&")
}

fn run_popup_menu(
    hwnd_parent: HWND,
    x: i32,
    y: i32,
    build_menu: impl FnOnce(HMENU),
) -> Option<i32> {
    let selected = unsafe {
        let hmenu = CreatePopupMenu();
        if hmenu.is_null() {
            with_state_mut(|state| {
                state.modal_open = false;
            });
            process_pending_file_offers(hwnd_parent);
            return None;
        }
        build_menu(hmenu);
        let cmd = TrackPopupMenu(
            hmenu,
            TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD,
            x,
            y,
            0,
            hwnd_parent,
            null(),
        );
        DestroyMenu(hmenu);
        cmd
    };
    with_state_mut(|state| {
        state.modal_open = false;
        try_auto_logout_if_due(state, Instant::now());
    });
    Some(selected)
}

fn resolve_window_popup_origin(hwnd_ctrl: HWND) -> (i32, i32) {
    let mut wr: RECT = unsafe { std::mem::zeroed() };
    unsafe {
        GetWindowRect(hwnd_ctrl, &raw mut wr);
    }
    (wr.left + 24, wr.top + 24)
}

pub(crate) fn show_chat_list_context_menu(hwnd_parent: HWND, lparam: LPARAM) {
    const CMD_SHOW_DETAIL: i32 = 1;
    const CMD_COPY_BODY: i32 = 2;
    const CMD_RETRY_MESSAGE: i32 = 3;
    const CMD_DELETE_MESSAGE: i32 = 4;
    const CMD_REPLY_MESSAGE: i32 = 5;
    const CMD_MENTION_SENDER: i32 = 6;

    let ctx = with_ui_and_state_mut(|handles, state| {
        if state.modal_open || state.app_state != AppStateKind::LoggedIn {
            return None;
        }
        let row = get_selected_listview_index(handles.main_chat_list)?;
        let (msg_id, sender_name, body, is_deleted, can_retry, can_delete) = state
            .log_reader
            .with_message(&state.active_thread, row, |m| {
                (
                    m.message_id.clone(),
                    m.sender_name.clone(),
                    Zeroizing::new(m.body.clone()),
                    m.is_deleted,
                    is_message_retryable(&m.delivery, m.is_deleted),
                    !m.is_deleted && !matches!(m.delivery, DeliveryState::Received),
                )
            })?;
        state.modal_open = true;
        Some((
            row,
            msg_id,
            sender_name,
            body,
            is_deleted,
            can_retry,
            can_delete,
            state.active_thread.clone(),
            state.dpi,
            handles.main_chat_list,
        ))
    })
    .flatten();

    let Some((
        row,
        msg_id,
        sender_name,
        body,
        is_deleted,
        can_retry,
        can_delete,
        thread,
        dpi,
        hwnd_lv,
    )) = ctx
    else {
        return;
    };

    let mut x = (lparam & 0xFFFF) as i16 as i32;
    let mut y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
    if x == -1 && y == -1 {
        unsafe {
            SendMessageW(hwnd_lv, LVM_ENSUREVISIBLE, row, 0);
        }
        let mut rc: RECT = unsafe { std::mem::zeroed() };
        rc.left = LVIR_BOUNDS as i32;
        let ok = unsafe { SendMessageW(hwnd_lv, LVM_GETITEMRECT, row, &raw mut rc as LPARAM) };
        if ok != 0 {
            let mut cr: RECT = unsafe { std::mem::zeroed() };
            let has_cr = unsafe { GetClientRect(hwnd_lv, &raw mut cr) } != 0;
            let raw_x = rc.left + 24;
            let raw_y = rc.bottom;
            let mut pt = if has_cr {
                let max_x = cr.right.saturating_sub(1).max(cr.left);
                let max_y = cr.bottom.saturating_sub(1).max(cr.top);
                POINT {
                    x: raw_x.clamp(cr.left, max_x),
                    y: raw_y.clamp(cr.top, max_y),
                }
            } else {
                POINT { x: raw_x, y: raw_y }
            };
            unsafe {
                ClientToScreen(hwnd_lv, &raw mut pt);
            }
            x = pt.x;
            y = pt.y;
        } else {
            (x, y) = resolve_window_popup_origin(hwnd_lv);
        }
    }

    let Some(cmd) = run_popup_menu(hwnd_parent, x, y, |hmenu| unsafe {
        let escaped_sender = escape_menu_ampersand(&sender_name);
        let w_detail = to_wide("メッセージの詳細を表示(&V)");
        let w_reply = to_wide("このメッセージに返信(&R)");
        let w_mention = to_wide(&format!("@{escaped_sender} でメンション(&M)"));
        let w_copy = to_wide("本文をコピー(&C)");
        let w_retry = to_wide("未達メッセージを再送(&T)");
        let w_delete = to_wide("メッセージを削除(&D)");

        AppendMenuW(
            hmenu,
            MF_STRING,
            CMD_SHOW_DETAIL as usize,
            w_detail.as_ptr(),
        );
        AppendMenuW(
            hmenu,
            MF_STRING | if !is_deleted { 0 } else { MF_GRAYED },
            CMD_REPLY_MESSAGE as usize,
            w_reply.as_ptr(),
        );
        AppendMenuW(
            hmenu,
            MF_STRING,
            CMD_MENTION_SENDER as usize,
            w_mention.as_ptr(),
        );
        AppendMenuW(hmenu, MF_STRING, CMD_COPY_BODY as usize, w_copy.as_ptr());
        AppendMenuW(
            hmenu,
            MF_STRING | if can_retry { 0 } else { MF_GRAYED },
            CMD_RETRY_MESSAGE as usize,
            w_retry.as_ptr(),
        );
        AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
        AppendMenuW(
            hmenu,
            MF_STRING | if can_delete { 0 } else { MF_GRAYED },
            CMD_DELETE_MESSAGE as usize,
            w_delete.as_ptr(),
        );
    }) else {
        return;
    };

    match cmd {
        CMD_SHOW_DETAIL => open_selected_message_detail(hwnd_parent),
        CMD_REPLY_MESSAGE if !is_deleted => {
            let focus_target = with_ui_and_state_mut(|handles, state| {
                if state.app_state != AppStateKind::LoggedIn {
                    return None;
                }
                state.pending_reply = Some(ReplyReference {
                    message_id: msg_id,
                    sender_name,
                    preview: sanitize_reply_preview(&body),
                });
                sync_reply_bar(hwnd_parent, handles, state);
                Some(handles.main_input_edit)
            })
            .flatten();
            if let Some(target) = focus_target {
                focus_control(target);
            }
        }
        CMD_MENTION_SENDER => {
            let focus_target = super::super::state_helpers::with_ui_and_state(|handles, state| {
                if state.app_state != AppStateKind::LoggedIn {
                    return None;
                }
                insert_mention_into_input(handles.main_input_edit, &sender_name);
                Some(handles.main_input_edit)
            })
            .flatten();
            if let Some(target) = focus_target {
                focus_control(target);
            }
        }
        CMD_COPY_BODY => {
            let ok = copy_text_to_clipboard(hwnd_parent, &body);
            with_ui_and_state_mut(|handles, state| {
                if ok {
                    set_notice_text(
                        handles,
                        state,
                        "メッセージ本文をクリップボードにコピーしました。",
                    );
                } else {
                    set_notice_text(handles, state, "クリップボードへのコピーに失敗しました。");
                }
            });
        }
        CMD_RETRY_MESSAGE => retry_selected_message(),
        CMD_DELETE_MESSAGE if can_delete => {
            let entered = with_state_mut(|state| {
                if state.modal_open || state.app_state != AppStateKind::LoggedIn {
                    return false;
                }
                state.modal_open = true;
                true
            })
            .unwrap_or(false);
            if !entered {
                return;
            }
            let confirmed = confirm_delete_message(hwnd_parent, dpi);
            with_ui_and_state_mut(|handles, state| {
                state.modal_open = false;
                if confirmed && state.app_state == AppStateKind::LoggedIn {
                    if state
                        .cmd_tx
                        .try_send(UiCommand::DeleteMessage {
                            thread,
                            message_id: msg_id,
                        })
                        .is_ok()
                    {
                        set_notice_text(handles, state, "メッセージを削除しました。");
                    } else {
                        set_notice_text(
                            handles,
                            state,
                            "メッセージ削除要求の送信に失敗しました。少し待ってから再度お試しください。",
                        );
                    }
                }
                try_auto_logout_if_due(state, Instant::now());
            });
            focus_control(hwnd_lv);
            process_pending_file_offers(hwnd_parent);
        }
        _ => {}
    }
    process_pending_file_offers(hwnd_parent);
}

fn insert_mention_into_input(hwnd_input: HWND, display_name: &str) {
    if hwnd_input.is_null() || display_name.trim().is_empty() {
        return;
    }
    let mention = format!("@{} ", display_name.trim());
    let w = to_wide(&mention);
    unsafe {
        SendMessageW(hwnd_input, EM_REPLACESEL, 1, w.as_ptr() as LPARAM);
    }
}

pub(crate) fn show_mention_picker_menu(hwnd_parent: HWND) {
    let ctx = with_ui_and_state_mut(|handles, state| {
        if state.modal_open || state.app_state != AppStateKind::LoggedIn {
            return None;
        }
        let online: Vec<String> = state
            .peers
            .iter()
            .filter(|p| p.is_online)
            .map(|p| p.display_name.clone())
            .collect();
        if online.is_empty() {
            set_notice_text(handles, state, "現在オンラインの相手がいません。");
            return None;
        }
        state.modal_open = true;
        Some((online, handles.main_input_edit))
    })
    .flatten();

    let Some((online, hwnd_input)) = ctx else {
        return;
    };

    let mut wr: RECT = unsafe { std::mem::zeroed() };
    unsafe {
        GetWindowRect(hwnd_input, &raw mut wr);
    }

    let Some(selected_idx) = run_popup_menu(hwnd_parent, wr.left + 8, wr.top + 8, |hmenu| unsafe {
        for (i, name) in online.iter().enumerate() {
            let escaped = escape_menu_ampersand(name);
            let label = to_wide(&format!("@{escaped}"));
            AppendMenuW(hmenu, MF_STRING, i + 1, label.as_ptr());
        }
    }) else {
        return;
    };

    if selected_idx > 0
        && let Some(name) = online.get((selected_idx as usize) - 1)
    {
        insert_mention_into_input(hwnd_input, name);
        focus_control(hwnd_input);
    }
    process_pending_file_offers(hwnd_parent);
}

pub(crate) fn show_peer_list_context_menu(hwnd_parent: HWND, lparam: LPARAM) {
    let ctx = with_ui_and_state_mut(|handles, state| {
        if state.modal_open || state.app_state != AppStateKind::LoggedIn {
            return None;
        }
        let sel = unsafe { SendMessageW(handles.main_peer_list, LB_GETCURSEL, 0, 0) };
        if sel <= 0 {
            return None;
        }
        let peer_name = state.peers.get((sel as usize) - 1)?.display_name.clone();
        state.modal_open = true;
        Some((peer_name, handles.main_peer_list, handles.main_input_edit))
    })
    .flatten();

    let Some((display_name, hwnd_peer_list, hwnd_input)) = ctx else {
        return;
    };

    let mut x = (lparam & 0xFFFF) as i16 as i32;
    let mut y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
    if x == -1 && y == -1 {
        (x, y) = resolve_window_popup_origin(hwnd_peer_list);
    }

    let Some(cmd) = run_popup_menu(hwnd_parent, x, y, |hmenu| unsafe {
        let escaped_name = escape_menu_ampersand(&display_name);
        let w_mention = to_wide(&format!("@{escaped_name} でメンション(&M)"));
        AppendMenuW(hmenu, MF_STRING, 1, w_mention.as_ptr());
    }) else {
        return;
    };

    if cmd == 1 {
        insert_mention_into_input(hwnd_input, &display_name);
        focus_control(hwnd_input);
    }
    process_pending_file_offers(hwnd_parent);
}

#[cfg(test)]
mod tests {
    use super::escape_menu_ampersand;

    #[test]
    fn escape_menu_ampersand_doubles_every_ampersand() {
        assert_eq!(escape_menu_ampersand("Alice"), "Alice");
        assert_eq!(escape_menu_ampersand("A&B"), "A&&B");
        assert_eq!(escape_menu_ampersand("R&D & QA"), "R&&D && QA");
    }
}

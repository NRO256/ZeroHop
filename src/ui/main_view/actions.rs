//! メイン画面のメッセージ操作（送信・詳細表示・再送・テキスト保存）。

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{GetParent, SetWindowTextW};
use zeroize::{Zeroize, Zeroizing};

use zerohop::app::state::{AppStateKind, UiCommand};
use zerohop::domain::model::ThreadKey;
use zerohop::domain::validation::validate_chat_body;

use super::super::a11y::{focus_control, focus_listview_item, get_selected_listview_index};
use super::super::dialogs::{
    DetailDialogAction, DetailDialogInput, pick_save_text_log_dialog, show_message_detail_dialog,
};
use super::super::state_helpers::{with_ui, with_ui_and_state_mut};
use super::super::transfer_ui::process_pending_file_offers;
use super::super::{
    default_chat_log_filename, format_chat_log_export_text, format_unix_datetime,
    is_message_retryable, read_window_text_zeroizing, to_wide, try_auto_logout_if_due,
};
use super::{set_notice_text, sync_reply_bar};

pub(crate) fn send_current_input() {
    let raw = with_ui(|handles| read_window_text_zeroizing(handles.main_input_edit));
    let Some(raw_text) = raw else {
        return;
    };
    let normalized = match validate_chat_body(&raw_text) {
        Ok(b) => Zeroizing::new(b),
        Err(err) => {
            let focus_target = with_ui_and_state_mut(|handles, state| {
                set_notice_text(handles, state, &err.to_string());
                handles.main_input_edit
            });
            if let Some(target) = focus_target {
                focus_control(target);
            }
            return;
        }
    };

    let focus_target = with_ui_and_state_mut(|handles, state| {
        if state.app_state != AppStateKind::LoggedIn {
            return None;
        }
        let thread = state.active_thread.clone();
        let reply_to = state.pending_reply.clone();
        if state
            .cmd_tx
            .try_send(UiCommand::SendChat {
                thread,
                body: normalized,
                reply_to,
            })
            .is_err()
        {
            set_notice_text(
                handles,
                state,
                "送信キューが混雑しています。少し待ってから再度お試しください。",
            );
            return Some(handles.main_input_edit);
        }
        if state.pending_reply.take().is_some() {
            let parent = unsafe { GetParent(handles.main_input_edit) };
            sync_reply_bar(parent, handles, state);
        }
        let empty = to_wide("");
        unsafe {
            SetWindowTextW(handles.main_input_edit, empty.as_ptr());
        }
        set_notice_text(handles, state, "");
        Some(handles.main_input_edit)
    })
    .flatten();
    if let Some(target) = focus_target {
        focus_control(target);
    }
}

enum DetailLookup {
    Ignore,
    Ready {
        row: usize,
        msg_id: String,
        detail: DetailDialogInput,
        thread: ThreadKey,
        dpi: u32,
        hwnd_lv: HWND,
    },
}

pub(crate) fn open_selected_message_detail(hwnd_parent: HWND) {
    let lookup = with_ui_and_state_mut(|handles, state| {
        if state.modal_open || state.app_state != AppStateKind::LoggedIn {
            return DetailLookup::Ignore;
        }
        let Some(row) = get_selected_listview_index(handles.main_chat_list) else {
            set_notice_text(
                handles,
                state,
                "全文を表示するメッセージを会話一覧から選択してください。",
            );
            return DetailLookup::Ignore;
        };
        let Some((msg_id, detail)) =
            state
                .log_reader
                .with_message(&state.active_thread, row, |m| {
                    (
                        m.message_id.clone(),
                        DetailDialogInput {
                            sender_name: m.sender_name.clone(),
                            time_text: format_unix_datetime(m.timestamp),
                            status_text: m.delivery.status_label(),
                            body: m.body.clone(),
                            can_retry: is_message_retryable(&m.delivery, m.is_deleted),
                            reply_summary: m
                                .reply_to
                                .as_ref()
                                .map(|r| format!("{}「{}」", r.sender_name, r.preview)),
                        },
                    )
                })
        else {
            return DetailLookup::Ignore;
        };
        state.modal_open = true;
        DetailLookup::Ready {
            row,
            msg_id,
            detail,
            thread: state.active_thread.clone(),
            dpi: state.dpi,
            hwnd_lv: handles.main_chat_list,
        }
    })
    .unwrap_or(DetailLookup::Ignore);

    let DetailLookup::Ready {
        row,
        msg_id,
        detail,
        thread,
        dpi,
        hwnd_lv,
    } = lookup
    else {
        return;
    };

    let action = show_message_detail_dialog(hwnd_parent, &detail, dpi);
    drop(detail);

    let target_row = with_ui_and_state_mut(|handles, state| {
        state.modal_open = false;
        if action == DetailDialogAction::Retry && state.app_state == AppStateKind::LoggedIn {
            if state
                .cmd_tx
                .try_send(UiCommand::RetryChat {
                    thread,
                    message_id: msg_id,
                })
                .is_ok()
            {
                set_notice_text(handles, state, "未達メッセージの再送を試行しています...");
            } else {
                set_notice_text(
                    handles,
                    state,
                    "再送要求の送信に失敗しました。少し待ってから再度お試しください。",
                );
            }
        }
        try_auto_logout_if_due(state, Instant::now());
        let current_len = state.log_reader.thread_len(&state.active_thread);
        (current_len > 0).then(|| row.min(current_len - 1))
    })
    .flatten();

    if let Some(target_idx) = target_row {
        focus_listview_item(hwnd_lv, target_idx);
    } else {
        focus_control(hwnd_lv);
    }
    process_pending_file_offers(hwnd_parent);
}

pub(crate) fn retry_selected_message() {
    with_ui_and_state_mut(|handles, state| {
        if state.app_state != AppStateKind::LoggedIn {
            return;
        }
        let Some(row) = get_selected_listview_index(handles.main_chat_list) else {
            set_notice_text(
                handles,
                state,
                "再送対象のメッセージを会話一覧から選択してください。",
            );
            return;
        };
        let found = state
            .log_reader
            .with_message(&state.active_thread, row, |m| {
                is_message_retryable(&m.delivery, m.is_deleted).then(|| m.message_id.clone())
            });
        if let Some(Some(message_id)) = found {
            if state
                .cmd_tx
                .try_send(UiCommand::RetryChat {
                    thread: state.active_thread.clone(),
                    message_id,
                })
                .is_ok()
            {
                set_notice_text(handles, state, "未達メッセージの再送を試行しています...");
            } else {
                set_notice_text(
                    handles,
                    state,
                    "再送要求の送信に失敗しました。少し待ってから再度お試しください。",
                );
            }
        } else {
            set_notice_text(
                handles,
                state,
                "選択されたメッセージは再送対象ではありません。",
            );
        }
    });
}

pub(crate) fn export_current_chat_log(hwnd_parent: HWND) {
    let snapshot = with_ui_and_state_mut(|handles, state| {
        if state.modal_open || state.app_state != AppStateKind::LoggedIn {
            return None;
        }
        let messages = state
            .log_reader
            .export_thread_messages(&state.active_thread);
        if messages.is_empty() {
            set_notice_text(handles, state, "保存対象の会話メッセージがありません。");
            return None;
        }
        let thread_label = match &state.active_thread {
            ThreadKey::Broadcast => "全体チャット".to_string(),
            ThreadKey::Peer(pid) => state
                .peers
                .iter()
                .find(|p| &p.peer_id == pid)
                .map_or_else(|| "1対1チャット".to_string(), |p| p.display_name.clone()),
        };
        state.modal_open = true;
        Some((thread_label, messages))
    })
    .flatten();

    let Some((thread_label, mut messages)) = snapshot else {
        return;
    };

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let default_name = default_chat_log_filename(&thread_label, now_secs);
    let picked = pick_save_text_log_dialog(hwnd_parent, &default_name);

    let notice_msg = if let Some(path) = picked {
        let exported_at = format_unix_datetime(now_secs);
        let text = Zeroizing::new(format_chat_log_export_text(
            &thread_label,
            &exported_at,
            &messages,
        ));
        let write_res = zerohop::storage::atomic_write_secret_bytes(&path, text.as_bytes());
        drop(text);
        Some(match write_res {
            Ok(()) => format!("会話ログを保存しました: {}", path.display()),
            Err(err) => format!(
                "会話ログの保存に失敗しました。{}",
                zerohop::network::format_user_friendly_io_error(&err)
            ),
        })
    } else {
        None
    };

    for msg in &mut messages {
        msg.zeroize();
    }
    drop(messages);

    let focus_target = with_ui_and_state_mut(|handles, state| {
        state.modal_open = false;
        if let Some(msg) = notice_msg {
            set_notice_text(handles, state, &msg);
        }
        try_auto_logout_if_due(state, Instant::now());
        if !state.last_focus.is_null() {
            state.last_focus
        } else {
            handles.main_input_edit
        }
    });

    if let Some(target) = focus_target {
        focus_control(target);
    }
    process_pending_file_offers(hwnd_parent);
}

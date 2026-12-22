use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::Controls::EM_SETLIMITTEXT;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BN_CLICKED, ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY, IDCANCEL, MoveWindow, SendMessageW,
    SetWindowTextW, WS_VSCROLL,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{
    ModalHandler, ModalSignal, copy_text_to_clipboard, create_button, create_edit, create_static,
    run_modal_dialog_ex,
};
use crate::ui::theme::scale_dpi;
use crate::ui::{normalize_crlf, to_wide};

const IDC_DLG_DETAIL_META: usize = 4101;
const IDC_DLG_DETAIL_BODY: usize = 4102;
const IDC_DLG_DETAIL_COPY: usize = 4103;
const IDC_DLG_DETAIL_RETRY: usize = 4104;
const IDC_DLG_DETAIL_STATUS: usize = 4105;

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct DetailDialogInput {
    pub sender_name: String,
    pub time_text: String,
    pub status_text: String,
    pub body: String,
    #[zeroize(skip)]
    pub can_retry: bool,
    pub reply_summary: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DetailDialogAction {
    Closed,
    Retry,
}

struct DetailHandler {
    body: Zeroizing<String>,
    can_retry: bool,
    has_reply: bool,
    dpi: u32,
    hwnd_meta: HWND,
    hwnd_edit: HWND,
    hwnd_status: HWND,
    hwnd_copy: HWND,
    hwnd_retry: HWND,
    hwnd_close: HWND,
    action: DetailDialogAction,
}

impl ModalHandler for DetailHandler {
    fn default_button_id(&self) -> i32 {
        IDCANCEL
    }

    fn on_size(&mut self, _dlg: HWND, cw: i32, ch: i32) {
        let s = |v| scale_dpi(v, self.dpi);
        let pad = s(16);
        let full_w = (cw - pad * 2).max(s(240));
        let meta_h = if self.has_reply { s(40) } else { s(22) };
        let btn_h = s(30);
        let status_h = s(20);
        let btn_y = (ch - pad - btn_h).max(s(120));
        let status_y = btn_y - s(8) - status_h;
        let edit_y = s(12) + meta_h + s(6);
        let edit_h = (status_y - s(8) - edit_y).max(s(80));
        let close_w = s(110);
        unsafe {
            MoveWindow(self.hwnd_meta, pad, s(12), full_w, meta_h, 1);
            MoveWindow(self.hwnd_edit, pad, edit_y, full_w, edit_h, 1);
            MoveWindow(self.hwnd_status, pad, status_y, full_w, status_h, 1);
            MoveWindow(self.hwnd_copy, pad, btn_y, s(146), btn_h, 1);
            MoveWindow(self.hwnd_retry, pad + s(158), btn_y, s(104), btn_h, 1);
            MoveWindow(
                self.hwnd_close,
                cw - pad - close_w,
                btn_y,
                close_w,
                btn_h,
                1,
            );
        }
    }

    fn on_command(&mut self, dlg: HWND, id: usize, code: u32) -> ModalSignal {
        if code != BN_CLICKED && id != IDCANCEL as usize {
            return ModalSignal::Continue;
        }
        if id == IDC_DLG_DETAIL_COPY {
            let msg = if copy_text_to_clipboard(dlg, &self.body) {
                "メッセージ本文をクリップボードへコピーしました。"
            } else {
                "クリップボードへのコピーに失敗しました。"
            };
            let w = to_wide(msg);
            unsafe {
                SetWindowTextW(self.hwnd_status, w.as_ptr());
            }
            ModalSignal::Continue
        } else if id == IDC_DLG_DETAIL_RETRY && self.can_retry {
            self.action = DetailDialogAction::Retry;
            ModalSignal::Close
        } else if id == IDCANCEL as usize {
            self.action = DetailDialogAction::Closed;
            ModalSignal::Close
        } else {
            ModalSignal::Continue
        }
    }
}

pub(crate) fn show_message_detail_dialog(
    parent: HWND,
    detail: &DetailDialogInput,
    dpi: u32,
) -> DetailDialogAction {
    let meta = Zeroizing::new(match &detail.reply_summary {
        Some(reply) => format!(
            "送信者: {}  |  時刻: {}  |  状態: {}\r\n返信先: {}",
            detail.sender_name, detail.time_text, detail.status_text, reply
        ),
        None => format!(
            "送信者: {}  |  時刻: {}  |  状態: {}",
            detail.sender_name, detail.time_text, detail.status_text
        ),
    });
    let has_reply = detail.reply_summary.is_some();
    let body_crlf = Zeroizing::new(normalize_crlf(&detail.body));
    let body_clone = Zeroizing::new(detail.body.clone());
    let can_retry = detail.can_retry;

    let res = run_modal_dialog_ex(
        parent,
        "メッセージ全文詳細 - ZeroHop",
        600,
        if has_reply { 430 } else { 410 },
        dpi,
        true,
        |dlg, hinst, ui_font, _| {
            let s = |v| scale_dpi(v, dpi);
            let meta_h = if has_reply { s(40) } else { s(22) };
            let edit_y = if has_reply { s(58) } else { s(40) };
            let status_y = if has_reply { s(316) } else { s(298) };
            let btn_y = if has_reply { s(344) } else { s(326) };
            let hwnd_meta = create_static(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_DETAIL_META,
                &meta,
                (s(16), s(12), s(552), meta_h),
            );
            let hwnd_edit = create_edit(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_DETAIL_BODY,
                "",
                WS_VSCROLL | (ES_MULTILINE as u32) | (ES_AUTOVSCROLL as u32) | (ES_READONLY as u32),
                (s(16), edit_y, s(552), s(250)),
            );
            let mut body_w = to_wide(&body_crlf);
            unsafe {
                SendMessageW(hwnd_edit, EM_SETLIMITTEXT, 0x7FFF_FFFE, 0);
                SetWindowTextW(hwnd_edit, body_w.as_ptr());
            }
            body_w.zeroize();
            let hwnd_status = create_static(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_DETAIL_STATUS,
                "Esc キーまたは「閉じる」で会話一覧の選択行へ戻ります。",
                (s(16), status_y, s(552), s(20)),
            );
            let hwnd_copy = create_button(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_DETAIL_COPY,
                "本文をコピー(&C)",
                false,
                (s(16), btn_y, s(146), s(30)),
            );
            let hwnd_retry = create_button(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_DETAIL_RETRY,
                "再送(&R)",
                false,
                (s(174), btn_y, s(104), s(30)),
            );
            if !can_retry {
                unsafe {
                    EnableWindow(hwnd_retry, 0);
                }
            }
            let hwnd_close = create_button(
                dlg,
                hinst,
                ui_font,
                IDCANCEL as usize,
                "閉じる(&X)",
                true,
                (s(458), btn_y, s(110), s(30)),
            );
            (
                DetailHandler {
                    body: body_clone,
                    can_retry,
                    has_reply,
                    dpi,
                    hwnd_meta,
                    hwnd_edit,
                    hwnd_status,
                    hwnd_copy,
                    hwnd_retry,
                    hwnd_close,
                    action: DetailDialogAction::Closed,
                },
                hwnd_edit,
            )
        },
    );
    res.action
}

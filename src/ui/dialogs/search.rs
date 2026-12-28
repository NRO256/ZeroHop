use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{HWND, LPARAM};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BN_CLICKED, CreateWindowExW, ES_AUTOHSCROLL, IDCANCEL, IDOK, LB_ADDSTRING, LB_GETCURSEL,
    LB_RESETCONTENT, LB_SETCURSEL, LBN_DBLCLK, LBS_NOINTEGRALHEIGHT, LBS_NOTIFY, MoveWindow,
    SendMessageW, SetWindowTextW, WM_SETFONT, WS_CHILD, WS_EX_CLIENTEDGE, WS_TABSTOP, WS_VISIBLE,
    WS_VSCROLL,
};
use zeroize::{Zeroize, Zeroizing};

use zerohop::app::coordinator::SessionLogReader;
use zerohop::domain::model::{PeerView, ThreadKey};
use zerohop::domain::session_log::SearchHit;

use super::{
    ModalHandler, ModalSignal, create_button, create_checkbox, create_edit, create_label,
    create_static, is_checked, run_modal_dialog_ex,
};
use crate::ui::a11y::set_cue_banner;
use crate::ui::theme::{apply_control_dark_theme, is_dark_mode, is_high_contrast, scale_dpi};
use crate::ui::{format_unix_datetime, read_window_text_zeroizing, to_wide};

const IDC_DLG_SEARCH_QUERY: usize = 4501;
const IDC_DLG_SEARCH_CURRENT_ONLY: usize = 4502;
const IDC_DLG_SEARCH_RUN: usize = 4503;
const IDC_DLG_SEARCH_LIST: usize = 4504;
const IDC_DLG_SEARCH_JUMP: usize = 4505;
const IDC_DLG_SEARCH_STATUS: usize = 4506;

pub(crate) struct SearchDialogResult {
    pub last_query: Zeroizing<String>,
    pub jump_target: Option<(ThreadKey, usize)>,
}

struct SearchHandler {
    log_reader: SessionLogReader,
    active_thread: ThreadKey,
    peer_names: Vec<(String, String)>,
    dpi: u32,
    hwnd_label: HWND,
    hwnd_query: HWND,
    hwnd_run: HWND,
    hwnd_current_only: HWND,
    hwnd_list: HWND,
    hwnd_status: HWND,
    hwnd_jump: HWND,
    hwnd_close: HWND,
    hits: Vec<SearchHit>,
    last_query: Zeroizing<String>,
    jump_target: Option<(ThreadKey, usize)>,
}

impl SearchHandler {
    fn thread_label(&self, thread: &ThreadKey) -> String {
        match thread {
            ThreadKey::Broadcast => "全体チャット".to_string(),
            ThreadKey::Peer(pid) => self
                .peer_names
                .iter()
                .find(|(id, _)| id == pid)
                .map_or_else(|| pid.clone(), |(_, name)| name.clone()),
        }
    }

    fn execute_search(&mut self) {
        let query = read_window_text_zeroizing(self.hwnd_query);
        self.last_query = Zeroizing::new(query.to_string());
        let current_only = is_checked(self.hwnd_current_only);
        let filter = if current_only {
            Some(&self.active_thread)
        } else {
            None
        };

        for mut old in self.hits.drain(..) {
            old.zeroize();
        }
        self.hits = self.log_reader.search(filter, &query, 200);

        unsafe {
            SendMessageW(self.hwnd_list, LB_RESETCONTENT, 0, 0);
            for hit in &self.hits {
                let thread_lbl = self.thread_label(&hit.thread);
                let time_lbl = format_unix_datetime(hit.timestamp);
                let line = Zeroizing::new(format!(
                    "[{thread_lbl}] {time_lbl} {}: {}",
                    hit.sender_name, hit.preview
                ));
                let line_w = Zeroizing::new(to_wide(&line));
                SendMessageW(self.hwnd_list, LB_ADDSTRING, 0, line_w.as_ptr() as LPARAM);
            }
            if !self.hits.is_empty() {
                SendMessageW(self.hwnd_list, LB_SETCURSEL, 0, 0);
            }
            let status_msg = if query.trim().is_empty() {
                "検索キーワードを入力してください。".to_string()
            } else if self.hits.is_empty() {
                "一致するメッセージは見つかりませんでした。".to_string()
            } else {
                format!(
                    "{} 件見つかりました（結果を選択して Enter またはダブルクリックで移動）。",
                    self.hits.len()
                )
            };
            let status_w = to_wide(&status_msg);
            SetWindowTextW(self.hwnd_status, status_w.as_ptr());
        }
    }

    fn select_current_and_close(&mut self) -> ModalSignal {
        let idx = unsafe { SendMessageW(self.hwnd_list, LB_GETCURSEL, 0, 0) };
        if idx >= 0
            && let Some(hit) = self.hits.get(idx as usize)
        {
            self.jump_target = Some((hit.thread.clone(), hit.index));
            return ModalSignal::Close;
        }
        let msg = to_wide("移動先の検索結果を選択してください。");
        unsafe { SetWindowTextW(self.hwnd_status, msg.as_ptr()) };
        ModalSignal::Continue
    }
}

impl Drop for SearchHandler {
    fn drop(&mut self) {
        for (mut id, mut name) in self.peer_names.drain(..) {
            id.zeroize();
            name.zeroize();
        }
        for mut h in self.hits.drain(..) {
            h.zeroize();
        }
    }
}

impl ModalHandler for SearchHandler {
    fn default_button_id(&self) -> i32 {
        if unsafe { GetFocus() } == self.hwnd_list {
            IDC_DLG_SEARCH_JUMP as i32
        } else {
            IDC_DLG_SEARCH_RUN as i32
        }
    }

    fn on_size(&mut self, _dlg: HWND, cw: i32, ch: i32) {
        let s = |v| scale_dpi(v, self.dpi);
        let pad = s(16);
        let full_w = (cw - pad * 2).max(s(260));
        let run_w = s(102);
        let query_w = (full_w - run_w - s(10)).max(s(140));
        let btn_h = s(30);
        let status_h = s(20);
        let btn_y = (ch - pad - btn_h).max(s(180));
        let status_y = btn_y - s(8) - status_h;
        let list_y = s(102);
        let list_h = (status_y - s(8) - list_y).max(s(80));
        let close_w = s(100);
        let jump_w = s(140);
        unsafe {
            MoveWindow(self.hwnd_label, pad, s(14), full_w, s(20), 1);
            MoveWindow(self.hwnd_query, pad, s(38), query_w, s(26), 1);
            MoveWindow(self.hwnd_run, pad + query_w + s(10), s(36), run_w, btn_h, 1);
            MoveWindow(self.hwnd_current_only, pad, s(72), full_w, s(22), 1);
            MoveWindow(self.hwnd_list, pad, list_y, full_w, list_h, 1);
            MoveWindow(self.hwnd_status, pad, status_y, full_w, status_h, 1);
            MoveWindow(
                self.hwnd_jump,
                cw - pad - close_w - s(8) - jump_w,
                btn_y,
                jump_w,
                btn_h,
                1,
            );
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

    fn on_command(&mut self, _dlg: HWND, id: usize, code: u32) -> ModalSignal {
        if id == IDC_DLG_SEARCH_LIST && code == LBN_DBLCLK {
            return self.select_current_and_close();
        }
        if code != BN_CLICKED && id != IDOK as usize && id != IDCANCEL as usize {
            return ModalSignal::Continue;
        }
        if id == IDC_DLG_SEARCH_RUN {
            self.execute_search();
            ModalSignal::Continue
        } else if id == IDOK as usize {
            if unsafe { GetFocus() } == self.hwnd_list {
                self.select_current_and_close()
            } else {
                self.execute_search();
                ModalSignal::Continue
            }
        } else if id == IDC_DLG_SEARCH_JUMP {
            self.select_current_and_close()
        } else if id == IDCANCEL as usize {
            ModalSignal::Close
        } else {
            ModalSignal::Continue
        }
    }
}

pub(crate) fn show_search_dialog(
    parent: HWND,
    log_reader: SessionLogReader,
    active_thread: ThreadKey,
    peers: &[PeerView],
    initial_query: &str,
    dpi: u32,
) -> SearchDialogResult {
    let peer_names: Vec<(String, String)> = peers
        .iter()
        .map(|p| (p.peer_id.clone(), p.display_name.clone()))
        .collect();
    let initial_q = initial_query.to_string();

    let mut res = run_modal_dialog_ex(
        parent,
        "セッション内メッセージ検索 - ZeroHop",
        620,
        430,
        dpi,
        true,
        |dlg, hinst, ui_font, _| {
            let s = |v| scale_dpi(v, dpi);
            let hwnd_label = create_label(
                dlg,
                hinst,
                ui_font,
                0,
                "検索キーワード(&K):",
                (s(16), s(14), s(572), s(20)),
            );
            let hwnd_query = create_edit(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_SEARCH_QUERY,
                &initial_q,
                ES_AUTOHSCROLL as u32,
                (s(16), s(38), s(460), s(26)),
            );
            set_cue_banner(hwnd_query, "キーワード（送信者名または本文）");

            let hwnd_run = create_button(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_SEARCH_RUN,
                "検索(&S)",
                true,
                (s(486), s(36), s(102), s(30)),
            );

            let hwnd_current_only = create_checkbox(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_SEARCH_CURRENT_ONLY,
                "現在表示中の会話のみ検索(&T)",
                false,
                (s(16), s(72), s(572), s(22)),
            );

            let lb_cls = to_wide("LISTBOX");
            let hwnd_list = unsafe {
                let h = CreateWindowExW(
                    WS_EX_CLIENTEDGE,
                    lb_cls.as_ptr(),
                    null(),
                    WS_CHILD
                        | WS_VISIBLE
                        | WS_TABSTOP
                        | WS_VSCROLL
                        | (LBS_NOTIFY as u32)
                        | (LBS_NOINTEGRALHEIGHT as u32),
                    s(16),
                    s(102),
                    s(572),
                    s(210),
                    dlg,
                    IDC_DLG_SEARCH_LIST as _,
                    hinst,
                    null_mut(),
                );
                SendMessageW(h, WM_SETFONT, ui_font as usize, 1);
                h
            };
            let hc = is_high_contrast();
            if is_dark_mode(hc) {
                apply_control_dark_theme(hwnd_list, hc, true);
            }

            let hwnd_status = create_static(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_SEARCH_STATUS,
                "キーワードを入力して「検索」を押してください。",
                (s(16), s(320), s(572), s(20)),
            );

            let hwnd_jump = create_button(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_SEARCH_JUMP,
                "選択位置へ移動(&J)",
                false,
                (s(340), s(348), s(140), s(30)),
            );
            let hwnd_close = create_button(
                dlg,
                hinst,
                ui_font,
                IDCANCEL as usize,
                "閉じる(&C)",
                false,
                (s(488), s(348), s(100), s(30)),
            );

            let mut handler = SearchHandler {
                log_reader,
                active_thread,
                peer_names,
                dpi,
                hwnd_label,
                hwnd_query,
                hwnd_run,
                hwnd_current_only,
                hwnd_list,
                hwnd_status,
                hwnd_jump,
                hwnd_close,
                hits: Vec::new(),
                last_query: Zeroizing::new(initial_q.clone()),
                jump_target: None,
            };
            if !initial_q.trim().is_empty() {
                handler.execute_search();
            }
            (handler, hwnd_query)
        },
    );

    SearchDialogResult {
        last_query: std::mem::take(&mut res.last_query),
        jump_target: res.jump_target.take(),
    }
}

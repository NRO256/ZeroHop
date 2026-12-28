//! メイン画面のコントロール生成・サブクラス化・DPI レイアウト・クリア処理。

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateSolidBrush, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER,
    DeleteObject, DrawTextW, EndPaint, FillRect, HFONT, PAINTSTRUCT, SelectObject, SetBkMode,
    SetTextColor, TRANSPARENT,
};
use windows_sys::Win32::System::SystemServices::{SS_LEFT, SS_NOPREFIX};
use windows_sys::Win32::UI::Controls::{
    EM_SETLIMITTEXT, EM_SETSEL, LVCF_FMT, LVCF_SUBITEM, LVCF_TEXT, LVCF_WIDTH, LVCFMT_LEFT,
    LVCOLUMNW, LVM_INSERTCOLUMNW, LVM_SETCOLUMNWIDTH, LVM_SETEXTENDEDLISTVIEWSTYLE,
    LVM_SETITEMCOUNT, LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_OWNERDATA, LVS_REPORT,
    LVS_SHOWSELALWAYS, LVS_SINGLESEL, SB_GETPARTS, SB_GETTEXTLENGTHW, SB_GETTEXTW, SB_SETPARTS,
    SB_SETTEXTW, STATUSCLASSNAMEW, WC_LISTVIEWW,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, SetFocus, VK_CONTROL, VK_ESCAPE, VK_MENU, VK_RETURN, VK_SHIFT, VK_TAB,
};
use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BS_PUSHBUTTON, CreateWindowExW, DLGC_WANTMESSAGE, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE,
    ES_READONLY, ES_WANTRETURN, GWL_STYLE, GetClientRect, GetNextDlgTabItem, GetWindowLongPtrW,
    LB_RESETCONTENT, LBS_NOINTEGRALHEIGHT, LBS_NOTIFY, MSG, MoveWindow, PostMessageW, SW_HIDE,
    SW_SHOW, SendMessageW, SetWindowTextW, ShowWindow, WM_CHAR, WM_COMMAND, WM_ERASEBKGND,
    WM_GETDLGCODE, WM_IME_ENDCOMPOSITION, WM_IME_STARTCOMPOSITION, WM_KEYDOWN, WM_KEYUP,
    WM_KILLFOCUS, WM_PAINT, WM_SETFONT, WS_CHILD, WS_EX_CLIENTEDGE, WS_TABSTOP, WS_VISIBLE,
    WS_VSCROLL,
};

use zeroize::Zeroize;

use zerohop::app::state::AppStateKind;

use super::super::a11y::focus_control;
use super::super::state_helpers::{UiHandles, UiState, with_ui_and_state, with_ui_and_state_mut};
use super::super::theme::{apply_listview_explorer_theme, rgb, scale_dpi};
use super::super::{
    ChildControlSpec, ControlClass, IDC_MAIN_CHAT_LIST, IDC_MAIN_FILE_BTN, IDC_MAIN_INPUT_EDIT,
    IDC_MAIN_INPUT_HINT, IDC_MAIN_NOTICE, IDC_MAIN_NOTICE_CLOSE_BTN, IDC_MAIN_PEER_LABEL,
    IDC_MAIN_PEER_LIST, IDC_MAIN_REPLY_CLEAR_BTN, IDC_MAIN_REPLY_LABEL, IDC_MAIN_SEND_BTN,
    IDC_MAIN_STATUSBAR, IDC_MAIN_THREAD_HEADER, WM_APP_OPEN_DETAIL, create_child_control, to_wide,
};

const SUBCLASS_ID_CHAT_LIST: usize = 201;
const SUBCLASS_ID_INPUT_EDIT: usize = 202;
const SUBCLASS_ID_STATUSBAR: usize = 203;

static INPUT_IME_COMPOSING: AtomicBool = AtomicBool::new(false);

pub(crate) fn is_input_ime_composing() -> bool {
    INPUT_IME_COMPOSING.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputEnterAction {
    Send,
    PassThrough,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputTabAction {
    MoveFocus { shift: bool },
    PassThrough,
}

fn classify_input_enter_key(
    ctrl_down: bool,
    shift_down: bool,
    alt_down: bool,
    is_composing: bool,
) -> InputEnterAction {
    if !ctrl_down && shift_down && !alt_down && !is_composing {
        InputEnterAction::Send
    } else {
        InputEnterAction::PassThrough
    }
}

pub(crate) fn classify_input_tab_key(
    ctrl_down: bool,
    shift_down: bool,
    alt_down: bool,
    is_composing: bool,
) -> InputTabAction {
    if !ctrl_down && !alt_down && !is_composing {
        InputTabAction::MoveFocus { shift: shift_down }
    } else {
        InputTabAction::PassThrough
    }
}

pub(crate) struct MainControlHandles {
    pub peer_label: HWND,
    pub peer_list: HWND,
    pub thread_header: HWND,
    pub notice: HWND,
    pub notice_close_btn: HWND,
    pub chat_list: HWND,
    pub reply_label: HWND,
    pub reply_clear_btn: HWND,
    pub input_hint: HWND,
    pub input_edit: HWND,
    pub send_btn: HWND,
    pub file_btn: HWND,
    pub statusbar: HWND,
}

fn insert_column(hwnd_lv: HWND, index: i32, title: &str, width: i32) {
    let mut title_w = to_wide(title);
    let col = LVCOLUMNW {
        mask: LVCF_FMT | LVCF_WIDTH | LVCF_TEXT | LVCF_SUBITEM,
        fmt: LVCFMT_LEFT,
        cx: width,
        pszText: title_w.as_mut_ptr(),
        cchTextMax: 0,
        iSubItem: index,
        iImage: 0,
        iOrder: 0,
        cxMin: 0,
        cxDefault: 0,
        cxIdeal: 0,
    };
    unsafe {
        SendMessageW(
            hwnd_lv,
            LVM_INSERTCOLUMNW,
            index as usize,
            (&raw const col) as LPARAM,
        );
    }
}

unsafe extern "system" fn chat_list_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _uid: usize,
    ref_data: usize,
) -> LRESULT {
    let res = catch_unwind(AssertUnwindSafe(|| unsafe {
        if msg == WM_GETDLGCODE && lparam != 0 {
            let m = &*(lparam as *const MSG);
            if m.message == WM_KEYDOWN && m.wParam == usize::from(VK_RETURN) {
                return DLGC_WANTMESSAGE as LRESULT;
            }
        }
        if msg == WM_KEYDOWN && wparam == usize::from(VK_RETURN) {
            let parent = ref_data as HWND;
            if !parent.is_null() {
                PostMessageW(parent, WM_APP_OPEN_DETAIL, 0, 0);
                return 0;
            }
        }
        DefSubclassProc(hwnd, msg, wparam, lparam)
    }));
    res.unwrap_or(0)
}

unsafe extern "system" fn input_edit_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _uid: usize,
    ref_data: usize,
) -> LRESULT {
    let res = catch_unwind(AssertUnwindSafe(|| unsafe {
        static SUPPRESS_NEXT_CR: AtomicBool = AtomicBool::new(false);
        static SUPPRESS_NEXT_TAB: AtomicBool = AtomicBool::new(false);

        match msg {
            WM_IME_STARTCOMPOSITION => {
                INPUT_IME_COMPOSING.store(true, Ordering::Relaxed);
            }
            WM_IME_ENDCOMPOSITION => {
                INPUT_IME_COMPOSING.store(false, Ordering::Relaxed);
            }
            WM_KILLFOCUS => {
                INPUT_IME_COMPOSING.store(false, Ordering::Relaxed);
                SUPPRESS_NEXT_CR.store(false, Ordering::Relaxed);
                SUPPRESS_NEXT_TAB.store(false, Ordering::Relaxed);
            }
            WM_KEYDOWN => {
                let ctrl_down = (GetKeyState(i32::from(VK_CONTROL)) as u16 & 0x8000) != 0;
                let shift_down = (GetKeyState(i32::from(VK_SHIFT)) as u16 & 0x8000) != 0;
                let alt_down = (GetKeyState(i32::from(VK_MENU)) as u16 & 0x8000) != 0;
                let is_composing = INPUT_IME_COMPOSING.load(Ordering::Relaxed);

                if wparam == usize::from(VK_TAB)
                    && let InputTabAction::MoveFocus { shift } =
                        classify_input_tab_key(ctrl_down, shift_down, alt_down, is_composing)
                {
                    SUPPRESS_NEXT_TAB.store(true, Ordering::Relaxed);
                    let parent = ref_data as HWND;
                    if !parent.is_null() {
                        let next = GetNextDlgTabItem(parent, hwnd, i32::from(shift));
                        if !next.is_null() {
                            SetFocus(next);
                        }
                    }
                    return 0;
                }
                if wparam == usize::from(VK_RETURN)
                    && classify_input_enter_key(ctrl_down, shift_down, alt_down, is_composing)
                        == InputEnterAction::Send
                {
                    SUPPRESS_NEXT_CR.store(true, Ordering::Relaxed);
                    if (lparam & (1 << 30)) == 0 {
                        let parent = ref_data as HWND;
                        if !parent.is_null() {
                            PostMessageW(parent, WM_COMMAND, IDC_MAIN_SEND_BTN, hwnd as LPARAM);
                        }
                    }
                    return 0;
                }
                if wparam == usize::from(VK_ESCAPE) && !ctrl_down && !shift_down && !alt_down {
                    let parent = ref_data as HWND;
                    if !parent.is_null() {
                        PostMessageW(parent, WM_COMMAND, IDC_MAIN_REPLY_CLEAR_BTN, hwnd as LPARAM);
                    }
                    return 0;
                }
                if ctrl_down && wparam == b'A' as usize {
                    SendMessageW(hwnd, EM_SETSEL, 0, -1);
                    return 0;
                }
            }
            WM_KEYUP if wparam == usize::from(VK_RETURN) => {
                SUPPRESS_NEXT_CR.store(false, Ordering::Relaxed);
            }
            WM_KEYUP if wparam == usize::from(VK_TAB) => {
                SUPPRESS_NEXT_TAB.store(false, Ordering::Relaxed);
            }
            WM_CHAR => {
                if wparam == 0x09 {
                    let ctrl_down = (GetKeyState(i32::from(VK_CONTROL)) as u16 & 0x8000) != 0;
                    let alt_down = (GetKeyState(i32::from(VK_MENU)) as u16 & 0x8000) != 0;
                    if SUPPRESS_NEXT_TAB.swap(false, Ordering::Relaxed)
                        || (!ctrl_down && !alt_down && !INPUT_IME_COMPOSING.load(Ordering::Relaxed))
                    {
                        return 0;
                    }
                }
                if wparam == 0x0D && SUPPRESS_NEXT_CR.swap(false, Ordering::Relaxed) {
                    return 0;
                }
                let ctrl_down = (GetKeyState(i32::from(VK_CONTROL)) as u16 & 0x8000) != 0;
                if ctrl_down && wparam == 0x01 {
                    return 0;
                }
            }
            _ => {}
        }
        DefSubclassProc(hwnd, msg, wparam, lparam)
    }));
    res.unwrap_or(0)
}

unsafe extern "system" fn status_bar_dark_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _uid: usize,
    _ref_data: usize,
) -> LRESULT {
    let res = catch_unwind(AssertUnwindSafe(|| unsafe {
        match msg {
            WM_ERASEBKGND => {
                let use_dark =
                    with_ui_and_state(|_, state| state.dark_mode && !state.high_contrast)
                        .unwrap_or(false);
                if use_dark {
                    return 1;
                }
            }
            WM_PAINT => {
                // RefCell 借用外で GDI 描画を行うためスナップショットのみ取得
                let snap = with_ui_and_state(|handles, state| {
                    (state.dark_mode && !state.high_contrast).then_some((
                        handles.theme.palette.bg_color,
                        handles.theme.palette.text_color,
                        handles.theme.ui_font,
                        state.dpi,
                    ))
                })
                .flatten();
                let Some((bg_color, text_color, ui_font, dpi)) = snap else {
                    return DefSubclassProc(hwnd, msg, wparam, lparam);
                };

                let mut ps: PAINTSTRUCT = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &raw mut ps);
                if !hdc.is_null() {
                    let mut rc: RECT = std::mem::zeroed();
                    if GetClientRect(hwnd, &raw mut rc) != 0 {
                        let bg_brush = CreateSolidBrush(bg_color);
                        let sep_brush = CreateSolidBrush(rgb(64, 64, 68));
                        if !bg_brush.is_null() {
                            FillRect(hdc, &raw const rc, bg_brush);
                            DeleteObject(bg_brush);
                        }
                        if !sep_brush.is_null() {
                            let top_border = RECT {
                                left: rc.left,
                                top: rc.top,
                                right: rc.right,
                                bottom: (rc.top + 1).min(rc.bottom),
                            };
                            FillRect(hdc, &raw const top_border, sep_brush);
                        }

                        let mut parts = [0i32; 8];
                        let raw_parts = SendMessageW(
                            hwnd,
                            SB_GETPARTS,
                            parts.len(),
                            parts.as_mut_ptr() as LPARAM,
                        );
                        let part_count = usize::try_from(raw_parts).unwrap_or(0).min(parts.len());

                        let old_font = if !ui_font.is_null() {
                            SelectObject(hdc, ui_font)
                        } else {
                            null_mut()
                        };
                        let old_bk = SetBkMode(hdc, TRANSPARENT as i32);
                        let old_fg = SetTextColor(hdc, text_color);
                        let pad_x = scale_dpi(6, dpi);
                        let mut left = rc.left;

                        for (idx, &right_raw) in parts.iter().take(part_count).enumerate() {
                            let right = if right_raw < 0 || right_raw > rc.right {
                                rc.right
                            } else {
                                right_raw
                            };
                            if idx > 0 && !sep_brush.is_null() {
                                let div_rc = RECT {
                                    left,
                                    top: (rc.top + 3).min(rc.bottom),
                                    right: (left + 1).min(rc.right),
                                    bottom: (rc.bottom - 3).max(rc.top),
                                };
                                FillRect(hdc, &raw const div_rc, sep_brush);
                            }
                            let len =
                                (SendMessageW(hwnd, SB_GETTEXTLENGTHW, idx, 0) & 0xFFFF) as usize;
                            if len > 0 {
                                let mut buf = vec![0u16; len + 2];
                                let copied = (SendMessageW(
                                    hwnd,
                                    SB_GETTEXTW,
                                    idx,
                                    buf.as_mut_ptr() as LPARAM,
                                ) & 0xFFFF) as i32;
                                if copied > 0 {
                                    let mut text_rc = RECT {
                                        left: left + pad_x,
                                        top: rc.top + 1,
                                        right: (right - pad_x).max(left + pad_x),
                                        bottom: rc.bottom,
                                    };
                                    DrawTextW(
                                        hdc,
                                        buf.as_ptr(),
                                        copied,
                                        &raw mut text_rc,
                                        DT_LEFT
                                            | DT_VCENTER
                                            | DT_SINGLELINE
                                            | DT_NOPREFIX
                                            | DT_END_ELLIPSIS,
                                    );
                                }
                            }
                            left = right;
                        }

                        SetTextColor(hdc, old_fg);
                        SetBkMode(hdc, old_bk);
                        if !old_font.is_null() {
                            SelectObject(hdc, old_font);
                        }
                        if !sep_brush.is_null() {
                            DeleteObject(sep_brush);
                        }
                    }
                    EndPaint(hwnd, &raw const ps);
                }
                return 0;
            }
            _ => {}
        }
        DefSubclassProc(hwnd, msg, wparam, lparam)
    }));
    res.unwrap_or(0)
}

pub(crate) fn create_main_controls(
    hwnd_parent: HWND,
    hinst: HANDLE,
    ui_font: HFONT,
    bold_font: HFONT,
    high_contrast: bool,
    dark_mode: bool,
) -> MainControlHandles {
    let static_style = WS_CHILD | SS_LEFT | SS_NOPREFIX;
    let label_style = WS_CHILD | SS_LEFT;

    let peer_label = create_child_control(&ChildControlSpec::new(
        hwnd_parent,
        hinst,
        ControlClass::Str("STATIC"),
        "接続先(&P):",
        label_style,
        IDC_MAIN_PEER_LABEL,
        ui_font,
    ));
    let peer_list = create_child_control(
        &ChildControlSpec::new(
            hwnd_parent,
            hinst,
            ControlClass::Str("LISTBOX"),
            "",
            WS_CHILD
                | WS_VSCROLL
                | WS_TABSTOP
                | (LBS_NOTIFY as u32)
                | (LBS_NOINTEGRALHEIGHT as u32),
            IDC_MAIN_PEER_LIST,
            ui_font,
        )
        .with_ex_style(WS_EX_CLIENTEDGE),
    );
    let thread_header = create_child_control(&ChildControlSpec::new(
        hwnd_parent,
        hinst,
        ControlClass::Str("STATIC"),
        "全体チャット（全員）",
        static_style,
        IDC_MAIN_THREAD_HEADER,
        bold_font,
    ));
    let notice = create_child_control(
        &ChildControlSpec::new(
            hwnd_parent,
            hinst,
            ControlClass::Str("EDIT"),
            "",
            WS_CHILD | WS_TABSTOP | (ES_READONLY as u32) | (ES_AUTOHSCROLL as u32),
            IDC_MAIN_NOTICE,
            ui_font,
        )
        .with_ex_style(WS_EX_CLIENTEDGE),
    );
    let notice_close_btn = create_child_control(&ChildControlSpec::new(
        hwnd_parent,
        hinst,
        ControlClass::Str("BUTTON"),
        "×",
        WS_CHILD | WS_TABSTOP | (BS_PUSHBUTTON as u32),
        IDC_MAIN_NOTICE_CLOSE_BTN,
        ui_font,
    ));
    let chat_list = unsafe {
        let hwnd = CreateWindowExW(
            WS_EX_CLIENTEDGE,
            WC_LISTVIEWW,
            null(),
            WS_CHILD | WS_TABSTOP | LVS_REPORT | LVS_OWNERDATA | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
            0,
            0,
            100,
            100,
            hwnd_parent,
            IDC_MAIN_CHAT_LIST as _,
            hinst,
            null_mut(),
        );
        SendMessageW(hwnd, WM_SETFONT, ui_font as usize, 1);
        SendMessageW(
            hwnd,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER) as usize,
            (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER) as isize,
        );
        apply_listview_explorer_theme(hwnd, high_contrast, dark_mode);
        insert_column(hwnd, 0, "送信者", 110);
        insert_column(hwnd, 1, "メッセージ（Enterで全文）", 340);
        insert_column(hwnd, 2, "時刻", 96);
        insert_column(hwnd, 3, "状態", 110);
        let _ = SetWindowSubclass(
            hwnd,
            Some(chat_list_subclass_proc),
            SUBCLASS_ID_CHAT_LIST,
            hwnd_parent as usize,
        );
        hwnd
    };
    let reply_label = create_child_control(&ChildControlSpec::new(
        hwnd_parent,
        hinst,
        ControlClass::Str("STATIC"),
        "",
        static_style,
        IDC_MAIN_REPLY_LABEL,
        ui_font,
    ));
    let reply_clear_btn = create_child_control(&ChildControlSpec::new(
        hwnd_parent,
        hinst,
        ControlClass::Str("BUTTON"),
        "解除",
        WS_CHILD | WS_TABSTOP | (BS_PUSHBUTTON as u32),
        IDC_MAIN_REPLY_CLEAR_BTN,
        ui_font,
    ));
    let input_hint = create_child_control(&ChildControlSpec::new(
        hwnd_parent,
        hinst,
        ControlClass::Str("STATIC"),
        "Shift+Enter で送信 / Enter で改行 / Ctrl+Shift+M でメンション",
        static_style,
        IDC_MAIN_INPUT_HINT,
        ui_font,
    ));
    let input_edit = create_child_control(
        &ChildControlSpec::new(
            hwnd_parent,
            hinst,
            ControlClass::Str("EDIT"),
            "",
            WS_CHILD
                | WS_VSCROLL
                | WS_TABSTOP
                | (ES_MULTILINE as u32)
                | (ES_WANTRETURN as u32)
                | (ES_AUTOVSCROLL as u32),
            IDC_MAIN_INPUT_EDIT,
            ui_font,
        )
        .with_ex_style(WS_EX_CLIENTEDGE),
    );
    unsafe {
        SendMessageW(input_edit, EM_SETLIMITTEXT, 16_384, 0);
        let _ = SetWindowSubclass(
            input_edit,
            Some(input_edit_subclass_proc),
            SUBCLASS_ID_INPUT_EDIT,
            hwnd_parent as usize,
        );
    }

    let send_btn = create_child_control(&ChildControlSpec::new(
        hwnd_parent,
        hinst,
        ControlClass::Str("BUTTON"),
        "送信(&S)",
        WS_CHILD | WS_TABSTOP | (BS_PUSHBUTTON as u32),
        IDC_MAIN_SEND_BTN,
        ui_font,
    ));
    let file_btn = create_child_control(&ChildControlSpec::new(
        hwnd_parent,
        hinst,
        ControlClass::Str("BUTTON"),
        "ファイル(&F)...",
        WS_CHILD | WS_TABSTOP | (BS_PUSHBUTTON as u32),
        IDC_MAIN_FILE_BTN,
        ui_font,
    ));
    let statusbar = create_child_control(&ChildControlSpec::new(
        hwnd_parent,
        hinst,
        ControlClass::Wide(STATUSCLASSNAMEW),
        "",
        WS_CHILD,
        IDC_MAIN_STATUSBAR,
        ui_font,
    ));
    unsafe {
        let _ = SetWindowSubclass(
            statusbar,
            Some(status_bar_dark_subclass_proc),
            SUBCLASS_ID_STATUSBAR,
            0,
        );
    }

    MainControlHandles {
        peer_label,
        peer_list,
        thread_header,
        notice,
        notice_close_btn,
        chat_list,
        reply_label,
        reply_clear_btn,
        input_hint,
        input_edit,
        send_btn,
        file_btn,
        statusbar,
    }
}

pub(crate) fn remove_main_subclasses(handles: &UiHandles) {
    unsafe {
        if !handles.main_chat_list.is_null() {
            let _ = RemoveWindowSubclass(
                handles.main_chat_list,
                Some(chat_list_subclass_proc),
                SUBCLASS_ID_CHAT_LIST,
            );
        }
        if !handles.main_input_edit.is_null() {
            let _ = RemoveWindowSubclass(
                handles.main_input_edit,
                Some(input_edit_subclass_proc),
                SUBCLASS_ID_INPUT_EDIT,
            );
        }
        if !handles.main_statusbar.is_null() {
            let _ = RemoveWindowSubclass(
                handles.main_statusbar,
                Some(status_bar_dark_subclass_proc),
                SUBCLASS_ID_STATUSBAR,
            );
        }
    }
}

/// 仮想 ListView の実効内側幅から 4 列（送信者・メッセージ・時刻・状態）の列幅を算出する。
pub(crate) fn compute_chat_list_column_widths(effective_w: i32, dpi: u32) -> [i32; 4] {
    let s = |v| scale_dpi(v, dpi);
    let col0 = s(108);
    let col2 = s(96);
    let col3 = s(112);
    let min_col1 = s(140);
    let col1 = (effective_w - col0 - col2 - col3).max(min_col1);
    [col0, col1, col2, col3]
}

pub(crate) fn compute_peer_pane_bounds(
    client_w: i32,
    client_h: i32,
    dpi: u32,
    peer_pane_width_96: i32,
) -> (i32, i32, i32, i32) {
    let s = |v| scale_dpi(v, dpi);
    let pad = s(10);
    let sb_h = s(26);
    let max_left = (client_w / 2).max(s(160));
    let left_w = scale_dpi(peer_pane_width_96.clamp(160, 600), dpi).clamp(s(160), max_left);
    let splitter_x = pad + left_w;
    let splitter_w = s(10);
    let top_y = pad;
    let bottom_y = (client_h - sb_h - pad).max(top_y + s(100));
    (splitter_x, splitter_x + splitter_w, top_y, bottom_y)
}

pub(crate) fn layout_main_controls(
    handles: &UiHandles,
    client_w: i32,
    client_h: i32,
    dpi: u32,
    peer_pane_width_96: i32,
) {
    let s = |v| scale_dpi(v, dpi);
    let pad = s(10);
    let sb_h = s(26);
    let content_h = (client_h - sb_h - pad * 2).max(s(200));

    let max_left = (client_w / 2).max(s(160));
    let left_w = scale_dpi(peer_pane_width_96.clamp(160, 600), dpi).clamp(s(160), max_left);
    let right_x = pad + left_w + pad;
    let right_w = (client_w - right_x - pad).max(s(220));

    unsafe {
        MoveWindow(
            handles.main_statusbar,
            0,
            client_h - sb_h,
            client_w,
            sb_h,
            1,
        );
        let p0 = (client_w * 24) / 100;
        let p1 = (client_w * 42) / 100;
        let p2 = (client_w * 68) / 100;
        let parts = [p0, p1, p2, -1];
        SendMessageW(
            handles.main_statusbar,
            SB_SETPARTS,
            parts.len(),
            parts.as_ptr() as LPARAM,
        );

        let lbl_h = s(22);
        MoveWindow(handles.main_peer_label, pad, pad, left_w, lbl_h, 1);
        MoveWindow(
            handles.main_peer_list,
            pad,
            pad + lbl_h + s(4),
            left_w,
            (content_h - lbl_h - s(4)).max(s(120)),
            1,
        );

        let mut y = pad;
        let hdr_h = s(24);
        MoveWindow(handles.main_thread_header, right_x, y, right_w, hdr_h, 1);
        y += hdr_h + s(4);

        let show_notice =
            (GetWindowLongPtrW(handles.main_notice, GWL_STYLE) as u32 & WS_VISIBLE) != 0;
        if show_notice {
            let notice_h = s(26);
            let close_w = s(26);
            let notice_w = (right_w - close_w - s(4)).max(s(80));
            MoveWindow(handles.main_notice, right_x, y, notice_w, notice_h, 1);
            MoveWindow(
                handles.main_notice_close_btn,
                right_x + notice_w + s(4),
                y,
                close_w,
                notice_h,
                1,
            );
            y += notice_h + s(6);
        }

        let input_h = s(76);
        let hint_h = s(18);
        let btn_w = s(96);
        let show_reply =
            (GetWindowLongPtrW(handles.main_reply_clear_btn, GWL_STYLE) as u32 & WS_VISIBLE) != 0;
        let reply_h = s(24);
        let reply_total = if show_reply { reply_h + s(4) } else { 0 };
        let list_h =
            (client_h - sb_h - pad - y - reply_total - hint_h - s(2) - input_h - s(6)).max(s(100));

        MoveWindow(handles.main_chat_list, right_x, y, right_w, list_h, 1);
        y += list_h + s(6);

        if show_reply {
            let clear_w = s(64);
            let label_w = (right_w - clear_w - s(6)).max(s(80));
            MoveWindow(
                handles.main_reply_label,
                right_x,
                y + s(3),
                label_w,
                reply_h - s(3),
                1,
            );
            MoveWindow(
                handles.main_reply_clear_btn,
                right_x + label_w + s(6),
                y,
                clear_w,
                reply_h,
                1,
            );
            y += reply_h + s(4);
        }

        MoveWindow(handles.main_input_hint, right_x, y, right_w, hint_h, 1);
        y += hint_h + s(2);

        let edit_w = (right_w - btn_w - s(8)).max(s(120));
        let send_h = s(44);
        let gap_h = s(4);
        let file_h = (input_h - send_h - gap_h).max(s(24));
        MoveWindow(handles.main_input_edit, right_x, y, edit_w, input_h, 1);
        MoveWindow(
            handles.main_send_btn,
            right_x + edit_w + s(8),
            y,
            btn_w,
            send_h,
            1,
        );
        MoveWindow(
            handles.main_file_btn,
            right_x + edit_w + s(8),
            y + send_h + gap_h,
            btn_w,
            file_h,
            1,
        );

        let mut lv_rc: RECT = std::mem::zeroed();
        let has_vscroll =
            (GetWindowLongPtrW(handles.main_chat_list, GWL_STYLE) as u32 & WS_VSCROLL) != 0;
        let effective_w = if GetClientRect(handles.main_chat_list, &raw mut lv_rc) != 0 {
            let cw = lv_rc.right - lv_rc.left;
            if has_vscroll { cw } else { cw - s(18) }
        } else {
            right_w - s(24)
        };
        let cols = compute_chat_list_column_widths(effective_w, dpi);
        for (idx, width) in cols.into_iter().enumerate() {
            SendMessageW(
                handles.main_chat_list,
                LVM_SETCOLUMNWIDTH,
                idx,
                width as isize,
            );
        }
    }
}

pub(crate) fn show_main_controls(handles: &UiHandles, visible: bool) {
    let cmd = if visible { SW_SHOW } else { SW_HIDE };
    unsafe {
        for hwnd in handles.main_controls() {
            ShowWindow(hwnd, cmd);
        }
        if !visible {
            ShowWindow(handles.main_notice, SW_HIDE);
            ShowWindow(handles.main_notice_close_btn, SW_HIDE);
            ShowWindow(handles.main_reply_label, SW_HIDE);
            ShowWindow(handles.main_reply_clear_btn, SW_HIDE);
        }
    }
}

pub(crate) fn sync_reply_bar(hwnd_parent: HWND, handles: &UiHandles, state: &UiState) {
    unsafe {
        if state.app_state == AppStateKind::LoggedIn
            && let Some(reply) = &state.pending_reply
        {
            let text = format!("返信先: {}「{}」", reply.sender_name, reply.preview);
            let w = to_wide(&text);
            SetWindowTextW(handles.main_reply_label, w.as_ptr());
            ShowWindow(handles.main_reply_label, SW_SHOW);
            ShowWindow(handles.main_reply_clear_btn, SW_SHOW);
        } else {
            ShowWindow(handles.main_reply_label, SW_HIDE);
            ShowWindow(handles.main_reply_clear_btn, SW_HIDE);
        }
        if !hwnd_parent.is_null() {
            let mut rc: RECT = std::mem::zeroed();
            if GetClientRect(hwnd_parent, &raw mut rc) != 0 {
                layout_main_controls(
                    handles,
                    rc.right,
                    rc.bottom,
                    state.dpi,
                    state.peer_pane_width_96,
                );
            }
        }
    }
}

pub(crate) fn clear_pending_reply_and_relayout(hwnd_parent: HWND) {
    let target = with_ui_and_state_mut(|handles, state| {
        if state.pending_reply.take().is_some() {
            sync_reply_bar(hwnd_parent, handles, state);
            Some(handles.main_input_edit)
        } else {
            None
        }
    })
    .flatten();
    if let Some(hwnd_input) = target {
        focus_control(hwnd_input);
    }
}

pub(crate) struct ClearMainControlsArgs {
    pub peer_list: HWND,
    pub thread_header: HWND,
    pub notice: HWND,
    pub notice_close_btn: HWND,
    pub chat_list: HWND,
    pub reply_label: HWND,
    pub reply_clear_btn: HWND,
    pub input_edit: HWND,
    pub statusbar: HWND,
}

pub(crate) fn extract_clear_main_args(
    handles: &UiHandles,
    state: &mut UiState,
) -> ClearMainControlsArgs {
    state.last_lv_count = 0;
    state.notice_text.clear();
    for mut lbl in state.last_peer_list_labels.drain(..) {
        lbl.zeroize();
    }
    state.last_peer_list_sel = None;
    ClearMainControlsArgs {
        peer_list: handles.main_peer_list,
        thread_header: handles.main_thread_header,
        notice: handles.main_notice,
        notice_close_btn: handles.main_notice_close_btn,
        chat_list: handles.main_chat_list,
        reply_label: handles.main_reply_label,
        reply_clear_btn: handles.main_reply_clear_btn,
        input_edit: handles.main_input_edit,
        statusbar: handles.main_statusbar,
    }
}

/// ログアウト／終了時に UI 借用外でメイン画面の全表示テキストを消去する。
pub(crate) fn apply_clear_main_controls(args: ClearMainControlsArgs) {
    let empty = to_wide("");
    let default_header = to_wide("全体チャット（全員）");
    let sb_parts = ["未ログイン", "CODE: ------", "オンライン: 0人", "NIC未接続"];
    unsafe {
        SendMessageW(args.chat_list, LVM_SETITEMCOUNT, 0, 0);
        SendMessageW(args.peer_list, LB_RESETCONTENT, 0, 0);
        SetWindowTextW(args.thread_header, default_header.as_ptr());
        SetWindowTextW(args.notice, empty.as_ptr());
        ShowWindow(args.notice, SW_HIDE);
        ShowWindow(args.notice_close_btn, SW_HIDE);
        SetWindowTextW(args.reply_label, empty.as_ptr());
        ShowWindow(args.reply_label, SW_HIDE);
        ShowWindow(args.reply_clear_btn, SW_HIDE);
        SetWindowTextW(args.input_edit, empty.as_ptr());
        for (idx, part) in sb_parts.iter().enumerate() {
            let w = to_wide(part);
            SendMessageW(args.statusbar, SB_SETTEXTW, idx, w.as_ptr() as LPARAM);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        InputEnterAction, InputTabAction, classify_input_enter_key, classify_input_tab_key,
        compute_chat_list_column_widths,
    };

    #[test]
    fn classify_input_tab_key_moves_focus_only_without_ctrl_alt_or_ime() {
        assert_eq!(
            classify_input_tab_key(false, false, false, false),
            InputTabAction::MoveFocus { shift: false }
        );
        assert_eq!(
            classify_input_tab_key(false, true, false, false),
            InputTabAction::MoveFocus { shift: true }
        );
        assert_eq!(
            classify_input_tab_key(true, false, false, false),
            InputTabAction::PassThrough
        );
        assert_eq!(
            classify_input_tab_key(false, false, true, false),
            InputTabAction::PassThrough
        );
        assert_eq!(
            classify_input_tab_key(false, false, false, true),
            InputTabAction::PassThrough
        );
    }

    #[test]
    fn classify_input_enter_key_sends_only_on_shift_enter_outside_ime() {
        assert_eq!(
            classify_input_enter_key(false, false, false, false),
            InputEnterAction::PassThrough
        );
        assert_eq!(
            classify_input_enter_key(false, true, false, false),
            InputEnterAction::Send
        );
        assert_eq!(
            classify_input_enter_key(false, true, false, true),
            InputEnterAction::PassThrough
        );
        assert_eq!(
            classify_input_enter_key(true, false, false, false),
            InputEnterAction::PassThrough
        );
        assert_eq!(
            classify_input_enter_key(true, true, false, false),
            InputEnterAction::PassThrough
        );
        assert_eq!(
            classify_input_enter_key(false, true, true, false),
            InputEnterAction::PassThrough
        );
    }

    #[test]
    fn compute_chat_list_column_widths_expands_message_col_and_respects_min() {
        let std_cols = compute_chat_list_column_widths(700, 96);
        assert_eq!(std_cols, [108, 384, 96, 112]);
        assert_eq!(std_cols.iter().sum::<i32>(), 700);

        // 極小幅でもメッセージ列は最小幅 140px 以上を維持
        let narrow = compute_chat_list_column_widths(300, 96);
        assert_eq!(narrow, [108, 140, 96, 112]);

        // 150% DPI (144) スケーリング確認
        let hidpi = compute_chat_list_column_widths(1050, 144);
        assert_eq!(hidpi, [162, 576, 144, 168]);
        assert_eq!(hidpi.iter().sum::<i32>(), 1050);
    }
}

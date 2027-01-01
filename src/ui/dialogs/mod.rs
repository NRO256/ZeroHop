//! 安全なモーダルダイアログ群・クリップボードコピー・多重起動警告。

mod detail;
mod manual_peer;
mod options;
mod search;

use std::cell::{Cell, RefCell};
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    GlobalFree, HANDLE, HWND, LPARAM, LRESULT, RECT, TRUE, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    COLOR_BTNFACE, FillRect, GetSysColorBrush, HBRUSH, HDC, HFONT, SetBkColor, SetTextColor,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use windows_sys::Win32::System::SystemServices::{SS_LEFT, SS_NOPREFIX};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR,
    OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::{BST_CHECKED, BST_UNCHECKED, EM_SETLIMITTEXT, EM_SETSEL};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetFocus, GetKeyState, SetFocus, VK_CONTROL, VK_ESCAPE, VK_MENU, VK_SHIFT, VK_TAB,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BM_GETCHECK, BM_SETCHECK, BN_CLICKED, BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_GROUPBOX,
    BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, CreateWindowExW, DC_HASDEFID, DM_GETDEFID,
    DefWindowProcW, DestroyWindow, DispatchMessageW, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE,
    ES_READONLY, GWL_STYLE, GWLP_USERDATA, GetClassNameW, GetClientRect, GetMessageW,
    GetNextDlgTabItem, GetWindowLongPtrW, IDC_ARROW, IDCANCEL, IDOK, IDYES, IsDialogMessageW,
    LoadCursorW, MB_DEFBUTTON2, MB_ICONQUESTION, MB_ICONWARNING, MB_OK, MB_YESNO, MINMAXINFO, MSG,
    MessageBoxW, PostQuitMessage, RegisterClassExW, SW_SHOW, SendMessageW, SetForegroundWindow,
    SetWindowLongPtrW, SetWindowTextW, ShowWindow, TranslateMessage, WM_CHAR, WM_CLOSE, WM_COMMAND,
    WM_CTLCOLORBTN, WM_CTLCOLOREDIT, WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC, WM_DESTROY,
    WM_ERASEBKGND, WM_GETMINMAXINFO, WM_KEYDOWN, WM_SIZE, WNDCLASSEXW, WS_CAPTION, WS_CHILD,
    WS_CLIPCHILDREN, WS_EX_CLIENTEDGE, WS_EX_CONTROLPARENT, WS_EX_DLGMODALFRAME, WS_EX_TRANSPARENT,
    WS_MAXIMIZEBOX, WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_THICKFRAME, WS_VISIBLE, WS_VSCROLL,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::theme::{
    ThemePalette, ThemeResources, apply_check_or_group_dark_theme, apply_control_dark_theme,
    apply_window_dwm_attributes, center_rect_on_parent, is_dark_mode, is_high_contrast, scale_dpi,
};
use super::{APP_NAME, APP_VERSION, format_bytes_human, normalize_crlf, to_wide};

pub(crate) use detail::{DetailDialogAction, DetailDialogInput, show_message_detail_dialog};
pub(crate) use manual_peer::show_add_manual_peer_dialog;
pub(crate) use options::show_options_dialog;
pub(crate) use search::show_search_dialog;

const MODAL_CLASS_NAME: &str = "ZeroHopModalDialogClass";
const CLIPBOARD_OPEN_MAX_ATTEMPTS: usize = 3;
const CLIPBOARD_OPEN_RETRY_DELAY_MS: u64 = 15;

const IDC_DLG_INFO_BODY: usize = 4401;
const IDC_DLG_INFO_COPY: usize = 4402;
const IDC_DLG_INFO_STATUS: usize = 4403;
const IDC_DLG_ABOUT_INFO: usize = 4410;

fn retry_open_clipboard_with(
    max_attempts: usize,
    delay: std::time::Duration,
    mut try_open: impl FnMut() -> bool,
) -> bool {
    let attempts = max_attempts.max(1);
    for attempt in 0..attempts {
        if try_open() {
            return true;
        }
        if attempt + 1 < attempts && !delay.is_zero() {
            std::thread::sleep(delay);
        }
    }
    false
}

pub(crate) fn copy_text_to_clipboard(hwnd: HWND, text: &str) -> bool {
    let mut wide = to_wide(text);
    let bytes = wide.len() * size_of::<u16>();
    unsafe {
        let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if hmem.is_null() {
            wide.zeroize();
            return false;
        }
        let ptr = GlobalLock(hmem) as *mut u16;
        if ptr.is_null() {
            wide.zeroize();
            GlobalFree(hmem);
            return false;
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        wide.zeroize();
        GlobalUnlock(hmem);

        let opened = retry_open_clipboard_with(
            CLIPBOARD_OPEN_MAX_ATTEMPTS,
            std::time::Duration::from_millis(CLIPBOARD_OPEN_RETRY_DELAY_MS),
            || OpenClipboard(hwnd) != 0,
        );
        if !opened {
            GlobalFree(hmem);
            return false;
        }
        EmptyClipboard();
        let res = SetClipboardData(u32::from(CF_UNICODETEXT), hmem as HANDLE);
        CloseClipboard();
        if res.is_null() {
            GlobalFree(hmem);
            return false;
        }
        true
    }
}

pub(crate) fn show_single_instance_warning() {
    let title = to_wide("ZeroHop - 多重起動の確認");
    let msg = to_wide(
        "ZeroHop はすでに起動しています。\n\
         同一 PC 上で複数起動してテストする場合は --multi オプションを指定してください。",
    );
    unsafe {
        MessageBoxW(
            null_mut(),
            msg.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONWARNING,
        );
    }
}

enum ModalSignal {
    Continue,
    Close,
}

trait ModalHandler {
    fn on_command(&mut self, dlg: HWND, id: usize, code: u32) -> ModalSignal;
    fn default_button_id(&self) -> i32 {
        IDOK
    }
    fn on_size(&mut self, _dlg: HWND, _cw: i32, _ch: i32) {}
}

struct ModalEnvelope<H: ModalHandler> {
    done: Cell<bool>,
    resizable: bool,
    min_w: i32,
    min_h: i32,
    dark_mode: bool,
    bg_brush: HBRUSH,
    surface_brush: HBRUSH,
    handler: RefCell<H>,
}

unsafe extern "system" fn modal_wnd_proc<H: ModalHandler>(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const ModalEnvelope<H>;
        match msg {
            WM_ERASEBKGND => {
                if !ptr.is_null() && (*ptr).dark_mode && !(*ptr).bg_brush.is_null() {
                    let hdc = wparam as HDC;
                    let mut rc: RECT = zeroed();
                    if GetClientRect(hwnd, &raw mut rc) != 0 {
                        FillRect(hdc, &raw const rc, (*ptr).bg_brush);
                        return 1;
                    }
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
                if !ptr.is_null() && (*ptr).dark_mode && !(*ptr).bg_brush.is_null() {
                    let hdc = wparam as HDC;
                    let palette = ThemePalette::for_mode(true);
                    SetTextColor(hdc, palette.text_color);
                    SetBkColor(hdc, palette.bg_color);
                    return (*ptr).bg_brush as LRESULT;
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => {
                if !ptr.is_null() && (*ptr).dark_mode && !(*ptr).surface_brush.is_null() {
                    let hdc = wparam as HDC;
                    let palette = ThemePalette::for_mode(true);
                    SetTextColor(hdc, palette.text_color);
                    SetBkColor(hdc, palette.surface_color);
                    return (*ptr).surface_brush as LRESULT;
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            DM_GETDEFID => {
                if !ptr.is_null()
                    && let Ok(h) = (*ptr).handler.try_borrow()
                {
                    let def_id = h.default_button_id();
                    return ((DC_HASDEFID as isize) << 16) | (def_id as isize & 0xFFFF);
                }
                0
            }
            WM_GETMINMAXINFO => {
                if !ptr.is_null() && (*ptr).resizable && lparam != 0 {
                    let mmi = &mut *(lparam as *mut MINMAXINFO);
                    mmi.ptMinTrackSize.x = (*ptr).min_w;
                    mmi.ptMinTrackSize.y = (*ptr).min_h;
                    return 0;
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_SIZE => {
                if !ptr.is_null() && (*ptr).resizable {
                    let cw = (lparam & 0xFFFF) as i16 as i32;
                    let ch = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                    if let Ok(mut h) = (*ptr).handler.try_borrow_mut() {
                        h.on_size(hwnd, cw, ch);
                    }
                    return 0;
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_COMMAND => {
                if !ptr.is_null() {
                    let id = wparam & 0xFFFF;
                    let code = ((wparam >> 16) & 0xFFFF) as u32;
                    let env = &*ptr;
                    if let Ok(mut h) = env.handler.try_borrow_mut()
                        && matches!(h.on_command(hwnd, id, code), ModalSignal::Close)
                    {
                        env.done.set(true);
                        return 0;
                    }
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_CLOSE => {
                if !ptr.is_null() {
                    (*ptr).done.set(true);
                }
                0
            }
            WM_DESTROY => {
                if !ptr.is_null() {
                    (*ptr).done.set(true);
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }));
    res.unwrap_or(0)
}

fn ensure_modal_class_registered<H: ModalHandler>(hinst: HANDLE) -> Vec<u16> {
    // テンプレート型ごとに異なる WndProc アドレスが生成されるため、型名ベースの一意クラス名で登録する
    let suffix = core::any::type_name::<H>().bytes().fold(0u64, |acc, b| {
        acc.wrapping_mul(131).wrapping_add(u64::from(b))
    });
    let cls_name = format!("{MODAL_CLASS_NAME}_{suffix:016x}");
    let cls_w = to_wide(&cls_name);
    let mut wc: WNDCLASSEXW = unsafe { zeroed() };
    wc.cbSize = size_of::<WNDCLASSEXW>() as u32;
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = Some(modal_wnd_proc::<H>);
    wc.hInstance = hinst;
    wc.hCursor = unsafe { LoadCursorW(null_mut(), IDC_ARROW) };
    wc.hbrBackground = unsafe { GetSysColorBrush(COLOR_BTNFACE) };
    wc.lpszClassName = cls_w.as_ptr();
    unsafe {
        let _ = RegisterClassExW(&raw const wc);
    }
    cls_w
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModalEditKeyAction {
    EscapeTab { shift: bool },
    SelectAll,
    SuppressChar,
    PassThrough,
}

fn classify_modal_edit_message(
    msg: u32,
    wparam: usize,
    is_edit: bool,
    is_multiline_edit: bool,
    ctrl_down: bool,
    shift_down: bool,
    alt_down: bool,
) -> ModalEditKeyAction {
    if msg == WM_KEYDOWN {
        if is_multiline_edit && wparam == usize::from(VK_TAB) && !ctrl_down && !alt_down {
            return ModalEditKeyAction::EscapeTab { shift: shift_down };
        }
        if is_edit && ctrl_down && !alt_down && wparam == b'A' as usize {
            return ModalEditKeyAction::SelectAll;
        }
    } else if msg == WM_CHAR {
        if is_multiline_edit && wparam == 0x09 && !ctrl_down && !alt_down {
            return ModalEditKeyAction::SuppressChar;
        }
        if is_edit && wparam == 0x01 && ctrl_down && !alt_down {
            return ModalEditKeyAction::SuppressChar;
        }
    }
    ModalEditKeyAction::PassThrough
}

unsafe fn inspect_edit_control(hwnd: HWND) -> (bool, bool) {
    if hwnd.is_null() {
        return (false, false);
    }
    let mut cls_buf = [0u16; 32];
    let len = unsafe { GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32) };
    if len <= 0 {
        return (false, false);
    }
    let cls_name = String::from_utf16_lossy(&cls_buf[..len as usize]);
    if !cls_name.eq_ignore_ascii_case("EDIT") {
        return (false, false);
    }
    let style = unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) } as u32;
    let is_multiline = (style & (ES_MULTILINE as u32)) != 0;
    (true, is_multiline)
}

fn run_modal_dialog<H: ModalHandler>(
    parent: HWND,
    title: &str,
    width_96: i32,
    height_96: i32,
    dpi: u32,
    build: impl FnOnce(HWND, HANDLE, HFONT, HFONT) -> (H, HWND),
) -> H {
    run_modal_dialog_ex(parent, title, width_96, height_96, dpi, false, build)
}

fn run_modal_dialog_ex<H: ModalHandler>(
    parent: HWND,
    title: &str,
    width_96: i32,
    height_96: i32,
    dpi: u32,
    resizable: bool,
    build: impl FnOnce(HWND, HANDLE, HFONT, HFONT) -> (H, HWND),
) -> H {
    let hinst = unsafe { GetModuleHandleW(std::ptr::null()) };
    let cls_w = ensure_modal_class_registered::<H>(hinst);

    let width = scale_dpi(width_96, dpi);
    let height = scale_dpi(height_96, dpi);
    let (x, y) = center_rect_on_parent(parent, width, height);
    let title_w = to_wide(title);
    let style = if resizable {
        WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN | WS_THICKFRAME | WS_MAXIMIZEBOX
    } else {
        WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN
    };
    let ex_style = if resizable {
        WS_EX_CONTROLPARENT
    } else {
        WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT
    };

    let dlg = unsafe {
        CreateWindowExW(
            ex_style,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            style,
            x,
            y,
            width,
            height,
            parent,
            null_mut(),
            hinst,
            null_mut(),
        )
    };

    let dark_mode = is_dark_mode(is_high_contrast());
    let theme = ThemeResources::new(dpi, dark_mode);
    let (mut handler, initial_focus) = build(dlg, hinst, theme.ui_font, theme.mono_font);
    if dlg.is_null() {
        return handler;
    }

    if resizable {
        let mut rc: RECT = unsafe { zeroed() };
        if unsafe { GetClientRect(dlg, &raw mut rc) } != 0 {
            handler.on_size(dlg, rc.right - rc.left, rc.bottom - rc.top);
        }
    }

    apply_window_dwm_attributes(dlg, dark_mode);
    theme.apply_icons_to_window(dlg);

    let env = ModalEnvelope {
        done: Cell::new(false),
        resizable,
        min_w: width,
        min_h: height,
        dark_mode,
        bg_brush: theme.bg_brush,
        surface_brush: theme.surface_brush,
        handler: RefCell::new(handler),
    };

    unsafe {
        SetWindowLongPtrW(dlg, GWLP_USERDATA, (&raw const env) as isize);
        if !parent.is_null() {
            EnableWindow(parent, 0);
        }
        ShowWindow(dlg, SW_SHOW);
        if !initial_focus.is_null() {
            SetFocus(initial_focus);
        }

        let mut msg: MSG = zeroed();
        while !env.done.get() {
            let gm = GetMessageW(&raw mut msg, null_mut(), 0, 0);
            if gm == 0 {
                PostQuitMessage(msg.wParam as i32);
                break;
            }
            if gm < 0 {
                break;
            }
            if msg.message == WM_KEYDOWN && msg.wParam == usize::from(VK_ESCAPE) {
                env.done.set(true);
                break;
            }
            if msg.message == WM_KEYDOWN || msg.message == WM_CHAR {
                let focus = GetFocus();
                let target = if !focus.is_null() { focus } else { msg.hwnd };
                let (is_edit, is_multiline_edit) = inspect_edit_control(target);
                if is_edit {
                    let ctrl_down = (GetKeyState(i32::from(VK_CONTROL)) as u16 & 0x8000) != 0;
                    let shift_down = (GetKeyState(i32::from(VK_SHIFT)) as u16 & 0x8000) != 0;
                    let alt_down = (GetKeyState(i32::from(VK_MENU)) as u16 & 0x8000) != 0;
                    match classify_modal_edit_message(
                        msg.message,
                        msg.wParam,
                        is_edit,
                        is_multiline_edit,
                        ctrl_down,
                        shift_down,
                        alt_down,
                    ) {
                        ModalEditKeyAction::EscapeTab { shift } => {
                            let next = GetNextDlgTabItem(dlg, target, i32::from(shift));
                            if !next.is_null() {
                                SetFocus(next);
                            }
                            continue;
                        }
                        ModalEditKeyAction::SelectAll => {
                            SendMessageW(target, EM_SETSEL, 0, -1);
                            continue;
                        }
                        ModalEditKeyAction::SuppressChar => {
                            continue;
                        }
                        ModalEditKeyAction::PassThrough => {}
                    }
                }
            }
            if IsDialogMessageW(dlg, &raw const msg) == 0 {
                TranslateMessage(&raw const msg);
                DispatchMessageW(&raw const msg);
            }
        }

        // Win32 モーダル安全破棄順序（背面落ち・ダングリングポインタ防止）
        if !parent.is_null() {
            EnableWindow(parent, TRUE);
        }
        SetWindowLongPtrW(dlg, GWLP_USERDATA, 0);
        DestroyWindow(dlg);
        if !parent.is_null() {
            SetForegroundWindow(parent);
        }
    }

    env.handler.into_inner()
}

fn create_groupbox(
    parent: HWND,
    hinst: HANDLE,
    font: HFONT,
    text: &str,
    bounds: (i32, i32, i32, i32),
) -> HWND {
    let hwnd = super::create_child_control(
        &super::ChildControlSpec::new(
            parent,
            hinst,
            super::ControlClass::Str("BUTTON"),
            text,
            WS_CHILD | WS_VISIBLE | (BS_GROUPBOX as u32),
            0,
            font,
        )
        .with_ex_style(WS_EX_TRANSPARENT)
        .with_bounds(bounds),
    );
    let hc = is_high_contrast();
    let dm = is_dark_mode(hc);
    if dm {
        apply_check_or_group_dark_theme(hwnd, hc, true);
    }
    hwnd
}

fn create_label(
    parent: HWND,
    hinst: HANDLE,
    font: HFONT,
    id: usize,
    text: &str,
    bounds: (i32, i32, i32, i32),
) -> HWND {
    super::create_child_control(
        &super::ChildControlSpec::new(
            parent,
            hinst,
            super::ControlClass::Str("STATIC"),
            text,
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            id,
            font,
        )
        .with_bounds(bounds),
    )
}

fn create_static(
    parent: HWND,
    hinst: HANDLE,
    font: HFONT,
    id: usize,
    text: &str,
    bounds: (i32, i32, i32, i32),
) -> HWND {
    super::create_child_control(
        &super::ChildControlSpec::new(
            parent,
            hinst,
            super::ControlClass::Str("STATIC"),
            text,
            WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
            id,
            font,
        )
        .with_bounds(bounds),
    )
}

fn create_edit(
    parent: HWND,
    hinst: HANDLE,
    font: HFONT,
    id: usize,
    text: &str,
    style: u32,
    bounds: (i32, i32, i32, i32),
) -> HWND {
    let hwnd = super::create_child_control(
        &super::ChildControlSpec::new(
            parent,
            hinst,
            super::ControlClass::Str("EDIT"),
            text,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | style,
            id,
            font,
        )
        .with_ex_style(WS_EX_CLIENTEDGE)
        .with_bounds(bounds),
    );
    let hc = is_high_contrast();
    let dm = is_dark_mode(hc);
    if dm {
        apply_control_dark_theme(hwnd, hc, true);
    }
    hwnd
}

fn create_button(
    parent: HWND,
    hinst: HANDLE,
    font: HFONT,
    id: usize,
    text: &str,
    is_default: bool,
    bounds: (i32, i32, i32, i32),
) -> HWND {
    let bs = if is_default {
        BS_DEFPUSHBUTTON as u32
    } else {
        BS_PUSHBUTTON as u32
    };
    let hwnd = super::create_child_control(
        &super::ChildControlSpec::new(
            parent,
            hinst,
            super::ControlClass::Str("BUTTON"),
            text,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | bs,
            id,
            font,
        )
        .with_bounds(bounds),
    );
    let hc = is_high_contrast();
    let dm = is_dark_mode(hc);
    if dm {
        apply_control_dark_theme(hwnd, hc, true);
    }
    hwnd
}

fn create_checkbox(
    parent: HWND,
    hinst: HANDLE,
    font: HFONT,
    id: usize,
    text: &str,
    checked: bool,
    bounds: (i32, i32, i32, i32),
) -> HWND {
    let hwnd = super::create_child_control(
        &super::ChildControlSpec::new(
            parent,
            hinst,
            super::ControlClass::Str("BUTTON"),
            text,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_AUTOCHECKBOX as u32),
            id,
            font,
        )
        .with_bounds(bounds),
    );
    let hc = is_high_contrast();
    let dm = is_dark_mode(hc);
    if dm {
        apply_check_or_group_dark_theme(hwnd, hc, true);
    }
    unsafe {
        SendMessageW(
            hwnd,
            BM_SETCHECK,
            if checked { BST_CHECKED } else { BST_UNCHECKED } as usize,
            0,
        );
    }
    hwnd
}

fn is_checked(hwnd: HWND) -> bool {
    unsafe { SendMessageW(hwnd, BM_GETCHECK, 0, 0) == BST_CHECKED as isize }
}

// 1. ログアウト／終了確認ダイアログ（初期フォーカスはキャンセル側）
struct ConfirmHandler {
    confirmed: bool,
}

impl ModalHandler for ConfirmHandler {
    fn default_button_id(&self) -> i32 {
        IDCANCEL
    }

    fn on_command(&mut self, _dlg: HWND, id: usize, code: u32) -> ModalSignal {
        if code != BN_CLICKED && id != IDOK as usize && id != IDCANCEL as usize {
            return ModalSignal::Continue;
        }
        if id == IDOK as usize {
            self.confirmed = true;
            ModalSignal::Close
        } else if id == IDCANCEL as usize {
            self.confirmed = false;
            ModalSignal::Close
        } else {
            ModalSignal::Continue
        }
    }
}

pub(crate) fn confirm_logout_or_exit(parent: HWND, is_exit: bool, dpi: u32) -> bool {
    let (title, body, ok_label) = if is_exit {
        (
            "終了の確認 - ZeroHop",
            "終了すると、現在の会話内容、暗号鍵、および一時キャッシュはすべて消去され復元できません。\r\nよろしいですか？",
            "全消去して終了(&Y)",
        )
    } else {
        (
            "ログアウトの確認 - ZeroHop",
            "ログアウトすると、現在の会話内容、暗号鍵、および一時キャッシュはすべて消去され復元できません。\r\nよろしいですか？",
            "ログアウトして全消去(&Y)",
        )
    };

    let res = run_modal_dialog(parent, title, 470, 175, dpi, |dlg, hinst, ui_font, _| {
        let s = |v| scale_dpi(v, dpi);
        let _lbl = create_static(dlg, hinst, ui_font, 0, body, (s(16), s(16), s(424), s(56)));
        let _btn_ok = create_button(
            dlg,
            hinst,
            ui_font,
            IDOK as usize,
            ok_label,
            false,
            (s(128), s(88), s(188), s(30)),
        );
        let btn_cancel = create_button(
            dlg,
            hinst,
            ui_font,
            IDCANCEL as usize,
            "キャンセル(&N)",
            true,
            (s(326), s(88), s(114), s(30)),
        );
        (ConfirmHandler { confirmed: false }, btn_cancel)
    });
    res.confirmed
}

pub(crate) fn confirm_delete_message(parent: HWND, dpi: u32) -> bool {
    let res = run_modal_dialog(
        parent,
        "メッセージの削除確認 - ZeroHop",
        440,
        165,
        dpi,
        |dlg, hinst, ui_font, _| {
            let s = |v| scale_dpi(v, dpi);
            let _lbl = create_static(
                dlg,
                hinst,
                ui_font,
                0,
                "このメッセージを削除しますか？\r\n自分の画面と通信相手の画面で「メッセージは削除されました」に置き換わります。",
                (s(16), s(16), s(394), s(52)),
            );
            let _btn_ok = create_button(
                dlg,
                hinst,
                ui_font,
                IDOK as usize,
                "削除する(&D)",
                false,
                (s(154), s(80), s(132), s(30)),
            );
            let btn_cancel = create_button(
                dlg,
                hinst,
                ui_font,
                IDCANCEL as usize,
                "キャンセル(&N)",
                true,
                (s(296), s(80), s(114), s(30)),
            );
            (ConfirmHandler { confirmed: false }, btn_cancel)
        },
    );
    res.confirmed
}

// 2. 情報表示用モーダル共通（通信情報・ショートカット一覧・バージョン情報）
#[derive(Zeroize, ZeroizeOnDrop)]
struct ReadOnlyInfoHandler {
    text: String,
    #[zeroize(skip)]
    hwnd_status: HWND,
    #[zeroize(skip)]
    allow_copy: bool,
}

impl ModalHandler for ReadOnlyInfoHandler {
    fn default_button_id(&self) -> i32 {
        IDCANCEL
    }

    fn on_command(&mut self, dlg: HWND, id: usize, code: u32) -> ModalSignal {
        if code != BN_CLICKED && id != IDCANCEL as usize {
            return ModalSignal::Continue;
        }
        if self.allow_copy && id == IDC_DLG_INFO_COPY {
            let msg = if copy_text_to_clipboard(dlg, &self.text) {
                "情報をクリップボードへコピーしました。"
            } else {
                "コピーに失敗しました。"
            };
            let w = to_wide(msg);
            unsafe { SetWindowTextW(self.hwnd_status, w.as_ptr()) };
            ModalSignal::Continue
        } else if id == IDCANCEL as usize {
            ModalSignal::Close
        } else {
            ModalSignal::Continue
        }
    }
}

struct ReadonlyInfoDialogArgs<'a> {
    title: &'a str,
    text: &'a str,
    allow_copy: bool,
    use_mono: bool,
    width_96: i32,
    height_96: i32,
    dpi: u32,
}

fn show_readonly_info_modal(parent: HWND, args: ReadonlyInfoDialogArgs<'_>) {
    let text_owned = args.text.to_string();
    let text_crlf = Zeroizing::new(normalize_crlf(args.text));
    let _ = run_modal_dialog(
        parent,
        args.title,
        args.width_96,
        args.height_96,
        args.dpi,
        |dlg, hinst, ui_font, mono_font| {
            let s = |v| scale_dpi(v, args.dpi);
            let body_font = if args.use_mono { mono_font } else { ui_font };
            let hwnd_edit = create_edit(
                dlg,
                hinst,
                body_font,
                IDC_DLG_INFO_BODY,
                "",
                WS_VSCROLL | (ES_MULTILINE as u32) | (ES_AUTOVSCROLL as u32) | (ES_READONLY as u32),
                (s(16), s(16), s(args.width_96 - 48), s(args.height_96 - 118)),
            );
            let mut text_w = to_wide(&text_crlf);
            unsafe {
                SendMessageW(hwnd_edit, EM_SETLIMITTEXT, 0x7FFF_FFFE, 0);
                SetWindowTextW(hwnd_edit, text_w.as_ptr());
            }
            text_w.zeroize();
            let hwnd_status = create_static(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_INFO_STATUS,
                "",
                (s(16), s(args.height_96 - 96), s(args.width_96 - 290), s(22)),
            );
            if args.allow_copy {
                let _btn_copy = create_button(
                    dlg,
                    hinst,
                    ui_font,
                    IDC_DLG_INFO_COPY,
                    "情報をコピー(&C)",
                    false,
                    (s(16), s(args.height_96 - 72), s(146), s(30)),
                );
            }
            let _btn_close = create_button(
                dlg,
                hinst,
                ui_font,
                IDCANCEL as usize,
                "閉じる(&X)",
                true,
                (
                    s(args.width_96 - 142),
                    s(args.height_96 - 72),
                    s(110),
                    s(30),
                ),
            );
            (
                ReadOnlyInfoHandler {
                    text: text_owned,
                    hwnd_status,
                    allow_copy: args.allow_copy,
                },
                hwnd_edit,
            )
        },
    );
}

pub(crate) fn show_connection_info_dialog(parent: HWND, info_text: &str, dpi: u32) {
    show_readonly_info_modal(
        parent,
        ReadonlyInfoDialogArgs {
            title: "ルーム確認コード・通信情報 - ZeroHop",
            text: info_text,
            allow_copy: true,
            use_mono: true,
            width_96: 580,
            height_96: 400,
            dpi,
        },
    );
}

pub(crate) fn show_shortcuts_dialog(parent: HWND, dpi: u32) {
    let text = "\
[グローバル・メニュー操作]\n\
  Alt + A / E / T / H  : メニューバー各項目を開く\n\
  F6 / Shift+F6        : 接続先リスト / 会話一覧 / メッセージ入力欄を巡回移動\n\
  Ctrl + F             : セッション内メッセージ検索\n\
  Ctrl + S             : 現在の会話ログをテキストファイル (.txt) へ保存\n\
  Ctrl + Shift + F     : 選択中の相手へファイルを送信\n\
  Ctrl + Shift + M     : オンライン相手を選択して @表示名 メンションを挿入\n\
  Ctrl + L             : ワンキー画面ロック（会話・ピア一覧を即時遮蔽）\n\
  Ctrl + M             : 手動ピア追加（IP・ポート指定接続）\n\
  F5                   : ネットワーク再検出（NIC・ソケット再確認）\n\
  Ctrl + Shift + L     : ログアウト確認ダイアログ（全消去）\n\
  Ctrl + Shift + Del   : 現在表示中の会話表示をクリア\n\
  Alt + F4             : 終了（ログイン中は確認後に全消去して終了）\n\
\n\
[ログイン・ロック画面]\n\
  Enter                : ログインまたは画面ロック解除を実行\n\
  Tab / Shift + Tab    : 入力欄・表示切替・ボタンを移動\n\
\n\
[会話一覧・入力欄・検索]\n\
  上下矢印キー         : 会話メッセージ行または接続先を選択\n\
  Enter（会話一覧上）  : 選択メッセージの全文詳細ダイアログを開く（コピー・再送可）\n\
  Enter（検索結果上）  : 選択した検索結果メッセージへ即座にジャンプ\n\
  Shift+F10 / Apps / 右クリック : 会話一覧・接続先一覧のコンテキストメニューを開く\n\
  Esc（詳細画面上）    : 詳細ダイアログを閉じて直前選択行へフォーカス復帰\n\
  Esc（入力欄・返信中）: 返信先指定を解除\n\
  Shift + Enter（入力欄）: メッセージを送信（IME変換中は非送信）\n\
  Enter（入力欄）        : 改行を挿入\n\
  Ctrl + A（入力欄）   : 入力テキストを全選択";
    show_readonly_info_modal(
        parent,
        ReadonlyInfoDialogArgs {
            title: "キーボードショートカット一覧 - ZeroHop",
            text,
            allow_copy: false,
            use_mono: true,
            width_96: 640,
            height_96: 460,
            dpi,
        },
    );
}

pub(crate) fn build_about_info_text() -> String {
    let authors = env!("CARGO_PKG_AUTHORS");
    format!(
        "ソフトウェア名: {APP_NAME}\r\n\
         バージョン: v{APP_VERSION}\r\n\
         ライセンス: MIT License\r\n\
         作成者: {authors}"
    )
}

struct AboutHandler;

impl ModalHandler for AboutHandler {
    fn default_button_id(&self) -> i32 {
        IDOK
    }

    fn on_command(&mut self, _dlg: HWND, id: usize, code: u32) -> ModalSignal {
        if code != BN_CLICKED && id != IDOK as usize && id != IDCANCEL as usize {
            return ModalSignal::Continue;
        }
        if id == IDOK as usize || id == IDCANCEL as usize {
            ModalSignal::Close
        } else {
            ModalSignal::Continue
        }
    }
}

pub(crate) fn show_about_dialog(parent: HWND, dpi: u32) {
    let info_text = build_about_info_text();
    let _ = run_modal_dialog(
        parent,
        "バージョン情報 - ZeroHop",
        420,
        200,
        dpi,
        |dlg, hinst, ui_font, _| {
            let s = |v| scale_dpi(v, dpi);
            let hwnd_info = create_edit(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_ABOUT_INFO,
                &info_text,
                (ES_MULTILINE as u32) | (ES_READONLY as u32) | (ES_AUTOHSCROLL as u32),
                (s(16), s(14), s(372), s(92)),
            );
            unsafe {
                SendMessageW(hwnd_info, EM_SETSEL, 0, 0);
            }
            let _btn_ok = create_button(
                dlg,
                hinst,
                ui_font,
                IDOK as usize,
                "OK",
                true,
                (s(298), s(118), s(90), s(30)),
            );
            (AboutHandler, hwnd_info)
        },
    );
}

// 3. ファイル送受信ダイアログ (Phase 3)
fn extract_ofn_path(file_buf: &[u16]) -> Option<PathBuf> {
    let nul_pos = file_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(file_buf.len());
    let path_str = String::from_utf16_lossy(&file_buf[..nul_pos]);
    (!path_str.is_empty()).then(|| PathBuf::from(path_str))
}

pub(crate) fn pick_open_file_dialog(owner: HWND) -> Option<PathBuf> {
    let mut file_buf = vec![0u16; 4096];
    let filter: Vec<u16> = "すべてのファイル (*.*)\0*.*\0\0".encode_utf16().collect();
    let title = to_wide("送信するファイルを選択 (最大 50 MiB)");

    let mut ofn: OPENFILENAMEW = unsafe { zeroed() };
    ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY | OFN_NOCHANGEDIR;

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    (ok != 0).then(|| extract_ofn_path(&file_buf)).flatten()
}

fn truncate_utf16_boundary(text: &str, max_units: usize) -> Vec<u16> {
    let mut units = Vec::with_capacity(max_units.min(text.len()));
    for ch in text.chars() {
        let needed = ch.len_utf16();
        if units.len() + needed > max_units {
            break;
        }
        let mut buf = [0u16; 2];
        units.extend_from_slice(ch.encode_utf16(&mut buf));
    }
    units
}

fn pick_save_dialog_with_filter(
    owner: HWND,
    default_filename: &str,
    title: &str,
    filter_utf16: &[u16],
    def_ext_utf16: Option<&[u16]>,
) -> Option<PathBuf> {
    let mut file_buf = vec![0u16; 4096];
    let default_units = truncate_utf16_boundary(default_filename, 255);
    file_buf[..default_units.len()].copy_from_slice(&default_units);

    let title_w = to_wide(title);

    let mut ofn: OPENFILENAMEW = unsafe { zeroed() };
    ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter_utf16.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title_w.as_ptr();
    ofn.lpstrDefExt = def_ext_utf16.map_or(std::ptr::null(), <[u16]>::as_ptr);
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    let ok = unsafe { GetSaveFileNameW(&mut ofn) };
    (ok != 0).then(|| extract_ofn_path(&file_buf)).flatten()
}

pub(crate) fn pick_save_file_dialog(owner: HWND, default_filename: &str) -> Option<PathBuf> {
    let filter: Vec<u16> = "すべてのファイル (*.*)\0*.*\0\0".encode_utf16().collect();
    pick_save_dialog_with_filter(
        owner,
        default_filename,
        "受信ファイルの保存先を指定",
        &filter,
        None,
    )
}

pub(crate) fn pick_save_text_log_dialog(owner: HWND, default_filename: &str) -> Option<PathBuf> {
    let filter: Vec<u16> = "テキストファイル (*.txt)\0*.txt\0すべてのファイル (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let def_ext = to_wide("txt");
    pick_save_dialog_with_filter(
        owner,
        default_filename,
        "会話ログをテキストファイルとして保存",
        &filter,
        Some(&def_ext),
    )
}

pub(crate) fn confirm_file_offer_dialog(
    owner: HWND,
    peer_name: &str,
    filename: &str,
    file_size: u64,
    sha256_hex: &str,
) -> bool {
    let size_human = format_bytes_human(file_size as usize);
    let sha_short: String = sha256_hex.chars().take(16).collect();
    let msg = format!(
        "{peer_name} からファイル送信の要求があります。\n\n\
         ファイル名: {filename}\n\
         サイズ: {size_human} ({file_size} バイト)\n\
         SHA-256先頭: {sha_short}...\n\n\
         保存先を指定して受信しますか？"
    );
    let w_msg = to_wide(&msg);
    let w_title = to_wide("ファイル受信の確認 - ZeroHop");
    let ret = unsafe {
        MessageBoxW(
            owner,
            w_msg.as_ptr(),
            w_title.as_ptr(),
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
        )
    };
    ret == IDYES
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        APP_VERSION, ModalEditKeyAction, build_about_info_text, classify_modal_edit_message,
        retry_open_clipboard_with,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::VK_TAB;
    use windows_sys::Win32::UI::WindowsAndMessaging::{WM_CHAR, WM_KEYDOWN};

    #[test]
    fn classify_modal_edit_message_handles_multiline_tab_escape_and_ctrl_a() {
        // 複数行 EDIT での Tab / Shift+Tab（Ctrl・Alt 非押下）はフォーカス脱出
        assert_eq!(
            classify_modal_edit_message(
                WM_KEYDOWN,
                usize::from(VK_TAB),
                true,
                true,
                false,
                false,
                false
            ),
            ModalEditKeyAction::EscapeTab { shift: false }
        );
        assert_eq!(
            classify_modal_edit_message(
                WM_KEYDOWN,
                usize::from(VK_TAB),
                true,
                true,
                false,
                true,
                false
            ),
            ModalEditKeyAction::EscapeTab { shift: true }
        );
        // Ctrl や Alt 併用時は脱出しない
        assert_eq!(
            classify_modal_edit_message(
                WM_KEYDOWN,
                usize::from(VK_TAB),
                true,
                true,
                true,
                false,
                false
            ),
            ModalEditKeyAction::PassThrough
        );
        assert_eq!(
            classify_modal_edit_message(
                WM_KEYDOWN,
                usize::from(VK_TAB),
                true,
                true,
                false,
                false,
                true
            ),
            ModalEditKeyAction::PassThrough
        );
        // 単一行 EDIT の Tab は標準ダイアログ処理へ委譲
        assert_eq!(
            classify_modal_edit_message(
                WM_KEYDOWN,
                usize::from(VK_TAB),
                true,
                false,
                false,
                false,
                false
            ),
            ModalEditKeyAction::PassThrough
        );
        // 複数行 EDIT の WM_CHAR(0x09) 抑止
        assert_eq!(
            classify_modal_edit_message(WM_CHAR, 0x09, true, true, false, false, false),
            ModalEditKeyAction::SuppressChar
        );
        // EDIT での Ctrl+A 全選択と WM_CHAR(0x01) 抑止（単一行・複数行の両方）
        assert_eq!(
            classify_modal_edit_message(WM_KEYDOWN, b'A' as usize, true, false, true, false, false),
            ModalEditKeyAction::SelectAll
        );
        assert_eq!(
            classify_modal_edit_message(WM_KEYDOWN, b'A' as usize, true, true, true, false, false),
            ModalEditKeyAction::SelectAll
        );
        assert_eq!(
            classify_modal_edit_message(WM_CHAR, 0x01, true, true, true, false, false),
            ModalEditKeyAction::SuppressChar
        );
        // 非 EDIT コントロールでは何もしない
        assert_eq!(
            classify_modal_edit_message(
                WM_KEYDOWN,
                b'A' as usize,
                false,
                false,
                true,
                false,
                false
            ),
            ModalEditKeyAction::PassThrough
        );
    }

    #[test]
    fn about_info_text_contains_required_fields_only() {
        let info = build_about_info_text();
        assert!(info.contains("ソフトウェア名: ZeroHop"));
        assert!(info.contains(&format!("バージョン: v{APP_VERSION}")));
        assert!(info.contains("ライセンス: MIT License"));
        assert!(info.contains("作成者: NRO / Antigravity"));
        assert!(!info.contains("セキュリティ"));
        assert!(!info.contains("http"));
    }

    #[test]
    fn retry_open_clipboard_with_succeeds_immediately_and_after_transient_locks() {
        let mut calls = 0usize;
        assert!(retry_open_clipboard_with(3, Duration::ZERO, || {
            calls += 1;
            true
        }));
        assert_eq!(calls, 1);

        let mut calls2 = 0usize;
        assert!(retry_open_clipboard_with(3, Duration::ZERO, || {
            calls2 += 1;
            calls2 == 3
        }));
        assert_eq!(calls2, 3);

        let mut calls3 = 0usize;
        assert!(!retry_open_clipboard_with(3, Duration::ZERO, || {
            calls3 += 1;
            false
        }));
        assert_eq!(calls3, 3);
    }

    #[test]
    fn truncate_utf16_boundary_never_splits_surrogate_pairs() {
        // 254 個の ASCII ('a') + サロゲートペア絵文字 '😀' (2 UTF-16 units) -> 上限 255 では絵文字を分断せず 254 units で打ち切る
        let boundary_str = format!("{}😀tail.txt", "a".repeat(254));
        let truncated = super::truncate_utf16_boundary(&boundary_str, 255);
        assert_eq!(truncated.len(), 254);
        assert_eq!(String::from_utf16(&truncated).unwrap(), "a".repeat(254));

        // 253 個の ASCII ('a') + '😀' (2 UTF-16 units) -> ちょうど 255 units で収まる
        let fit_str = format!("{}😀tail.txt", "a".repeat(253));
        let fit = super::truncate_utf16_boundary(&fit_str, 255);
        assert_eq!(fit.len(), 255);
        assert_eq!(
            String::from_utf16(&fit).unwrap(),
            format!("{}😀", "a".repeat(253))
        );
    }
}

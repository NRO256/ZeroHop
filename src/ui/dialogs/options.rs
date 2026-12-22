use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{HWND, LPARAM};
use windows_sys::Win32::UI::Controls::{BST_CHECKED, BST_UNCHECKED, EM_SETSEL};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BM_SETCHECK, BN_CLICKED, CB_ADDSTRING, CB_GETCURSEL, CB_SETCURSEL, CBS_DROPDOWNLIST,
    CreateWindowExW, EN_CHANGE, ES_AUTOHSCROLL, ES_NUMBER, IDCANCEL, IDOK, SendMessageW,
    SetWindowTextW, WM_SETFONT, WS_CHILD, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

use zerohop::domain::model::{MAX_MAX_MEMORY_MB, MIN_MAX_MEMORY_MB};
use zerohop::network::nic::{NicCandidate, discover_ipv4_nics};
use zerohop::storage::config::LocalConfig;
use zerohop::storage::paths::AppPaths;

use super::{
    ModalHandler, ModalSignal, create_button, create_checkbox, create_edit, create_groupbox,
    create_label, create_static, is_checked, run_modal_dialog,
};
use crate::ui::theme::{apply_control_dark_theme, is_dark_mode, is_high_contrast, scale_dpi};
use crate::ui::{read_window_text, to_wide};

const IDC_DLG_OPT_NIC: usize = 4301;
const IDC_DLG_OPT_UDP: usize = 4302;
const IDC_DLG_OPT_TCP: usize = 4303;
const IDC_DLG_OPT_MEM: usize = 4304;
const IDC_DLG_OPT_ERR: usize = 4305;
const IDC_DLG_OPT_AWAY: usize = 4306;
const IDC_DLG_OPT_SOUND_MASTER: usize = 4307;
const IDC_DLG_OPT_SOUND_LOGIN: usize = 4308;
const IDC_DLG_OPT_SOUND_PEER: usize = 4309;
const IDC_DLG_OPT_SOUND_MSG: usize = 4310;
const IDC_DLG_OPT_HIDE_PREVIEW: usize = 4312;
const IDC_DLG_OPT_LOCK_LOGOUT: usize = 4313;
const IDC_DLG_OPT_UIA_ANNOUNCE: usize = 4314;
const IDC_DLG_OPT_RESET: usize = 4315;

/// ウェルノウンポート（1〜1023）が指定された場合の注意メッセージを返す。
pub(crate) fn check_port_warnings(udp_port: u16, tcp_port: u16) -> Option<String> {
    let udp_well_known = (1..=1023).contains(&udp_port);
    let tcp_well_known = (1..=1023).contains(&tcp_port);
    match (udp_well_known, tcp_well_known) {
        (true, true) => Some(
            "注意: UDP/TCPポートに 1〜1023 が指定されています。環境により権限不足や競合で確保できない場合があります。"
                .to_string(),
        ),
        (true, false) => Some(
            "注意: UDPポートに 1〜1023 が指定されています。環境により権限不足等で確保できない場合があります。"
                .to_string(),
        ),
        (false, true) => Some(
            "注意: TCPポートに 1〜1023 が指定されています。環境により権限不足等で確保できない場合があります。"
                .to_string(),
        ),
        (false, false) => None,
    }
}

fn parse_u16_in_range(
    hwnd_field: HWND,
    hwnd_err: HWND,
    min: u16,
    max: u16,
    label: &str,
    unit: &str,
) -> Option<u16> {
    let raw = read_window_text(hwnd_field);
    let parsed = raw.trim().parse::<u16>().ok();
    match parsed {
        Some(v) if (min..=max).contains(&v) => Some(v),
        _ => {
            let msg = to_wide(&format!(
                "{label}は {min}〜{max}{unit} の範囲で指定してください。"
            ));
            unsafe {
                SetWindowTextW(hwnd_err, msg.as_ptr());
                SetFocus(hwnd_field);
                SendMessageW(hwnd_field, EM_SETSEL, 0, -1);
            }
            None
        }
    }
}

fn resolve_nic_selection_ip(
    nics: &[NicCandidate],
    previous_preferred: Option<&str>,
    sel: isize,
) -> Option<String> {
    if sel <= 0 {
        return None;
    }
    let idx = (sel as usize) - 1;
    if let Some(nic) = nics.get(idx) {
        Some(nic.ip.to_string())
    } else if idx == nics.len() {
        previous_preferred.map(ToString::to_string)
    } else {
        None
    }
}

struct OptionsHandler {
    current_cfg: LocalConfig,
    nics: Vec<NicCandidate>,
    hwnd_nic: HWND,
    hwnd_udp: HWND,
    hwnd_tcp: HWND,
    hwnd_mem: HWND,
    hwnd_away: HWND,
    hwnd_lock_logout: HWND,
    hwnd_sound_master: HWND,
    hwnd_sound_login: HWND,
    hwnd_sound_peer: HWND,
    hwnd_sound_msg: HWND,
    hwnd_hide_preview: HWND,
    hwnd_uia_announce: HWND,
    hwnd_err: HWND,
    result: Option<LocalConfig>,
}

impl OptionsHandler {
    fn sync_sound_sub_controls(&self) {
        let master_on = i32::from(is_checked(self.hwnd_sound_master));
        unsafe {
            EnableWindow(self.hwnd_sound_login, master_on);
            EnableWindow(self.hwnd_sound_peer, master_on);
            EnableWindow(self.hwnd_sound_msg, master_on);
        }
    }

    fn apply_defaults(&self) {
        let def = LocalConfig::default();
        let fields = [
            (self.hwnd_udp, def.udp_port.to_string()),
            (self.hwnd_tcp, def.tcp_port.to_string()),
            (self.hwnd_mem, def.max_memory_mb.to_string()),
            (self.hwnd_away, def.auto_away_minutes.to_string()),
            (
                self.hwnd_lock_logout,
                def.auto_logout_on_lock_minutes.to_string(),
            ),
        ];
        unsafe {
            SendMessageW(self.hwnd_nic, CB_SETCURSEL, 0, 0);
            for (hwnd, val) in fields {
                let w = to_wide(&val);
                SetWindowTextW(hwnd, w.as_ptr());
            }
            for (hwnd, checked) in [
                (self.hwnd_sound_master, def.sound_enabled),
                (self.hwnd_sound_login, def.sound_on_login_logout),
                (self.hwnd_sound_peer, def.sound_on_peer_presence),
                (self.hwnd_sound_msg, def.sound_on_message),
                (self.hwnd_hide_preview, def.hide_notification_preview),
                (self.hwnd_uia_announce, def.uia_announce_incoming),
            ] {
                SendMessageW(
                    hwnd,
                    BM_SETCHECK,
                    if checked { BST_CHECKED } else { BST_UNCHECKED } as usize,
                    0,
                );
            }
        }
        self.sync_sound_sub_controls();
        let notice = to_wide("既定値を入力欄に反映しました。「保存」で確定します。");
        unsafe {
            SetWindowTextW(self.hwnd_err, notice.as_ptr());
        }
    }

    fn update_port_warning_or_clear(&self) {
        let udp = read_window_text(self.hwnd_udp).trim().parse::<u16>().ok();
        let tcp = read_window_text(self.hwnd_tcp).trim().parse::<u16>().ok();
        let msg = match (udp, tcp) {
            (Some(u), Some(t)) => check_port_warnings(u, t).unwrap_or_default(),
            (Some(u), None) => check_port_warnings(u, 45101).unwrap_or_default(),
            (None, Some(t)) => check_port_warnings(45100, t).unwrap_or_default(),
            (None, None) => String::new(),
        };
        let w = to_wide(&msg);
        unsafe {
            SetWindowTextW(self.hwnd_err, w.as_ptr());
        }
    }
}

impl ModalHandler for OptionsHandler {
    fn on_command(&mut self, _dlg: HWND, id: usize, code: u32) -> ModalSignal {
        if code == EN_CHANGE
            && matches!(
                id,
                IDC_DLG_OPT_UDP
                    | IDC_DLG_OPT_TCP
                    | IDC_DLG_OPT_MEM
                    | IDC_DLG_OPT_AWAY
                    | IDC_DLG_OPT_LOCK_LOGOUT
            )
        {
            self.update_port_warning_or_clear();
            return ModalSignal::Continue;
        }
        if code != BN_CLICKED && id != IDOK as usize && id != IDCANCEL as usize {
            return ModalSignal::Continue;
        }
        if id == IDC_DLG_OPT_SOUND_MASTER {
            self.sync_sound_sub_controls();
            return ModalSignal::Continue;
        }
        if id == IDC_DLG_OPT_RESET {
            self.apply_defaults();
            return ModalSignal::Continue;
        }
        if id == IDOK as usize {
            let Some(udp_port) =
                parse_u16_in_range(self.hwnd_udp, self.hwnd_err, 1, u16::MAX, "UDPポート", "")
            else {
                return ModalSignal::Continue;
            };
            let Some(tcp_port) =
                parse_u16_in_range(self.hwnd_tcp, self.hwnd_err, 1, u16::MAX, "TCPポート", "")
            else {
                return ModalSignal::Continue;
            };
            let Some(mem_mb) = parse_u16_in_range(
                self.hwnd_mem,
                self.hwnd_err,
                MIN_MAX_MEMORY_MB,
                MAX_MAX_MEMORY_MB,
                "会話メモリ上限",
                " MiB",
            ) else {
                return ModalSignal::Continue;
            };
            let Some(away_mins) =
                parse_u16_in_range(self.hwnd_away, self.hwnd_err, 0, 60, "自動離席時間", " 分")
            else {
                return ModalSignal::Continue;
            };
            let Some(lock_logout_mins) = parse_u16_in_range(
                self.hwnd_lock_logout,
                self.hwnd_err,
                0,
                240,
                "ロック中自動ログアウト",
                " 分",
            ) else {
                return ModalSignal::Continue;
            };

            let sel = unsafe { SendMessageW(self.hwnd_nic, CB_GETCURSEL, 0, 0) };
            let preferred_nic_ip = resolve_nic_selection_ip(
                &self.nics,
                self.current_cfg.preferred_nic_ip.as_deref(),
                sel,
            );

            let mut next = self.current_cfg.clone();
            next.udp_port = udp_port;
            next.tcp_port = tcp_port;
            next.max_memory_mb = mem_mb;
            next.preferred_nic_ip = preferred_nic_ip;
            next.auto_away_minutes = away_mins;
            next.auto_logout_on_lock_minutes = lock_logout_mins;
            next.sound_enabled = is_checked(self.hwnd_sound_master);
            next.sound_on_login_logout = is_checked(self.hwnd_sound_login);
            next.sound_on_peer_presence = is_checked(self.hwnd_sound_peer);
            next.sound_on_message = is_checked(self.hwnd_sound_msg);
            next.hide_notification_preview = is_checked(self.hwnd_hide_preview);
            next.uia_announce_incoming = is_checked(self.hwnd_uia_announce);
            next.sanitize();
            self.result = Some(next);
            ModalSignal::Close
        } else if id == IDCANCEL as usize {
            self.result = None;
            ModalSignal::Close
        } else {
            ModalSignal::Continue
        }
    }
}

pub(crate) fn show_options_dialog(
    parent: HWND,
    current_cfg: &LocalConfig,
    paths: &AppPaths,
    dpi: u32,
) -> Option<LocalConfig> {
    let nics = discover_ipv4_nics();
    let writable = paths.is_base_dir_writable();
    let persist_note = if writable {
        "設定は config.json に保存されます（表示名・パスワード・履歴は保存しません）。"
    } else {
        "読み取り専用フォルダのため設定ファイルは書き込まれず、このセッションのみ反映されます。"
    };
    let cfg_clone = current_cfg.clone();

    let res = run_modal_dialog(
        parent,
        "オプション設定 - ZeroHop",
        580,
        680,
        dpi,
        |dlg, hinst, ui_font, _| {
            let s = |v| scale_dpi(v, dpi);
            // セクション1: ネットワーク設定
            let _grp_net = create_groupbox(
                dlg,
                hinst,
                ui_font,
                "ネットワーク設定",
                (s(16), s(12), s(532), s(148)),
            );
            let _lbl_nic = create_label(
                dlg,
                hinst,
                ui_font,
                0,
                "使用ネットワークアダプタ (NIC)(&N):",
                (s(30), s(36), s(504), s(20)),
            );
            let cb_cls = to_wide("COMBOBOX");
            let hwnd_nic = unsafe {
                CreateWindowExW(
                    0,
                    cb_cls.as_ptr(),
                    null(),
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | (CBS_DROPDOWNLIST as u32),
                    s(30),
                    s(58),
                    s(504),
                    s(200),
                    dlg,
                    IDC_DLG_OPT_NIC as _,
                    hinst,
                    null_mut(),
                )
            };
            let hc = is_high_contrast();
            if is_dark_mode(hc) {
                apply_control_dark_theme(hwnd_nic, hc, true);
            }
            unsafe {
                SendMessageW(hwnd_nic, WM_SETFONT, ui_font as usize, 1);
                let auto_w = to_wide("自動選択（物理NIC優先）");
                SendMessageW(hwnd_nic, CB_ADDSTRING, 0, auto_w.as_ptr() as LPARAM);
                let mut selected_idx: usize = 0;
                for (i, nic) in nics.iter().enumerate() {
                    let vtag = if nic.is_virtual { " [仮想]" } else { "" };
                    let label = format!("{} ({}){vtag}", nic.friendly_name, nic.ip);
                    let w = to_wide(&label);
                    SendMessageW(hwnd_nic, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
                    if cfg_clone.preferred_nic_ip.as_deref() == Some(&nic.ip.to_string()) {
                        selected_idx = i + 1;
                    }
                }
                if selected_idx == 0
                    && let Some(saved_ip) = cfg_clone.preferred_nic_ip.as_deref()
                {
                    let label = format!("現在の指定を維持 ({saved_ip} - 未接続)");
                    let w = to_wide(&label);
                    SendMessageW(hwnd_nic, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
                    selected_idx = nics.len() + 1;
                }
                SendMessageW(hwnd_nic, CB_SETCURSEL, selected_idx, 0);
            }

            let _lbl_udp = create_label(
                dlg,
                hinst,
                ui_font,
                0,
                "UDP 検出ポート(&U):",
                (s(30), s(96), s(244), s(20)),
            );
            let hwnd_udp = create_edit(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_OPT_UDP,
                &cfg_clone.udp_port.to_string(),
                (ES_AUTOHSCROLL as u32) | (ES_NUMBER as u32),
                (s(30), s(118), s(160), s(26)),
            );

            let _lbl_tcp = create_label(
                dlg,
                hinst,
                ui_font,
                0,
                "TCP 通信ポート(&T):",
                (s(290), s(96), s(244), s(20)),
            );
            let hwnd_tcp = create_edit(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_OPT_TCP,
                &cfg_clone.tcp_port.to_string(),
                (ES_AUTOHSCROLL as u32) | (ES_NUMBER as u32),
                (s(290), s(118), s(160), s(26)),
            );

            // セクション2: セッション・自動制御
            let _grp_session = create_groupbox(
                dlg,
                hinst,
                ui_font,
                "セッション・自動制御",
                (s(16), s(168), s(532), s(144)),
            );
            let _lbl_mem = create_label(
                dlg,
                hinst,
                ui_font,
                0,
                "会話メモリ上限 (4〜32 MiB)(&M):",
                (s(30), s(192), s(244), s(20)),
            );
            let hwnd_mem = create_edit(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_OPT_MEM,
                &cfg_clone.max_memory_mb.to_string(),
                (ES_AUTOHSCROLL as u32) | (ES_NUMBER as u32),
                (s(30), s(214), s(120), s(26)),
            );

            let _lbl_away = create_label(
                dlg,
                hinst,
                ui_font,
                0,
                "自動離席 (分, 0で無効)(&A):",
                (s(290), s(192), s(244), s(20)),
            );
            let hwnd_away = create_edit(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_OPT_AWAY,
                &cfg_clone.auto_away_minutes.to_string(),
                (ES_AUTOHSCROLL as u32) | (ES_NUMBER as u32),
                (s(290), s(214), s(120), s(26)),
            );

            let _lbl_lock_logout = create_label(
                dlg,
                hinst,
                ui_font,
                0,
                "ロック中自動ログアウト (分, 0で無効)(&L):",
                (s(30), s(250), s(504), s(20)),
            );
            let hwnd_lock_logout = create_edit(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_OPT_LOCK_LOGOUT,
                &cfg_clone.auto_logout_on_lock_minutes.to_string(),
                (ES_AUTOHSCROLL as u32) | (ES_NUMBER as u32),
                (s(30), s(272), s(120), s(26)),
            );

            // セクション3: 通知・アクセシビリティ
            let _grp_notify = create_groupbox(
                dlg,
                hinst,
                ui_font,
                "通知・アクセシビリティ",
                (s(16), s(320), s(532), s(192)),
            );
            let hwnd_sound_master = create_checkbox(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_OPT_SOUND_MASTER,
                "効果音・通知音を有効にする(&S)",
                cfg_clone.sound_enabled,
                (s(30), s(344), s(504), s(22)),
            );
            let hwnd_sound_login = create_checkbox(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_OPT_SOUND_LOGIN,
                "ログイン・ログアウト／終了音を鳴らす",
                cfg_clone.sound_on_login_logout,
                (s(48), s(370), s(486), s(22)),
            );
            let hwnd_sound_peer = create_checkbox(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_OPT_SOUND_PEER,
                "他ピアの参加・退出音を鳴らす",
                cfg_clone.sound_on_peer_presence,
                (s(48), s(396), s(486), s(22)),
            );
            let hwnd_sound_msg = create_checkbox(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_OPT_SOUND_MSG,
                "新着メッセージ通知音を鳴らす",
                cfg_clone.sound_on_message,
                (s(48), s(422), s(486), s(22)),
            );
            let hwnd_hide_preview = create_checkbox(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_OPT_HIDE_PREVIEW,
                "新着通知で送信者・本文プレビューを隠す(&P)",
                cfg_clone.hide_notification_preview,
                (s(30), s(452), s(504), s(22)),
            );
            let hwnd_uia_announce = create_checkbox(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_OPT_UIA_ANNOUNCE,
                "新着メッセージをスクリーンリーダーで自動読み上げ(&R)",
                cfg_clone.uia_announce_incoming,
                (s(30), s(478), s(504), s(22)),
            );

            let _lbl_note = create_static(
                dlg,
                hinst,
                ui_font,
                0,
                persist_note,
                (s(16), s(520), s(532), s(34)),
            );
            let hwnd_err = create_static(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_OPT_ERR,
                "",
                (s(16), s(556), s(532), s(34)),
            );

            let _btn_reset = create_button(
                dlg,
                hinst,
                ui_font,
                IDC_DLG_OPT_RESET,
                "既定値に戻す(&D)",
                false,
                (s(16), s(598), s(156), s(30)),
            );
            let _btn_ok = create_button(
                dlg,
                hinst,
                ui_font,
                IDOK as usize,
                "保存(&O)",
                true,
                (s(338), s(598), s(100), s(30)),
            );
            let _btn_cancel = create_button(
                dlg,
                hinst,
                ui_font,
                IDCANCEL as usize,
                "キャンセル",
                false,
                (s(448), s(598), s(100), s(30)),
            );

            let handler = OptionsHandler {
                current_cfg: cfg_clone,
                nics,
                hwnd_nic,
                hwnd_udp,
                hwnd_tcp,
                hwnd_mem,
                hwnd_away,
                hwnd_lock_logout,
                hwnd_sound_master,
                hwnd_sound_login,
                hwnd_sound_peer,
                hwnd_sound_msg,
                hwnd_hide_preview,
                hwnd_uia_announce,
                hwnd_err,
                result: None,
            };
            handler.sync_sound_sub_controls();
            handler.update_port_warning_or_clear();
            (handler, hwnd_nic)
        },
    );
    res.result
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn sample_nic(ip: Ipv4Addr) -> NicCandidate {
        NicCandidate {
            if_index: 1,
            friendly_name: "Ethernet".to_string(),
            description: "Ethernet Adapter".to_string(),
            ip,
            prefix_len: 24,
            broadcast: Ipv4Addr::new(192, 168, 1, 255),
            if_type: 6,
            has_ipv4_gateway: true,
            is_virtual: false,
        }
    }

    #[test]
    fn resolve_nic_selection_ip_preserves_offline_preferred_nic() {
        let nics = vec![sample_nic(Ipv4Addr::new(192, 168, 1, 10))];
        assert_eq!(resolve_nic_selection_ip(&nics, Some("10.0.0.5"), 0), None);
        assert_eq!(
            resolve_nic_selection_ip(&nics, Some("10.0.0.5"), 1),
            Some("192.168.1.10".to_string())
        );
        // 検出一覧外の既存指定選択肢 (index = nics.len() + 1) を選んだまま保存しても値が保持される
        assert_eq!(
            resolve_nic_selection_ip(&nics, Some("10.0.0.5"), 2),
            Some("10.0.0.5".to_string())
        );
    }

    #[test]
    fn check_port_warnings_flags_well_known_ports_only() {
        assert_eq!(check_port_warnings(45100, 45101), None);
        assert_eq!(check_port_warnings(1024, 1024), None);
        assert!(check_port_warnings(80, 45101).unwrap().contains("UDP"));
        assert!(check_port_warnings(45100, 443).unwrap().contains("TCP"));
        assert!(check_port_warnings(53, 80).unwrap().contains("UDP/TCP"));
        assert_eq!(check_port_warnings(0, 45101), None);
    }
}

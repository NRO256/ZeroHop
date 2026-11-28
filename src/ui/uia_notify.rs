use std::ffi::c_void;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HWND, S_OK, SysAllocString, SysFreeString};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use zeroize::Zeroize;

const NOTIFICATION_KIND_ACTION_COMPLETED: i32 = 4;
const NOTIFICATION_PROCESSING_MOST_RECENT: i32 = 3;
const MAX_ANNOUNCE_CHARS: usize = 300;
const ALERT_MIN_INTERVAL_MS: u64 = 1_500;
const ALERT_DEDUP_INTERVAL_MS: u64 = 5_000;

/// 重要エラー・警告・転送結果の UIA 通知が短時間に連続・重複発火するのを抑止するレート制限器。
pub(crate) struct UiaAlertLimiter {
    min_interval: Duration,
    dedup_interval: Duration,
    last_announced_at: Option<Instant>,
    last_text: String,
}

impl UiaAlertLimiter {
    pub(crate) fn new() -> Self {
        Self::with_intervals(
            Duration::from_millis(ALERT_MIN_INTERVAL_MS),
            Duration::from_millis(ALERT_DEDUP_INTERVAL_MS),
        )
    }

    pub(crate) fn with_intervals(min_interval: Duration, dedup_interval: Duration) -> Self {
        Self {
            min_interval,
            dedup_interval,
            last_announced_at: None,
            last_text: String::new(),
        }
    }

    pub(crate) fn should_announce(&mut self, text: &str, now: Instant) -> bool {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Some(prev) = self.last_announced_at {
            let elapsed = now.saturating_duration_since(prev);
            if elapsed < self.min_interval {
                return false;
            }
            if self.last_text == trimmed && elapsed < self.dedup_interval {
                return false;
            }
        }
        self.last_announced_at = Some(now);
        self.last_text.zeroize();
        self.last_text = trimmed.to_string();
        true
    }

    pub(crate) fn clear(&mut self) {
        self.last_announced_at = None;
        self.last_text.zeroize();
    }
}

impl Default for UiaAlertLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for UiaAlertLimiter {
    fn drop(&mut self) {
        self.clear();
    }
}

type UiaClientsAreListeningFn = unsafe extern "system" fn() -> i32;
type UiaHostProviderFromHwndFn =
    unsafe extern "system" fn(hwnd: HWND, pp_provider: *mut *mut c_void) -> i32;
type UiaRaiseNotificationEventFn = unsafe extern "system" fn(
    provider: *mut c_void,
    notification_kind: i32,
    notification_processing: i32,
    display_string: *const u16,
    activity_id: *const u16,
) -> i32;

struct UiaApi {
    clients_are_listening: UiaClientsAreListeningFn,
    host_provider_from_hwnd: UiaHostProviderFromHwndFn,
    raise_notification_event: UiaRaiseNotificationEventFn,
}

static UIA_API: OnceLock<Option<UiaApi>> = OnceLock::new();

fn load_uia_api() -> Option<&'static UiaApi> {
    UIA_API
        .get_or_init(|| {
            let dll_w: Vec<u16> = "UIAutomationCore.dll\0".encode_utf16().collect();
            // SAFETY: 固定の System32 DLL 名を LOAD_LIBRARY_SEARCH_SYSTEM32 で安全に読み込む。
            let hmod = unsafe {
                LoadLibraryExW(
                    dll_w.as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_SYSTEM32,
                )
            };
            if hmod.is_null() {
                return None;
            }
            // SAFETY: UIAutomationCore.dll から公開関数シンボルを取得する。
            unsafe {
                let p_listening = GetProcAddress(hmod, c"UiaClientsAreListening".as_ptr().cast())?;
                let p_host = GetProcAddress(hmod, c"UiaHostProviderFromHwnd".as_ptr().cast())?;
                let p_raise = GetProcAddress(hmod, c"UiaRaiseNotificationEvent".as_ptr().cast())?;
                Some(UiaApi {
                    clients_are_listening: std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        UiaClientsAreListeningFn,
                    >(p_listening),
                    host_provider_from_hwnd: std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        UiaHostProviderFromHwndFn,
                    >(p_host),
                    raise_notification_event: std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        UiaRaiseNotificationEventFn,
                    >(p_raise),
                })
            }
        })
        .as_ref()
}

struct ProviderGuard(*mut c_void);

impl Drop for ProviderGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: IRawElementProviderSimple は IUnknown を継承しており、vtable[2] は Release。
            unsafe {
                let vtbl = *(self.0 as *const *const *const c_void);
                let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(*vtbl.add(2));
                release(self.0);
            }
        }
    }
}

struct Bstr(*const u16);

impl Bstr {
    fn new(text: &str) -> Option<Self> {
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: NULL 終端済み UTF-16 スライスから BSTR を割り当てる。
        let ptr = unsafe { SysAllocString(wide.as_ptr()) };
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }
}

impl Drop for Bstr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: SysAllocString で割り当てた BSTR を解放する。
            unsafe {
                SysFreeString(self.0);
            }
        }
    }
}

fn format_announcement_text(text: &str) -> String {
    let normalized: String = text
        .chars()
        .map(|ch| match ch {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .take(MAX_ANNOUNCE_CHARS)
        .collect();
    normalized.trim().to_string()
}

fn announce_uia_with_activity(hwnd: HWND, text: &str, activity_id_str: &str) {
    if hwnd.is_null() {
        return;
    }
    let clean = format_announcement_text(text);
    if clean.is_empty() {
        return;
    }
    let Some(api) = load_uia_api() else {
        return;
    };
    // SAFETY: UIA クライアントが待機中かを確認し、待機時のみホストプロバイダ経由で通知を発火する。
    unsafe {
        if (api.clients_are_listening)() == 0 {
            return;
        }
        let mut provider: *mut c_void = std::ptr::null_mut();
        if (api.host_provider_from_hwnd)(hwnd, &mut provider) != S_OK || provider.is_null() {
            return;
        }
        let _guard = ProviderGuard(provider);
        let Some(display) = Bstr::new(&clean) else {
            return;
        };
        let Some(activity_id) = Bstr::new(activity_id_str) else {
            return;
        };
        let _ = (api.raise_notification_event)(
            provider,
            NOTIFICATION_KIND_ACTION_COMPLETED,
            NOTIFICATION_PROCESSING_MOST_RECENT,
            display.0,
            activity_id.0,
        );
    }
}

pub(crate) fn announce_uia_notification(hwnd: HWND, text: &str) {
    announce_uia_with_activity(hwnd, text, "ZeroHop.IncomingMessage");
}

pub(crate) fn announce_uia_alert(hwnd: HWND, text: &str) {
    announce_uia_with_activity(hwnd, text, "ZeroHop.ImportantAlert");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_announcement_text_strips_controls_and_truncates() {
        let raw = "Alice:\r\nこんにちは\tテスト\x07";
        assert_eq!(format_announcement_text(raw), "Alice:  こんにちは テスト");

        let long = "あ".repeat(MAX_ANNOUNCE_CHARS + 50);
        assert_eq!(
            format_announcement_text(&long).chars().count(),
            MAX_ANNOUNCE_CHARS
        );
    }

    #[test]
    fn announce_uia_notification_noop_on_null_hwnd_or_empty() {
        announce_uia_notification(std::ptr::null_mut(), "test");
        announce_uia_notification(std::ptr::null_mut(), "");
        announce_uia_alert(std::ptr::null_mut(), "alert");
    }

    #[test]
    fn uia_alert_limiter_enforces_cooldown_dedup_and_clear() {
        let mut limiter = UiaAlertLimiter::with_intervals(
            Duration::from_millis(1000),
            Duration::from_millis(5000),
        );
        let t0 = Instant::now();

        assert!(!limiter.should_announce("   ", t0));
        assert!(limiter.should_announce("警告A", t0));
        // クールダウン中は別文言でも抑止
        assert!(!limiter.should_announce("警告B", t0 + Duration::from_millis(500)));
        // クールダウン経過後は別文言を許可
        assert!(limiter.should_announce("警告B", t0 + Duration::from_millis(1200)));
        // 同一文言は重複抑止ウィンドウ内なら抑止
        assert!(!limiter.should_announce("警告B", t0 + Duration::from_millis(3000)));
        // 重複抑止ウィンドウ経過後は再通知可能
        assert!(limiter.should_announce("警告B", t0 + Duration::from_millis(6500)));

        limiter.clear();
        assert!(limiter.last_text.is_empty());
        assert!(limiter.should_announce("警告B", t0 + Duration::from_millis(6600)));
    }
}

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::domain::model::{
    DEFAULT_TCP_PORT, DEFAULT_UDP_PORT, MAX_MAX_MEMORY_MB, MIN_MAX_MEMORY_MB,
};
use crate::storage::StorageError;
use crate::storage::paths::AppPaths;

static SAVE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
pub const MAX_CONFIG_FILE_BYTES: u64 = 64 * 1024;

/// ディスク設定ファイル（config.json — 非機密動作設定のみ）
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(default)]
pub struct LocalConfig {
    pub udp_port: u16,
    pub tcp_port: u16,
    pub preferred_nic_ip: Option<String>,
    pub max_memory_mb: u16,
    pub sound_enabled: bool,
    pub sound_on_login_logout: bool,
    pub sound_on_peer_presence: bool,
    pub sound_on_message: bool,
    pub hide_notification_preview: bool,
    pub auto_away_minutes: u16,
    pub uia_announce_incoming: bool,
    pub auto_logout_on_lock_minutes: u16,
    pub window_x: Option<i32>,
    pub window_y: Option<i32>,
    pub window_width: Option<i32>,
    pub window_height: Option<i32>,
    pub window_maximized: bool,
    pub peer_pane_width: Option<i32>,
}

impl Default for LocalConfig {
    fn default() -> Self {
        Self {
            udp_port: DEFAULT_UDP_PORT,
            tcp_port: DEFAULT_TCP_PORT,
            preferred_nic_ip: None,
            max_memory_mb: 16,
            sound_enabled: true,
            sound_on_login_logout: true,
            sound_on_peer_presence: true,
            sound_on_message: true,
            hide_notification_preview: false,
            auto_away_minutes: 5,
            uia_announce_incoming: true,
            auto_logout_on_lock_minutes: 30,
            window_x: None,
            window_y: None,
            window_width: None,
            window_height: None,
            window_maximized: false,
            peer_pane_width: None,
        }
    }
}

impl LocalConfig {
    pub fn sanitize(&mut self) {
        if self.udp_port == 0 {
            self.udp_port = DEFAULT_UDP_PORT;
        }
        if self.tcp_port == 0 {
            self.tcp_port = DEFAULT_TCP_PORT;
        }
        self.max_memory_mb = self
            .max_memory_mb
            .clamp(MIN_MAX_MEMORY_MB, MAX_MAX_MEMORY_MB);
        self.auto_away_minutes = self.auto_away_minutes.min(60);
        self.auto_logout_on_lock_minutes = self.auto_logout_on_lock_minutes.min(240);

        self.preferred_nic_ip = self
            .preferred_nic_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.parse::<IpAddr>().is_ok())
            .map(ToString::to_string);

        self.window_width = self.window_width.map(|w| w.clamp(720, 7680));
        self.window_height = self.window_height.map(|h| h.clamp(500, 4320));
        self.peer_pane_width = self.peer_pane_width.map(|w| w.clamp(160, 600));
    }

    pub fn max_total_log_bytes(&self) -> usize {
        usize::from(
            self.max_memory_mb
                .clamp(MIN_MAX_MEMORY_MB, MAX_MAX_MEMORY_MB),
        ) * 1024
            * 1024
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigLoadResult {
    Loaded(LocalConfig),
    NotFoundUsingDefault(LocalConfig),
    CorruptedUsingDefault { config: LocalConfig, reason: String },
}

impl ConfigLoadResult {
    pub fn config(&self) -> &LocalConfig {
        match self {
            Self::Loaded(cfg)
            | Self::NotFoundUsingDefault(cfg)
            | Self::CorruptedUsingDefault { config: cfg, .. } => cfg,
        }
    }

    pub fn into_config(self) -> LocalConfig {
        match self {
            Self::Loaded(cfg)
            | Self::NotFoundUsingDefault(cfg)
            | Self::CorruptedUsingDefault { config: cfg, .. } => cfg,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSaveOutcome {
    Saved,
    SkippedReadOnly { reason: String },
}

fn is_readonly_or_permission_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
    )
}

pub fn load_config(paths: &AppPaths) -> ConfigLoadResult {
    let config_path = paths.config_path();
    let file = match File::open(&config_path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return ConfigLoadResult::NotFoundUsingDefault(LocalConfig::default());
        }
        Err(err) => {
            return ConfigLoadResult::CorruptedUsingDefault {
                config: LocalConfig::default(),
                reason: format!("設定ファイル読込エラー: {err}"),
            };
        }
    };
    let mut raw_bytes = Vec::new();
    if let Err(err) = file
        .take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_end(&mut raw_bytes)
    {
        return ConfigLoadResult::CorruptedUsingDefault {
            config: LocalConfig::default(),
            reason: format!("設定ファイル読込エラー: {err}"),
        };
    }
    if raw_bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return ConfigLoadResult::CorruptedUsingDefault {
            config: LocalConfig::default(),
            reason: format!(
                "設定ファイルサイズが上限（{MAX_CONFIG_FILE_BYTES} バイト）を超過しています"
            ),
        };
    }
    let content = match String::from_utf8(raw_bytes) {
        Ok(text) => text,
        Err(err) => {
            return ConfigLoadResult::CorruptedUsingDefault {
                config: LocalConfig::default(),
                reason: format!("設定ファイルUTF-8変換エラー: {err}"),
            };
        }
    };

    match serde_json::from_str::<LocalConfig>(content.strip_prefix('\u{FEFF}').unwrap_or(&content))
    {
        Ok(mut cfg) => {
            cfg.sanitize();
            ConfigLoadResult::Loaded(cfg)
        }
        Err(err) => ConfigLoadResult::CorruptedUsingDefault {
            config: LocalConfig::default(),
            reason: format!("設定JSON解析失敗: {err}"),
        },
    }
}

fn rename_with_sharing_retry(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    let delays_ms = [20u64, 40, 80];
    let mut attempt = 0usize;
    loop {
        match std::fs::rename(src, dst) {
            Ok(()) => return Ok(()),
            Err(err) => {
                let retryable = matches!(err.raw_os_error(), Some(32 | 33));
                if retryable && attempt < delays_ms.len() {
                    std::thread::sleep(Duration::from_millis(delays_ms[attempt]));
                    attempt += 1;
                    continue;
                }
                return Err(err);
            }
        }
    }
}

pub fn save_config(
    paths: &AppPaths,
    config: &LocalConfig,
) -> Result<ConfigSaveOutcome, StorageError> {
    let mut sanitized = config.clone();
    sanitized.sanitize();
    let json = serde_json::to_string_pretty(&sanitized)?;

    let config_path = paths.config_path();
    if let Ok(meta) = std::fs::metadata(&config_path)
        && meta.permissions().readonly()
    {
        return Ok(ConfigSaveOutcome::SkippedReadOnly {
            reason: "config.json が読み取り専用のため保存をスキップしました".to_string(),
        });
    }

    let seq = SAVE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path =
        paths
            .base_dir()
            .join(format!(".config.json.tmp.{}.{}", std::process::id(), seq));

    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
    {
        Ok(f) => f,
        Err(err) if is_readonly_or_permission_error(&err) => {
            return Ok(ConfigSaveOutcome::SkippedReadOnly {
                reason: format!("書き込み不可フォルダのため保存をスキップしました: {err}"),
            });
        }
        Err(err) => return Err(StorageError::Io(err)),
    };

    if let Err(err) = file
        .write_all(json.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        if is_readonly_or_permission_error(&err) {
            return Ok(ConfigSaveOutcome::SkippedReadOnly {
                reason: format!("書き込み不可のため保存をスキップしました: {err}"),
            });
        }
        return Err(StorageError::Io(err));
    }
    drop(file);

    match rename_with_sharing_retry(&tmp_path, &config_path) {
        Ok(()) => Ok(ConfigSaveOutcome::Saved),
        Err(err) if is_readonly_or_permission_error(&err) => {
            let _ = std::fs::remove_file(&tmp_path);
            Ok(ConfigSaveOutcome::SkippedReadOnly {
                reason: format!("読み取り専用のため保存をスキップしました: {err}"),
            })
        }
        Err(err) => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(StorageError::Io(err))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static CONFIG_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(name: &str) -> PathBuf {
        let seq = CONFIG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "zhop_config_test_{name}_{}_{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn missing_config_returns_default_without_creating_file() {
        let dir = temp_test_dir("missing");
        let paths = AppPaths::from_base_dir(dir.clone());
        let res = load_config(&paths);
        assert_eq!(
            res,
            ConfigLoadResult::NotFoundUsingDefault(LocalConfig::default())
        );
        assert!(!paths.config_path().exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_and_out_of_range_config_uses_serde_default_and_sanitize() {
        let dir = temp_test_dir("partial");
        let paths = AppPaths::from_base_dir(dir.clone());
        std::fs::write(
            paths.config_path(),
            r#"{"udp_port": 0, "max_memory_mb": 999, "preferred_nic_ip": "not-an-ip", "send_on_enter": true}"#,
        )
        .unwrap();

        let res = load_config(&paths);
        match res {
            ConfigLoadResult::Loaded(cfg) => {
                assert_eq!(cfg.udp_port, DEFAULT_UDP_PORT);
                assert_eq!(cfg.tcp_port, DEFAULT_TCP_PORT);
                assert_eq!(cfg.max_memory_mb, MAX_MAX_MEMORY_MB);
                assert_eq!(cfg.preferred_nic_ip, None);
                assert!(cfg.sound_enabled);
            }
            other => panic!("unexpected result: {other:?}"),
        }

        std::fs::write(paths.config_path(), "{ invalid json").unwrap();
        let corrupt = load_config(&paths);
        assert!(matches!(
            corrupt,
            ConfigLoadResult::CorruptedUsingDefault { .. }
        ));

        let oversized = " ".repeat((MAX_CONFIG_FILE_BYTES as usize) + 1);
        std::fs::write(paths.config_path(), oversized).unwrap();
        let oversized_res = load_config(&paths);
        assert!(matches!(
            oversized_res,
            ConfigLoadResult::CorruptedUsingDefault { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_config_writes_non_secret_fields_and_skips_readonly_file() {
        let dir = temp_test_dir("save_ro");
        let paths = AppPaths::from_base_dir(dir.clone());
        let cfg = LocalConfig {
            udp_port: 45200,
            tcp_port: 45201,
            preferred_nic_ip: Some("192.168.1.20".to_string()),
            max_memory_mb: 8,
            ..LocalConfig::default()
        };

        assert_eq!(save_config(&paths, &cfg).unwrap(), ConfigSaveOutcome::Saved);
        let raw = std::fs::read_to_string(paths.config_path()).unwrap();
        assert!(!raw.contains("display_name"));
        assert!(!raw.contains("password"));
        assert!(!raw.contains("peer_id"));
        assert!(!raw.contains("msg_key"));

        let loaded = load_config(&paths).into_config();
        assert_eq!(loaded, cfg);

        // 既存 config.json を読み取り専用に設定した場合は SkippedReadOnly で失敗しない
        let mut perms = std::fs::metadata(paths.config_path())
            .unwrap()
            .permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(paths.config_path(), perms).unwrap();

        let outcome = save_config(&paths, &LocalConfig::default()).unwrap();
        assert!(matches!(outcome, ConfigSaveOutcome::SkippedReadOnly { .. }));

        // 掃除前に読み取り専用属性を解除
        crate::storage::clear_readonly_attribute(&paths.config_path());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase_b_config_defaults_and_sanitize_clamp_auto_logout_on_lock() {
        let def = LocalConfig::default();
        assert!(def.uia_announce_incoming);
        assert_eq!(def.auto_logout_on_lock_minutes, 30);

        let mut cfg = LocalConfig {
            uia_announce_incoming: false,
            auto_logout_on_lock_minutes: 999,
            ..LocalConfig::default()
        };
        cfg.sanitize();
        assert!(!cfg.uia_announce_incoming);
        assert_eq!(cfg.auto_logout_on_lock_minutes, 240);

        let mut zero_cfg = LocalConfig {
            auto_logout_on_lock_minutes: 0,
            ..LocalConfig::default()
        };
        zero_cfg.sanitize();
        assert_eq!(zero_cfg.auto_logout_on_lock_minutes, 0);
    }

    #[test]
    fn load_config_accepts_utf8_bom_prefix() {
        let dir = temp_test_dir("bom");
        let paths = AppPaths::from_base_dir(dir.clone());
        std::fs::write(
            paths.config_path(),
            "\u{FEFF}{\"udp_port\": 45300, \"tcp_port\": 45301, \"max_memory_mb\": 24}",
        )
        .unwrap();

        match load_config(&paths) {
            ConfigLoadResult::Loaded(cfg) => {
                assert_eq!(cfg.udp_port, 45300);
                assert_eq!(cfg.tcp_port, 45301);
                assert_eq!(cfg.max_memory_mb, 24);
            }
            other => panic!("unexpected result: {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

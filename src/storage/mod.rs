pub mod cache_wipe;
pub mod config;
pub mod paths;
pub mod transfer_store;

use std::path::Path;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/Oエラー: {0}")]
    Io(#[from] std::io::Error),
    #[error("設定JSONシリアライズエラー: {0}")]
    Json(#[from] serde_json::Error),
    #[error("実行ディレクトリを解決できませんでした: {0}")]
    PathNotResolved(String),
}

/// `StorageError` を一般ユーザー向けのわかりやすい日本語メッセージへ変換する。
pub fn format_user_friendly_storage_error(err: &StorageError) -> String {
    match err {
        StorageError::Io(io_err) => crate::network::format_user_friendly_io_error(io_err),
        StorageError::Json(_) => {
            "設定データの形式変換に失敗しました。設定内容をご確認のうえ再度お試しください。"
                .to_string()
        }
        StorageError::PathNotResolved(_) => {
            "アプリの実行フォルダを確認できませんでした。配置先の権限やパスをご確認ください。"
                .to_string()
        }
    }
}

/// Windows でのテスト清掃・キャッシュ削除向けに読み取り専用属性を解除する。
#[allow(clippy::permissions_set_readonly_false)]
pub(crate) fn clear_readonly_attribute(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_error_formatter_returns_japanese_guidance() {
        let io_err = StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Access is denied",
        ));
        let msg = format_user_friendly_storage_error(&io_err);
        assert!(msg.contains("権限"));
        assert!(!msg.contains("Access is denied"));

        let path_err = StorageError::PathNotResolved("raw".into());
        assert!(format_user_friendly_storage_error(&path_err).ends_with('。'));
    }
}

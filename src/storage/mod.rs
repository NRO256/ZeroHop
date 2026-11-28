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

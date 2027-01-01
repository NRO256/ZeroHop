pub mod cache_wipe;
pub mod config;
pub mod paths;
pub mod transfer_store;

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use thiserror::Error;
use uuid::Uuid;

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

pub(crate) fn rename_with_sharing_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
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

fn shred_temp_export_file(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            if meta.is_dir() {
                let _ = std::fs::remove_dir(path);
            } else {
                let _ = std::fs::remove_file(path);
            }
            return;
        }
        clear_readonly_attribute(path);
        cache_wipe::overwrite_zero_best_effort(path, meta.len());
        let _ = std::fs::remove_file(path);
    }
}

/// 機密テキスト等を同一親ディレクトリの一意な一時ファイルへ書き出し、`sync_all()` 後に
/// 共有違反リトライ付きリネームで原子的に置換保存する。
/// 書き込みまたはリネーム失敗時は一時ファイルをゼロ上書き削除し、既存保存先を破損させない。
pub fn atomic_write_secret_bytes(dest_path: &Path, content: &[u8]) -> std::io::Result<()> {
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut created = None;
    for _ in 0..16u32 {
        let candidate = parent.join(format!(".zhop_export_{}.tmp", Uuid::new_v4()));
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&candidate)
        {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }

    let Some((tmp_path, mut file)) = created else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "保存用一時ファイルを作成できませんでした",
        ));
    };

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(content)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        shred_temp_export_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = rename_with_sharing_retry(&tmp_path, dest_path) {
        shred_temp_export_file(&tmp_path);
        return Err(err);
    }

    Ok(())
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

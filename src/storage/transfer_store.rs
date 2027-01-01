use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::aead::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, decrypt_aead, encrypt_aead, generate_nonce,
};
use crate::domain::model::MAX_FILE_TRANSFER_BYTES;
use crate::domain::protocol::MAX_FILE_CHUNK_RAW_BYTES;
use crate::domain::validation::validate_transfer_id;
use crate::storage::cache_wipe::{clear_readonly_if_needed, overwrite_zero_best_effort};
use crate::storage::paths::AppPaths;
use crate::storage::rename_with_sharing_retry;

const IO_BUF_BYTES: usize = MAX_FILE_CHUNK_RAW_BYTES;

/// Rust 標準の `file_type().is_symlink()` を基準にシンボリックリンク（Windows の NTFS ジャンクション含む）を判定する。
/// OneDrive クラウドファイル等のリパースポイントを誤検知しないよう `FILE_ATTRIBUTE_REPARSE_POINT` の一律拒否は行わない。
pub(crate) fn is_symlink_metadata(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn ensure_not_symlink(path: &Path) -> Result<(), TransferStoreError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_metadata(&meta) {
                return Err(TransferStoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "シンボリックリンク先には一時ファイルを作成できません",
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(TransferStoreError::Io(err)),
    }
}

fn shred_and_remove_file(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if is_symlink_metadata(&meta) {
            if meta.is_dir() {
                let _ = std::fs::remove_dir(path);
            } else {
                let _ = std::fs::remove_file(path);
            }
            return;
        }
        clear_readonly_if_needed(path, false);
        overwrite_zero_best_effort(path, meta.len());
        let _ = std::fs::remove_file(path);
    }
}

#[derive(Debug, Error)]
pub enum TransferStoreError {
    #[error("I/Oエラー: {0}")]
    Io(#[from] std::io::Error),
    #[error("不正な転送IDです")]
    InvalidTransferId,
    #[error("ファイルサイズは1バイト以上50 MiB以下である必要があります")]
    InvalidFileSize,
    #[error("チャンク順序またはサイズが不正です")]
    InvalidChunk,
    #[error("一時ファイルの暗号化または復号に失敗しました")]
    CryptoFailed,
    #[error("受信ファイルのサイズまたはSHA-256チェックサムが一致しません")]
    ChecksumMismatch,
    #[error("ファイル転送が中止されました")]
    Cancelled,
}

/// `TransferStoreError` を原因と推奨対処アクション付きの日本語メッセージへ変換する。
pub fn format_user_friendly_transfer_error(err: &TransferStoreError) -> String {
    match err {
        TransferStoreError::Io(io_err) => crate::network::format_user_friendly_io_error(io_err),
        TransferStoreError::InvalidTransferId => {
            "ファイル転送の識別子が不正なため処理を中止しました。".to_string()
        }
        TransferStoreError::InvalidFileSize => {
            "送信・受信できるファイルサイズは 1 バイト以上 50 MiB 以下です。別のファイルをお選びください。".to_string()
        }
        TransferStoreError::InvalidChunk => {
            "受信したファイルデータの順序または形式が不正なため中断しました。再度送信をお試しください。".to_string()
        }
        TransferStoreError::CryptoFailed => {
            "一時ファイルの暗号化または復号に失敗しました。再度送信をお試しください。".to_string()
        }
        TransferStoreError::ChecksumMismatch => {
            "受信ファイルの整合性検証（サイズまたはSHA-256）に失敗しました。保存は行われていません。再度送信をお試しください。".to_string()
        }
        TransferStoreError::Cancelled => "ファイル受信は中止されました。".to_string(),
    }
}

fn chunk_aad(transfer_id: &str, chunk_index: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(transfer_id.len() + 8);
    aad.extend_from_slice(transfer_id.as_bytes());
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad
}

fn format_sha256_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// 送信対象ファイルのサイズ検証とストリーミング SHA-256 計算を行う（全量メモリ読込なし）。
pub fn compute_file_sha256_streaming(path: &Path) -> Result<(u64, String), TransferStoreError> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(TransferStoreError::InvalidFileSize);
    }
    let file_len = meta.len();
    if file_len == 0 || file_len > MAX_FILE_TRANSFER_BYTES {
        return Err(TransferStoreError::InvalidFileSize);
    }

    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(IO_BUF_BYTES, file);
    let mut hasher = Sha256::new();
    let mut buf = Zeroizing::new(vec![0u8; IO_BUF_BYTES]);
    let mut total_read: u64 = 0;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total_read = total_read
            .checked_add(n as u64)
            .ok_or(TransferStoreError::InvalidFileSize)?;
        if total_read > MAX_FILE_TRANSFER_BYTES {
            return Err(TransferStoreError::InvalidFileSize);
        }
        hasher.update(&buf[..n]);
    }

    if total_read == 0 {
        return Err(TransferStoreError::InvalidFileSize);
    }

    let digest = hasher.finalize();
    Ok((total_read, format_sha256_hex(&digest)))
}

/// Phase 3 受信中一時ファイルをセッション揮発鍵 `temp_disk_key` で暗号化保持し、
/// 完了・中断・Drop のいずれの経路でもゼロ上書き削除するガード構造体。
pub struct EncryptedTransferTempFile {
    path: PathBuf,
    transfers_dir: PathBuf,
    cache_dir: PathBuf,
    transfer_id: String,
    file: Option<File>,
    next_chunk_index: u64,
    total_plain_bytes: u64,
    cleaned_up: bool,
}

impl EncryptedTransferTempFile {
    pub fn create(paths: &AppPaths, transfer_id: &str) -> Result<Self, TransferStoreError> {
        validate_transfer_id(transfer_id).map_err(|_| TransferStoreError::InvalidTransferId)?;
        let file_name = format!("{transfer_id}.enc");
        let rel_path = Path::new(&file_name);
        let mut components = rel_path.components();
        if !matches!(
            (components.next(), components.next()),
            (Some(Component::Normal(_)), None)
        ) {
            return Err(TransferStoreError::InvalidTransferId);
        }

        let cache_dir = paths.cache_dir();
        let transfers_dir = paths.transfers_dir();
        let path = transfers_dir.join(rel_path);
        if path.parent() != Some(transfers_dir.as_path()) {
            return Err(TransferStoreError::InvalidTransferId);
        }
        ensure_not_symlink(&cache_dir)?;
        ensure_not_symlink(&transfers_dir)?;
        std::fs::create_dir_all(&transfers_dir)?;
        ensure_not_symlink(&cache_dir)?;
        ensure_not_symlink(&transfers_dir)?;

        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;

        Ok(Self {
            path,
            transfers_dir,
            cache_dir,
            transfer_id: transfer_id.to_string(),
            file: Some(file),
            next_chunk_index: 0,
            total_plain_bytes: 0,
            cleaned_up: false,
        })
    }

    pub fn total_plain_bytes(&self) -> u64 {
        self.total_plain_bytes
    }

    pub fn temp_path(&self) -> &Path {
        &self.path
    }

    pub fn append_encrypted_chunk(
        &mut self,
        temp_disk_key: &[u8; 32],
        chunk_index: u64,
        plain_chunk: &[u8],
    ) -> Result<(), TransferStoreError> {
        if chunk_index != self.next_chunk_index
            || plain_chunk.is_empty()
            || plain_chunk.len() > MAX_FILE_CHUNK_RAW_BYTES
        {
            return Err(TransferStoreError::InvalidChunk);
        }
        let next_total = self
            .total_plain_bytes
            .checked_add(plain_chunk.len() as u64)
            .ok_or(TransferStoreError::InvalidFileSize)?;
        if next_total > MAX_FILE_TRANSFER_BYTES {
            return Err(TransferStoreError::InvalidFileSize);
        }

        let nonce = generate_nonce();
        let aad = chunk_aad(&self.transfer_id, chunk_index);
        let ciphertext = encrypt_aead(temp_disk_key, &nonce, &aad, plain_chunk)
            .map_err(|_| TransferStoreError::CryptoFailed)?;
        let ct_len =
            u32::try_from(ciphertext.len()).map_err(|_| TransferStoreError::InvalidChunk)?;

        let file = self.file.as_mut().ok_or_else(|| {
            TransferStoreError::Io(std::io::Error::other("一時ファイルが閉じられています"))
        })?;

        file.write_all(&ct_len.to_be_bytes())?;
        file.write_all(&nonce)?;
        file.write_all(&ciphertext)?;

        self.next_chunk_index += 1;
        self.total_plain_bytes = next_total;
        Ok(())
    }

    /// 受信完了後、一時ファイルを復号しながら全体 SHA-256 を検証し、一致時のみ `dest_path` を確定する。
    /// 完了・失敗いずれの場合も一時ファイルはシュレッディング削除される。
    pub fn finalize_and_verify(
        self,
        temp_disk_key: &[u8; 32],
        dest_path: &Path,
        expected_size: u64,
        expected_sha256_hex: &str,
    ) -> Result<(), TransferStoreError> {
        self.finalize_and_verify_cancellable(
            temp_disk_key,
            dest_path,
            expected_size,
            expected_sha256_hex,
            || false,
        )
    }

    /// キャンセル検査付きの最終検証・保存処理。
    /// 復号ループ各回、SHA-256 照合後、および最終リネーム直前に `is_cancelled()` を確認し、
    /// 中止検知時はステージングファイルと暗号化一時ファイルの双方をゼロ上書き削除して既存保存先を保全する。
    pub fn finalize_and_verify_cancellable<F>(
        mut self,
        temp_disk_key: &[u8; 32],
        dest_path: &Path,
        expected_size: u64,
        expected_sha256_hex: &str,
        is_cancelled: F,
    ) -> Result<(), TransferStoreError>
    where
        F: Fn() -> bool,
    {
        let result = self.finalize_inner(
            temp_disk_key,
            dest_path,
            expected_size,
            expected_sha256_hex,
            &is_cancelled,
        );
        self.shred_and_cleanup();
        result
    }

    fn create_temp_output_file(
        dest_path: &Path,
        transfer_id: &str,
    ) -> Result<(PathBuf, File), TransferStoreError> {
        let parent = dest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        for attempt in 0..16u32 {
            let tmp_name = if attempt == 0 {
                format!(".zhop_recv_{transfer_id}.tmp")
            } else {
                format!(".zhop_recv_{transfer_id}_{attempt}.tmp")
            };
            let candidate = parent.join(tmp_name);
            match OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&candidate)
            {
                Ok(file) => return Ok((candidate, file)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(TransferStoreError::Io(err)),
            }
        }
        Err(TransferStoreError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "保存用一時ファイルを作成できませんでした",
        )))
    }

    fn finalize_inner<F>(
        &mut self,
        temp_disk_key: &[u8; 32],
        dest_path: &Path,
        expected_size: u64,
        expected_sha256_hex: &str,
        is_cancelled: &F,
    ) -> Result<(), TransferStoreError>
    where
        F: Fn() -> bool,
    {
        if is_cancelled() {
            return Err(TransferStoreError::Cancelled);
        }
        if self.total_plain_bytes != expected_size {
            return Err(TransferStoreError::ChecksumMismatch);
        }

        let mut file = self.file.take().ok_or_else(|| {
            TransferStoreError::Io(std::io::Error::other("一時ファイルが不在です"))
        })?;
        file.flush()?;
        file.seek(SeekFrom::Start(0))?;

        let (tmp_out_path, out_file) = Self::create_temp_output_file(dest_path, &self.transfer_id)?;
        let mut writer = BufWriter::with_capacity(IO_BUF_BYTES, out_file);
        let mut hasher = Sha256::new();
        let mut written_bytes: u64 = 0;

        let max_ct_len = MAX_FILE_CHUNK_RAW_BYTES + AEAD_TAG_LEN;
        let decrypt_res = (|| -> Result<(), TransferStoreError> {
            for chunk_idx in 0..self.next_chunk_index {
                if is_cancelled() {
                    return Err(TransferStoreError::Cancelled);
                }
                let mut len_buf = [0u8; 4];
                file.read_exact(&mut len_buf)?;
                let ct_len = u32::from_be_bytes(len_buf) as usize;
                if ct_len < AEAD_TAG_LEN || ct_len > max_ct_len {
                    return Err(TransferStoreError::CryptoFailed);
                }

                let mut nonce = [0u8; AEAD_NONCE_LEN];
                file.read_exact(&mut nonce)?;

                let mut ciphertext = Zeroizing::new(vec![0u8; ct_len]);
                file.read_exact(&mut ciphertext)?;

                let aad = chunk_aad(&self.transfer_id, chunk_idx);
                let plain = decrypt_aead(temp_disk_key, &nonce, &aad, &ciphertext)
                    .map_err(|_| TransferStoreError::CryptoFailed)?;
                hasher.update(&plain);
                writer.write_all(&plain)?;
                written_bytes += plain.len() as u64;
            }
            writer.flush()?;
            Ok(())
        })();

        drop(writer);
        // 再利用中の file を戻して Drop/cleanup で確実に閉じる
        self.file = Some(file);

        if let Err(err) = decrypt_res {
            shred_and_remove_file(&tmp_out_path);
            return Err(err);
        }

        if is_cancelled() {
            shred_and_remove_file(&tmp_out_path);
            return Err(TransferStoreError::Cancelled);
        }

        if written_bytes != expected_size {
            shred_and_remove_file(&tmp_out_path);
            return Err(TransferStoreError::ChecksumMismatch);
        }

        let actual_hex = format_sha256_hex(&hasher.finalize());
        let expected_lower = expected_sha256_hex.to_ascii_lowercase();
        let matched = actual_hex.len() == expected_lower.len()
            && bool::from(actual_hex.as_bytes().ct_eq(expected_lower.as_bytes()));
        if !matched {
            shred_and_remove_file(&tmp_out_path);
            return Err(TransferStoreError::ChecksumMismatch);
        }

        if is_cancelled() {
            shred_and_remove_file(&tmp_out_path);
            return Err(TransferStoreError::Cancelled);
        }

        if let Err(err) = rename_with_sharing_retry(&tmp_out_path, dest_path) {
            shred_and_remove_file(&tmp_out_path);
            return Err(TransferStoreError::Io(err));
        }

        Ok(())
    }

    pub fn shred_and_cleanup(&mut self) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
            drop(f);
        }
        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if is_symlink_metadata(&meta) {
                if meta.is_dir() {
                    let _ = std::fs::remove_dir(&self.path);
                } else {
                    let _ = std::fs::remove_file(&self.path);
                }
            } else {
                clear_readonly_if_needed(&self.path, false);
                overwrite_zero_best_effort(&self.path, meta.len());
                let _ = std::fs::remove_file(&self.path);
            }
        }
        // 他の転送が進行中でなければ空フォルダを掃除
        let _ = std::fs::remove_dir(&self.transfers_dir);
        let _ = std::fs::remove_dir(&self.cache_dir);
    }
}

impl Drop for EncryptedTransferTempFile {
    fn drop(&mut self) {
        self.shred_and_cleanup();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "zhop_transfer_store_{name}_{}_{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn encrypted_temp_file_hides_plaintext_verifies_sha256_and_shreds_on_complete() {
        let base = temp_dir("ok");
        let paths = AppPaths::from_base_dir(base.clone());
        let src = base.join("source.bin");
        let dest = base.join("received.bin");
        let payload =
            b"Sensitive secret payload that must NEVER appear in plaintext inside cache/transfers!";
        std::fs::write(&src, payload).unwrap();

        let (size, sha_hex) = compute_file_sha256_streaming(&src).unwrap();
        assert_eq!(size, payload.len() as u64);

        let key = [0xA5u8; 32];
        let mut temp = EncryptedTransferTempFile::create(&paths, "tr-1").unwrap();
        temp.append_encrypted_chunk(&key, 0, &payload[..32])
            .unwrap();
        temp.append_encrypted_chunk(&key, 1, &payload[32..])
            .unwrap();

        // 一時ファイルに平文が含まれないことを検証
        let enc_bytes = std::fs::read(temp.temp_path()).unwrap();
        assert!(
            !enc_bytes.windows(6).any(|w| w == b"secret"),
            "暗号化一時ファイルに平文が露出しています"
        );

        temp.finalize_and_verify(&key, &dest, size, &sha_hex)
            .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), payload);
        assert!(
            !paths.cache_dir().exists(),
            "完了後に空の cache/ が残っています"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn checksum_mismatch_deletes_dest_and_shreds_temp() {
        let base = temp_dir("bad_sha");
        let paths = AppPaths::from_base_dir(base.clone());
        let dest = base.join("should_not_exist.bin");
        let key = [0x11u8; 32];
        let mut temp = EncryptedTransferTempFile::create(&paths, "tr-bad").unwrap();
        temp.append_encrypted_chunk(&key, 0, b"hello world")
            .unwrap();

        let bad_sha = "0".repeat(64);
        let err = temp
            .finalize_and_verify(&key, &dest, 11, &bad_sha)
            .unwrap_err();
        assert!(matches!(err, TransferStoreError::ChecksumMismatch));
        assert!(
            !dest.exists(),
            "SHA-256不一致時に不完全な出力ファイルが残っています"
        );
        assert!(!paths.cache_dir().exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn drop_without_finalize_shreds_temp_file() {
        let base = temp_dir("drop");
        let paths = AppPaths::from_base_dir(base.clone());
        let key = [0x22u8; 32];
        let enc_path = {
            let mut temp = EncryptedTransferTempFile::create(&paths, "tr-drop").unwrap();
            temp.append_encrypted_chunk(&key, 0, b"aborted chunk")
                .unwrap();
            let p = temp.temp_path().to_path_buf();
            assert!(p.exists());
            p
        };
        assert!(
            !enc_path.exists(),
            "Drop 時に一時ファイルが削除されていません"
        );
        assert!(!paths.cache_dir().exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn create_rejects_path_traversal_transfer_ids() {
        let base = temp_dir("traversal");
        let paths = AppPaths::from_base_dir(base.clone());
        for bad_id in [
            "../../evil",
            r"..\evil",
            "sub/evil",
            "id.with.dot",
            "a:b",
            "",
        ] {
            let res = EncryptedTransferTempFile::create(&paths, bad_id);
            assert!(
                matches!(res, Err(TransferStoreError::InvalidTransferId)),
                "unexpected result for {bad_id:?}"
            );
        }
        assert!(!base.join("evil.enc").exists());
        assert!(!paths.cache_dir().exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn checksum_mismatch_preserves_existing_dest_file() {
        let base = temp_dir("preserve_dest");
        let paths = AppPaths::from_base_dir(base.clone());
        let dest = base.join("existing.bin");
        let original = b"ORIGINAL_PROTECTED_CONTENT";
        std::fs::write(&dest, original).unwrap();

        let key = [0x33u8; 32];
        let mut temp = EncryptedTransferTempFile::create(&paths, "tr-preserve").unwrap();
        temp.append_encrypted_chunk(&key, 0, b"new payload")
            .unwrap();

        let err = temp
            .finalize_and_verify(&key, &dest, 11, &"f".repeat(64))
            .unwrap_err();
        assert!(matches!(err, TransferStoreError::ChecksumMismatch));
        assert_eq!(
            std::fs::read(&dest).unwrap(),
            original,
            "検証失敗時に既存の保存先ファイルが破壊されてはいけません"
        );
        assert!(!base.join(".zhop_recv_tr-preserve.tmp").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn transfer_error_formatter_returns_actionable_japanese() {
        let chk = format_user_friendly_transfer_error(&TransferStoreError::ChecksumMismatch);
        assert!(chk.contains("SHA-256"));
        assert!(chk.ends_with('。'));

        let io_err = TransferStoreError::Io(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "disk full",
        ));
        let msg = format_user_friendly_transfer_error(&io_err);
        assert!(msg.contains("空き容量"));
        assert!(!msg.contains("disk full"));

        let cancelled = format_user_friendly_transfer_error(&TransferStoreError::Cancelled);
        assert!(cancelled.contains("中止"));
    }

    #[test]
    fn is_symlink_metadata_accepts_regular_files_and_dirs() {
        let base = temp_dir("symlink_check");
        let regular_file = base.join("regular.txt");
        std::fs::write(&regular_file, b"hello").unwrap();

        let dir_meta = std::fs::symlink_metadata(&base).unwrap();
        let file_meta = std::fs::symlink_metadata(&regular_file).unwrap();
        assert!(!is_symlink_metadata(&dir_meta));
        assert!(!is_symlink_metadata(&file_meta));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn finalize_and_verify_cancellable_aborts_mid_decrypt_and_before_rename() {
        use std::sync::atomic::AtomicUsize;

        // 1. 復号ループ途中でのキャンセル
        let base1 = temp_dir("cancel_decrypt");
        let paths1 = AppPaths::from_base_dir(base1.clone());
        let src1 = base1.join("src1.bin");
        let dest1 = base1.join("dest1.bin");
        std::fs::write(&dest1, b"KEEP_EXISTING_1").unwrap();
        let payload = vec![0x5Au8; 128 * 1024];
        std::fs::write(&src1, &payload).unwrap();
        let (size, sha) = compute_file_sha256_streaming(&src1).unwrap();

        let key = [0x44u8; 32];
        let mut temp1 = EncryptedTransferTempFile::create(&paths1, "tr-cancel-mid").unwrap();
        temp1
            .append_encrypted_chunk(&key, 0, &payload[..64 * 1024])
            .unwrap();
        temp1
            .append_encrypted_chunk(&key, 1, &payload[64 * 1024..])
            .unwrap();
        let enc_path1 = temp1.temp_path().to_path_buf();

        let checks = AtomicUsize::new(0);
        let err1 = temp1
            .finalize_and_verify_cancellable(&key, &dest1, size, &sha, || {
                // 開始前(1)、chunk 0(2)は通過し、chunk 1(3)でキャンセル
                checks.fetch_add(1, Ordering::SeqCst) >= 2
            })
            .unwrap_err();
        assert!(matches!(err1, TransferStoreError::Cancelled));
        assert_eq!(std::fs::read(&dest1).unwrap(), b"KEEP_EXISTING_1");
        assert!(!enc_path1.exists());
        assert!(!base1.join(".zhop_recv_tr-cancel-mid.tmp").exists());
        assert!(!paths1.cache_dir().exists());
        let _ = std::fs::remove_dir_all(&base1);

        // 2. SHA-256 照合後・最終リネーム直前でのキャンセル
        let base2 = temp_dir("cancel_rename");
        let paths2 = AppPaths::from_base_dir(base2.clone());
        let dest2 = base2.join("dest2.bin");
        std::fs::write(&dest2, b"KEEP_EXISTING_2").unwrap();

        let mut temp2 = EncryptedTransferTempFile::create(&paths2, "tr-cancel-rename").unwrap();
        temp2
            .append_encrypted_chunk(&key, 0, &payload[..64 * 1024])
            .unwrap();
        temp2
            .append_encrypted_chunk(&key, 1, &payload[64 * 1024..])
            .unwrap();
        let enc_path2 = temp2.temp_path().to_path_buf();

        let checks2 = AtomicUsize::new(0);
        let err2 = temp2
            .finalize_and_verify_cancellable(&key, &dest2, size, &sha, || {
                // 開始前(0), chunk0(1), chunk1(2), 復号後(3)を通過し、リネーム直前(4)でキャンセル
                checks2.fetch_add(1, Ordering::SeqCst) >= 4
            })
            .unwrap_err();
        assert!(matches!(err2, TransferStoreError::Cancelled));
        assert_eq!(std::fs::read(&dest2).unwrap(), b"KEEP_EXISTING_2");
        assert!(!enc_path2.exists());
        assert!(!base2.join(".zhop_recv_tr-cancel-rename.tmp").exists());
        assert!(!paths2.cache_dir().exists());
        let _ = std::fs::remove_dir_all(&base2);
    }
}

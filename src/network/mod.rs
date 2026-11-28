pub mod nic;
pub mod rate_limit;
pub mod tcp_transport;
pub mod udp_discovery;

use std::io::ErrorKind;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::crypto::CryptoError;
use crate::domain::protocol::ProtocolError;

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("ネットワークI/Oエラー: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("通信がタイムアウトしました")]
    Timeout,
    #[error("利用可能なポートを確保できませんでした")]
    NoAvailablePort,
    #[error("無効な通信先アドレスです: {0}")]
    InvalidEndpoint(String),
    #[error("通信がキャンセルされました")]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnomalyEvent {
    KeyMismatch {
        peer_ip: IpAddr,
    },
    ClockSkew {
        peer_ip: IpAddr,
        skew_seconds: i64,
    },
    ProtocolVersionMismatch {
        peer_ip: IpAddr,
        received_version: u16,
    },
}

/// 現在の UNIX エポック秒（負値にならない安全値）を返す。
pub fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs().min(i64::MAX as u64) as i64)
}

/// `std::io::Error` を原因と推奨対処アクション付きの平易な日本語へ変換する。
pub fn format_user_friendly_io_error(err: &std::io::Error) -> String {
    match err.kind() {
        ErrorKind::ConnectionRefused => {
            "相手端末への接続が拒否されました。相手がオフラインか、TCPポートがファイアウォールでブロックされている可能性があります。".to_string()
        }
        ErrorKind::TimedOut => {
            "通信がタイムアウトしました。相手の稼働状況やLAN接続、ファイアウォール設定をご確認ください。".to_string()
        }
        ErrorKind::AddrInUse => {
            "指定されたポート番号は別のアプリで使用中です。オプション設定でポート番号を変更するか、競合しているアプリを終了してください。".to_string()
        }
        ErrorKind::AddrNotAvailable => {
            "指定されたIPアドレスまたはネットワークアダプタを利用できません。ネットワーク接続とNIC設定をご確認ください。".to_string()
        }
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem => {
            "アクセス権限が不足しているため操作できません。ポート番号（1024以上推奨）、ファイアウォール設定、または保存先の書き込み権限をご確認ください。".to_string()
        }
        ErrorKind::NotFound => {
            "指定されたファイルまたは経路が見つかりません。対象のパスが存在するかご確認ください。".to_string()
        }
        ErrorKind::AlreadyExists => {
            "同じ名前のファイルがすでに存在するため保存できません。別の保存先またはファイル名を指定してください。".to_string()
        }
        ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::UnexpectedEof => {
            "通信が途中で切断されました。ネットワーク接続をご確認のうえ、もう一度お試しください。".to_string()
        }
        ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable | ErrorKind::NetworkDown => {
            "相手端末またはネットワークに到達できません。LAN接続と相手のIPアドレスをご確認ください。".to_string()
        }
        ErrorKind::WriteZero | ErrorKind::StorageFull => {
            "データの書き込みを完了できませんでした。ディスクの空き容量や保存先の状態をご確認ください。".to_string()
        }
        _ => {
            "通信または入出力処理でエラーが発生しました。ネットワーク接続や設定をご確認のうえ、再度お試しください。".to_string()
        }
    }
}

/// `ProtocolError` を原因と推奨対処アクション付きの日本語メッセージへ変換する。
pub fn format_user_friendly_protocol_error(err: &ProtocolError) -> String {
    match err {
        ProtocolError::VersionMismatch { received_version } => format!(
            "通信相手とプロトコルバージョン（受信: v{received_version}）が一致しません。双方の ZeroHop を同じバージョンへ揃えてください。"
        ),
        ProtocolError::DecryptionFailed => {
            "通信データの復号・認証に失敗しました。同じルームパスワードを入力しているかご確認ください。".to_string()
        }
        ProtocolError::FrameTooLarge { .. } => {
            "受信または送信データサイズがプロトコル上限を超えています。".to_string()
        }
        ProtocolError::EncryptionFailed => {
            "送信データの暗号化処理に失敗しました。再度お試しください。".to_string()
        }
        ProtocolError::InvalidMagic
        | ProtocolError::UnsupportedFrameKind(_)
        | ProtocolError::InvalidReservedByte(_)
        | ProtocolError::FrameTooShort { .. }
        | ProtocolError::InvalidPayload(_) => {
            "受信データの形式が正しくありません。通信相手のアプリ種別や接続先ポートをご確認ください。".to_string()
        }
    }
}

/// `CryptoError` を一般ユーザー向けの日本語メッセージへ変換する。
pub fn format_user_friendly_crypto_error(err: &CryptoError) -> String {
    match err {
        CryptoError::InvalidPassword(v) => v.to_string(),
        CryptoError::KdfFailed(_) => {
            "暗号鍵の準備中に問題が発生しました。再度ログインをお試しください。".to_string()
        }
        CryptoError::EncryptionFailed => {
            "データの暗号化に失敗しました。再度お試しください。".to_string()
        }
        CryptoError::DecryptionFailed => {
            "データの復号に失敗しました。同じルームパスワードを入力しているかご確認ください。"
                .to_string()
        }
        CryptoError::KeyZeroized => {
            "セッションの暗号鍵はすでに消去されています。再度ログインしてください。".to_string()
        }
    }
}

/// `NetworkError` を原因と推奨対処アクション付きの日本語メッセージへ変換する。
pub fn format_user_friendly_network_error(err: &NetworkError) -> String {
    match err {
        NetworkError::Io(io_err) => format_user_friendly_io_error(io_err),
        NetworkError::Protocol(proto_err) => format_user_friendly_protocol_error(proto_err),
        NetworkError::Crypto(crypto_err) => format_user_friendly_crypto_error(crypto_err),
        NetworkError::Timeout => {
            "通信がタイムアウトしました。相手の稼働状況やLAN接続、ファイアウォール設定をご確認ください。".to_string()
        }
        NetworkError::NoAvailablePort => {
            "利用可能な待受ポートを確保できませんでした。オプション設定でポート番号を変更するか、他アプリを終了してから再ログインしてください。".to_string()
        }
        NetworkError::InvalidEndpoint(_) => {
            "通信先のIPアドレスまたはポート番号が正しくありません。入力内容をご確認ください。".to_string()
        }
        NetworkError::Cancelled => "通信処理はキャンセルされました。".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_error_formatter_translates_common_kinds_without_raw_english() {
        let cases = [
            (ErrorKind::ConnectionRefused, "拒否"),
            (ErrorKind::TimedOut, "タイムアウト"),
            (ErrorKind::AddrInUse, "使用中"),
            (ErrorKind::AddrNotAvailable, "利用できません"),
            (ErrorKind::PermissionDenied, "権限"),
            (ErrorKind::NotFound, "見つかりません"),
            (ErrorKind::AlreadyExists, "すでに存在"),
            (ErrorKind::ConnectionReset, "切断"),
            (ErrorKind::HostUnreachable, "到達できません"),
            (ErrorKind::WriteZero, "空き容量"),
            (ErrorKind::Other, "再度お試しください"),
        ];
        for (kind, expected_kw) in cases {
            let io_err = std::io::Error::new(kind, "raw english os error text");
            let msg = format_user_friendly_io_error(&io_err);
            assert!(msg.contains(expected_kw), "kind={kind:?}, msg={msg}");
            assert!(!msg.contains("raw english os error text"));
            assert!(msg.ends_with('。'), "msg should end with 。: {msg}");
        }
    }

    #[test]
    fn network_protocol_and_crypto_formatters_include_actionable_hints() {
        let timeout = format_user_friendly_network_error(&NetworkError::Timeout);
        assert!(timeout.contains("ファイアウォール"));
        assert!(timeout.ends_with('。'));

        let no_port = format_user_friendly_network_error(&NetworkError::NoAvailablePort);
        assert!(no_port.contains("オプション設定"));
        assert!(no_port.ends_with('。'));

        let ver = format_user_friendly_protocol_error(&ProtocolError::VersionMismatch {
            received_version: 3,
        });
        assert!(ver.contains("v3"));
        assert!(ver.contains("同じバージョン"));

        let dec = format_user_friendly_protocol_error(&ProtocolError::DecryptionFailed);
        assert!(dec.contains("ルームパスワード"));

        let kdf = format_user_friendly_crypto_error(&CryptoError::KdfFailed("internal".into()));
        assert!(kdf.contains("再度ログイン"));
        assert!(!kdf.contains("internal"));
    }
}

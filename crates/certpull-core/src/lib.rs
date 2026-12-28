//! ACM 証明書の更新判定と保存手順を扱う、AWS SDK に依存しないライブラリ。

mod pem;
mod secret;
mod storage;
mod workflow;

use std::{fmt, io};

pub use pem::certificate_serial;
pub use secret::{Passphrase, SecretPem};
pub use storage::{FileKind, FileNameError, FileNames, StorageOperations, save_certificate};
pub use workflow::{CertificateSource, CertificateStore, ServiceRestarter, run, same_serial};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertStatus {
    Issued,
    PendingValidation,
    Inactive,
    Expired,
    ValidationTimedOut,
    Revoked,
    Failed,
    Unknown,
}

#[derive(Debug)]
pub struct CertificateInfo {
    pub serial: String,
    pub status: CertStatus,
    pub exportable: bool,
}

#[derive(Debug)]
pub struct ExportedCertificate {
    pub certificate: String,
    pub chain: String,
    pub private_key: SecretPem,
}

impl ExportedCertificate {
    /// 証明書に続けてチェーンを連結する。各 PEM の内容は変更しない。
    pub fn fullchain(&self) -> String {
        let mut fullchain = String::with_capacity(self.certificate.len() + self.chain.len());
        fullchain.push_str(&self.certificate);
        fullchain.push_str(&self.chain);
        fullchain
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Unchanged,
    Exported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartAction {
    Reload,
    Restart,
}

impl RestartAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reload => "reload",
            Self::Restart => "restart",
        }
    }
}

impl fmt::Display for RestartAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(thiserror::Error)]
pub enum CommandFailure {
    #[error("プロセスを起動できません (終了コードなし)")]
    Spawn(#[source] io::Error),
    #[error("プロセスの終了を待機できません (終了コードなし)")]
    Wait(#[source] io::Error),
    #[error("終了コード {}", .0.map_or_else(|| "なし (シグナルにより終了)".into(), |code| code.to_string()))]
    Exited(Option<i32>),
    #[error("タイムアウト (終了コードなし)")]
    TimedOut,
    #[error("サービス制御に失敗しました: {operation} (OS エラーコード {code})")]
    Service { operation: &'static str, code: i32 },
    #[error("サービス制御に失敗しました: SERVICE_RUNNING (サービス固有エラーコード {code})")]
    ServiceSpecific { code: u32 },
}

impl fmt::Debug for CommandFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(thiserror::Error)]
pub enum ExportError {
    #[error("証明書は発行済みではありません: {0:?}")]
    NotIssued(CertStatus),
    #[error("証明書はエクスポートできません")]
    NotExportable,
    #[error("AWS リクエストに失敗しました: {operation}: {reason}")]
    Aws {
        operation: &'static str,
        reason: &'static str,
    },
    #[error("AWS の認証情報を取得できませんでした")]
    Authentication,
    #[error("秘密鍵の復号に失敗しました")]
    KeyDecrypt,
    #[error("passphrase の生成に失敗しました")]
    PassphraseGeneration,
    #[error("証明書のシリアル番号を読み取れませんでした")]
    InvalidCertificate,
    #[error("保存済みの証明書の読み取りに失敗しました")]
    ReadCurrent(#[source] io::Error),
    #[error("証明書のバックアップに失敗しました")]
    Backup(#[source] io::Error),
    #[error("証明書ファイルの書き込みに失敗しました")]
    Write(#[source] io::Error),
    #[error("秘密鍵の権限の制限に失敗しました")]
    Permission(#[source] io::Error),
    #[error("Web サーバーの設定検証に失敗しました: {service}: {detail}")]
    ConfigTest {
        service: String,
        #[source]
        detail: CommandFailure,
    },
    #[error("Web サーバーの {action} に失敗しました: {service}: {detail}")]
    Restart {
        service: String,
        action: RestartAction,
        #[source]
        detail: CommandFailure,
    },
}

impl fmt::Debug for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SDK や I/O の原因エラーに含まれる任意の文字列は表示しない。
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_formats_do_not_include_source_data() {
        let marker = "synthetic-sensitive-value";
        let errors = [
            ExportError::ReadCurrent(io::Error::other(marker)),
            ExportError::Backup(io::Error::other(marker)),
            ExportError::Write(io::Error::other(marker)),
            ExportError::Permission(io::Error::other(marker)),
            ExportError::ConfigTest {
                service: "nginx".into(),
                detail: CommandFailure::Spawn(io::Error::other(marker)),
            },
            ExportError::Restart {
                service: "nginx".into(),
                action: RestartAction::Restart,
                detail: CommandFailure::Wait(io::Error::other(marker)),
            },
        ];
        for error in errors {
            assert!(!error.to_string().contains(marker));
            assert!(!format!("{error:?}").contains(marker));
        }
    }

    #[test]
    fn fullchain_preserves_the_contents_and_order() {
        let exported = ExportedCertificate {
            certificate: "leaf\r\n".into(),
            chain: "intermediate\nroot\n".into(),
            private_key: SecretPem::new(zeroize::Zeroizing::new("synthetic-private-key".into())),
        };
        assert_eq!(exported.fullchain(), "leaf\r\nintermediate\nroot\n");
        assert!(!format!("{exported:?}").contains("synthetic-private-key"));
    }
}

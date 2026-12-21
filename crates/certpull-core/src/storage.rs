use std::borrow::Cow;

use crate::{ExportError, ExportedCertificate};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileKind {
    Chain,
    Fullchain,
    PrivateKey,
    Certificate,
}

impl FileKind {
    pub const ALL: [Self; 4] = [
        Self::Chain,
        Self::Fullchain,
        Self::PrivateKey,
        Self::Certificate,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Chain => "chain.pem",
            Self::Fullchain => "fullchain.pem",
            Self::PrivateKey => "privkey.pem",
            Self::Certificate => "cert.pem",
        }
    }

    pub fn file_name(self, names: &FileNames) -> &str {
        names.name(self)
    }

    pub const fn setting(self) -> &'static str {
        match self {
            Self::Chain => "file_names.chain",
            Self::Fullchain => "file_names.fullchain",
            Self::PrivateKey => "file_names.privkey",
            Self::Certificate => "file_names.cert",
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FileNameError {
    #[error("{0} に無効または予約済みのファイル名が指定されました")]
    Invalid(&'static str),
    #[error("{0} と {1} の出力ファイル名が重複しています")]
    Duplicate(&'static str, &'static str),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileNames([Cow<'static, str>; 4]);

impl Default for FileNames {
    fn default() -> Self {
        Self(FileKind::ALL.map(|kind| Cow::Borrowed(kind.name())))
    }
}

impl FileNames {
    pub const INTERNAL_PREFIX: &str = ".certpull-";
    pub const BACKUP_DIR: &str = "backup";

    pub fn new(
        cert: Option<String>,
        chain: Option<String>,
        fullchain: Option<String>,
        privkey: Option<String>,
    ) -> Result<Self, FileNameError> {
        let mut names = Self::default();
        for (kind, name) in [
            (FileKind::Certificate, cert),
            (FileKind::Chain, chain),
            (FileKind::Fullchain, fullchain),
            (FileKind::PrivateKey, privkey),
        ] {
            if let Some(name) = name {
                names.0[kind as usize] = Cow::Owned(name);
            }
        }
        for (i, kind) in FileKind::ALL.into_iter().enumerate() {
            let name = kind.file_name(&names);
            #[cfg(windows)]
            let internal = name.to_ascii_lowercase();
            #[cfg(not(windows))]
            let internal = name;
            if name.trim().is_empty()
                || matches!(name, "." | "..")
                || name
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '/' | '\\'))
                || internal.starts_with(Self::INTERNAL_PREFIX)
                || names_equal(name, Self::BACKUP_DIR)
                || invalid_platform_name(name)
            {
                return Err(FileNameError::Invalid(kind.setting()));
            }
            for other in &FileKind::ALL[..i] {
                if names_equal(name, other.file_name(&names)) {
                    return Err(FileNameError::Duplicate(kind.setting(), other.setting()));
                }
            }
        }
        Ok(names)
    }

    fn name(&self, kind: FileKind) -> &str {
        &self.0[kind as usize]
    }
}

fn names_equal(left: &str, right: &str) -> bool {
    #[cfg(windows)]
    return left == right || left.to_uppercase() == right.to_uppercase();
    #[cfg(not(windows))]
    return left == right;
}

fn invalid_platform_name(name: &str) -> bool {
    #[cfg(windows)]
    {
        if name.ends_with([' ', '.']) || name.contains(['<', '>', ':', '"', '|', '?', '*']) {
            return true;
        }
        let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
        let stem = stem.to_ascii_uppercase();
        matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|n| {
                matches!(
                    n,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        false
    }
}

/// 同期の保存操作。呼び出し側はブロッキング可能なスレッドで実行する。
pub trait StorageOperations {
    type Staged;

    fn prepare(&self) -> Result<(), ExportError>;
    fn backup_serials(&self) -> Result<Option<(String, Option<String>)>, ExportError>;
    fn backup(&self) -> Result<(), ExportError>;
    fn stage(&self, kind: FileKind, bytes: &[u8]) -> Result<Self::Staged, ExportError>;
    fn begin_replace(&self) -> Result<(), ExportError> {
        Ok(())
    }
    fn replace(&self, kind: FileKind, staged: Self::Staged) -> Result<(), ExportError>;
    fn finish_replace(&self) -> Result<(), ExportError> {
        Ok(())
    }
}

pub fn save_certificate(
    ops: &impl StorageOperations,
    cert: ExportedCertificate,
) -> Result<(), ExportError> {
    ops.prepare()?;
    if let Some((current, backup)) = ops.backup_serials()?
        && backup.as_deref() != Some(current.as_str())
    {
        ops.backup()?;
    }
    let fullchain = cert.fullchain();
    let chain = ops.stage(FileKind::Chain, cert.chain.as_bytes())?;
    let fullchain = ops.stage(FileKind::Fullchain, fullchain.as_bytes())?;
    let key = ops.stage(FileKind::PrivateKey, cert.private_key.expose_bytes())?;
    let leaf = ops.stage(FileKind::Certificate, cert.certificate.as_bytes())?;
    drop(cert);
    ops.begin_replace()?;
    for (kind, staged) in FileKind::ALL.into_iter().zip([chain, fullchain, key, leaf]) {
        ops.replace(kind, staged)?;
    }
    ops.finish_replace()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretPem;
    use std::{cell::RefCell, io};
    use zeroize::Zeroizing;

    #[test]
    fn file_names_default_to_the_original_pem_names() {
        let names = FileNames::default();
        assert_eq!(
            FileKind::ALL.map(|kind| kind.file_name(&names)),
            ["chain.pem", "fullchain.pem", "privkey.pem", "cert.pem"]
        );
    }

    #[test]
    fn rejects_invalid_names_and_collisions_with_defaults() {
        for name in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "x\0y",
            "backup",
            ".certpull-staging",
        ] {
            assert_eq!(
                FileNames::new(Some(name.into()), None, None, None),
                Err(FileNameError::Invalid("file_names.cert"))
            );
        }
        assert_eq!(
            FileNames::new(Some("chain.pem".into()), None, None, None),
            Err(FileNameError::Duplicate(
                "file_names.cert",
                "file_names.chain"
            ))
        );
    }

    #[test]
    fn configured_name_is_resolved_by_file_kind() {
        let names = FileNames::new(Some("server.crt".into()), None, None, None).unwrap();
        assert_eq!(FileKind::Certificate.file_name(&names), "server.crt");
        assert_eq!(FileKind::Chain.file_name(&names), "chain.pem");
    }

    #[cfg(windows)]
    #[test]
    fn rejects_windows_aliases_and_device_names() {
        for name in [
            "COM¹.pem",
            "nul.pem",
            "a:stream",
            "x. ",
            "BACKUP",
            ".Certpull-Test",
        ] {
            assert_eq!(
                FileNames::new(Some(name.into()), None, None, None),
                Err(FileNameError::Invalid("file_names.cert"))
            );
        }
        assert_eq!(
            FileNames::new(Some("CHAIN.PEM".into()), None, None, None),
            Err(FileNameError::Duplicate(
                "file_names.cert",
                "file_names.chain"
            ))
        );
    }

    #[derive(Default)]
    struct Mock {
        calls: RefCell<Vec<String>>,
        fail: Option<FileKind>,
    }

    impl StorageOperations for Mock {
        type Staged = FileKind;
        fn prepare(&self) -> Result<(), ExportError> {
            self.calls.borrow_mut().push("prepare".into());
            Ok(())
        }
        fn backup(&self) -> Result<(), ExportError> {
            self.calls.borrow_mut().push("backup".into());
            Ok(())
        }
        fn backup_serials(&self) -> Result<Option<(String, Option<String>)>, ExportError> {
            Ok(Some(("current".into(), None)))
        }
        fn stage(&self, kind: FileKind, _: &[u8]) -> Result<FileKind, ExportError> {
            self.calls.borrow_mut().push(format!("stage {kind:?}"));
            Ok(kind)
        }
        fn replace(&self, kind: FileKind, staged: FileKind) -> Result<(), ExportError> {
            assert_eq!(kind, staged);
            self.calls.borrow_mut().push(format!("replace {kind:?}"));
            if self.fail == Some(kind) {
                return Err(ExportError::Write(io::Error::other("mock")));
            }
            Ok(())
        }
    }

    #[test]
    fn failed_replacement_never_publishes_the_certificate() {
        let ops = Mock {
            fail: Some(FileKind::Fullchain),
            ..Mock::default()
        };
        let cert = ExportedCertificate {
            certificate: "leaf\n".into(),
            chain: "chain\n".into(),
            private_key: SecretPem::new(Zeroizing::new("key\n".into())),
        };
        assert!(save_certificate(&ops, cert).is_err());
        assert_eq!(
            *ops.calls.borrow(),
            [
                "prepare",
                "backup",
                "stage Chain",
                "stage Fullchain",
                "stage PrivateKey",
                "stage Certificate",
                "replace Chain",
                "replace Fullchain"
            ]
        );
    }
}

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
}

/// 同期の保存操作。呼び出し側はブロッキング可能なスレッドで実行する。
pub trait StorageOperations {
    type Staged;

    fn prepare(&self) -> Result<(), ExportError>;
    fn backup_serials(&self) -> Result<Option<(String, Option<String>)>, ExportError>;
    fn backup(&self) -> Result<(), ExportError>;
    fn stage(&self, kind: FileKind, bytes: &[u8]) -> Result<Self::Staged, ExportError>;
    fn replace(&self, kind: FileKind, staged: Self::Staged) -> Result<(), ExportError>;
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
    for (kind, staged) in FileKind::ALL.into_iter().zip([chain, fullchain, key, leaf]) {
        ops.replace(kind, staged)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretPem;
    use std::{cell::RefCell, io};
    use zeroize::Zeroizing;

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

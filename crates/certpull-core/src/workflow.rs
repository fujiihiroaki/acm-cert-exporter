use std::future::Future;

use crate::{CertStatus, CertificateInfo, ExportError, ExportedCertificate, Outcome, Passphrase};

/// リモートの証明書情報と、復号済みの証明書一式を取得する。
pub trait CertificateSource: Send + Sync {
    fn describe(&self) -> impl Future<Output = Result<CertificateInfo, ExportError>> + Send;

    fn export(
        &self,
        passphrase: &Passphrase,
    ) -> impl Future<Output = Result<ExportedCertificate, ExportError>> + Send;
}

/// 保存済みの証明書を調べ、更新が必要な場合に証明書一式を保存する。
pub trait CertificateStore: Send + Sync {
    /// `cert.pem` が存在しない場合にだけ `None` を返す。
    fn current_serial(&self) -> impl Future<Output = Result<Option<String>, ExportError>> + Send;

    /// 秘密鍵の権限を制限して保存し、`cert.pem` を最後に入れ替える。
    fn write_all(
        &self,
        cert: ExportedCertificate,
    ) -> impl Future<Output = Result<(), ExportError>> + Send;
}

/// 1 回分の更新確認を行い、更新が必要な場合にだけ証明書一式を保存する。
pub async fn run(
    source: &impl CertificateSource,
    store: &impl CertificateStore,
) -> Result<Outcome, ExportError> {
    let info = source.describe().await?;
    if info.status != CertStatus::Issued {
        return Err(ExportError::NotIssued(info.status));
    }
    if !info.exportable {
        return Err(ExportError::NotExportable);
    }
    if store
        .current_serial()
        .await?
        .is_some_and(|serial| same_serial(&serial, &info.serial))
    {
        return Ok(Outcome::Unchanged);
    }

    let exported = {
        let passphrase = Passphrase::generate()?;
        source.export(&passphrase).await?
    };
    store.write_all(exported).await?;
    Ok(Outcome::Exported)
}

fn same_serial(left: &str, right: &str) -> bool {
    fn digits(serial: &str) -> Option<impl Iterator<Item = u8> + '_> {
        let valid = if serial.contains(':') {
            serial
                .split(':')
                .all(|byte| byte.len() == 2 && byte.bytes().all(|digit| digit.is_ascii_hexdigit()))
        } else {
            !serial.is_empty() && serial.bytes().all(|digit| digit.is_ascii_hexdigit())
        };
        valid.then(|| {
            serial
                .bytes()
                .filter(|&digit| digit != b':')
                .skip_while(|&digit| digit == b'0')
                .map(|digit| digit.to_ascii_lowercase())
        })
    }
    match (digits(left), digits(right)) {
        (Some(left), Some(right)) => left.eq(right),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretPem;
    use std::{io, sync::Mutex};
    use zeroize::Zeroizing;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Call {
        Describe,
        Read,
        Export,
        Write,
    }
    use Call::{Describe, Export, Read, Write};

    struct Mock {
        serial: Option<&'static str>,
        status: CertStatus,
        exportable: bool,
        fail_at: Option<Call>,
        calls: Mutex<Vec<Call>>,
    }

    impl Default for Mock {
        fn default() -> Self {
            Self {
                serial: Some("80:00"),
                status: CertStatus::Issued,
                exportable: true,
                fail_at: None,
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl Mock {
        fn record(&self, call: Call) -> bool {
            self.calls.lock().unwrap().push(call);
            self.fail_at == Some(call)
        }

        fn assert_calls(&self, expected: &[Call]) {
            assert_eq!(self.calls.lock().unwrap().as_slice(), expected);
        }
    }

    impl CertificateSource for Mock {
        async fn describe(&self) -> Result<CertificateInfo, ExportError> {
            if self.record(Describe) {
                return Err(ExportError::Aws {
                    operation: "DescribeCertificate",
                    reason: "mock failure",
                });
            }
            Ok(CertificateInfo {
                serial: "80:ab".into(),
                status: self.status,
                exportable: self.exportable,
            })
        }

        async fn export(
            &self,
            passphrase: &Passphrase,
        ) -> Result<ExportedCertificate, ExportError> {
            if self.record(Export) {
                return Err(ExportError::KeyDecrypt);
            }
            assert_eq!(passphrase.expose_bytes().len(), 64);
            Ok(ExportedCertificate {
                certificate: "new leaf\n".into(),
                chain: "new chain\n".into(),
                private_key: SecretPem::new(Zeroizing::new("synthetic key".into())),
            })
        }
    }

    impl CertificateStore for Mock {
        async fn current_serial(&self) -> Result<Option<String>, ExportError> {
            if self.record(Read) {
                return Err(ExportError::ReadCurrent(io::Error::other("read failed")));
            }
            Ok(self.serial.map(String::from))
        }

        async fn write_all(&self, cert: ExportedCertificate) -> Result<(), ExportError> {
            if self.record(Write) {
                return Err(ExportError::Write(io::Error::from(
                    io::ErrorKind::PermissionDenied,
                )));
            }
            assert_eq!(cert.certificate, "new leaf\n");
            assert_eq!(cert.chain, "new chain\n");
            assert!(cert.private_key.expose_bytes() == b"synthetic key");
            Ok(())
        }
    }

    #[tokio::test]
    async fn matching_serial_skips_export_and_write() {
        for serial in ["80:AB", "00:80:AB", "0080AB"] {
            let mock = Mock {
                serial: Some(serial),
                ..Mock::default()
            };
            assert_eq!(run(&mock, &mock).await.unwrap(), Outcome::Unchanged);
            mock.assert_calls(&[Describe, Read]);
        }
    }

    #[test]
    fn malformed_serials_do_not_compare_as_equal() {
        for malformed in ["", "00::80:ab", "00:8:0ab", "0x80ab", "80:ag"] {
            assert!(!same_serial("80:ab", malformed));
        }
        assert!(!same_serial("80:ab", "80:ac"));
        assert!(same_serial("00", "00:00"));
    }

    #[tokio::test]
    async fn different_serial_exports_and_writes() {
        let mock = Mock::default();
        assert_eq!(run(&mock, &mock).await.unwrap(), Outcome::Exported);
        mock.assert_calls(&[Describe, Read, Export, Write]);
    }

    #[tokio::test]
    async fn missing_certificate_exports_and_writes() {
        let mock = Mock {
            serial: None,
            ..Mock::default()
        };
        assert_eq!(run(&mock, &mock).await.unwrap(), Outcome::Exported);
        mock.assert_calls(&[Describe, Read, Export, Write]);
    }

    #[tokio::test]
    async fn non_issued_certificate_is_rejected_before_export() {
        let mock = Mock {
            status: CertStatus::PendingValidation,
            ..Mock::default()
        };
        assert!(matches!(
            run(&mock, &mock).await,
            Err(ExportError::NotIssued(CertStatus::PendingValidation))
        ));
        mock.assert_calls(&[Describe]);
    }

    #[tokio::test]
    async fn non_exportable_certificate_is_rejected_before_export() {
        let mock = Mock {
            exportable: false,
            ..Mock::default()
        };
        assert!(matches!(
            run(&mock, &mock).await,
            Err(ExportError::NotExportable)
        ));
        mock.assert_calls(&[Describe]);
    }

    #[tokio::test]
    async fn failures_before_writing_do_not_call_write_all() {
        for failure in [Describe, Read, Export] {
            let mock = Mock {
                fail_at: Some(failure),
                ..Mock::default()
            };
            let result = run(&mock, &mock).await;
            match failure {
                Describe => {
                    assert!(matches!(result, Err(ExportError::Aws { .. })));
                    mock.assert_calls(&[Describe]);
                }
                Read => {
                    assert!(matches!(result, Err(ExportError::ReadCurrent(_))));
                    mock.assert_calls(&[Describe, Read]);
                }
                Export => {
                    assert!(matches!(result, Err(ExportError::KeyDecrypt)));
                    mock.assert_calls(&[Describe, Read, Export]);
                }
                Write => unreachable!(),
            }
        }
    }

    #[tokio::test]
    async fn write_failure_propagates_without_retrying() {
        let mock = Mock {
            fail_at: Some(Write),
            ..Mock::default()
        };
        let error = run(&mock, &mock).await.unwrap_err();
        assert!(matches!(
            error,
            ExportError::Write(source) if source.kind() == io::ErrorKind::PermissionDenied
        ));
        mock.assert_calls(&[Describe, Read, Export, Write]);
    }
}

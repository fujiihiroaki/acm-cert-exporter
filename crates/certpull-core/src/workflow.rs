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
    /// 一式がそろっていない、または前回の保存が中断した場合は `None` を返す。
    fn current_serial(&self) -> impl Future<Output = Result<Option<String>, ExportError>> + Send;

    /// 更新の要否によって付随処理の失敗を扱い分けるストア向け。
    fn current_serial_for(
        &self,
        _remote: &str,
    ) -> impl Future<Output = Result<Option<String>, ExportError>> + Send {
        self.current_serial()
    }

    /// 秘密鍵の権限を制限して保存し、証明書ファイルを最後に入れ替える。
    fn write_all(
        &self,
        cert: ExportedCertificate,
    ) -> impl Future<Output = Result<(), ExportError>> + Send;
}

/// 新しい証明書一式を保存した後の設定検証とサービス操作。未設定なら何もしない。
pub trait ServiceRestarter: Send + Sync {
    fn verify_config(&self) -> impl Future<Output = Result<(), ExportError>> + Send;
    fn apply(&self) -> impl Future<Output = Result<(), ExportError>> + Send;
}

/// 必要な場合だけ証明書一式を保存し、設定されていればサービスに反映する。
pub async fn run(
    source: &impl CertificateSource,
    store: &impl CertificateStore,
    restarter: &impl ServiceRestarter,
) -> Result<Outcome, ExportError> {
    let info = source.describe().await?;
    if info.status != CertStatus::Issued {
        return Err(ExportError::NotIssued(info.status));
    }
    if !info.exportable {
        return Err(ExportError::NotExportable);
    }
    if store
        .current_serial_for(&info.serial)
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
    restarter.verify_config().await?;
    restarter.apply().await?;
    Ok(Outcome::Exported)
}

pub fn same_serial(left: &str, right: &str) -> bool {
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
    use crate::{CommandFailure, RestartAction, SecretPem};
    use std::{
        io,
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };
    use zeroize::Zeroizing;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Call {
        Describe,
        Read,
        Export,
        Write,
        Verify,
        Apply,
    }
    use Call::{Apply, Describe, Export, Read, Verify, Write};

    struct Mock {
        serial: Option<&'static str>,
        status: CertStatus,
        exportable: bool,
        fail_at: Option<Call>,
        calls: Mutex<Vec<Call>>,
        saved: AtomicBool,
    }

    impl Default for Mock {
        fn default() -> Self {
            Self {
                serial: Some("80:00"),
                status: CertStatus::Issued,
                exportable: true,
                fail_at: None,
                calls: Mutex::new(Vec::new()),
                saved: AtomicBool::new(false),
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
            let serial = if self.saved.load(Ordering::Relaxed) {
                Some("80:ab")
            } else {
                self.serial
            };
            Ok(serial.map(String::from))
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
            self.saved.store(true, Ordering::Relaxed);
            Ok(())
        }
    }

    impl ServiceRestarter for Mock {
        async fn verify_config(&self) -> Result<(), ExportError> {
            if self.record(Verify) {
                return Err(ExportError::ConfigTest {
                    service: "nginx".into(),
                    detail: CommandFailure::Exited(Some(1)),
                });
            }
            Ok(())
        }

        async fn apply(&self) -> Result<(), ExportError> {
            if self.record(Apply) {
                return Err(ExportError::Restart {
                    service: "nginx".into(),
                    action: RestartAction::Reload,
                    detail: CommandFailure::TimedOut,
                });
            }
            Ok(())
        }
    }

    struct NoopRestarter;

    impl ServiceRestarter for NoopRestarter {
        async fn verify_config(&self) -> Result<(), ExportError> {
            Ok(())
        }

        async fn apply(&self) -> Result<(), ExportError> {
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
            assert_eq!(run(&mock, &mock, &mock).await.unwrap(), Outcome::Unchanged);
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
    async fn saving_without_restart_does_not_operate_a_service() {
        let mock = Mock::default();
        assert_eq!(
            run(&mock, &mock, &NoopRestarter).await.unwrap(),
            Outcome::Exported
        );
        mock.assert_calls(&[Describe, Read, Export, Write]);
    }

    #[tokio::test]
    async fn first_save_and_renewal_verify_and_apply_after_writing() {
        for serial in [None, Some("80:00")] {
            let mock = Mock {
                serial,
                ..Mock::default()
            };
            assert_eq!(run(&mock, &mock, &mock).await.unwrap(), Outcome::Exported);
            mock.assert_calls(&[Describe, Read, Export, Write, Verify, Apply]);
        }
    }

    #[tokio::test]
    async fn post_save_failures_leave_the_serial_saved_and_are_not_retried() {
        for failure in [Verify, Apply] {
            let mock = Mock {
                fail_at: Some(failure),
                ..Mock::default()
            };
            let err = run(&mock, &mock, &mock).await.unwrap_err();
            let mut calls = vec![Describe, Read, Export, Write, Verify];
            if failure == Verify {
                assert!(matches!(err, ExportError::ConfigTest { .. }));
            } else {
                assert!(matches!(err, ExportError::Restart { .. }));
                calls.push(Apply);
            }
            mock.assert_calls(&calls);
            assert_eq!(run(&mock, &mock, &mock).await.unwrap(), Outcome::Unchanged);
            calls.extend([Describe, Read]);
            mock.assert_calls(&calls);
        }
    }

    #[tokio::test]
    async fn non_issued_certificate_is_rejected_before_export() {
        let mock = Mock {
            status: CertStatus::PendingValidation,
            ..Mock::default()
        };
        assert!(matches!(
            run(&mock, &mock, &mock).await,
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
            run(&mock, &mock, &mock).await,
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
            let result = run(&mock, &mock, &mock).await;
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
                _ => unreachable!(),
            }
        }
    }

    #[tokio::test]
    async fn write_failure_propagates_without_retrying() {
        let mock = Mock {
            fail_at: Some(Write),
            ..Mock::default()
        };
        let error = run(&mock, &mock, &mock).await.unwrap_err();
        assert!(matches!(
            error,
            ExportError::Write(source) if source.kind() == io::ErrorKind::PermissionDenied
        ));
        mock.assert_calls(&[Describe, Read, Export, Write]);
    }
}

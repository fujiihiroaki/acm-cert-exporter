use std::{error::Error, time::Duration};

use aws_config::{BehaviorVersion, ConfigLoader, timeout::TimeoutConfig};
use aws_credential_types::provider::error::CredentialsError;
use aws_sdk_acm::{
    Client,
    config::Region,
    error::{ProvideErrorMetadata, SdkError},
    operation::describe_certificate::{DescribeCertificateError, DescribeCertificateOutput},
    primitives::Blob,
    types::{CertificateExport, CertificateStatus, CertificateType},
};
use certpull_core::{
    CertStatus, CertificateInfo, CertificateSource, ExportError, ExportedCertificate, Passphrase,
    SecretPem,
};
use tracing::instrument::WithSubscriber;

use crate::diagnostics::{capture_error_stack, trace_failure};

const ACM_OPERATION_TIMEOUT: Duration = Duration::from_secs(60);
const ACM_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(15);

pub struct AcmSource {
    client: Client,
    arn: String,
}

impl AcmSource {
    /// 認証情報の解決は AWS SDK に任せる。
    pub async fn load(region: String, arn: String) -> Self {
        let config = sdk_config_loader(region).load().await;
        Self {
            client: Client::new(&config),
            arn,
        }
    }
}

fn sdk_config_loader(region: String) -> ConfigLoader {
    aws_config::defaults(BehaviorVersion::latest())
        .region(Region::new(region))
        .timeout_config(
            TimeoutConfig::builder()
                .operation_timeout(ACM_OPERATION_TIMEOUT)
                .operation_attempt_timeout(ACM_ATTEMPT_TIMEOUT)
                .build(),
        )
}

impl CertificateSource for AcmSource {
    async fn describe(&self) -> Result<CertificateInfo, ExportError> {
        tracing::debug!("ACM の証明書確認を開始します");
        let result = self
            .client
            .describe_certificate()
            .certificate_arn(&self.arn)
            .send()
            .await;
        describe_certificate(result)
    }

    async fn export(&self, passphrase: &Passphrase) -> Result<ExportedCertificate, ExportError> {
        tracing::debug!("ACM のエクスポートを開始します");
        let result = self
            .client
            .export_certificate()
            .certificate_arn(&self.arn)
            .passphrase(Blob::new(passphrase.expose_bytes()))
            .send()
            // SDK の HTTP トレースは passphrase を含むリクエスト本文を出力し得る。
            .with_subscriber(tracing::subscriber::NoSubscriber::default())
            .await
            .map_err(export_request_failure)?;
        let mut certificate = result
            .certificate
            .filter(|pem| !pem.is_empty())
            .ok_or(ExportError::Aws {
                operation: "ExportCertificate",
                reason: "応答に証明書がありません",
            })
            .inspect_err(trace_failure)?;
        let chain = result
            .certificate_chain
            .filter(|pem| !pem.is_empty())
            .ok_or(ExportError::Aws {
                operation: "ExportCertificate",
                reason: "応答に証明書チェーンがありません",
            })
            .inspect_err(trace_failure)?;
        // cert.pem と chain.pem をそのまま連結しても PEM の境界が改行で区切られるようにする。
        if !certificate.ends_with('\n') {
            certificate.push('\n');
        }
        let encrypted = result
            .private_key
            .as_deref()
            .ok_or(ExportError::Aws {
                operation: "ExportCertificate",
                reason: "応答に秘密鍵がありません",
            })
            .inspect_err(trace_failure)?;
        let private_key = SecretPem::decrypt(encrypted, passphrase).inspect_err(trace_failure)?;
        tracing::debug!("ACM のエクスポートが完了しました");
        Ok(ExportedCertificate {
            certificate,
            chain,
            private_key,
        })
    }
}

// リリース時に async フレーム名が省かれても、証明書確認の失敗を識別できるようにする。
#[inline(never)]
fn describe_certificate(
    result: Result<DescribeCertificateOutput, SdkError<DescribeCertificateError>>,
) -> Result<CertificateInfo, ExportError> {
    let result = result
        .inspect_err(trace_failure)
        .map_err(|error| request_error(&error, "DescribeCertificate"))?;
    let cert = result
        .certificate()
        .ok_or(ExportError::Aws {
            operation: "DescribeCertificate",
            reason: "応答に証明書情報がありません",
        })
        .inspect_err(trace_failure)?;
    let status = match cert.status() {
        Some(CertificateStatus::Issued) => CertStatus::Issued,
        Some(CertificateStatus::PendingValidation) => CertStatus::PendingValidation,
        Some(CertificateStatus::Inactive) => CertStatus::Inactive,
        Some(CertificateStatus::Expired) => CertStatus::Expired,
        Some(CertificateStatus::ValidationTimedOut) => CertStatus::ValidationTimedOut,
        Some(CertificateStatus::Revoked) => CertStatus::Revoked,
        Some(CertificateStatus::Failed) => CertStatus::Failed,
        _ => CertStatus::Unknown,
    };
    let exportable = cert.r#type() == Some(&CertificateType::AmazonIssued)
        && cert.options().and_then(|o| o.export()) == Some(&CertificateExport::Enabled);
    let serial = cert.serial().unwrap_or_default();
    if status == CertStatus::Issued && exportable && serial.is_empty() {
        capture_error_stack();
        return Err(ExportError::Aws {
            operation: "DescribeCertificate",
            reason: "応答にシリアル番号がありません",
        });
    }
    tracing::debug!(
        ?status,
        exportable,
        serial = %serial_for_log(serial),
        "ACM の証明書確認が完了しました"
    );
    Ok(CertificateInfo {
        serial: serial.into(),
        status,
        exportable,
    })
}

fn serial_for_log(serial: &str) -> &str {
    if serial.is_empty() {
        "(なし)"
    } else if serial.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
        serial
    } else {
        "(不正な形式)"
    }
}

// リリース時に async フレーム名が省かれても、失敗した操作を識別できるようにする。
#[inline(never)]
fn export_request_failure<E: Error + ProvideErrorMetadata + 'static>(
    error: SdkError<E>,
) -> ExportError {
    capture_error_stack();
    request_error(&error, "ExportCertificate")
}

fn request_error<E: Error + ProvideErrorMetadata + 'static>(
    error: &SdkError<E>,
    operation: &'static str,
) -> ExportError {
    let mut cause: Option<&(dyn Error + 'static)> = Some(error);
    while let Some(error) = cause {
        if error.is::<CredentialsError>() {
            return ExportError::Authentication;
        }
        cause = error.source();
    }
    // 応答の文字列はそのまま出さず、既知のエラーだけを固定文言で示す。
    let reason = match error {
        SdkError::ServiceError(service) => match service.err().code() {
            Some("ExpiredToken" | "ExpiredTokenException") => {
                "AWS の認証情報の有効期限が切れています"
            }
            Some("InvalidClientTokenId" | "UnrecognizedClientException") => {
                "AWS の認証情報が無効です"
            }
            Some("InvalidSignatureException" | "SignatureDoesNotMatch") => {
                "AWS のリクエスト署名が無効です。認証情報とシステム時刻を確認してください"
            }
            Some("AccessDenied" | "AccessDeniedException") => "アクセスが拒否されました",
            Some("ResourceNotFoundException") => "対象の証明書が見つかりません",
            Some("InvalidArnException") => "証明書 ARN が無効です",
            Some("RequestInProgressException") => "証明書の処理が完了していません",
            Some("Throttling" | "ThrottlingException" | "TooManyRequestsException") => {
                "リクエストが制限されました"
            }
            _ => "ACM がリクエストを拒否しました",
        },
        SdkError::TimeoutError(_) => "リクエストがタイムアウトしました",
        SdkError::DispatchFailure(_) => "リクエストを送信できませんでした",
        SdkError::ConstructionFailure(_) => "リクエストを組み立てられませんでした",
        SdkError::ResponseError(_) => "応答を処理できませんでした",
        _ => "リクエストを完了できませんでした",
    };
    ExportError::Aws { operation, reason }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_acm::config::HttpClient;
    use aws_smithy_http_client::test_util::{NeverClient, ReplayEvent, StaticReplayClient};
    use aws_smithy_types::body::SdkBody;
    use aws_types::os_shim_internal::{Env, Fs};
    use certpull_core::{CertificateStore, ServiceRestarter, run};
    use pkcs8::{
        LineEnding, PrivateKeyInfoRef,
        der::{Decode, SecretDocument},
        pkcs5::pbes2::Parameters,
    };

    const ARN: &str =
        "arn:aws:acm:us-east-1:000000000000:certificate/01234567-0123-0123-0123-0123456789ab";

    #[test]
    fn serial_log_preserves_hex_and_replaces_empty_or_invalid_values() {
        assert_eq!(serial_for_log("80:aF"), "80:aF");
        assert_eq!(serial_for_log(""), "(なし)");
        assert_eq!(serial_for_log("80:g1"), "(不正な形式)");
        assert_eq!(serial_for_log("80:01\n"), "(不正な形式)");
    }

    fn mock_config(http: impl HttpClient + 'static, authenticated: bool) -> ConfigLoader {
        let mut env = vec![("AWS_EC2_METADATA_DISABLED", "true")];
        if authenticated {
            env.extend([
                ("AWS_ACCESS_KEY_ID", "FAKEACCESSKEYFORTESTS"),
                (
                    "AWS_SECRET_ACCESS_KEY",
                    "synthetic-credential-for-mocked-http-only",
                ),
            ]);
        }
        sdk_config_loader("us-east-1".into())
            .env(Env::from_slice(&env))
            .fs(Fs::from_slice(&[]))
            .http_client(http)
    }

    async fn mock_source(http: StaticReplayClient, authenticated: bool) -> AcmSource {
        let cfg = mock_config(http, authenticated).load().await;
        AcmSource {
            client: Client::new(&cfg),
            arn: ARN.into(),
        }
    }

    #[tokio::test]
    async fn acm_calls_time_out_when_the_endpoint_never_responds() {
        let http = NeverClient::new();
        let config = mock_config(http.clone(), true).load().await;
        let timeouts = config.timeout_config().unwrap();
        assert_eq!(timeouts.operation_timeout(), Some(ACM_OPERATION_TIMEOUT));
        assert_eq!(
            timeouts.operation_attempt_timeout(),
            Some(ACM_ATTEMPT_TIMEOUT)
        );

        let source = AcmSource {
            client: Client::from_conf(
                aws_sdk_acm::config::Builder::from(&config)
                    .timeout_config(
                        timeouts
                            .to_builder()
                            .operation_timeout(Duration::from_millis(100))
                            .build(),
                    )
                    .build(),
            ),
            arn: ARN.into(),
        };
        let passphrase = Passphrase::generate().unwrap();
        let (describe, export) = tokio::time::timeout(Duration::from_secs(5), async {
            (source.describe().await, source.export(&passphrase).await)
        })
        .await
        .expect("ACM operations must finish before the test deadline");
        assert!(matches!(
            describe,
            Err(ExportError::Aws {
                operation: "DescribeCertificate",
                reason: "リクエストがタイムアウトしました"
            })
        ));
        assert!(matches!(
            export,
            Err(ExportError::Aws {
                operation: "ExportCertificate",
                reason: "リクエストがタイムアウトしました"
            })
        ));
        assert_eq!(http.num_calls(), 2);
    }

    #[tokio::test]
    async fn signs_describe_with_credentials_from_the_default_chain() {
        let http = StaticReplayClient::new(vec![ReplayEvent::new(
            http::Request::new(SdkBody::empty()),
            http::Response::builder()
                .header("content-type", "application/x-amz-json-1.1")
                .body(SdkBody::from(r#"{"Certificate":{"Serial":"80:ab","Status":"ISSUED","Type":"AMAZON_ISSUED","Options":{"Export":"ENABLED"}}}"#))
                .unwrap(),
        )]);
        let info = mock_source(http.clone(), true)
            .await
            .describe()
            .await
            .unwrap();
        assert_eq!(info.serial, "80:ab");
        assert_eq!(info.status, CertStatus::Issued);
        assert!(info.exportable);
        let request = http.actual_requests().next().unwrap();
        assert_eq!(
            request.headers().get("x-amz-target"),
            Some("CertificateManager.DescribeCertificate")
        );
        assert!(
            request
                .headers()
                .get("authorization")
                .unwrap()
                .contains("Credential=FAKEACCESSKEYFORTESTS/")
        );
        assert!(
            request
                .body()
                .bytes()
                .unwrap()
                .windows(ARN.len())
                .any(|part| part == ARN.as_bytes())
        );
        assert_eq!(http.actual_requests().count(), 1);
    }

    #[tokio::test]
    async fn export_decodes_the_private_key_and_keeps_the_pem_boundary() {
        // テスト用の PKCS#8。固定値で、実運用には使用しない。
        let mut plain = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        plain.extend([0x11; 32]);
        let passphrase = Passphrase::generate().unwrap();
        let parameters =
            Parameters::generate_pbkdf2_sha256_aes256cbc(2_048, &[0; 16], [0; 16]).unwrap();
        let encrypted = PrivateKeyInfoRef::from_der(&plain)
            .unwrap()
            .encrypt_with_params(parameters, passphrase.expose_bytes())
            .unwrap()
            .to_pem("ENCRYPTED PRIVATE KEY", LineEnding::LF)
            .unwrap();
        let response = serde_json::json!({
            "Certificate": "leaf",
            "CertificateChain": "chain\n",
            "PrivateKey": encrypted.as_str(),
        });
        let http = StaticReplayClient::new(vec![ReplayEvent::new(
            http::Request::new(SdkBody::empty()),
            http::Response::builder()
                .header("content-type", "application/x-amz-json-1.1")
                .body(SdkBody::from(response.to_string()))
                .unwrap(),
        )]);
        let cert = mock_source(http.clone(), true)
            .await
            .export(&passphrase)
            .await
            .unwrap();
        let request = http.actual_requests().next().unwrap();
        assert_eq!(
            request.headers().get("x-amz-target"),
            Some("CertificateManager.ExportCertificate")
        );
        assert_eq!(cert.certificate, "leaf\n");
        assert_eq!(cert.fullchain(), "leaf\nchain\n");
        let (label, der) =
            SecretDocument::from_pem(std::str::from_utf8(cert.private_key.expose_bytes()).unwrap())
                .unwrap();
        assert_eq!(label, "PRIVATE KEY");
        assert!(der.as_bytes() == plain);
    }

    #[tokio::test]
    async fn export_reports_missing_private_key_as_an_incomplete_response() {
        let http = StaticReplayClient::new(vec![ReplayEvent::new(
            http::Request::new(SdkBody::empty()),
            http::Response::builder()
                .header("content-type", "application/x-amz-json-1.1")
                .body(SdkBody::from(
                    r#"{"Certificate":"leaf","CertificateChain":"chain"}"#,
                ))
                .unwrap(),
        )]);
        let error = mock_source(http, true)
            .await
            .export(&Passphrase::generate().unwrap())
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ExportError::Aws {
                operation: "ExportCertificate",
                reason: "応答に秘密鍵がありません"
            }
        ));
        assert!(error.to_string().contains("応答に秘密鍵がありません"));
    }

    struct Untouched;

    impl CertificateStore for Untouched {
        async fn current_serial(&self) -> Result<Option<String>, ExportError> {
            panic!("認証失敗後に保存先を読み取らない");
        }

        async fn write_all(&self, _: ExportedCertificate) -> Result<(), ExportError> {
            panic!("認証失敗後に保存先に書き込まない");
        }
    }

    impl ServiceRestarter for Untouched {
        async fn verify_config(&self) -> Result<(), ExportError> {
            panic!("認証失敗後に設定を検証しない");
        }

        async fn apply(&self) -> Result<(), ExportError> {
            panic!("認証失敗後にサービスを操作しない");
        }
    }

    #[tokio::test]
    async fn reports_rejected_credentials_without_echoing_aws_response_text() {
        for (code, expected) in [
            (
                "ExpiredTokenException",
                "AWS の認証情報の有効期限が切れています",
            ),
            ("ExpiredToken", "AWS の認証情報の有効期限が切れています"),
            ("UnrecognizedClientException", "AWS の認証情報が無効です"),
            ("InvalidClientTokenId", "AWS の認証情報が無効です"),
            (
                "InvalidSignatureException",
                "AWS のリクエスト署名が無効です。認証情報とシステム時刻を確認してください",
            ),
            (
                "SignatureDoesNotMatch",
                "AWS のリクエスト署名が無効です。認証情報とシステム時刻を確認してください",
            ),
            ("AccessDeniedException", "アクセスが拒否されました"),
            ("UnknownServiceError", "ACM がリクエストを拒否しました"),
        ] {
            let replay = || {
                ReplayEvent::new(
                    http::Request::new(SdkBody::empty()),
                    http::Response::builder()
                        .status(http::StatusCode::FORBIDDEN)
                        .header("content-type", "application/x-amz-json-1.1")
                        .body(SdkBody::from(
                            serde_json::json!({
                                "__type": code,
                                "message": "synthetic-response-text"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
            };
            let http = StaticReplayClient::new(vec![replay(), replay()]);
            let source = mock_source(http.clone(), true).await;
            let describe = run(&source, &Untouched, &Untouched).await.unwrap_err();
            let export = source
                .export(&Passphrase::generate().unwrap())
                .await
                .unwrap_err();
            for (failure, operation) in [
                (describe, "DescribeCertificate"),
                (export, "ExportCertificate"),
            ] {
                assert_eq!(
                    failure.to_string(),
                    format!("AWS リクエストに失敗しました: {operation}: {expected}"),
                    "{code}"
                );
                assert!(!format!("{failure:?}").contains("synthetic-response-text"));
            }
            assert_eq!(http.actual_requests().count(), 2);
        }
    }

    #[tokio::test]
    async fn no_credentials_leaves_the_store_untouched() {
        let http = StaticReplayClient::new(vec![]);
        let source = mock_source(http.clone(), false).await;
        assert!(matches!(
            run(&source, &Untouched, &Untouched).await,
            Err(ExportError::Authentication)
        ));
        assert_eq!(http.actual_requests().count(), 0);
    }
}

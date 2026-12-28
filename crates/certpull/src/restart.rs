#[cfg(unix)]
mod linux;
#[cfg(windows)]
mod windows;

use std::{process::Stdio, time::Duration};

use certpull::diagnostics::capture_error_stack;
use certpull_core::{CommandFailure, ExportError, ServiceRestarter};
use tokio::process::{Child, Command};
use tokio::time::timeout;

use crate::settings::WebServerSettings;

const CONFIG_TIMEOUT: Duration = Duration::from_secs(30);
const SERVICE_TIMEOUT: Duration = Duration::from_secs(120);

pub(crate) struct Restarter(pub(crate) Option<WebServerSettings>);

impl ServiceRestarter for Restarter {
    async fn verify_config(&self) -> Result<(), ExportError> {
        if let Some(config) = &self.0 {
            verify_service_config(config, config.validation_command()).await?;
        }
        Ok(())
    }

    async fn apply(&self) -> Result<(), ExportError> {
        if let Some(config) = &self.0 {
            apply_service_operation(config, config.apply_service()).await?;
            tracing::info!(service = %config.service, action = %config.action, "Web サーバーのサービス操作が完了しました");
        }
        Ok(())
    }
}

async fn verify_service_config(
    config: &WebServerSettings,
    command: Command,
) -> Result<(), ExportError> {
    tracing::debug!(service = %config.service, "Web サーバーの設定検証を開始します");
    run_command(command, CONFIG_TIMEOUT)
        .await
        .map_err(|detail| service_config_failure(config, detail))?;
    tracing::debug!(service = %config.service, "Web サーバーの設定検証が完了しました");
    Ok(())
}

async fn apply_service_operation(
    config: &WebServerSettings,
    operation: impl Future<Output = Result<(), CommandFailure>>,
) -> Result<(), ExportError> {
    tracing::debug!(service = %config.service, action = %config.action, "Web サーバーのサービス操作を開始します");
    operation
        .await
        .map_err(|detail| service_operation_failure(config, detail))?;
    tracing::debug!(service = %config.service, action = %config.action, "Web サーバーのサービス操作が完了しました");
    Ok(())
}

// 最適化で async フレーム名が省かれても、失敗した処理を区別できるようにする。
#[inline(never)]
fn service_config_failure(config: &WebServerSettings, detail: CommandFailure) -> ExportError {
    capture_error_stack();
    ExportError::ConfigTest {
        service: config.service.clone(),
        detail,
    }
}

#[inline(never)]
fn service_operation_failure(config: &WebServerSettings, detail: CommandFailure) -> ExportError {
    capture_error_stack();
    ExportError::Restart {
        service: config.service.clone(),
        action: config.action,
        detail,
    }
}

async fn run_command(mut command: Command, limit: Duration) -> Result<(), CommandFailure> {
    // 検証プログラムの出力には設定値が含まれ得るため、取り込まない。
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = spawn_command(&mut command)?;
    wait_for_child(&mut child, limit).await
}

fn spawn_command(command: &mut Command) -> Result<Child, CommandFailure> {
    #[cfg(unix)]
    command.process_group(0);
    command
        .kill_on_drop(true)
        .spawn()
        .map_err(CommandFailure::Spawn)
}

async fn wait_for_child(child: &mut Child, limit: Duration) -> Result<(), CommandFailure> {
    match timeout(limit, child.wait()).await {
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(Ok(status)) => Err(CommandFailure::Exited(status.code())),
        Ok(Err(error)) => Err(CommandFailure::Wait(error)),
        Err(_) => {
            #[cfg(unix)]
            linux::kill_child_group(child);
            // 直接の子は kill で回収する。グループへの送信が失敗した場合も終了を試みる。
            let _ = child.kill().await;
            Err(CommandFailure::TimedOut)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use certpull::diagnostics::trace_error_stack;

    fn fixture(mode: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "restart::tests::child_fixture", "--nocapture"]);
        command.env("CERTPULL_TEST_CHILD", mode);
        command
    }

    #[test]
    fn child_fixture() {
        match std::env::var("CERTPULL_TEST_CHILD").as_deref() {
            Ok("exit") => {
                println!("synthetic-child-stdout");
                eprintln!("synthetic-child-stderr");
                std::process::exit(23);
            }
            Ok("wait") => std::thread::sleep(Duration::from_secs(10)),
            _ => {}
        }
    }

    #[tokio::test]
    async fn logs_mock_service_steps_without_child_output() {
        use tracing::instrument::WithSubscriber;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("restart.log");
        let writer =
            crate::logging::LogWriter::start(std::fs::File::create(&path).unwrap()).unwrap();
        let subscriber = crate::logging::subscriber_at_level(
            tracing::level_filters::LevelFilter::DEBUG,
            writer.queue(),
            crate::logging::LogTimer::detect(),
        );
        let config = WebServerSettings {
            kind: crate::settings::ServerKind::Nginx,
            service: "mock-nginx".into(),
            action: certpull_core::RestartAction::Restart,
            binary: std::env::current_exe().unwrap(),
        };
        async {
            verify_service_config(&config, fixture("ok")).await.unwrap();
            apply_service_operation(&config, async { Ok(()) })
                .await
                .unwrap();
            verify_service_config(&config, fixture("exit"))
                .await
                .unwrap_err();
        }
        .with_subscriber(subscriber)
        .await;
        writer.finish().unwrap();
        let log = std::fs::read_to_string(path).unwrap();
        let messages: Vec<_> = log
            .lines()
            .map(|line| line.split_once("DEBUG ").unwrap().1)
            .collect();
        assert_eq!(
            messages,
            [
                "Web サーバーの設定検証を開始します service=mock-nginx",
                "Web サーバーの設定検証が完了しました service=mock-nginx",
                "Web サーバーのサービス操作を開始します service=mock-nginx action=restart",
                "Web サーバーのサービス操作が完了しました service=mock-nginx action=restart",
                "Web サーバーの設定検証を開始します service=mock-nginx",
            ]
        );
    }

    #[test]
    fn traces_each_failed_service_step_once() {
        const STEP: &str = "CERTPULL_TEST_TRACE_STEP";

        // 履歴はプロセスにつき1回なので、失敗経路ごとに別プロセスで確認する。
        let Some(step) = std::env::var_os(STEP) else {
            for step in ["verify", "apply"] {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "restart::tests::traces_each_failed_service_step_once",
                    ])
                    .env(STEP, step)
                    .env("RUST_BACKTRACE", "0")
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{step}: {}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            return;
        };

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("restart.log");
        tracing::subscriber::set_global_default(crate::logging::subscriber_at_level(
            tracing::level_filters::LevelFilter::TRACE,
            std::fs::File::create(&path).unwrap(),
            crate::logging::LogTimer::detect(),
        ))
        .unwrap();
        let config = WebServerSettings {
            kind: crate::settings::ServerKind::Nginx,
            service: "mock-nginx".into(),
            action: certpull_core::RestartAction::Restart,
            binary: std::env::current_exe().unwrap(),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            match step.to_str() {
                Some("verify") => assert!(matches!(
                    verify_service_config(&config, fixture("exit")).await,
                    Err(ExportError::ConfigTest {
                        detail: CommandFailure::Exited(Some(23)),
                        ..
                    })
                )),
                Some("apply") => assert!(matches!(
                    apply_service_operation(&config, async { Err(CommandFailure::TimedOut) }).await,
                    Err(ExportError::Restart {
                        detail: CommandFailure::TimedOut,
                        ..
                    })
                )),
                _ => panic!("予期しないテスト経路: {step:?}"),
            }
        });
        let before = std::fs::read_to_string(&path).unwrap();
        assert!(!before.contains("TRACE エラー時の呼び出し履歴"), "{before}");
        trace_error_stack();
        trace_error_stack();
        let log = std::fs::read_to_string(path).unwrap();
        assert_eq!(
            log.matches("TRACE エラー時の呼び出し履歴").count(),
            1,
            "{log}"
        );
        let function = if step == "verify" {
            "service_config_failure"
        } else {
            "service_operation_failure"
        };
        assert!(
            log.lines().any(|line| {
                line.contains("TRACE 呼び出し履歴のフレーム frame=") && line.contains(function)
            }),
            "{log}"
        );
        assert!(!log.contains("synthetic-child"), "{log}");
    }

    #[tokio::test]
    async fn commands_report_spawn_and_exit_failures() {
        let directory = tempfile::tempdir().unwrap();
        assert!(matches!(
            run_command(
                Command::new(directory.path().join("missing.exe")),
                CONFIG_TIMEOUT
            )
            .await,
            Err(CommandFailure::Spawn(_))
        ));
        let error = run_command(fixture("exit"), CONFIG_TIMEOUT)
            .await
            .unwrap_err();
        assert!(matches!(error, CommandFailure::Exited(Some(23))));
        assert_eq!(error.to_string(), "終了コード 23");
    }

    #[tokio::test]
    async fn timeout_terminates_and_reaps_the_child() {
        assert_eq!(CONFIG_TIMEOUT, Duration::from_secs(30));
        assert_eq!(SERVICE_TIMEOUT, Duration::from_secs(120));
        let mut child = spawn_command(&mut fixture("wait")).unwrap();
        assert!(matches!(
            wait_for_child(&mut child, Duration::from_millis(100)).await,
            Err(CommandFailure::TimedOut)
        ));
        assert!(!child.try_wait().unwrap().unwrap().success());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn config_check_timeout_terminates_a_wrappers_child() {
        use tokio::io::AsyncReadExt;

        let mut command = Command::new("/bin/sh");
        command.args(["-c", "sleep 10 & printf x; wait"]);
        command.stdout(Stdio::piped());
        let mut child = spawn_command(&mut command).unwrap();
        let mut stdout = child.stdout.take().unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), stdout.read_u8())
                .await
                .unwrap()
                .unwrap(),
            b'x'
        );

        assert!(matches!(
            wait_for_child(&mut child, Duration::from_millis(100)).await,
            Err(CommandFailure::TimedOut)
        ));
        // sleep もパイプを継承しているため、ラッパーだけの終了では EOF にならない。
        let read = timeout(Duration::from_secs(2), stdout.read(&mut [0])).await;
        assert_eq!(
            read.expect("ラッパーの子プロセスが終了していない").unwrap(),
            0
        );
    }
}

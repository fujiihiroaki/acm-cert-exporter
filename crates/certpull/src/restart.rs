#[cfg(unix)]
mod linux;
#[cfg(windows)]
mod windows;

use std::{process::Stdio, time::Duration};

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
            run_command(config.validation_command(), CONFIG_TIMEOUT)
                .await
                .map_err(|detail| ExportError::ConfigTest {
                    service: config.service.clone(),
                    detail,
                })?;
        }
        Ok(())
    }

    async fn apply(&self) -> Result<(), ExportError> {
        if let Some(config) = &self.0 {
            config
                .apply_service()
                .await
                .map_err(|detail| ExportError::Restart {
                    service: config.service.clone(),
                    action: config.action,
                    detail,
                })?;
            tracing::info!(service = %config.service, action = %config.action, "Web サーバーのサービス操作が完了しました");
        }
        Ok(())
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

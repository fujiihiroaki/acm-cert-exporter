mod logging;
mod restart;
mod settings;

use std::{ffi::OsString, path::PathBuf, process::ExitCode};

use anyhow::{Result, anyhow, bail};
use certpull::{acm::AcmSource, store::FileStore};
use certpull_core::{ExportError, Outcome, run};
use restart::Restarter;

const USAGE: &str = "使い方: certpull --config <TOMLファイル>";

fn main() -> ExitCode {
    if tracing::subscriber::set_global_default(logging::subscriber(std::io::stderr)).is_err() {
        eprintln!("ログを初期化できませんでした");
        return ExitCode::FAILURE;
    }
    match start(std::env::args_os().skip(1)) {
        Ok(Some(Outcome::Unchanged)) => {
            tracing::info!("証明書に変更はありません");
            ExitCode::SUCCESS
        }
        Ok(Some(Outcome::Exported)) => {
            tracing::info!("証明書一式を保存しました");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(error) => report_failure(&error),
    }
}

fn start(mut args: impl Iterator<Item = OsString>) -> Result<Option<Outcome>> {
    match args.next().as_deref().and_then(|arg| arg.to_str()) {
        Some("--help" | "-h") if args.next().is_none() => {
            println!("{USAGE}");
            return Ok(None);
        }
        Some("--config") => {}
        _ => bail!(USAGE),
    }
    let path = args
        .next()
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!(USAGE))?;
    if args.next().is_some() {
        bail!(USAGE);
    }
    // 同期の設定ファイル読み込みを、ランタイムの起動前に済ませる。
    let settings = settings::load(&path)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| anyhow!("非同期ランタイムを起動できませんでした"))?;
    let outcome = runtime.block_on(execute(settings));
    #[cfg(windows)]
    if matches!(
        &outcome,
        Err(ExportError::Restart {
            detail: certpull_core::CommandFailure::TimedOut,
            ..
        })
    ) {
        // SCM がまだ応答していなくても、期限を過ぎて CLI を待たせない。
        runtime.shutdown_background();
    }
    Ok(Some(outcome?))
}

async fn execute(settings: settings::Settings) -> Result<Outcome, ExportError> {
    let source = AcmSource::load(settings.region, settings.certificate_arn).await;
    #[cfg(unix)]
    let store = FileStore::new(settings.output_dir);
    #[cfg(windows)]
    let store = FileStore::new(settings.output_dir, settings.server_account);
    run(&source, &store, &Restarter(settings.web_server)).await
}

fn report_failure(error: &anyhow::Error) -> ExitCode {
    // 原因チェーンの Debug 表示はせず、公開用のエラーメッセージだけを出力する。
    if matches!(
        error.downcast_ref::<ExportError>(),
        Some(ExportError::NotIssued(_))
    ) {
        tracing::warn!(%error);
    } else {
        tracing::error!(%error);
    }
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tracing::instrument::WithSubscriber;
    use tracing::level_filters::LevelFilter;

    #[test]
    fn captures_safe_diagnostics_at_every_log_level() {
        const KEY: &str = "synthetic-private-key-marker";
        const PASSPHRASE: &str = "synthetic-passphrase-marker";
        for level in [
            LevelFilter::ERROR,
            LevelFilter::WARN,
            LevelFilter::INFO,
            LevelFilter::DEBUG,
            LevelFilter::TRACE,
        ] {
            let buffer = std::sync::Arc::new(Mutex::new(Vec::new()));
            let writer = buffer.clone();
            let subscriber =
                logging::subscriber_at_level(level, move || TestWriter(writer.clone()));
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            runtime.block_on(
                async {
                    tracing::error!(target: "aws_smithy_runtime::client", "{PASSPHRASE} {KEY}");
                    let source = std::io::Error::other(format!("{KEY} {PASSPHRASE}"));
                    let failure = anyhow::Error::new(ExportError::Write(source));
                    assert_eq!(report_failure(&failure), ExitCode::FAILURE);
                }
                .with_subscriber(subscriber),
            );
            let output = buffer.lock().unwrap();
            let output = std::str::from_utf8(&output).unwrap();
            assert!(output.contains("証明書ファイルの書き込みに失敗しました"));
            assert!(!output.contains(KEY));
            assert!(!output.contains(PASSPHRASE));
        }
    }

    struct TestWriter(std::sync::Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for TestWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}

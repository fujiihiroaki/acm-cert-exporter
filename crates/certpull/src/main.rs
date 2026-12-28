mod logging;
mod restart;
mod settings;

use std::{ffi::OsString, io::Write, path::PathBuf, process::ExitCode};

use anyhow::{Result, anyhow, bail};
use certpull::{acm::AcmSource, diagnostics::trace_error_stack, store::FileStore};
use certpull_core::{ExportError, FileKind, Outcome, run};
use restart::Restarter;

const USAGE: &str = "使い方: certpull --config <TOMLファイル> [--log <ログファイル>]";

#[derive(Debug, PartialEq, Eq)]
struct Args {
    config: PathBuf,
    log: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Run(Args),
}

fn main() -> ExitCode {
    // 引数の解析に失敗した場合も、通常のログと同じオフセットを使う。
    let timer = logging::LogTimer::detect();
    let args = match parse_args(std::env::args_os().skip(1)) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Command::Run(args)) => args,
        Err(error) => return report_startup_failure(timer, &error),
    };
    let settings = match settings::load(&args.config) {
        Ok(settings) => settings,
        Err(error) => return report_startup_failure(timer, &error),
    };
    let store =
        FileStore::new(settings.output_dir.clone()).with_file_names(settings.file_names.clone());
    #[cfg(windows)]
    let store = match store.with_validated_server_account(settings.server_account.as_deref()) {
        Ok(store) => store,
        Err(error) => {
            return report_startup_failure(
                timer,
                &anyhow!("server_account を確認できません: {error}"),
            );
        }
    };
    let log = args.log.or(settings.log_file);
    let writer = match log.as_deref() {
        Some(path) => logging::open_log_file(path).and_then(logging::LogWriter::start),
        None => logging::LogWriter::start(std::io::stderr()),
    };
    let writer = match writer {
        Ok(writer) => writer,
        Err(error) => return report_startup_failure(timer, &error),
    };
    let subscriber = logging::subscriber_at_level(settings.log_level, writer.queue(), timer);
    if tracing::subscriber::set_global_default(subscriber).is_err() {
        let _ = writer.finish();
        return report_startup_failure(timer, &anyhow!("ログを初期化できませんでした"));
    }
    tracing::debug!(
        region = %settings.region,
        certificate_arn = %settings.certificate_arn,
        output_dir = ?settings.output_dir,
        cert = FileKind::Certificate.file_name(&settings.file_names),
        chain = FileKind::Chain.file_name(&settings.file_names),
        fullchain = FileKind::Fullchain.file_name(&settings.file_names),
        privkey = FileKind::PrivateKey.file_name(&settings.file_names),
        web_server_enabled = settings.web_server.is_some(),
        "有効な設定"
    );
    if let Some(server) = &settings.web_server {
        tracing::debug!(
            kind = ?server.kind,
            service = %server.service,
            action = %server.action,
            binary = ?server.binary,
            "有効な Web サーバー設定"
        );
    }
    let code = match start(
        settings.region,
        settings.certificate_arn,
        store,
        Restarter(settings.web_server),
    ) {
        Ok(Outcome::Unchanged) => {
            tracing::info!("証明書に変更はありません");
            ExitCode::SUCCESS
        }
        Ok(Outcome::Exported) => {
            tracing::info!("証明書一式を保存しました");
            ExitCode::SUCCESS
        }
        Err(error) => report_failure(&error),
    };
    if let Err(error) = writer.finish()
        && let Some(path) = log
    {
        let _ = writeln!(
            std::io::stderr().lock(),
            "ログファイルへの書き込みに失敗しました: {:?}: {error}",
            path.as_os_str()
        );
        return ExitCode::FAILURE;
    }
    code
}

fn parse_args(mut args: impl Iterator<Item = OsString>) -> Result<Command> {
    let mut next = args.next();
    if matches!(
        next.as_deref().and_then(|arg| arg.to_str()),
        Some("--help" | "-h")
    ) {
        return if args.next().is_none() {
            Ok(Command::Help)
        } else {
            Err(anyhow!(USAGE))
        };
    }
    let (mut config, mut log) = (None, None);
    while let Some(flag) = next {
        let target = match flag.to_str() {
            Some("--config") if config.is_none() => &mut config,
            Some("--log") if log.is_none() => &mut log,
            _ => bail!(USAGE),
        };
        let value = args
            .next()
            .filter(|value| {
                !value.is_empty()
                    && !matches!(value.to_str(), Some("--config" | "--log" | "--help" | "-h"))
            })
            .ok_or_else(|| anyhow!(USAGE))?;
        *target = Some(PathBuf::from(value));
        next = args.next();
    }
    let config = config.ok_or_else(|| anyhow!(USAGE))?;
    Ok(Command::Run(Args { config, log }))
}

fn report_startup_failure(timer: logging::LogTimer, error: &anyhow::Error) -> ExitCode {
    tracing::subscriber::with_default(logging::subscriber(std::io::stderr, timer), || {
        report_failure(error)
    })
}

// core から戻った失敗で、リリース時も呼び出し履歴にこの関数名を残す。
#[inline(never)]
fn start(region: String, arn: String, store: FileStore, restarter: Restarter) -> Result<Outcome> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .inspect_err(|_| trace_error_stack())
        .map_err(|_| anyhow!("非同期ランタイムを起動できませんでした"))?;
    let outcome = runtime.block_on(async {
        let source = AcmSource::load(region, arn).await;
        run(&source, &store, &restarter).await
    });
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
    Ok(outcome.inspect_err(|_| trace_error_stack())?)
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
    fn parses_config_and_log_in_either_order() {
        let expected = Command::Run(Args {
            config: PathBuf::from("config path.toml"),
            log: Some(PathBuf::from("log path.txt")),
        });
        for flags in [
            ["--config", "config path.toml", "--log", "log path.txt"],
            ["--log", "log path.txt", "--config", "config path.toml"],
        ] {
            assert_eq!(
                parse_args(flags.into_iter().map(OsString::from)).unwrap(),
                expected
            );
        }
        for flag in ["--help", "-h"] {
            assert_eq!(
                parse_args([OsString::from(flag)].into_iter()).unwrap(),
                Command::Help
            );
        }
        assert_eq!(
            parse_args(["--config", "--site.toml"].into_iter().map(OsString::from)).unwrap(),
            Command::Run(Args {
                config: PathBuf::from("--site.toml"),
                log: None,
            })
        );
    }

    #[test]
    fn rejects_missing_values_and_unexpected_arguments() {
        for flags in [
            &["--log", "out.log"][..],
            &["--config", "config.toml", "--log"],
            &["--log", "--config", "config.toml"],
            &["--config", "--log", "out.log"],
            &["--config", "config.toml", "--log", ""],
            &["--config", "config.toml", "--config", "other.toml"],
            &[
                "--config",
                "config.toml",
                "--log",
                "out.log",
                "--log",
                "other.log",
            ],
            &["--config", "config.toml", "--unknown"],
            &["--help", "--log", "out.log"],
        ] {
            let error = parse_args(flags.iter().copied().map(OsString::from)).unwrap_err();
            assert_eq!(error.to_string(), USAGE, "{flags:?}");
        }
    }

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
            let subscriber = logging::subscriber_at_level(
                level,
                move || TestWriter(writer.clone()),
                logging::LogTimer::UTC,
            );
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

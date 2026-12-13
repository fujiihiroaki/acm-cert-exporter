use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    path::Path,
    sync::mpsc::{self, Sender},
    thread::{self, JoinHandle},
};

use anyhow::{Result, anyhow};
use tracing::{Subscriber, level_filters::LevelFilter};
use tracing_subscriber::{Layer, filter::filter_fn, fmt::MakeWriter, layer::SubscriberExt};

pub(crate) fn open_log_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| {
            anyhow!(
                "ログファイルを開けませんでした: {:?}: {error}",
                path.as_os_str()
            )
        })
}

enum Message {
    Line(Vec<u8>),
    Finish,
}

#[derive(Clone)]
pub(crate) struct LogQueue(Sender<Message>);

impl<'a> MakeWriter<'a> for LogQueue {
    type Writer = &'a Self;

    fn make_writer(&'a self) -> Self::Writer {
        self
    }
}

impl Write for &LogQueue {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .send(Message::Line(bytes.to_vec()))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) struct LogWriter {
    queue: LogQueue,
    worker: JoinHandle<io::Result<()>>,
}

impl LogWriter {
    pub(crate) fn start(mut output: impl Write + Send + 'static) -> Result<Self> {
        let (sender, receiver) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("certpull-log".into())
            .spawn(move || {
                while let Ok(Message::Line(bytes)) = receiver.recv() {
                    write_line(&mut output, &bytes)?;
                }
                output.flush()
            })
            .map_err(|error| anyhow!("ログの書き込みスレッドを起動できませんでした: {error}"))?;
        Ok(Self {
            queue: LogQueue(sender),
            worker,
        })
    }

    pub(crate) fn queue(&self) -> LogQueue {
        self.queue.clone()
    }

    pub(crate) fn finish(self) -> io::Result<()> {
        // グローバル subscriber は送信側を保持し続けるため、明示的に終了を通知する。
        let _ = self.queue.0.send(Message::Finish);
        self.worker
            .join()
            .map_err(|_| io::Error::other("ログの書き込みスレッドが異常終了しました"))?
    }
}

fn write_line(output: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let text = String::from_utf8_lossy(bytes);
    let line = text.strip_suffix('\n').unwrap_or(&text);
    if !line.chars().any(char::is_control) {
        return output.write_all(bytes);
    }

    let mut escaped = String::with_capacity(bytes.len());
    for ch in line.chars() {
        if ch.is_control() {
            escaped.extend(ch.escape_debug());
        } else {
            escaped.push(ch);
        }
    }
    if line.len() < text.len() {
        escaped.push('\n');
    }
    output.write_all(escaped.as_bytes())
}

pub(crate) fn subscriber<W>(writer: W) -> impl Subscriber + Send + Sync
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    subscriber_at_level(LevelFilter::INFO, writer)
}

pub(crate) fn subscriber_at_level<W>(level: LevelFilter, writer: W) -> impl Subscriber + Send + Sync
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let filter = filter_fn(move |metadata| {
        // SDK や HTTP クライアントの本文ダンプは、このツールのログに取り込まない。
        let target = metadata.target();
        (target == "certpull" || target.starts_with("certpull::"))
            && level
                .into_level()
                .is_some_and(|level| *metadata.level() <= level)
    });
    tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_ansi(false)
            .with_target(false)
            .with_filter(filter),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn creates_log_file_and_appends_without_truncation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("run.log");
        open_log_file(&path).unwrap().write_all(b"old\n").unwrap();
        open_log_file(&path).unwrap().write_all(b"new\n").unwrap();
        assert_eq!(fs::read(path).unwrap(), b"old\nnew\n");
    }

    #[test]
    fn reports_unopenable_path_without_creating_parents() {
        let directory = tempfile::tempdir().unwrap();
        let absent = directory.path().join("missing");
        for path in [absent.join("run.log"), directory.path().to_path_buf()] {
            let error = open_log_file(&path).unwrap_err().to_string();
            assert!(error.contains(&format!("{:?}", path.as_os_str())));
        }
        assert!(!absent.exists());
    }

    #[cfg(windows)]
    #[test]
    fn does_not_change_the_attributes_or_contents_of_a_read_only_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("run.log");
        fs::write(&path, b"previous log\n").unwrap();
        let original = fs::metadata(&path).unwrap().permissions();
        let mut read_only = original.clone();
        read_only.set_readonly(true);
        fs::set_permissions(&path, read_only).unwrap();

        let attempt = open_log_file(&path);
        let still_read_only = fs::metadata(&path).unwrap().permissions().readonly();
        fs::set_permissions(&path, original).unwrap();
        assert!(attempt.is_err());
        assert!(still_read_only);
        assert_eq!(fs::read(path).unwrap(), b"previous log\n");
    }

    #[test]
    fn finishing_returns_write_errors_from_the_worker() {
        struct RejectWrites;
        impl Write for RejectWrites {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::PermissionDenied.into())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let writer = LogWriter::start(RejectWrites).unwrap();
        let subscriber = subscriber_at_level(LevelFilter::INFO, writer.queue());
        tracing::subscriber::with_default(subscriber, || tracing::info!("queued diagnostic"));
        assert_eq!(
            writer.finish().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn drains_formatted_events_with_no_embedded_control_characters() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("run.log");
        let writer = LogWriter::start(open_log_file(&path).unwrap()).unwrap();
        for level in [LevelFilter::TRACE, LevelFilter::WARN] {
            let subscriber = subscriber_at_level(level, writer.queue());
            tracing::subscriber::with_default(subscriber, || {
                tracing::error!(target: "aws_smithy_runtime", "external diagnostic");
                tracing::info!("visible diagnostic");
                tracing::warn!("multiline\nmessage\u{7}");
            });
        }
        writer.finish().unwrap();

        let text = fs::read_to_string(path).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        let timestamp = lines[0].split_ascii_whitespace().next().unwrap();
        assert!(
            timestamp.contains('T') && timestamp.ends_with('Z'),
            "{timestamp}"
        );
        assert!(lines[0].contains("INFO visible diagnostic"));
        assert!(
            lines[1..]
                .iter()
                .all(|line| line.contains(r"WARN multiline\nmessage"))
        );
        assert!(lines.iter().all(|line| !line.chars().any(char::is_control)));
    }
}

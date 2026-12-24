use std::{
    fmt,
    fs::{File, OpenOptions},
    io::{self, Write},
    num::NonZeroU8,
    path::Path,
    sync::mpsc::{self, Sender},
    thread::{self, JoinHandle},
};

use anyhow::{Result, anyhow};
use time::{
    UtcOffset,
    format_description::well_known::{
        Iso8601,
        iso8601::{Config, EncodedConfig, TimePrecision},
    },
};
use tracing::{Subscriber, level_filters::LevelFilter};
use tracing_subscriber::{
    Layer,
    filter::filter_fn,
    fmt::{
        MakeWriter,
        format::Writer,
        time::{FormatTime, OffsetTime},
    },
    layer::SubscriberExt,
};

// RFC 3339 の既定の整形と異なり、末尾のゼロを省かず小数部を6桁に固定する。
const LOCAL_FORMAT_CONFIG: EncodedConfig = Config::DEFAULT
    .set_time_precision(TimePrecision::Second {
        decimal_digits: NonZeroU8::new(6),
    })
    .encode();
const LOCAL_FORMAT: Iso8601<LOCAL_FORMAT_CONFIG> = Iso8601;

/// ログの日時の整形。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LogTimer(UtcOffset);

impl LogTimer {
    pub(crate) const UTC: Self = Self(UtcOffset::UTC);

    /// 実行中にシステムへ問い合わせ直さないよう、起動時に一度だけ呼ぶ。
    pub(crate) fn detect() -> Self {
        Self::from_local_offset(UtcOffset::current_local_offset().ok())
    }

    fn from_local_offset(offset: Option<UtcOffset>) -> Self {
        // RFC 3339 のオフセットは分単位なので、秒を含む場合は丸めず UTC を使う。
        offset
            .filter(|offset| offset.seconds_past_minute() == 0)
            .map_or(Self::UTC, Self)
    }
}

impl FormatTime for LogTimer {
    fn format_time(&self, w: &mut Writer<'_>) -> fmt::Result {
        OffsetTime::new(self.0, LOCAL_FORMAT).format_time(w)
    }
}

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
                let mut first_error = None;
                while let Ok(Message::Line(bytes)) = receiver.recv() {
                    if let Err(error) = write_line(&mut output, &bytes) {
                        first_error.get_or_insert(error);
                    }
                }
                let flush = output.flush();
                first_error.map_or(flush, Err)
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

pub(crate) fn subscriber<W>(writer: W, timer: LogTimer) -> impl Subscriber + Send + Sync
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    subscriber_at_level(LevelFilter::INFO, writer, timer)
}

pub(crate) fn subscriber_at_level<W>(
    level: LevelFilter,
    writer: W,
    timer: LogTimer,
) -> impl Subscriber + Send + Sync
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
            .with_timer(timer)
            .with_ansi(false)
            .with_target(false)
            .with_filter(filter),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use time::OffsetDateTime;

    fn plus_nine() -> UtcOffset {
        UtcOffset::from_hms(9, 0, 0).unwrap()
    }

    /// `YYYY-MM-DDTHH:MM:SS.ffffff` の後ろに `suffix` が付いた形であること。
    fn assert_timestamp_shape(timestamp: &str, suffix: &str) {
        const BODY_LEN: usize = "YYYY-MM-DDTHH:MM:SS.ffffff".len();
        assert!(timestamp.is_ascii(), "{timestamp}");
        assert_eq!(timestamp.len(), BODY_LEN + suffix.len(), "{timestamp}");
        let (body, tail) = timestamp.split_at(BODY_LEN);
        assert_eq!(tail, suffix, "{timestamp}");
        for (index, ch) in body.chars().enumerate() {
            let ok = match index {
                4 | 7 => ch == '-',
                10 => ch == 'T',
                13 | 16 => ch == ':',
                19 => ch == '.',
                _ => ch.is_ascii_digit(),
            };
            assert!(ok, "{timestamp} (index {index})");
        }
    }

    fn first_line_timestamp(timer: LogTimer) -> String {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("run.log");
        let writer = LogWriter::start(open_log_file(&path).unwrap()).unwrap();
        let subscriber = subscriber_at_level(LevelFilter::INFO, writer.queue(), timer);
        tracing::subscriber::with_default(subscriber, || tracing::info!("timestamped"));
        writer.finish().unwrap();
        let text = fs::read_to_string(path).unwrap();
        let line = text.lines().next().unwrap();
        assert!(line.contains("INFO timestamped"), "{line}");
        line.split_ascii_whitespace().next().unwrap().to_owned()
    }

    #[test]
    fn formats_local_time_with_a_six_digit_fraction_and_the_utc_offset() {
        let epoch = OffsetDateTime::UNIX_EPOCH;
        let cases = [
            (plus_nine(), "1970-01-01T09:00:00.000000+09:00"),
            (
                UtcOffset::from_hms(-3, -30, 0).unwrap(),
                "1969-12-31T20:30:00.000000-03:30",
            ),
            // オフセット 0 は RFC 3339 の表記どおり `Z` になる。
            (UtcOffset::UTC, "1970-01-01T00:00:00.000000Z"),
        ];
        for (offset, expected) in cases {
            assert_eq!(
                epoch.to_offset(offset).format(&LOCAL_FORMAT).unwrap(),
                expected
            );
        }
        let with_fraction = epoch + time::Duration::microseconds(120_340);
        assert_eq!(
            with_fraction
                .to_offset(plus_nine())
                .format(&LOCAL_FORMAT)
                .unwrap(),
            "1970-01-01T09:00:00.120340+09:00"
        );
    }

    #[test]
    fn writes_local_time_to_the_log_with_the_offset_suffix() {
        for (offset, suffix) in [
            (plus_nine(), "+09:00"),
            (UtcOffset::from_hms(-3, -30, 0).unwrap(), "-03:30"),
            (UtcOffset::UTC, "Z"),
        ] {
            let timestamp = first_line_timestamp(LogTimer::from_local_offset(Some(offset)));
            assert_timestamp_shape(&timestamp, suffix);
        }
    }

    #[test]
    fn falls_back_to_utc_when_the_offset_contains_seconds() {
        for offset in [
            UtcOffset::from_hms(9, 0, 30).unwrap(),
            UtcOffset::from_hms(-3, -30, -30).unwrap(),
        ] {
            let timer = LogTimer::from_local_offset(Some(offset));
            assert_eq!(timer, LogTimer::UTC);
            assert_timestamp_shape(&first_line_timestamp(timer), "Z");
        }
    }

    #[test]
    fn falls_back_to_utc_when_the_local_offset_is_unavailable() {
        let timer = LogTimer::from_local_offset(None);
        assert_eq!(timer, LogTimer::UTC);
        assert_timestamp_shape(&first_line_timestamp(timer), "Z");
    }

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
    fn writes_later_lines_after_a_write_error_and_still_reports_failure() {
        struct FailFirstWrite(Sender<Vec<u8>>);
        impl Write for FailFirstWrite {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.send(bytes.to_vec()).unwrap();
                if bytes == b"first\n" {
                    Err(io::ErrorKind::PermissionDenied.into())
                } else {
                    Ok(bytes.len())
                }
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (sender, receiver) = mpsc::channel();
        let writer = LogWriter::start(FailFirstWrite(sender)).unwrap();
        let queue = writer.queue();
        (&queue).write_all(b"first\n").unwrap();
        let second = (&queue).write_all(b"second\n");
        assert_eq!(
            writer.finish().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        second.unwrap();
        assert_eq!(
            receiver.into_iter().collect::<Vec<_>>(),
            [b"first\n".to_vec(), b"second\n".to_vec()]
        );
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
        let subscriber = subscriber_at_level(LevelFilter::INFO, writer.queue(), LogTimer::UTC);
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
        let timer = LogTimer::from_local_offset(Some(plus_nine()));
        for level in [LevelFilter::TRACE, LevelFilter::WARN] {
            let subscriber = subscriber_at_level(level, writer.queue(), timer);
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
        for line in &lines {
            assert_timestamp_shape(line.split_ascii_whitespace().next().unwrap(), "+09:00");
        }
        assert!(lines[0].contains("INFO visible diagnostic"));
        assert!(
            lines[1..]
                .iter()
                .all(|line| line.contains(r"WARN multiline\nmessage"))
        );
        assert!(lines.iter().all(|line| !line.chars().any(char::is_control)));
    }
}

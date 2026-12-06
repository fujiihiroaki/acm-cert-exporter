use tracing::{Subscriber, level_filters::LevelFilter};
use tracing_subscriber::{Layer, filter::filter_fn, fmt::MakeWriter, layer::SubscriberExt};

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

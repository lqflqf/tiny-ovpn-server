//! Logging.
//!
//! Daemon lines start with `tovpn`. OpenVPN lines start with `openvpn` (see
//! [`crate::openvpn`]). All lines go to stdout, so `docker compose logs` shows them.
//! The one exception is the start-up banner ([`crate::banner`]): it is plain
//! text before the first log line.

use std::fmt;

use anyhow::{Result, anyhow};
use tracing::{Event, Subscriber};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Registry, reload};

/// Handle to change the log level at run time.
#[derive(Clone)]
pub struct Handle(reload::Handle<LevelFilter, Registry>);

impl Handle {
    /// Set the level from a `log.level` value.
    pub fn set_level(&self, level: &str) -> Result<()> {
        let filter = parse_level(level).ok_or_else(|| anyhow!("unknown log level '{level}'"))?;
        self.0
            .modify(|f| *f = filter)
            .map_err(|e| anyhow!("cannot change the log level: {e}"))
    }
}

fn parse_level(level: &str) -> Option<LevelFilter> {
    match level {
        "error" => Some(LevelFilter::ERROR),
        "warn" => Some(LevelFilter::WARN),
        "info" => Some(LevelFilter::INFO),
        "debug" => Some(LevelFilter::DEBUG),
        "trace" => Some(LevelFilter::TRACE),
        _ => None,
    }
}

struct TovpnFormat;

impl<S, N> FormatEvent<S, N> for TovpnFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        write!(writer, "tovpn {} ", event.metadata().level())?;
        ctx.field_format().format_fields(writer.by_ref(), event)?;
        writeln!(writer)
    }
}

/// Install the global subscriber with level `info`.
pub fn init() -> Handle {
    let (filter, handle) = reload::Layer::new(LevelFilter::INFO);
    let fmt = tracing_subscriber::fmt::layer()
        .event_format(TovpnFormat)
        .with_writer(std::io::stdout);
    // A second init (for example in tests) is not an error.
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(fmt)
        .try_init();
    Handle(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_parse() {
        for l in crate::settings::LOG_LEVELS {
            assert!(parse_level(l).is_some());
        }
        assert!(parse_level("verbose").is_none());
    }
}

//! Tracing subscriber setup.

use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

use crate::config::LogFormat;
use crate::error::{Error, Result};

/// Installs the global tracing subscriber.
///
/// # Errors
///
/// Returns [`Error::Telemetry`] if `filter` is not valid `RUST_LOG` syntax, or
/// if a subscriber has already been installed.
pub fn init(format: LogFormat, filter: &str) -> Result<()> {
    let env_filter = EnvFilter::try_new(filter)
        .map_err(|error| Error::Telemetry(format!("invalid log filter {filter:?}: {error}")))?;

    let registry = tracing_subscriber::registry().with(env_filter);

    let installed = match format {
        LogFormat::Json => registry
            .with(tracing_subscriber::fmt::layer().json().flatten_event(true))
            .try_init(),
        LogFormat::Pretty => registry.with(tracing_subscriber::fmt::layer()).try_init(),
    };

    installed.map_err(|error| Error::Telemetry(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invalid_filter_is_rejected_without_installing_anything() {
        // `EnvFilter` is lenient — most junk parses as a bare target name — so
        // this uses a directive with an unmistakably invalid level.
        let error = init(LogFormat::Json, "h3=notalevel").unwrap_err();
        assert!(matches!(error, Error::Telemetry(_)));
        assert!(error.to_string().contains("invalid log filter"));
    }

    #[test]
    fn a_valid_filter_installs_once_and_then_reports_the_conflict() {
        // The subscriber is process-global, so both outcomes are asserted in one
        // test rather than racing across two.
        assert!(init(LogFormat::Pretty, "svcb_discovery_controller=debug,info").is_ok());

        let error = init(LogFormat::Json, "info").unwrap_err();
        assert!(
            matches!(error, Error::Telemetry(_)),
            "a second install must be reported, not silently ignored"
        );
    }
}

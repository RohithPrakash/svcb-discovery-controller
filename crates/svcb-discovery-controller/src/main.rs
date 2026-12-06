//! Entry point for the `svcb-discovery-controller` binary.
//!
//! Deliberately a shim. Everything with behaviour worth testing lives in the
//! library — including [`error::render_chain`] — so that this file stays small
//! enough to review by eye.

use clap::Parser as _;
use svcb_discovery_controller::config::Config;
use svcb_discovery_controller::error;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let config = Config::parse();

    if let Err(error) =
        svcb_discovery_controller::telemetry::init(config.log_format, &config.log_filter)
    {
        // No subscriber yet, so this is the one place stderr is the right sink.
        eprintln!("svcb-discovery-controller: {}", error::render_chain(&error));
        return std::process::ExitCode::FAILURE;
    }

    match svcb_discovery_controller::run(config).await {
        Ok(()) => {
            tracing::info!("shut down cleanly");
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            let chain = error::render_chain(&error);
            tracing::error!(error = %chain, "fatal error");
            // Also to stderr: a restrictive `--log-filter` (or an operator's
            // `RUST_LOG`) must never be able to make a crash silent.
            eprintln!("svcb-discovery-controller: fatal error: {chain}");
            std::process::ExitCode::FAILURE
        }
    }
}

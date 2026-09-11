//! `h3-discovery-controller` — automated DNS `HTTPS` (RFC 9460 type 65) records
//! for HTTP/3 Services in Kubernetes.
//!
//! The controller watches `Service` and `EndpointSlice` objects for an HTTP/3
//! signature, derives the `HTTPS` records they imply, and serves those records
//! to CoreDNS over the `grpc` plugin's `DnsService` contract. Clients then learn
//! that an endpoint speaks HTTP/3 from DNS alone, with no `Alt-Svc` round trip.
//!
//! # Shape
//!
//! | Module | Role |
//! |---|---|
//! | [`mod@derive`] | Pure: Kubernetes objects → records. All the trigger and ALPN logic. |
//! | [`state`] | The concurrent record store the two planes share. |
//! | [`index`] | Service-name index over the `EndpointSlice` caches. |
//! | [`watch`] | Control plane: watch streams → [`state`]. |
//! | [`dns`] | Data plane: [`state`] → DNS wire responses over gRPC. |
//!
//! `derive` has no I/O at all, which is what makes the interesting behaviour
//! testable without a cluster.

// Tests assert on known-good values, where an unwrap or an `assert!` failing is
// the intended signal. These lints remain in force for the shipped build, which
// is not compiled with `cfg(test)`.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod alpn;
pub mod config;
pub mod derive;
pub mod dns;
pub mod error;
pub mod fqdn;
pub mod health;
pub mod index;
pub mod metrics;
pub mod model;
pub mod state;
pub mod telemetry;
pub mod watch;

use std::sync::Arc;

use kube::Client;

use crate::config::Config;
use crate::error::{Error, Result};
use crate::metrics::{Metrics, SharedMetrics};
use crate::state::RecordStore;

/// Runs the controller until it is asked to stop or a listener fails.
///
/// The three tasks — the watch loop, the gRPC data plane and the observability
/// server — are raced rather than joined: if any one of them ends, the process
/// should end too. A gRPC listener that has died silently is worse than a pod
/// restart, because CoreDNS would keep routing `HTTPS` queries to it.
///
/// Shutdown is triggered by `SIGTERM` (what the kubelet sends) or `SIGINT`.
///
/// # Errors
///
/// Returns an [`Error`] if the Kubernetes client cannot be built, a listener
/// cannot be bound, or a watch stream fails unrecoverably.
pub async fn run(config: Config) -> Result<()> {
    let client = Client::try_default().await?;
    run_with_client(config, client).await
}

/// Runs the controller against an already-built Kubernetes client.
///
/// Split from [`run`] so that the integration suite can point the controller at
/// a fake API server and exercise the real wiring — watch streams, gRPC
/// listener and observability server together — rather than each piece alone.
///
/// # Errors
///
/// Returns an [`Error`] if a listener cannot be bound or a watch stream fails
/// unrecoverably.
pub async fn run_with_client(config: Config, client: Client) -> Result<()> {
    let records = Arc::new(RecordStore::new());
    let metrics: SharedMetrics = Arc::new(Metrics::new());

    let responder = Arc::new(dns::Responder::new(
        Arc::clone(&records),
        config.cluster_domain.clone(),
        config.ttl_negative,
        config.shadow_suffix.clone(),
    )?);

    tracing::info!(
        cluster_domain = %config.cluster_domain,
        annotation = %config.alpn_annotation,
        namespaces = config.namespaces.len(),
        grpc = %config.grpc_addr,
        http = %config.http_addr,
        "starting h3-discovery-controller"
    );

    let grpc = serve_grpc(&config, Arc::clone(&responder), Arc::clone(&metrics));
    let http = serve_http(&config, Arc::clone(&records), Arc::clone(&metrics));
    let control = watch::run(client, &config, Arc::clone(&records), Arc::clone(&metrics));

    tokio::select! {
        result = grpc => result,
        result = http => result,
        result = control => result,
        () = shutdown_signal() => {
            tracing::info!("shutdown signal received");
            Ok(())
        }
    }
}

/// Serves the CoreDNS gRPC contract.
async fn serve_grpc(
    config: &Config,
    responder: Arc<dns::Responder>,
    metrics: SharedMetrics,
) -> Result<()> {
    // Bound explicitly rather than through `Server::serve` so that a port
    // conflict is reported as our own error, naming the port, instead of a
    // bare transport error.
    let listener = tokio::net::TcpListener::bind(config.grpc_addr)
        .await
        .map_err(|source| Error::Bind {
            purpose: "gRPC",
            address: config.grpc_addr,
            source,
        })?;

    tracing::info!(address = %config.grpc_addr, "gRPC data plane listening");

    tonic::transport::Server::builder()
        .add_service(dns::service(responder, metrics))
        .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
        .await?;

    Ok(())
}

/// Serves the health and metrics endpoints.
async fn serve_http(
    config: &Config,
    records: Arc<RecordStore>,
    metrics: SharedMetrics,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(config.http_addr)
        .await
        .map_err(|source| Error::Bind {
            purpose: "HTTP",
            address: config.http_addr,
            source,
        })?;

    tracing::info!(address = %config.http_addr, "observability server listening");

    axum::serve(
        listener,
        health::router(health::HealthState::new(records, metrics)),
    )
    .await
    .map_err(Error::Http)
}

/// Resolves when the process is asked to terminate.
async fn shutdown_signal() {
    let interrupt = tokio::signal::ctrl_c();

    #[cfg(unix)]
    {
        let mut terminate =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(signal) => signal,
                Err(error) => {
                    // Losing SIGTERM handling is worth a loud log but is not
                    // fatal: the kubelet escalates to SIGKILL either way.
                    tracing::error!(%error, "failed to install SIGTERM handler");
                    let _ = interrupt.await;
                    return;
                }
            };

        tokio::select! {
            _ = interrupt => {}
            _ = terminate.recv() => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = interrupt.await;
    }
}

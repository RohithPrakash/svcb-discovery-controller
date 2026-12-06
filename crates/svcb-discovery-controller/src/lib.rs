//! `svcb-discovery-controller` — automated DNS `HTTPS` and `SVCB` (RFC 9460 types
//! 65 and 64) records for Services in Kubernetes.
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
//! | [`svcb`] | RFC 9460 records: presentation format, validation, wire form. |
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
pub mod svcb;
pub mod telemetry;
pub mod watch;

use std::sync::Arc;
use std::time::Duration;

use kube::Client;

use crate::config::Config;
use crate::error::{Error, Result};
use crate::metrics::{Metrics, SharedMetrics};
use crate::state::RecordStore;

/// Runs the controller until it is asked to stop or a listener fails.
///
/// The watch loop, the gRPC data plane and the observability server each run
/// in their own task, so a slow resync never delays a DNS answer or a probe.
/// If any task ends — returns or panics — the process ends too: a gRPC
/// listener that has died silently is worse than a pod restart, because
/// CoreDNS would keep routing queries to it.
///
/// On `SIGTERM` (what the kubelet sends) or `SIGINT` it drains: readiness drops
/// at once, the servers keep answering for `--drain-delay` while CoreDNS and
/// kube-proxy move away, and then stop gracefully, letting in-flight queries
/// finish.
///
/// # Errors
///
/// Returns an [`Error`] if the Kubernetes client cannot be built, a listener
/// cannot be bound, or a task fails.
pub async fn run(config: Config) -> Result<()> {
    let client = Client::try_default().await?;
    run_with_client(config, client).await
}

/// How long the servers get to finish in-flight requests once draining ends.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// How long a CoreDNS connection may live before it is asked to reconnect.
///
/// CoreDNS holds one long-lived HTTP/2 connection per upstream, so without a
/// cap it stays pinned to whichever replica it reached first, and a replica
/// added later serves nothing until CoreDNS restarts. A periodic `GOAWAY`
/// makes it reconnect through the Service and rebalance.
const MAX_CONNECTION_AGE: Duration = Duration::from_secs(300);

/// Runs the controller against an already-built Kubernetes client.
///
/// Split from [`run`] so that the integration suite can point the controller at
/// a fake API server and exercise the real wiring — watch streams, gRPC
/// listener and observability server together — rather than each piece alone.
///
/// # Errors
///
/// Returns an [`Error`] if a listener cannot be bound or a task fails.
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
        https_annotation = %config.https_annotation,
        svcb_annotation = %config.svcb_annotation,
        namespaces = config.namespaces.len(),
        grpc = %config.grpc_addr,
        http = %config.http_addr,
        "starting svcb-discovery-controller"
    );

    let (stop, stopping) = tokio::sync::watch::channel(false);
    let config = Arc::new(config);

    // Dropping the set aborts whatever is still running, which is what lets
    // an in-process caller stop the controller by dropping this future.
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn({
        let (config, metrics, stopping) =
            (Arc::clone(&config), Arc::clone(&metrics), stopping.clone());
        async move { serve_grpc(&config, responder, metrics, stopped(stopping)).await }
    });
    tasks.spawn({
        let (config, records, metrics) = (
            Arc::clone(&config),
            Arc::clone(&records),
            Arc::clone(&metrics),
        );
        async move { serve_http(&config, records, metrics, stopped(stopping)).await }
    });
    let control = tasks.spawn({
        let (config, records, metrics) = (
            Arc::clone(&config),
            Arc::clone(&records),
            Arc::clone(&metrics),
        );
        async move {
            watch::run(client, &config, records, metrics).await;
            Ok(())
        }
    });

    tokio::select! {
        Some(joined) = tasks.join_next() => return joined.map_err(Error::Task)?,
        () = shutdown_signal() => {}
    }

    // `begin_draining` is sticky, so the watch loop — which `abort` stops only
    // at its next yield — cannot set readiness again. Records stay frozen.
    metrics.begin_draining();
    control.abort();
    tracing::info!(
        drain_seconds = config.drain_delay,
        "shutdown signal received; draining"
    );
    tokio::time::sleep(Duration::from_secs(config.drain_delay)).await;

    let _ = stop.send(true);
    let drained = tokio::time::timeout(SHUTDOWN_GRACE, async {
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(result) => result?,
                Err(error) if error.is_cancelled() => {}
                Err(error) => return Err(Error::Task(error)),
            }
        }
        Ok(())
    })
    .await;
    drained.unwrap_or_else(|_| {
        tracing::warn!("servers did not drain in time; closing remaining connections");
        Ok(())
    })
}

/// Resolves once `stopping` turns `true`, or its sender is gone.
async fn stopped(mut stopping: tokio::sync::watch::Receiver<bool>) {
    let _ = stopping.wait_for(|stop| *stop).await;
}

/// Serves the CoreDNS gRPC contract until `shutdown` resolves.
async fn serve_grpc(
    config: &Config,
    responder: Arc<dns::Responder>,
    metrics: SharedMetrics,
    shutdown: impl Future<Output = ()>,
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
        .max_connection_age(MAX_CONNECTION_AGE)
        .max_connection_age_grace(SHUTDOWN_GRACE)
        .add_service(dns::service(responder, metrics))
        // TCP_NODELAY: `serve_with_incoming` skips tonic's own default, and
        // with Nagle on, small DNS responses on CoreDNS's shared HTTP/2
        // connection stall ~40ms behind delayed ACKs.
        .serve_with_incoming_shutdown(
            tonic::transport::server::TcpIncoming::from(listener).with_nodelay(Some(true)),
            shutdown,
        )
        .await?;

    Ok(())
}

/// Serves the health and metrics endpoints until `shutdown` resolves.
async fn serve_http(
    config: &Config,
    records: Arc<RecordStore>,
    metrics: SharedMetrics,
    shutdown: impl Future<Output = ()> + Send + 'static,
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
    .with_graceful_shutdown(shutdown)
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

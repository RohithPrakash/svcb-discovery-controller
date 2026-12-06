//! Liveness, readiness and metrics endpoints.
//!
//! Split from the gRPC listener on purpose. The kubelet must be able to probe
//! the process even when the DNS path is saturated, and CoreDNS must never be
//! able to reach the metrics endpoint, so the two live on different ports with
//! different `NetworkPolicy` rules.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;

use crate::metrics::SharedMetrics;
use crate::state::RecordStore;

/// Content type for the Prometheus text exposition format.
const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Everything the HTTP handlers need.
#[derive(Debug, Clone)]
pub struct HealthState {
    /// Published records, read for the gauges.
    store: Arc<RecordStore>,
    /// Counters, gauges and the readiness flag.
    metrics: SharedMetrics,
}

impl HealthState {
    /// Bundles the store and metrics for the HTTP handlers.
    #[must_use]
    pub fn new(store: Arc<RecordStore>, metrics: SharedMetrics) -> Self {
        Self { store, metrics }
    }
}

/// Builds the observability router.
///
/// * `GET /healthz` — liveness. Succeeds as soon as the process is serving; a
///   failure here means the runtime is wedged and the pod should be restarted.
/// * `GET /readyz` — readiness. Fails until both reflector caches have finished
///   their initial list, so that CoreDNS is not sent to a pod that would answer
///   NODATA for records it simply has not learned yet.
/// * `GET /metrics` — Prometheus exposition.
pub fn router(state: HealthState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .with_state(state)
}

/// Liveness probe.
async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok\n")
}

/// Readiness probe.
async fn readyz(State(state): State<HealthState>) -> impl IntoResponse {
    if state.metrics.is_ready() {
        (StatusCode::OK, "ready\n")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready\n")
    }
}

/// Prometheus metrics.
async fn metrics(State(state): State<HealthState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)],
        state.metrics.render(&state.store),
    )
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    use super::*;
    use crate::metrics::Metrics;

    fn fixture() -> (Router, SharedMetrics) {
        let metrics: SharedMetrics = Arc::new(Metrics::new());
        let state = HealthState::new(Arc::new(RecordStore::new()), Arc::clone(&metrics));
        (router(state), metrics)
    }

    async fn get_path(router: Router, path: &str) -> (StatusCode, String, Option<String>) {
        let response = router
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();

        let status = response.status();
        let content_type = response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned);
        let body = response.into_body().collect().await.unwrap().to_bytes();

        (
            status,
            String::from_utf8(body.to_vec()).unwrap(),
            content_type,
        )
    }

    #[tokio::test]
    async fn healthz_succeeds_regardless_of_sync_state() {
        let (router, _) = fixture();
        let (status, body, _) = get_path(router, "/healthz").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "ok\n");
    }

    #[tokio::test]
    async fn readyz_fails_until_the_caches_have_synced() {
        let (router, metrics) = fixture();

        let (status, body, _) = get_path(router.clone(), "/readyz").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, "not ready\n");

        metrics.mark_ready();

        let (status, body, _) = get_path(router, "/readyz").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "ready\n");
    }

    #[tokio::test]
    async fn metrics_are_served_in_the_prometheus_text_format() {
        let (router, _) = fixture();
        let (status, body, content_type) = get_path(router, "/metrics").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type.as_deref(), Some(PROMETHEUS_CONTENT_TYPE));
        assert!(body.contains("# TYPE svcb_records gauge"));
        assert!(body.contains("svcb_ready 0"));
    }

    #[tokio::test]
    async fn unknown_paths_are_not_found() {
        let (router, _) = fixture();
        let (status, _, _) = get_path(router, "/nope").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}

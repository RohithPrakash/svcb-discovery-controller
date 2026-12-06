//! A minimal stand-in for the Kubernetes API server.
//!
//! Only the two list/watch endpoints the controller uses are implemented, which
//! is enough to drive the real `kube` client stack — the same code path
//! production takes — without needing a cluster.

#![allow(dead_code, reason = "each integration test uses a different subset")]
#![allow(
    unreachable_pub,
    reason = "this is a private module of a test binary, so nothing here is reachable outside it"
)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, RawQuery, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use serde_json::json;
use tokio::sync::{broadcast, mpsc};

/// A watch event in the shape the API server sends it.
#[derive(Debug, Clone)]
pub struct WatchEvent {
    /// `ADDED`, `MODIFIED`, `DELETED` or `ERROR`.
    kind: &'static str,
    /// The serialised object.
    object: serde_json::Value,
}

impl WatchEvent {
    /// An `ADDED` event for a Service.
    pub fn service_added(service: &Service) -> Self {
        Self::of("ADDED", service)
    }

    /// A `MODIFIED` event for a Service.
    pub fn service_modified(service: &Service) -> Self {
        Self::of("MODIFIED", service)
    }

    /// A `DELETED` event for a Service.
    pub fn service_deleted(service: &Service) -> Self {
        Self::of("DELETED", service)
    }

    /// An `ADDED` event for an `EndpointSlice`.
    pub fn slice_added(slice: &EndpointSlice) -> Self {
        Self::of_slice("ADDED", slice)
    }

    /// A `MODIFIED` event for an `EndpointSlice`.
    pub fn slice_modified(slice: &EndpointSlice) -> Self {
        Self::of_slice("MODIFIED", slice)
    }

    /// A `DELETED` event for an `EndpointSlice`.
    pub fn slice_deleted(slice: &EndpointSlice) -> Self {
        Self::of_slice("DELETED", slice)
    }

    /// An `ERROR` event carrying `410 Gone`, as the API server sends when a
    /// watch's resourceVersion has been compacted away. The watcher must relist.
    pub fn gone() -> Self {
        Self {
            kind: "ERROR",
            object: serde_json::json!({
                "apiVersion": "v1",
                "kind": "Status",
                "status": "Failure",
                "message": "too old resource version",
                "reason": "Expired",
                "code": 410,
            }),
        }
    }

    /// Serialises a Service into an event of `kind`.
    fn of(kind: &'static str, object: &Service) -> Self {
        Self {
            kind,
            object: serde_json::to_value(object).expect("Service must serialise"),
        }
    }

    /// Serialises an `EndpointSlice` into an event of `kind`.
    fn of_slice(kind: &'static str, object: &EndpointSlice) -> Self {
        Self {
            kind,
            object: serde_json::to_value(object).expect("EndpointSlice must serialise"),
        }
    }
}

/// Channels the request handlers read from.
#[derive(Debug, Clone)]
struct FakeState {
    /// Service watch events.
    services: broadcast::Sender<WatchEvent>,
    /// `EndpointSlice` watch events.
    slices: broadcast::Sender<WatchEvent>,
}

/// A running fake API server.
#[derive(Debug)]
pub struct FakeApiServer {
    /// Where it is listening.
    address: SocketAddr,
    /// Service watch events.
    services: broadcast::Sender<WatchEvent>,
    /// `EndpointSlice` watch events.
    slices: broadcast::Sender<WatchEvent>,
}

impl FakeApiServer {
    /// Binds an ephemeral port and starts serving.
    pub async fn start() -> Arc<Self> {
        let (services, _) = broadcast::channel(64);
        let (slices, _) = broadcast::channel(64);

        let router = Router::new()
            .route("/api/v1/services", get(list_or_watch_services))
            .route(
                "/api/v1/namespaces/{namespace}/services",
                get(list_or_watch_services_in),
            )
            .route(
                "/apis/discovery.k8s.io/v1/endpointslices",
                get(list_or_watch_slices),
            )
            .route(
                "/apis/discovery.k8s.io/v1/namespaces/{namespace}/endpointslices",
                get(list_or_watch_slices_in),
            )
            .with_state(FakeState {
                services: services.clone(),
                slices: slices.clone(),
            });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake apiserver");
        let address = listener.local_addr().expect("local addr");

        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        Arc::new(Self {
            address,
            services,
            slices,
        })
    }

    /// Returns a `kube` client pointed at this server.
    pub fn client(&self) -> kube::Client {
        let config = kube::Config::new(
            format!("http://{}", self.address)
                .parse()
                .expect("cluster url"),
        );
        kube::Client::try_from(config).expect("build kube client")
    }

    /// Pushes a Service watch event to every open watch.
    pub fn push_service(&self, event: WatchEvent) {
        let _ = self.services.send(event);
    }

    /// Pushes an `EndpointSlice` watch event to every open watch.
    pub fn push_slice(&self, event: WatchEvent) {
        let _ = self.slices.send(event);
    }

    /// Writes a kubeconfig pointing at this server and returns its path.
    ///
    /// Used to exercise `run`'s own `Client::try_default` path, which is what
    /// the shipped binary takes.
    pub fn write_kubeconfig(&self) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "h3-fake-kubeconfig-{}-{}.yaml",
            std::process::id(),
            self.address.port()
        ));

        let contents = format!(
            r"apiVersion: v1
kind: Config
clusters:
  - name: fake
    cluster:
      server: http://{address}
contexts:
  - name: fake
    context:
      cluster: fake
      user: fake
current-context: fake
users:
  - name: fake
    user: {{}}
",
            address = self.address
        );

        std::fs::write(&path, contents).expect("write kubeconfig");
        path
    }

    /// Blocks until `expected` watch streams per resource are established.
    ///
    /// Pushing before a watcher has subscribed would drop the event, so tests
    /// call this once after starting the controller. `expected` is the number
    /// of watched scopes: a controller watching two namespaces opens two
    /// streams per resource.
    pub async fn await_watchers(&self, expected: usize) {
        await_until("the watch streams to open", || {
            self.services.receiver_count() >= expected && self.slices.receiver_count() >= expected
        })
        .await;
    }
}

/// Polls `condition` until it holds, panicking after roughly five seconds.
///
/// Used instead of a fixed sleep so the suite is neither flaky on a loaded
/// machine nor slow on an idle one.
pub async fn await_until(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..500_u32 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Polls an async `condition` until it holds, panicking after roughly ten seconds.
pub async fn await_until_async<F, Fut>(what: &str, mut condition: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    for _ in 0..500_u32 {
        if condition().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Returns `true` if the raw query string asks for a watch rather than a list.
fn is_watch(query: Option<&str>) -> bool {
    query.is_some_and(|query| {
        query
            .split('&')
            .any(|pair| pair == "watch=true" || pair == "watch=1")
    })
}

/// Serves the cluster-wide `GET /api/v1/services`.
async fn list_or_watch_services(
    State(state): State<FakeState>,
    RawQuery(query): RawQuery,
) -> Response {
    serve(
        state.services.subscribe(),
        query.as_deref(),
        None,
        "ServiceList",
        "v1",
    )
}

/// Serves `GET /api/v1/namespaces/{namespace}/services`.
async fn list_or_watch_services_in(
    State(state): State<FakeState>,
    Path(namespace): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    serve(
        state.services.subscribe(),
        query.as_deref(),
        Some(namespace),
        "ServiceList",
        "v1",
    )
}

/// Serves the cluster-wide `GET /apis/discovery.k8s.io/v1/endpointslices`.
async fn list_or_watch_slices(
    State(state): State<FakeState>,
    RawQuery(query): RawQuery,
) -> Response {
    serve(
        state.slices.subscribe(),
        query.as_deref(),
        None,
        "EndpointSliceList",
        "discovery.k8s.io/v1",
    )
}

/// Serves `GET /apis/discovery.k8s.io/v1/namespaces/{namespace}/endpointslices`.
async fn list_or_watch_slices_in(
    State(state): State<FakeState>,
    Path(namespace): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    serve(
        state.slices.subscribe(),
        query.as_deref(),
        Some(namespace),
        "EndpointSliceList",
        "discovery.k8s.io/v1",
    )
}

/// Dispatches a request to either a list or a namespace-filtered watch.
fn serve(
    receiver: broadcast::Receiver<WatchEvent>,
    query: Option<&str>,
    namespace: Option<String>,
    kind: &str,
    api_version: &str,
) -> Response {
    if is_watch(query) {
        watch_stream(receiver, namespace)
    } else {
        empty_list(kind, api_version)
    }
}

/// An empty list, which drives the watcher straight to `InitDone`.
///
/// Objects are delivered as watch events instead, so that each test controls
/// event ordering explicitly.
fn empty_list(kind: &str, api_version: &str) -> Response {
    let body = json!({
        "apiVersion": api_version,
        "kind": kind,
        "metadata": { "resourceVersion": "1" },
        "items": [],
    })
    .to_string();

    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response()
}

/// Streams watch events as the newline-delimited JSON the watch protocol uses.
///
/// `namespace` filters the stream the way a real namespaced watch endpoint
/// does. Without it every namespace's watcher would see every object, and a
/// multi-namespace test could not tell scoping from its absence.
fn watch_stream(
    mut receiver: broadcast::Receiver<WatchEvent>,
    namespace: Option<String>,
) -> Response {
    let (sender, lines) = mpsc::channel::<Result<String, Infallible>>(64);

    tokio::spawn(async move {
        while let Ok(event) = receiver.recv().await {
            if let Some(wanted) = namespace.as_deref() {
                let actual = event
                    .object
                    .get("metadata")
                    .and_then(|meta| meta.get("namespace"))
                    .and_then(serde_json::Value::as_str);
                if actual != Some(wanted) {
                    continue;
                }
            }

            let line = json!({ "type": event.kind, "object": event.object }).to_string();
            if sender.send(Ok(format!("{line}\n"))).await.is_err() {
                break;
            }
        }
    });

    axum::body::Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(lines))
        .into_response()
}

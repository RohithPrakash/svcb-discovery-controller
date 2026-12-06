//! End-to-end tests for the assembled controller.
//!
//! These start the real thing — watch loop, gRPC data plane and observability
//! server — against a fake API server, and drive it the way CoreDNS and the
//! kubelet do: gRPC `DnsService` calls and HTTP probes. Nothing is stubbed
//! inside the controller itself.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests assert on known-good values; a panic is the failure signal"
)]

mod common;

use std::collections::BTreeMap;

use common::{FakeApiServer, WatchEvent, await_until_async};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::svcb::{Alpn, SvcParamValue};
use hickory_proto::rr::{RData, RecordType};
use k8s_openapi::api::core::v1::{Service, ServicePort, ServiceSpec};
use k8s_openapi::api::discovery::v1::{Endpoint, EndpointConditions, EndpointSlice};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use svcb_discovery_controller::config::{Config, LogFormat};
use svcb_discovery_controller::dns::{DnsPacket, DnsServiceClient};
use svcb_discovery_controller::fqdn::Fqdn;
use tonic::transport::Channel;

/// A running controller plus the fake API server feeding it.
struct Fixture {
    /// The fake API server.
    api: std::sync::Arc<FakeApiServer>,
    /// gRPC client for the data plane.
    dns: DnsServiceClient<Channel>,
    /// Base URL of the observability server.
    http: String,
}

impl Fixture {
    /// Starts a controller on ephemeral ports and waits until it is ready.
    async fn start() -> Self {
        let api = FakeApiServer::start().await;

        let grpc_port = free_port().await;
        let http_port = free_port().await;

        let config = Config::try_parse_for_test(&[
            "--grpc-addr",
            &format!("127.0.0.1:{grpc_port}"),
            "--http-addr",
            &format!("127.0.0.1:{http_port}"),
        ]);

        let client = api.client();
        tokio::spawn(async move {
            let _ = svcb_discovery_controller::run_with_client(config, client).await;
        });

        let http = format!("http://127.0.0.1:{http_port}");

        // Readiness is the controller's own statement that both reflector
        // caches have listed — a stronger signal than a port being open.
        await_until_async("the controller to report ready", || {
            let url = format!("{http}/readyz");
            async move { get_status(&url).await == Some(200) }
        })
        .await;

        api.await_watchers(1).await;

        let dns = DnsServiceClient::connect(format!("http://127.0.0.1:{grpc_port}"))
            .await
            .expect("connect to the gRPC data plane");

        Self { api, dns, http }
    }

    /// Sends a wire-format DNS query and returns the decoded response.
    async fn ask(&mut self, name: &str, query_type: RecordType) -> Message {
        let msg = svcb_discovery_controller::dns::codec::encode_query(0x2A2A, name, query_type)
            .expect("encode query");

        let response = self
            .dns
            .query(tonic::Request::new(DnsPacket { msg }))
            .await
            .expect("gRPC query");

        Message::from_vec(&response.into_inner().msg).expect("decode response")
    }

    /// Polls until `name` resolves to an `HTTPS` record, returning its ALPN list.
    async fn await_alpn(&mut self, name: &str) -> Vec<String> {
        for _ in 0..500_u32 {
            let message = self.ask(name, RecordType::HTTPS).await;
            if let Some(alpn) = alpn_of(&message) {
                return alpn;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("{name} never resolved to an HTTPS record");
    }

    /// Polls until `name` stops resolving.
    async fn await_gone(&mut self, name: &str) {
        for _ in 0..500_u32 {
            let message = self.ask(name, RecordType::HTTPS).await;
            if alpn_of(&message).is_none() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("{name} was never retracted");
    }

    /// Fetches the metrics endpoint.
    async fn metrics(&self) -> String {
        get_body(&format!("{}/metrics", self.http)).await
    }
}

/// Extracts the ALPN list from the first answer, if there is one.
fn alpn_of(message: &Message) -> Option<Vec<String>> {
    let record = message.answers.first()?;
    let RData::HTTPS(https) = &record.data else {
        return None;
    };
    https.svc_params.iter().find_map(|(_, value)| match value {
        SvcParamValue::Alpn(Alpn(protocols)) => Some(protocols.clone()),
        _ => None,
    })
}

/// Reserves a port by binding it, reading the number, and closing it.
///
/// There is a window between the close and the real server's bind. Nothing in
/// this suite can lose that race, because `.config/nextest.toml` runs this
/// binary's tests one at a time — nextest gives every test its own process, so
/// no in-process registry could coordinate them, and the ports handed out to
/// two concurrent tests really did collide.
async fn free_port() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

/// Issues a bare HTTP GET and returns the status code.
async fn get_status(url: &str) -> Option<u16> {
    http_get(url).await.map(|(status, _)| status)
}

/// Issues a bare HTTP GET and returns the body.
async fn get_body(url: &str) -> String {
    http_get(url).await.expect("HTTP request").1
}

/// A tiny blocking-free HTTP/1.1 GET, to avoid pulling in an HTTP client crate.
async fn http_get(url: &str) -> Option<(u16, String)> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let rest = url.strip_prefix("http://")?;
    let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));

    let mut stream = tokio::net::TcpStream::connect(authority).await.ok()?;
    stream
        .write_all(
            format!("GET /{path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .ok()?;

    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.ok()?;

    let status = raw.split_whitespace().nth(1)?.parse().ok()?;
    let body = raw
        .split_once("\r\n\r\n")
        .map_or(String::new(), |(_, b)| b.to_owned());
    Some((status, body))
}

// --- Object builders -------------------------------------------------------

/// Builds the example headless Service.
fn example_service() -> Service {
    Service {
        metadata: ObjectMeta {
            name: Some("http3-backend".to_owned()),
            namespace: Some("prod".to_owned()),
            annotations: Some(BTreeMap::from([(
                "dns.k8s.io/alpn".to_owned(),
                "h3,h2".to_owned(),
            )])),
            resource_version: Some("2".to_owned()),
            ..ObjectMeta::default()
        },
        spec: Some(ServiceSpec {
            cluster_ip: Some("None".to_owned()),
            ports: Some(vec![port(443, "TCP", "h2"), port(443, "UDP", "h3")]),
            ..ServiceSpec::default()
        }),
        ..Service::default()
    }
}

/// Builds an annotated `ClusterIP` Service in `namespace`.
fn annotated_service(namespace: &str, name: &str) -> Service {
    Service {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            namespace: Some(namespace.to_owned()),
            annotations: Some(BTreeMap::from([(
                "dns.k8s.io/alpn".to_owned(),
                "h3,h2".to_owned(),
            )])),
            resource_version: Some("7".to_owned()),
            ..ObjectMeta::default()
        },
        spec: Some(ServiceSpec {
            cluster_ip: Some("10.96.0.20".to_owned()),
            ..ServiceSpec::default()
        }),
        ..Service::default()
    }
}

/// Builds a `ClusterIP` Service matched only by its port signature.
fn port_signature_service() -> Service {
    Service {
        metadata: ObjectMeta {
            name: Some("implicit".to_owned()),
            namespace: Some("prod".to_owned()),
            resource_version: Some("3".to_owned()),
            ..ObjectMeta::default()
        },
        spec: Some(ServiceSpec {
            cluster_ip: Some("10.96.0.10".to_owned()),
            ports: Some(vec![port(443, "TCP", "h2"), port(443, "UDP", "quic")]),
            ..ServiceSpec::default()
        }),
        ..Service::default()
    }
}

/// Builds a `ServicePort`.
fn port(number: i32, protocol: &str, app_protocol: &str) -> ServicePort {
    ServicePort {
        port: number,
        protocol: Some(protocol.to_owned()),
        app_protocol: Some(app_protocol.to_owned()),
        ..ServicePort::default()
    }
}

/// Builds an `EndpointSlice` for `http3-backend` from `(hostname, ready)` pairs.
fn example_slice(endpoints: &[(&str, bool)], version: &str) -> EndpointSlice {
    EndpointSlice {
        metadata: ObjectMeta {
            name: Some("http3-backend-xyz".to_owned()),
            namespace: Some("prod".to_owned()),
            labels: Some(BTreeMap::from([(
                "kubernetes.io/service-name".to_owned(),
                "http3-backend".to_owned(),
            )])),
            resource_version: Some(version.to_owned()),
            ..ObjectMeta::default()
        },
        address_type: "IPv4".to_owned(),
        endpoints: Some(
            endpoints
                .iter()
                .map(|(hostname, ready)| Endpoint {
                    addresses: vec!["10.244.0.5".to_owned()],
                    hostname: Some((*hostname).to_owned()),
                    conditions: Some(EndpointConditions {
                        ready: Some(*ready),
                        ..EndpointConditions::default()
                    }),
                    ..Endpoint::default()
                })
                .collect(),
        ),
        ports: None,
    }
}

// --- Tests -----------------------------------------------------------------

#[tokio::test]
async fn serves_the_expected_records_over_the_coredns_contract() {
    let mut fixture = Fixture::start().await;

    fixture
        .api
        .push_service(WatchEvent::service_added(&example_service()));
    fixture
        .api
        .push_slice(WatchEvent::slice_added(&example_slice(
            &[("web-0", true), ("web-1", true)],
            "4",
        )));

    // The expected output state, verified through a real gRPC call.
    assert_eq!(
        fixture
            .await_alpn("http3-backend.prod.svc.cluster.local.")
            .await,
        vec!["h3", "h2"]
    );
    for pod in ["web-0", "web-1"] {
        assert_eq!(
            fixture
                .await_alpn(&format!("{pod}.http3-backend.prod.svc.cluster.local."))
                .await,
            vec!["h3", "h2"],
            "{pod} should resolve"
        );
    }
}

#[tokio::test]
async fn headless_records_carry_the_five_second_ttl() {
    let mut fixture = Fixture::start().await;

    fixture
        .api
        .push_service(WatchEvent::service_added(&example_service()));
    fixture
        .api
        .push_slice(WatchEvent::slice_added(&example_slice(
            &[("web-0", true)],
            "4",
        )));

    fixture
        .await_alpn("web-0.http3-backend.prod.svc.cluster.local.")
        .await;

    let message = fixture
        .ask(
            "web-0.http3-backend.prod.svc.cluster.local.",
            RecordType::HTTPS,
        )
        .await;
    assert_eq!(message.answers.first().unwrap().ttl, 5, "headless TTL");
    assert!(message.metadata.authoritative);
}

#[tokio::test]
async fn a_cluster_ip_service_matched_by_port_signature_uses_the_thirty_second_ttl() {
    let mut fixture = Fixture::start().await;

    fixture
        .api
        .push_service(WatchEvent::service_added(&port_signature_service()));

    assert_eq!(
        fixture.await_alpn("implicit.prod.svc.cluster.local.").await,
        vec!["h3", "h2"],
        "the implicit TCP/UDP signature must trigger without an annotation"
    );

    let message = fixture
        .ask("implicit.prod.svc.cluster.local.", RecordType::HTTPS)
        .await;
    assert_eq!(message.answers.first().unwrap().ttl, 30, "ClusterIP TTL");
}

#[tokio::test]
async fn scaling_down_retracts_the_departed_pod_record() {
    let mut fixture = Fixture::start().await;

    fixture
        .api
        .push_service(WatchEvent::service_added(&example_service()));
    fixture
        .api
        .push_slice(WatchEvent::slice_added(&example_slice(
            &[("web-0", true), ("web-1", true)],
            "4",
        )));
    fixture
        .await_alpn("web-1.http3-backend.prod.svc.cluster.local.")
        .await;

    fixture
        .api
        .push_slice(WatchEvent::slice_modified(&example_slice(
            &[("web-0", true)],
            "5",
        )));

    fixture
        .await_gone("web-1.http3-backend.prod.svc.cluster.local.")
        .await;
    assert_eq!(
        fixture
            .await_alpn("web-0.http3-backend.prod.svc.cluster.local.")
            .await,
        vec!["h3", "h2"],
        "the surviving pod is untouched"
    );
}

#[tokio::test]
async fn an_endpoint_going_unready_retracts_its_record() {
    let mut fixture = Fixture::start().await;

    fixture
        .api
        .push_service(WatchEvent::service_added(&example_service()));
    fixture
        .api
        .push_slice(WatchEvent::slice_added(&example_slice(
            &[("web-0", true), ("web-1", true)],
            "4",
        )));
    fixture
        .await_alpn("web-1.http3-backend.prod.svc.cluster.local.")
        .await;

    fixture
        .api
        .push_slice(WatchEvent::slice_modified(&example_slice(
            &[("web-0", true), ("web-1", false)],
            "5",
        )));

    fixture
        .await_gone("web-1.http3-backend.prod.svc.cluster.local.")
        .await;
}

#[tokio::test]
async fn deleting_a_service_retracts_every_record_it_owned() {
    let mut fixture = Fixture::start().await;

    fixture
        .api
        .push_service(WatchEvent::service_added(&example_service()));
    fixture
        .api
        .push_slice(WatchEvent::slice_added(&example_slice(
            &[("web-0", true)],
            "4",
        )));
    fixture
        .await_alpn("web-0.http3-backend.prod.svc.cluster.local.")
        .await;

    fixture
        .api
        .push_service(WatchEvent::service_deleted(&example_service()));

    fixture
        .await_gone("http3-backend.prod.svc.cluster.local.")
        .await;
    fixture
        .await_gone("web-0.http3-backend.prod.svc.cluster.local.")
        .await;
}

#[tokio::test]
async fn an_unknown_name_is_nodata_with_an_soa_rather_than_nxdomain() {
    let mut fixture = Fixture::start().await;

    let message = fixture
        .ask("nothing.prod.svc.cluster.local.", RecordType::HTTPS)
        .await;

    assert_eq!(
        message.metadata.response_code,
        ResponseCode::NoError,
        "NXDOMAIN would poison the A/AAAA lookups for this name too"
    );
    assert!(message.answers.is_empty());
    assert!(matches!(
        &message.authorities.first().unwrap().data,
        RData::SOA(_)
    ));
}

#[tokio::test]
async fn queries_outside_the_cluster_domain_are_refused() {
    let mut fixture = Fixture::start().await;

    let message = fixture.ask("api.example.com.", RecordType::HTTPS).await;
    assert_eq!(message.metadata.response_code, ResponseCode::Refused);
}

#[tokio::test]
async fn a_and_srv_queries_are_nodata_so_the_kubernetes_plugin_keeps_them() {
    let mut fixture = Fixture::start().await;

    fixture
        .api
        .push_service(WatchEvent::service_added(&example_service()));
    fixture
        .await_alpn("http3-backend.prod.svc.cluster.local.")
        .await;

    for query_type in [RecordType::A, RecordType::SRV] {
        let message = fixture
            .ask("http3-backend.prod.svc.cluster.local.", query_type)
            .await;
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.answers.is_empty(), "{query_type:?}");
    }
}

#[tokio::test]
async fn metrics_reflect_served_queries_and_published_records() {
    let mut fixture = Fixture::start().await;

    fixture
        .api
        .push_service(WatchEvent::service_added(&port_signature_service()));
    fixture.await_alpn("implicit.prod.svc.cluster.local.").await;

    let metrics = fixture.metrics().await;

    assert!(metrics.contains("svcb_ready 1"), "{metrics}");
    assert!(metrics.contains("svcb_records 1"), "{metrics}");
    assert!(metrics.contains("svcb_owner_services 1"), "{metrics}");
    assert!(
        metrics.lines().any(|line| line
            .starts_with("svcb_dns_queries_total{outcome=\"answered\"}")
            && !line.ends_with(" 0")),
        "{metrics}"
    );
}

#[tokio::test]
async fn a_watch_error_is_retried_rather_than_ending_the_process() {
    const NAME: &str = "implicit.prod.svc.cluster.local.";
    let mut fixture = Fixture::start().await;

    fixture
        .api
        .push_service(WatchEvent::service_added(&port_signature_service()));
    fixture.await_alpn(NAME).await;

    // Both replicas see an API server failure at the same moment, so exiting
    // on it would be a full outage. The watcher must relist instead. The fake
    // list is empty, so the relist's resync retracts the Service, which shows
    // the resync ran and the gRPC server is still up.
    fixture.api.push_service(WatchEvent::gone());
    fixture.await_gone(NAME).await;

    // The re-established watch delivers new events again.
    let mut resolved = false;
    for _ in 0..100_u32 {
        fixture
            .api
            .push_service(WatchEvent::service_added(&port_signature_service()));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if alpn_of(&fixture.ask(NAME, RecordType::HTTPS).await).is_some() {
            resolved = true;
            break;
        }
    }
    assert!(resolved, "the watch never recovered after the error");

    let metrics = fixture.metrics().await;
    assert!(metrics.contains("svcb_ready 1"), "{metrics}");
    assert!(
        metrics
            .lines()
            .any(|line| line.starts_with("svcb_watch_errors_total ") && !line.ends_with(" 0")),
        "{metrics}"
    );
}

#[tokio::test]
async fn dns_resolution_stays_inside_the_one_millisecond_budget() {
    let mut fixture = Fixture::start().await;

    fixture
        .api
        .push_service(WatchEvent::service_added(&port_signature_service()));
    fixture.await_alpn("implicit.prod.svc.cluster.local.").await;

    for _ in 0..50 {
        fixture
            .ask("implicit.prod.svc.cluster.local.", RecordType::HTTPS)
            .await;
    }

    // Resolution is budgeted at `< 1ms`. The histogram measures only the
    // controller's own work, excluding gRPC transport, which is exactly the
    // quantity that budget constrains.
    let metrics = fixture.metrics().await;
    let under_1ms = bucket(&metrics, "0.001");
    let total = bucket(&metrics, "+Inf");

    assert!(
        total >= 50,
        "expected at least 50 observations, got {total}"
    );
    // 95% rather than all: this runs unoptimised beside the rest of the suite,
    // where one descheduled thread is not a regression. A real one moves the
    // whole distribution and still fails.
    assert!(
        under_1ms * 100 >= total * 95,
        "at least 95% of resolutions should complete in under 1ms:\n{metrics}"
    );
}

#[tokio::test]
async fn rfc9460_annotations_publish_then_an_invalid_edit_retracts_them() {
    let mut fixture = Fixture::start().await;
    let owner = "explicit.prod.svc.cluster.local.";
    let dot = "_853._dns.explicit.prod.svc.cluster.local.";

    let mut service = port_signature_service();
    service.metadata.name = Some("explicit".to_owned());
    service.metadata.annotations = Some(
        [
            (
                "dns.k8s.io/https".to_owned(),
                "1 . alpn=h3 port=8443".to_owned(),
            ),
            (
                "dns.k8s.io/svcb".to_owned(),
                "_853._dns 1 explicit.prod.svc.cluster.local. alpn=dot port=853".to_owned(),
            ),
        ]
        .into(),
    );
    fixture
        .api
        .push_service(WatchEvent::service_added(&service));

    // The annotation, not the port signature, decides the HTTPS record.
    assert_eq!(fixture.await_alpn(owner).await, vec!["h3".to_owned()]);
    let svcb = fixture.ask(dot, RecordType::SVCB).await;
    assert_eq!(svcb.answers.len(), 1, "{svcb:?}");
    assert!(matches!(
        svcb.answers.first().map(|record| &record.data),
        Some(RData::SVCB(_))
    ));
    let https_at_dot = fixture.ask(dot, RecordType::HTTPS).await;
    assert!(
        https_at_dot.answers.is_empty(),
        "SVCB names answer NODATA for HTTPS"
    );

    // `no-default-alpn` without `alpn` is invalid (RFC 9460 §7.1.1): the whole
    // Service is retracted and named in the metrics rather than half-served.
    service.metadata.resource_version = Some("4".to_owned());
    service.metadata.annotations.as_mut().unwrap().insert(
        "dns.k8s.io/https".to_owned(),
        "1 . no-default-alpn".to_owned(),
    );
    fixture
        .api
        .push_service(WatchEvent::service_modified(&service));

    fixture.await_gone(owner).await;
    assert!(fixture.ask(dot, RecordType::SVCB).await.answers.is_empty());
    let metrics = fixture.metrics().await;
    assert!(
        metrics.contains("svcb_service_config_invalid{namespace=\"prod\",name=\"explicit\"} 1"),
        "{metrics}"
    );
}

/// Reads a latency histogram bucket out of the metrics exposition.
fn bucket(metrics: &str, le: &str) -> u64 {
    let prefix = format!("svcb_dns_query_duration_seconds_bucket{{le=\"{le}\"}} ");
    metrics
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("no bucket {le} in:\n{metrics}"))
        .parse()
        .expect("bucket count")
}

#[tokio::test]
async fn healthz_is_up_and_the_cluster_domain_scopes_the_zone() {
    let fixture = Fixture::start().await;

    assert_eq!(
        get_status(&format!("{}/healthz", fixture.http)).await,
        Some(200)
    );
    assert_eq!(
        get_status(&format!("{}/readyz", fixture.http)).await,
        Some(200)
    );
    assert_eq!(
        get_status(&format!("{}/nope", fixture.http)).await,
        Some(404)
    );

    // Sanity: the default cluster domain is what the records are built under.
    assert_eq!(
        Fqdn::parse("cluster.local").unwrap().as_str(),
        "cluster.local."
    );
}

#[tokio::test]
async fn a_port_conflict_is_reported_against_the_named_listener() {
    let api = FakeApiServer::start().await;

    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = occupied.local_addr().unwrap().port();

    let config = Config::try_parse_for_test(&[
        "--grpc-addr",
        &format!("127.0.0.1:{port}"),
        "--http-addr",
        &format!("127.0.0.1:{}", free_port().await),
    ]);

    let error = svcb_discovery_controller::run_with_client(config, api.client())
        .await
        .expect_err("binding an occupied port must fail");

    let rendered = error.to_string();
    assert!(rendered.contains("gRPC"), "{rendered}");
    assert!(rendered.contains(&port.to_string()), "{rendered}");
}

#[tokio::test]
async fn a_namespace_scoped_watch_serves_only_that_namespace() {
    let api = FakeApiServer::start().await;
    let grpc_port = free_port().await;
    let http_port = free_port().await;

    let config = Config::try_parse_for_test(&[
        "--namespace",
        "prod",
        "--grpc-addr",
        &format!("127.0.0.1:{grpc_port}"),
        "--http-addr",
        &format!("127.0.0.1:{http_port}"),
    ]);

    let client = api.client();
    tokio::spawn(async move {
        let _ = svcb_discovery_controller::run_with_client(config, client).await;
    });

    let http = format!("http://127.0.0.1:{http_port}");
    await_until_async("the namespace-scoped controller to report ready", || {
        let url = format!("{http}/readyz");
        async move { get_status(&url).await == Some(200) }
    })
    .await;
    api.await_watchers(1).await;

    let mut fixture = Fixture {
        api: std::sync::Arc::clone(&api),
        dns: DnsServiceClient::connect(format!("http://127.0.0.1:{grpc_port}"))
            .await
            .expect("connect"),
        http,
    };

    fixture
        .api
        .push_service(WatchEvent::service_added(&example_service()));

    assert_eq!(
        fixture
            .await_alpn("http3-backend.prod.svc.cluster.local.")
            .await,
        vec!["h3", "h2"],
        "the namespaced list/watch endpoints must be used and must work"
    );
}

#[tokio::test]
async fn the_shipped_binary_starts_from_a_kubeconfig_and_serves_probes() {
    let api = FakeApiServer::start().await;
    let kubeconfig = api.write_kubeconfig();
    let grpc_port = free_port().await;
    let http_port = free_port().await;

    // Run the real binary rather than calling `run` in-process: that exercises
    // `main`, argument parsing, telemetry setup and `Client::try_default`
    // together, and lets `KUBECONFIG` be scoped to the child instead of
    // mutating this process's environment.
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_svcb-discovery-controller"))
        .args([
            "--grpc-addr",
            &format!("127.0.0.1:{grpc_port}"),
            "--http-addr",
            &format!("127.0.0.1:{http_port}"),
            "--log-format",
            "pretty",
            "--log-filter",
            "warn",
            "--drain-delay",
            "1",
        ])
        .env("KUBECONFIG", &kubeconfig)
        .env_remove("KUBERNETES_SERVICE_HOST")
        .spawn()
        .expect("spawn the controller binary");

    let http = format!("http://127.0.0.1:{http_port}");
    for attempt in 0..500_u32 {
        // Check for an early exit first: a crashed child would otherwise show up
        // only as a readiness timeout, hiding the actual reason.
        if let Some(status) = child.try_wait().expect("poll the controller") {
            panic!("the controller exited during startup with {status:?}");
        }
        if get_status(&format!("{http}/readyz")).await == Some(200) {
            break;
        }
        assert!(attempt < 499, "the spawned binary never reported ready");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    assert_eq!(get_status(&format!("{http}/healthz")).await, Some(200));

    // SIGTERM rather than `Child::kill`, which sends SIGKILL: this is the
    // signal the kubelet sends, so it exercises the graceful-shutdown path and
    // asserts the process exits successfully rather than being killed.
    // `sh -c kill` avoids an FFI dependency just to raise a signal.
    let terminated = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("kill -TERM {}", child.id()))
        .status()
        .expect("send SIGTERM");
    assert!(terminated.success(), "SIGTERM should have been delivered");

    // During the drain the process is still up, but readiness already fails so
    // the pod is taken out of rotation before its servers stop.
    let mut draining = None;
    for _ in 0..40_u32 {
        draining = get_status(&format!("{http}/readyz")).await;
        if draining == Some(503) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(draining, Some(503), "readiness must fail while draining");
    assert_eq!(get_status(&format!("{http}/healthz")).await, Some(200));

    let exit = child.wait().expect("wait for the controller to exit");
    assert!(
        exit.success(),
        "a SIGTERM shutdown must be a clean exit, got {exit:?}"
    );

    let _ = std::fs::remove_file(&kubeconfig);
}

#[tokio::test]
async fn two_namespaces_are_watched_and_a_third_is_not() {
    let api = FakeApiServer::start().await;
    let grpc_port = free_port().await;
    let http_port = free_port().await;

    let config = Config::try_parse_for_test(&[
        "--namespace",
        "prod,staging",
        "--grpc-addr",
        &format!("127.0.0.1:{grpc_port}"),
        "--http-addr",
        &format!("127.0.0.1:{http_port}"),
    ]);

    let client = api.client();
    tokio::spawn(async move {
        let _ = svcb_discovery_controller::run_with_client(config, client).await;
    });

    let http = format!("http://127.0.0.1:{http_port}");
    await_until_async("the multi-namespace controller to report ready", || {
        let url = format!("{http}/readyz");
        async move { get_status(&url).await == Some(200) }
    })
    .await;

    // Two scopes means two watch streams per resource, and readiness waits for
    // every one of them.
    api.await_watchers(2).await;

    let mut fixture = Fixture {
        api: std::sync::Arc::clone(&api),
        dns: DnsServiceClient::connect(format!("http://127.0.0.1:{grpc_port}"))
            .await
            .expect("connect"),
        http,
    };

    for namespace in ["prod", "staging"] {
        fixture
            .api
            .push_service(WatchEvent::service_added(&annotated_service(
                namespace, "api",
            )));
    }
    fixture
        .api
        .push_service(WatchEvent::service_added(&annotated_service("dev", "api")));

    for namespace in ["prod", "staging"] {
        assert_eq!(
            fixture
                .await_alpn(&format!("api.{namespace}.svc.cluster.local."))
                .await,
            vec!["h3", "h2"],
            "{namespace} is watched and must resolve"
        );
    }

    let unwatched = fixture
        .ask("api.dev.svc.cluster.local.", RecordType::HTTPS)
        .await;
    assert!(
        alpn_of(&unwatched).is_none(),
        "an unwatched namespace must publish nothing: {unwatched:?}"
    );
}

/// Test-only `Config` construction, so each test does not repeat the argv shim.
trait ConfigTestExt {
    /// Parses `args` on top of the defaults.
    fn try_parse_for_test(args: &[&str]) -> Config;
}

impl ConfigTestExt for Config {
    fn try_parse_for_test(args: &[&str]) -> Config {
        use clap::Parser as _;

        let mut config = Config::parse_from(
            std::iter::once("svcb-discovery-controller").chain(args.iter().copied()),
        );
        // Keep the suite quiet regardless of the ambient RUST_LOG.
        config.log_format = LogFormat::Pretty;
        "off".clone_into(&mut config.log_filter);
        config
    }
}

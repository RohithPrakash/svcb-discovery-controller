//! Pure derivation of DNS records from Kubernetes objects.
//!
//! Everything in this module is a total function over plain data: no clock, no
//! network, no shared state. The watch loop in [`crate::watch`] is the only part
//! that touches the API server, which keeps the interesting logic — trigger
//! detection, record generation and ALPN aggregation — directly testable
//! against hand-built objects.

use std::borrow::Borrow;

use k8s_openapi::api::core::v1::{Service, ServicePort};
use k8s_openapi::api::discovery::v1::{Endpoint, EndpointSlice};

use crate::alpn::{AlpnList, AlpnProtocol};
use crate::error::ConfigError;
use crate::fqdn::Fqdn;
use crate::model::{H3Record, OwnerKey, RecordKind, RecordSet, SliceKey, TtlPolicy};

/// The label Kubernetes stamps on an `EndpointSlice` naming its Service.
pub const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";

/// The default annotation key that explicitly enables HTTP/3 discovery.
pub const DEFAULT_ALPN_ANNOTATION: &str = "dns.k8s.io/alpn";

/// The `spec.clusterIP` sentinel that marks a Service headless.
const CLUSTER_IP_NONE: &str = "None";

/// Settings that shape derivation, fixed for the lifetime of the process.
#[derive(Debug, Clone)]
pub struct DeriveContext {
    /// The cluster's DNS domain, e.g. `cluster.local.`.
    pub cluster_domain: Fqdn,
    /// The annotation key that explicitly enables HTTP/3 discovery.
    pub annotation: String,
    /// TTLs applied to generated records.
    pub ttl: TtlPolicy,
}

/// Why a Service produces records, or why it does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    /// Matched by the explicit `dns.k8s.io/alpn` annotation.
    ///
    /// The operator stated their intent, so the annotation's ALPN list is
    /// published verbatim — even if it does not mention HTTP/3.
    Annotation(AlpnList),

    /// Matched by the implicit TCP/UDP port signature.
    ///
    /// The ALPN list is aggregated from the `appProtocol` of the UDP port and
    /// of every TCP port sharing its number.
    PortSignature(AlpnList),

    /// The Service carries no HTTP/3 signature and publishes nothing.
    None,
}

impl Trigger {
    /// Returns the ALPN list to publish, if any.
    #[must_use]
    pub fn alpn(&self) -> Option<&AlpnList> {
        match self {
            Self::Annotation(alpn) | Self::PortSignature(alpn) => Some(alpn),
            Self::None => None,
        }
    }

    /// Returns a short label for logs and metrics.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Annotation(_) => "annotation",
            Self::PortSignature(_) => "port_signature",
            Self::None => "none",
        }
    }
}

/// Returns the owner key for `service`, or `None` if it is not fully named.
///
/// A Service without a name or namespace cannot exist in a real cluster, but
/// `ObjectMeta` models both as optional, so this is checked rather than assumed.
#[must_use]
pub fn owner_key(service: &Service) -> Option<OwnerKey> {
    let name = service.metadata.name.as_deref()?;
    let namespace = service.metadata.namespace.as_deref()?;
    Some(OwnerKey::new(namespace, name))
}

/// Returns the Service an `EndpointSlice` belongs to.
///
/// Reads the `kubernetes.io/service-name` label that the EndpointSlice
/// controller stamps on every slice it manages. Slices without it are not
/// managed by Kubernetes and own no records.
#[must_use]
pub fn slice_owner(slice: &EndpointSlice) -> Option<OwnerKey> {
    let namespace = slice.metadata.namespace.as_deref()?;
    let service = slice
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(SERVICE_NAME_LABEL))?;
    Some(OwnerKey::new(namespace, service.clone()))
}

/// Returns the identity of `slice`, if it is fully named.
#[must_use]
pub fn slice_key(slice: &EndpointSlice) -> Option<SliceKey> {
    let namespace = slice.metadata.namespace.as_deref()?;
    let name = slice.metadata.name.as_deref()?;
    Some(SliceKey::new(namespace, name))
}

/// Returns `true` if `service` is headless (`spec.clusterIP: None`).
#[must_use]
pub fn is_headless(service: &Service) -> bool {
    service
        .spec
        .as_ref()
        .and_then(|spec| spec.cluster_ip.as_deref())
        .is_some_and(|cluster_ip| cluster_ip.eq_ignore_ascii_case(CLUSTER_IP_NONE))
}

/// Returns `true` if `service` is an `ExternalName` alias.
///
/// Such Services have no endpoints of their own and resolve to a CNAME, so an
/// `HTTPS` record generated here would contradict the `kubernetes` plugin.
#[must_use]
fn is_external_name(service: &Service) -> bool {
    service
        .spec
        .as_ref()
        .and_then(|spec| spec.type_.as_deref())
        .is_some_and(|kind| kind.eq_ignore_ascii_case("ExternalName"))
}

/// Returns a port's protocol, applying the Kubernetes default of `TCP`.
fn protocol_of(port: &ServicePort) -> &str {
    port.protocol.as_deref().unwrap_or("TCP")
}

/// Classifies `service` against both triggers.
///
/// The annotation wins when both match: it is the explicit statement of intent,
/// and letting the port signature override it would make the annotation
/// unable to *narrow* an advertised protocol set.
///
/// # Errors
///
/// Returns a [`ConfigError`] if the annotation is present but malformed. The
/// caller is expected to retract the Service's records and surface the error
/// rather than fall back to the implicit signature — silently publishing a
/// different ALPN list than the operator asked for would be worse than
/// publishing nothing.
pub fn classify(service: &Service, ctx: &DeriveContext) -> Result<Trigger, ConfigError> {
    if is_external_name(service) {
        return Ok(Trigger::None);
    }

    if let Some(raw) = service
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(&ctx.annotation))
    {
        return AlpnList::parse(raw).map(Trigger::Annotation);
    }

    Ok(port_signature(service).map_or(Trigger::None, Trigger::PortSignature))
}

/// Applies the implicit port signature.
///
/// Looks for a UDP port whose `appProtocol` names an HTTP/3 identifier and
/// whose number is also served over TCP. The ALPN list aggregates the HTTP/3
/// identifier with the `appProtocol` of every TCP port sharing that number, so
/// UDP 443 `h3` paired with TCP 443 `h2` yields `h3,h2`.
fn port_signature(service: &Service) -> Option<AlpnList> {
    let ports = service.spec.as_ref()?.ports.as_deref()?;

    let mut protocols: Vec<AlpnProtocol> = Vec::new();

    for udp in ports.iter().filter(|port| protocol_of(port) == "UDP") {
        let Some(h3) = udp
            .app_protocol
            .as_deref()
            .and_then(AlpnProtocol::from_app_protocol)
            .filter(AlpnProtocol::is_h3)
        else {
            continue;
        };

        let paired: Vec<&ServicePort> = ports
            .iter()
            .filter(|port| protocol_of(port) == "TCP" && port.port == udp.port)
            .collect();

        if paired.is_empty() {
            continue;
        }

        push_unique(&mut protocols, h3);

        for tcp in paired {
            if let Some(protocol) = tcp
                .app_protocol
                .as_deref()
                .and_then(AlpnProtocol::from_app_protocol)
            {
                push_unique(&mut protocols, protocol);
            }
        }
    }

    // Aggregation across several port pairs legitimately produces repeats, so
    // duplicates are dropped here rather than rejected. `AlpnList::parse` still
    // rejects them on the annotation path, where a repeat is operator error.
    AlpnList::new(protocols).ok()
}

/// Appends `protocol` unless it is already present.
fn push_unique(protocols: &mut Vec<AlpnProtocol>, protocol: AlpnProtocol) {
    if !protocols.contains(&protocol) {
        protocols.push(protocol);
    }
}

/// Returns `true` if an endpoint should receive a per-pod record.
///
/// A `None` `ready` condition is treated as ready, following the EndpointSlice
/// API contract: the field is documented as an unknown state that consumers
/// should interpret as ready, and it is only ever unset for endpoints that
/// Kubernetes itself did not populate.
fn is_ready(endpoint: &Endpoint) -> bool {
    endpoint
        .conditions
        .as_ref()
        .and_then(|conditions| conditions.ready)
        .unwrap_or(true)
}

/// Returns the `EndpointSlice`s in `slices` that belong to `owner`.
///
/// Filtering here rather than trusting the caller keeps [`derive_records`] a
/// total function of its arguments.
fn slices_for<'a, S: Borrow<EndpointSlice>>(
    owner: &OwnerKey,
    slices: &'a [S],
) -> impl Iterator<Item = &'a EndpointSlice> {
    let owner = owner.clone();

    slices
        .iter()
        .map(Borrow::borrow)
        .filter(move |slice| slice_owner(slice).as_ref() == Some(&owner))
}

/// Builds the complete record set for `service`.
///
/// * A `ClusterIP` Service yields one record at the 30s TTL.
/// * A headless Service yields a base record plus one record per ready endpoint
///   that has a `hostname`, all at the 5s TTL.
///
/// Endpoints without a `hostname` are skipped deliberately: the Kubernetes DNS
/// specification only defines `<hostname>.<service>.<ns>.svc.<zone>` when the
/// pod sets one, which in practice means `StatefulSet` pods. Inventing a name
/// from `targetRef` would publish records that no `A` record backs.
///
/// `slices` may contain slices for unrelated Services; they are filtered out.
/// It is generic over `Borrow<EndpointSlice>` so the watch loop can hand over
/// the `Arc`s the reflector already holds, rather than deep-copying every
/// endpoint address on each reconcile.
///
/// # Errors
///
/// Returns a [`ConfigError`] if the Service's annotation is malformed, or if a
/// generated name is not a valid FQDN — for instance a pod `hostname` long
/// enough to push the total past 253 bytes.
pub fn derive_records<S: Borrow<EndpointSlice>>(
    service: &Service,
    slices: &[S],
    ctx: &DeriveContext,
) -> Result<RecordSet, ConfigError> {
    let Some(owner) = owner_key(service) else {
        return Ok(RecordSet::new());
    };

    let trigger = classify(service, ctx)?;
    let Some(alpn) = trigger.alpn() else {
        return Ok(RecordSet::new());
    };

    let mut records = RecordSet::new();
    let headless = is_headless(service);
    let base_kind = if headless {
        RecordKind::Headless
    } else {
        RecordKind::ClusterIp
    };

    records.insert(
        Fqdn::service(&owner.name, &owner.namespace, &ctx.cluster_domain)?,
        H3Record::new(alpn.clone(), base_kind, &ctx.ttl),
    );

    if !headless {
        return Ok(records);
    }

    for endpoint_slice in slices_for(&owner, slices) {
        // `endpoints` is optional on the wire; `flatten` treats an absent list
        // as an empty one.
        let ready = endpoint_slice
            .endpoints
            .iter()
            .flatten()
            .filter(|endpoint| is_ready(endpoint));

        for endpoint in ready {
            let Some(hostname) = endpoint.hostname.as_deref().filter(|h| !h.is_empty()) else {
                continue;
            };

            records.insert(
                Fqdn::endpoint(hostname, &owner.name, &owner.namespace, &ctx.cluster_domain)?,
                H3Record::new(alpn.clone(), RecordKind::Endpoint, &ctx.ttl),
            );
        }
    }

    Ok(records)
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! Builders for the Kubernetes objects the tests exercise.

    use std::collections::BTreeMap;

    use k8s_openapi::api::core::v1::{Service, ServicePort, ServiceSpec};
    use k8s_openapi::api::discovery::v1::{Endpoint, EndpointConditions, EndpointSlice};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    use super::{DEFAULT_ALPN_ANNOTATION, SERVICE_NAME_LABEL};

    /// Builds a `ServicePort`.
    pub(crate) fn port(number: i32, protocol: &str, app_protocol: Option<&str>) -> ServicePort {
        ServicePort {
            port: number,
            protocol: Some(protocol.to_owned()),
            app_protocol: app_protocol.map(ToOwned::to_owned),
            ..ServicePort::default()
        }
    }

    /// Builds a Service with the given ports and no annotation.
    pub(crate) fn service(namespace: &str, name: &str, ports: Vec<ServicePort>) -> Service {
        Service {
            metadata: ObjectMeta {
                name: Some(name.to_owned()),
                namespace: Some(namespace.to_owned()),
                ..ObjectMeta::default()
            },
            spec: Some(ServiceSpec {
                ports: Some(ports),
                ..ServiceSpec::default()
            }),
            ..Service::default()
        }
    }

    /// Marks a Service headless.
    pub(crate) fn headless(mut service: Service) -> Service {
        if let Some(spec) = service.spec.as_mut() {
            spec.cluster_ip = Some("None".to_owned());
        }
        service
    }

    /// Adds the default ALPN annotation to a Service.
    pub(crate) fn annotated(service: Service, value: &str) -> Service {
        annotated_with(service, DEFAULT_ALPN_ANNOTATION, value)
    }

    /// Adds an arbitrary annotation to a Service.
    pub(crate) fn annotated_with(mut service: Service, key: &str, value: &str) -> Service {
        service
            .metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(key.to_owned(), value.to_owned());
        service
    }

    /// Sets `spec.type`.
    pub(crate) fn with_type(mut service: Service, kind: &str) -> Service {
        if let Some(spec) = service.spec.as_mut() {
            spec.type_ = Some(kind.to_owned());
        }
        service
    }

    /// Builds an `EndpointSlice` for `service` from `(hostname, ready)` pairs.
    pub(crate) fn slice(
        namespace: &str,
        service: &str,
        endpoints: &[(Option<&str>, Option<bool>)],
    ) -> EndpointSlice {
        EndpointSlice {
            metadata: ObjectMeta {
                name: Some(format!("{service}-abc")),
                namespace: Some(namespace.to_owned()),
                labels: Some(BTreeMap::from([(
                    SERVICE_NAME_LABEL.to_owned(),
                    service.to_owned(),
                )])),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            endpoints: Some(
                endpoints
                    .iter()
                    .map(|(hostname, ready)| Endpoint {
                        addresses: vec!["10.0.0.1".to_owned()],
                        hostname: hostname.map(ToOwned::to_owned),
                        conditions: Some(EndpointConditions {
                            ready: *ready,
                            ..EndpointConditions::default()
                        }),
                        ..Endpoint::default()
                    })
                    .collect(),
            ),
            ports: None,
        }
    }

    /// The example manifest from `deploy/examples/`.
    pub(crate) fn example_service() -> Service {
        annotated(
            headless(service(
                "prod",
                "http3-backend",
                vec![port(443, "TCP", Some("h2")), port(443, "UDP", Some("h3"))],
            )),
            "h3,h2",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{
        annotated, annotated_with, example_service, headless, port, service, slice, with_type,
    };
    use super::*;

    /// An explicitly typed empty slice list.
    ///
    /// `derive_records` is generic over `Borrow<EndpointSlice>`, so a bare
    /// `&[]` gives the compiler nothing to infer the element type from.
    const NO_SLICES: &[EndpointSlice] = &[];

    fn context() -> DeriveContext {
        DeriveContext {
            cluster_domain: Fqdn::parse("cluster.local").unwrap(),
            annotation: DEFAULT_ALPN_ANNOTATION.to_owned(),
            ttl: TtlPolicy::default(),
        }
    }

    fn names(records: &RecordSet) -> Vec<String> {
        records.keys().map(|k| k.as_str().to_owned()).collect()
    }

    // --- Trigger classification ---------------------------------------------

    #[test]
    fn annotation_triggers_discovery() {
        let service = annotated(service("prod", "api", vec![]), "h3,h2");
        let trigger = classify(&service, &context()).unwrap();

        assert_eq!(trigger.as_str(), "annotation");
        assert_eq!(trigger.alpn().unwrap().to_string(), "h3,h2");
    }

    #[test]
    fn annotation_takes_precedence_over_the_port_signature() {
        // The ports say `h3,h2`; the annotation narrows it to `h3`.
        let service = annotated(example_service(), "h3");
        assert_eq!(
            classify(&service, &context()).unwrap(),
            Trigger::Annotation(AlpnList::parse("h3").unwrap())
        );
    }

    #[test]
    fn a_malformed_annotation_is_an_error_not_a_fallback() {
        let service = annotated(example_service(), "h3,,h2");
        assert_eq!(
            classify(&service, &context()),
            Err(ConfigError::EmptyAlpnProtocol { position: 1 })
        );
    }

    #[test]
    fn a_custom_annotation_key_is_honoured() {
        let ctx = DeriveContext {
            annotation: "example.com/alpn".to_owned(),
            ..context()
        };
        let service = annotated_with(service("prod", "api", vec![]), "example.com/alpn", "h3");

        assert_eq!(classify(&service, &ctx).unwrap().as_str(), "annotation");
        // The default key is inert when a custom one is configured.
        let default_keyed = annotated(service.clone(), "h2");
        assert_eq!(
            classify(&default_keyed, &ctx)
                .unwrap()
                .alpn()
                .unwrap()
                .to_string(),
            "h3"
        );
    }

    #[test]
    fn matching_tcp_and_udp_ports_trigger_discovery() {
        let service = service(
            "prod",
            "api",
            vec![port(443, "TCP", Some("h2")), port(443, "UDP", Some("h3"))],
        );
        let trigger = classify(&service, &context()).unwrap();

        assert_eq!(trigger.as_str(), "port_signature");
        assert_eq!(trigger.alpn().unwrap().to_string(), "h3,h2");
    }

    #[test]
    fn quic_is_accepted_as_an_h3_app_protocol() {
        let service = service(
            "prod",
            "api",
            vec![port(443, "TCP", Some("h2")), port(443, "UDP", Some("quic"))],
        );
        assert_eq!(
            classify(&service, &context())
                .unwrap()
                .alpn()
                .unwrap()
                .to_string(),
            "h3,h2"
        );
    }

    #[test]
    fn an_unpaired_udp_port_does_not_trigger_discovery() {
        let service = service("prod", "api", vec![port(443, "UDP", Some("h3"))]);
        assert_eq!(classify(&service, &context()).unwrap(), Trigger::None);
    }

    #[test]
    fn ports_must_share_a_number_to_pair() {
        let service = service(
            "prod",
            "api",
            vec![port(8443, "TCP", Some("h2")), port(443, "UDP", Some("h3"))],
        );
        assert_eq!(classify(&service, &context()).unwrap(), Trigger::None);
    }

    #[test]
    fn a_udp_port_without_an_h3_app_protocol_does_not_trigger() {
        let service = service(
            "prod",
            "api",
            vec![port(53, "TCP", None), port(53, "UDP", Some("dns"))],
        );
        assert_eq!(classify(&service, &context()).unwrap(), Trigger::None);

        let bare = service_without_app_protocol();
        assert_eq!(classify(&bare, &context()).unwrap(), Trigger::None);
    }

    fn service_without_app_protocol() -> Service {
        service(
            "prod",
            "api",
            vec![port(443, "TCP", Some("h2")), port(443, "UDP", None)],
        )
    }

    #[test]
    fn a_paired_tcp_port_without_an_app_protocol_yields_h3_alone() {
        let service = service(
            "prod",
            "api",
            vec![port(443, "TCP", None), port(443, "UDP", Some("h3"))],
        );
        assert_eq!(
            classify(&service, &context())
                .unwrap()
                .alpn()
                .unwrap()
                .to_string(),
            "h3"
        );
    }

    #[test]
    fn an_unmappable_tcp_app_protocol_is_ignored() {
        let service = service(
            "prod",
            "api",
            vec![
                port(443, "TCP", Some("kubernetes.io/ws")),
                port(443, "UDP", Some("h3")),
            ],
        );
        assert_eq!(
            classify(&service, &context())
                .unwrap()
                .alpn()
                .unwrap()
                .to_string(),
            "h3"
        );
    }

    #[test]
    fn protocol_defaults_to_tcp_when_unset() {
        let mut ports = vec![port(443, "UDP", Some("h3")), port(443, "TCP", Some("h2"))];
        // Drop the explicit TCP marker; Kubernetes defaults it to TCP.
        if let Some(tcp) = ports.get_mut(1) {
            tcp.protocol = None;
        }
        let service = service("prod", "api", ports);

        assert_eq!(
            classify(&service, &context())
                .unwrap()
                .alpn()
                .unwrap()
                .to_string(),
            "h3,h2"
        );
    }

    #[test]
    fn several_port_pairs_aggregate_without_duplicating() {
        let service = service(
            "prod",
            "api",
            vec![
                port(443, "TCP", Some("h2")),
                port(443, "UDP", Some("h3")),
                port(8443, "TCP", Some("h2")),
                port(8443, "UDP", Some("h3")),
                port(9443, "TCP", Some("http/1.1")),
                port(9443, "UDP", Some("h3")),
            ],
        );
        assert_eq!(
            classify(&service, &context())
                .unwrap()
                .alpn()
                .unwrap()
                .to_string(),
            "h3,h2,http/1.1"
        );
    }

    #[test]
    fn a_service_without_ports_or_spec_does_not_trigger() {
        assert_eq!(
            classify(&service("prod", "api", vec![]), &context()).unwrap(),
            Trigger::None
        );

        let mut spec_less = service("prod", "api", vec![]);
        spec_less.spec = None;
        assert_eq!(classify(&spec_less, &context()).unwrap(), Trigger::None);

        let mut port_less = service("prod", "api", vec![]);
        if let Some(spec) = port_less.spec.as_mut() {
            spec.ports = None;
        }
        assert_eq!(classify(&port_less, &context()).unwrap(), Trigger::None);
    }

    #[test]
    fn external_name_services_are_never_matched() {
        let service = with_type(
            annotated(service("prod", "api", vec![]), "h3"),
            "ExternalName",
        );
        assert_eq!(classify(&service, &context()).unwrap(), Trigger::None);
    }

    #[test]
    fn trigger_none_has_no_alpn() {
        assert_eq!(Trigger::None.alpn(), None);
        assert_eq!(Trigger::None.as_str(), "none");
    }

    // --- Headless detection -------------------------------------------------

    #[test]
    fn detects_headless_services() {
        assert!(is_headless(&headless(service("prod", "api", vec![]))));
        assert!(!is_headless(&service("prod", "api", vec![])));

        let mut with_ip = service("prod", "api", vec![]);
        if let Some(spec) = with_ip.spec.as_mut() {
            spec.cluster_ip = Some("10.0.0.1".to_owned());
        }
        assert!(!is_headless(&with_ip));
    }

    #[test]
    fn owner_key_requires_a_name_and_namespace() {
        assert_eq!(
            owner_key(&service("prod", "api", vec![])),
            Some(OwnerKey::new("prod", "api"))
        );

        let mut anonymous = service("prod", "api", vec![]);
        anonymous.metadata.name = None;
        assert_eq!(owner_key(&anonymous), None);

        let mut unscoped = service("prod", "api", vec![]);
        unscoped.metadata.namespace = None;
        assert_eq!(owner_key(&unscoped), None);
    }

    // --- Record generation --------------------------------------------------

    #[test]
    fn cluster_ip_service_yields_one_record_at_30s() {
        let service = annotated(service("default", "my-svc", vec![]), "h3,h2");
        let records = derive_records(&service, NO_SLICES, &context()).unwrap();

        assert_eq!(names(&records), vec!["my-svc.default.svc.cluster.local."]);
        let record = records.values().next().unwrap();
        assert_eq!(record.ttl, 30);
        assert_eq!(record.kind, RecordKind::ClusterIp);
        assert_eq!(record.to_string(), "30 IN HTTPS 1 . alpn=\"h3,h2\"");
    }

    #[test]
    fn headless_service_yields_base_and_per_pod_records() {
        let slices = [slice(
            "prod",
            "http3-backend",
            &[(Some("web-0"), Some(true)), (Some("web-1"), Some(true))],
        )];
        let records = derive_records(&example_service(), &slices, &context()).unwrap();

        assert_eq!(
            names(&records),
            vec![
                "http3-backend.prod.svc.cluster.local.",
                "web-0.http3-backend.prod.svc.cluster.local.",
                "web-1.http3-backend.prod.svc.cluster.local.",
            ]
        );
        for record in records.values() {
            assert_eq!(record.ttl, 5);
            assert_eq!(record.alpn.to_string(), "h3,h2");
        }
    }

    #[test]
    fn unready_endpoints_are_excluded() {
        let slices = [slice(
            "prod",
            "http3-backend",
            &[(Some("web-0"), Some(true)), (Some("web-1"), Some(false))],
        )];
        let records = derive_records(&example_service(), &slices, &context()).unwrap();

        assert_eq!(
            names(&records),
            vec![
                "http3-backend.prod.svc.cluster.local.",
                "web-0.http3-backend.prod.svc.cluster.local.",
            ]
        );
    }

    #[test]
    fn an_absent_ready_condition_is_treated_as_ready() {
        let slices = [slice("prod", "http3-backend", &[(Some("web-0"), None)])];
        let records = derive_records(&example_service(), &slices, &context()).unwrap();
        assert_eq!(records.len(), 2);

        // ... including when `conditions` itself is absent.
        let mut bare = slice("prod", "http3-backend", &[(Some("web-1"), None)]);
        for endpoint in bare.endpoints.iter_mut().flatten() {
            endpoint.conditions = None;
        }
        let records = derive_records(&example_service(), &[bare], &context()).unwrap();
        assert_eq!(records.len(), 2);
    }

    #[test]
    fn endpoints_without_a_hostname_are_skipped() {
        let slices = [slice(
            "prod",
            "http3-backend",
            &[
                (None, Some(true)),
                (Some(""), Some(true)),
                (Some("web-0"), Some(true)),
            ],
        )];
        let records = derive_records(&example_service(), &slices, &context()).unwrap();

        assert_eq!(
            names(&records),
            vec![
                "http3-backend.prod.svc.cluster.local.",
                "web-0.http3-backend.prod.svc.cluster.local.",
            ]
        );
    }

    #[test]
    fn slices_belonging_to_other_services_are_ignored() {
        let slices = [
            slice("prod", "http3-backend", &[(Some("web-0"), Some(true))]),
            slice("prod", "other-service", &[(Some("db-0"), Some(true))]),
            slice("staging", "http3-backend", &[(Some("web-9"), Some(true))]),
        ];
        let records = derive_records(&example_service(), &slices, &context()).unwrap();

        assert_eq!(
            names(&records),
            vec![
                "http3-backend.prod.svc.cluster.local.",
                "web-0.http3-backend.prod.svc.cluster.local.",
            ]
        );
    }

    #[test]
    fn a_slice_without_the_service_name_label_is_ignored() {
        let mut unlabelled = slice("prod", "http3-backend", &[(Some("web-0"), Some(true))]);
        unlabelled.metadata.labels = None;

        let records = derive_records(&example_service(), &[unlabelled], &context()).unwrap();
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn dual_stack_slices_collapse_onto_one_record_per_hostname() {
        let ipv4 = slice("prod", "http3-backend", &[(Some("web-0"), Some(true))]);
        let mut ipv6 = ipv4.clone();
        ipv6.address_type = "IPv6".to_owned();
        ipv6.metadata.name = Some("http3-backend-def".to_owned());

        let records = derive_records(&example_service(), &[ipv4, ipv6], &context()).unwrap();
        assert_eq!(records.len(), 2);
    }

    #[test]
    fn slices_are_ignored_for_a_cluster_ip_service() {
        let service = annotated(service("prod", "api", vec![]), "h3");
        let slices = [slice("prod", "api", &[(Some("web-0"), Some(true))])];

        let records = derive_records(&service, &slices, &context()).unwrap();
        assert_eq!(names(&records), vec!["api.prod.svc.cluster.local."]);
    }

    #[test]
    fn an_unmatched_service_yields_no_records() {
        let records =
            derive_records(&service("prod", "api", vec![]), NO_SLICES, &context()).unwrap();
        assert!(records.is_empty());
    }

    #[test]
    fn an_unnamed_service_yields_no_records() {
        let mut anonymous = annotated(service("prod", "api", vec![]), "h3");
        anonymous.metadata.name = None;

        assert!(
            derive_records(&anonymous, NO_SLICES, &context())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_malformed_annotation_propagates_as_an_error() {
        let service = annotated(service("prod", "api", vec![]), "bad\\alpn");
        assert!(matches!(
            derive_records(&service, NO_SLICES, &context()),
            Err(ConfigError::AlpnProtocolInvalidByte { .. })
        ));
    }

    #[test]
    fn an_overlong_generated_name_is_an_error() {
        let service = annotated(headless(service("prod", "http3-backend", vec![])), "h3");
        let slices = [slice(
            "prod",
            "http3-backend",
            &[(Some(&"a".repeat(63)), Some(true))],
        )];
        // 63 + the 36-byte suffix is well within 253, so this must succeed ...
        assert!(derive_records(&service, &slices, &context()).is_ok());

        // ... whereas an invalid hostname is rejected.
        let bad = [slice(
            "prod",
            "http3-backend",
            &[(Some("web_0!"), Some(true))],
        )];
        assert!(matches!(
            derive_records(&service, &bad, &context()),
            Err(ConfigError::InvalidDnsLabelCharacter { .. })
        ));
    }

    #[test]
    fn a_custom_cluster_domain_is_applied_to_every_record() {
        let ctx = DeriveContext {
            cluster_domain: Fqdn::parse("k8s.internal").unwrap(),
            ..context()
        };
        let slices = [slice(
            "prod",
            "http3-backend",
            &[(Some("web-0"), Some(true))],
        )];
        let records = derive_records(&example_service(), &slices, &ctx).unwrap();

        assert_eq!(
            names(&records),
            vec![
                "http3-backend.prod.svc.k8s.internal.",
                "web-0.http3-backend.prod.svc.k8s.internal.",
            ]
        );
    }

    #[test]
    fn a_custom_ttl_policy_is_applied() {
        let ctx = DeriveContext {
            ttl: TtlPolicy {
                cluster_ip: 120,
                headless: 1,
            },
            ..context()
        };

        let cluster_ip = annotated(service("prod", "api", vec![]), "h3");
        assert_eq!(
            derive_records(&cluster_ip, NO_SLICES, &ctx)
                .unwrap()
                .values()
                .next()
                .unwrap()
                .ttl,
            120
        );

        let slices = [slice(
            "prod",
            "http3-backend",
            &[(Some("web-0"), Some(true))],
        )];
        for record in derive_records(&example_service(), &slices, &ctx)
            .unwrap()
            .values()
        {
            assert_eq!(record.ttl, 1);
        }
    }
}

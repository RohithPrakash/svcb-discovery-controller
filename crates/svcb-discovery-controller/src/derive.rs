//! Pure derivation of DNS records from Kubernetes objects.
//!
//! Everything in this module is a total function over plain data: no clock, no
//! network, no shared state. The watch loop in [`crate::watch`] is the only part
//! that touches the API server, which keeps the interesting logic — trigger
//! detection, record generation and ALPN aggregation — directly testable
//! against hand-built objects.

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::net::IpAddr;

use k8s_openapi::api::core::v1::{Service, ServicePort};
use k8s_openapi::api::discovery::v1::{Endpoint, EndpointSlice};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;

use crate::alpn::{AlpnList, AlpnProtocol};
use crate::error::ConfigError;
use crate::fqdn::Fqdn;
use crate::model::{OwnerKey, RecordKind, RecordSet, SliceKey, SvcRecord, TtlPolicy};
use crate::svcb::{
    BindingType, KEY_ALPN, KEY_PORT, RRsets, ServiceBinding, SvcParam, fill_hints, parse_rrsets,
};

/// The label Kubernetes stamps on an `EndpointSlice` naming its Service.
pub const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";

/// The default annotation key that explicitly enables HTTP/3 discovery.
pub const DEFAULT_ALPN_ANNOTATION: &str = "dns.k8s.io/alpn";

/// The default annotation key holding presentation-format `HTTPS` records.
pub const DEFAULT_HTTPS_ANNOTATION: &str = "dns.k8s.io/https";

/// The default annotation key holding presentation-format `SVCB` records.
pub const DEFAULT_SVCB_ANNOTATION: &str = "dns.k8s.io/svcb";

/// The port an `HTTPS` record at the origin's own name implies (RFC 9460 §9.1).
const HTTPS_DEFAULT_PORT: u16 = 443;

/// The most addresses of each family placed in a hint or the additional
/// section. Hints are an optimisation a client must not rely on (RFC 9460
/// §7.3), so a large headless Service advertises a deterministic subset rather
/// than a record that outgrows a UDP response.
const MAX_ADDRESSES_PER_FAMILY: usize = 8;

/// The `spec.clusterIP` sentinel that marks a Service headless.
const CLUSTER_IP_NONE: &str = "None";

/// Settings that shape derivation, fixed for the lifetime of the process.
#[derive(Debug, Clone)]
pub struct DeriveContext {
    /// The cluster's DNS domain, e.g. `cluster.local.`.
    pub cluster_domain: Fqdn,
    /// The annotation key that explicitly enables HTTP/3 discovery.
    pub annotation: String,
    /// The annotation key holding presentation-format `HTTPS` records.
    pub https_annotation: String,
    /// The annotation key holding presentation-format `SVCB` records.
    pub svcb_annotation: String,
    /// TTLs applied to generated records.
    pub ttl: TtlPolicy,
}

impl DeriveContext {
    /// The annotation keys derivation reads; every other annotation can be
    /// dropped before an object is cached.
    #[must_use]
    pub fn annotation_keys(&self) -> [&str; 3] {
        [
            &self.annotation,
            &self.https_annotation,
            &self.svcb_annotation,
        ]
    }
}

/// Why a Service produces records, or why it does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    /// Matched by the explicit `dns.k8s.io/alpn` annotation.
    ///
    /// The operator stated their intent, so the annotation's ALPN list is
    /// published verbatim — even if it does not mention HTTP/3.
    Annotation(AlpnList),

    /// Matched by the implicit TCP/UDP port signature. Each HTTP/3 port
    /// advertises its own protocols, so there is no single list to carry.
    PortSignature,

    /// The Service carries no HTTP/3 signature and publishes nothing.
    None,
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

    if h3_service_ports(service, true).is_empty() {
        Ok(Trigger::None)
    } else {
        Ok(Trigger::PortSignature)
    }
}

/// Returns the UDP Service ports that carry HTTP/3, each with its HTTP/3
/// identifier and the TCP ports sharing its number.
///
/// With `paired_only` — the implicit signature's rule — a UDP port counts only
/// if TCP serves the same number. Without it every HTTP/3 UDP port counts.
fn h3_service_ports(
    service: &Service,
    paired_only: bool,
) -> Vec<(&ServicePort, AlpnProtocol, Vec<&ServicePort>)> {
    let Some(ports) = service.spec.as_ref().and_then(|spec| spec.ports.as_deref()) else {
        return Vec::new();
    };

    ports
        .iter()
        .filter(|port| protocol_of(port) == "UDP")
        .filter_map(|udp| {
            let h3 = udp
                .app_protocol
                .as_deref()
                .and_then(AlpnProtocol::from_app_protocol)
                .filter(AlpnProtocol::is_h3)?;
            let paired: Vec<&ServicePort> = ports
                .iter()
                .filter(|port| protocol_of(port) == "TCP" && port.port == udp.port)
                .collect();
            (!paired_only || !paired.is_empty()).then_some((udp, h3, paired))
        })
        .collect()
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

/// Returns the port a client must use to reach `port`.
///
/// For a `ClusterIP` Service that is the Service port, translated by
/// kube-proxy. A headless Service has no proxy: clients connect straight to the
/// pod addresses, so the record must carry the *target* port. The EndpointSlice
/// controller resolves it — named target ports included — onto the slice port
/// carrying the Service port's name, which is used first. A numeric
/// `targetPort` is the fallback; an unresolvable named one falls back to the
/// Service port, which is also what an absent `targetPort` means.
fn advertised_port<S: Borrow<EndpointSlice>>(
    service_port: &ServicePort,
    headless: bool,
    owner: &OwnerKey,
    slices: &[S],
) -> Option<u16> {
    if !headless {
        return u16::try_from(service_port.port).ok();
    }

    // The slice controller writes an unnamed port as `name: ""`, while the
    // Service leaves it unset; both mean "no name".
    let name = service_port.name.as_deref().unwrap_or_default();
    let from_slice = slices_for(owner, slices)
        .flat_map(|slice| slice.ports.iter().flatten())
        .find(|port| {
            port.name.as_deref().unwrap_or_default() == name
                && port.protocol.as_deref().unwrap_or("TCP") == protocol_of(service_port)
        })
        .and_then(|port| port.port);
    let from_spec = match &service_port.target_port {
        Some(IntOrString::Int(port)) => Some(*port),
        Some(IntOrString::String(_)) | None => None,
    };

    u16::try_from(from_slice.or(from_spec).unwrap_or(service_port.port)).ok()
}

/// Builds the generated `HTTPS` RRset for an ALPN trigger: one ServiceMode
/// record per HTTP/3 port, 443 first and then ascending, each advertising its
/// own protocol list.
///
/// A port other than 443 is carried in `port`: an `HTTPS` record at the
/// origin's own name otherwise tells clients to use 443 (RFC 9460 §9.1). With no
/// HTTP/3 UDP port at all — the ALPN annotation on a Service that declares none
/// — there is nothing to read a port from, and the single record omits it.
fn generated_https(
    ports: Vec<(u16, AlpnList)>,
    fallback: Option<&AlpnList>,
) -> Vec<ServiceBinding> {
    let binding = |priority: u16, alpn: &AlpnList, port: Option<u16>| {
        let mut params = BTreeMap::from([(KEY_ALPN, SvcParam::Alpn(alpn.to_wire()))]);
        if let Some(port) = port.filter(|port| *port != HTTPS_DEFAULT_PORT) {
            params.insert(KEY_PORT, SvcParam::Port(port));
        }
        ServiceBinding::service(priority, params)
    };

    let mut ports = ports;
    ports.sort_by_key(|(port, _)| (*port != HTTPS_DEFAULT_PORT, *port));
    ports.dedup_by_key(|(port, _)| *port);

    if ports.is_empty() {
        return fallback
            .map(|alpn| binding(1, alpn, None))
            .into_iter()
            .collect();
    }
    ports
        .iter()
        .zip(1_u16..)
        .map(|((port, alpn), priority)| binding(priority, alpn, Some(*port)))
        .collect()
}

/// Builds the `HTTPS` RRset an ALPN trigger implies.
///
/// With the ALPN annotation (`annotation` set) its list applies to every
/// HTTP/3 port, since the operator stated it. The port signature advertises
/// each port's own protocols: its HTTP/3 identifier, then the `appProtocol` of
/// each TCP port sharing its number — but on a headless Service only those
/// whose target port matches, since clients reach the pods directly and a
/// protocol served on another pod port is not on offer at this one.
fn generated_rrset<S: Borrow<EndpointSlice>>(
    service: &Service,
    annotation: Option<&AlpnList>,
    owner: &OwnerKey,
    slices: &[S],
) -> Vec<ServiceBinding> {
    let headless = is_headless(service);
    let ports = h3_service_ports(service, annotation.is_none())
        .into_iter()
        .filter_map(|(udp, h3, paired)| {
            let port = advertised_port(udp, headless, owner, slices)?;
            if let Some(alpn) = annotation {
                return Some((port, alpn.clone()));
            }
            let mut protocols = vec![h3];
            for tcp in paired {
                let protocol = tcp
                    .app_protocol
                    .as_deref()
                    .and_then(AlpnProtocol::from_app_protocol);
                if let Some(protocol) = protocol
                    && advertised_port(tcp, headless, owner, slices) == Some(port)
                {
                    push_unique(&mut protocols, protocol);
                }
            }
            Some((port, AlpnList::new(protocols).ok()?))
        })
        .collect();
    generated_https(ports, annotation)
}

/// Returns the ready endpoints of `owner` across `slices`.
fn ready_endpoints<'a, S: Borrow<EndpointSlice>>(
    owner: &OwnerKey,
    slices: &'a [S],
) -> impl Iterator<Item = &'a Endpoint> {
    // `endpoints` is optional on the wire; `flatten` treats an absent list as
    // an empty one.
    slices_for(owner, slices)
        .flat_map(|slice| slice.endpoints.iter().flatten())
        .filter(|endpoint| is_ready(endpoint))
}

/// Parses IP addresses, sorts them, and keeps a bounded subset per family.
///
/// Anything that is not an IP literal — an `FQDN`-typed EndpointSlice address,
/// or the `None` of a headless Service — is skipped.
fn addresses<'a>(raw: impl IntoIterator<Item = &'a String>) -> Vec<IpAddr> {
    let mut parsed: Vec<IpAddr> = raw
        .into_iter()
        .filter_map(|address| address.parse().ok())
        .collect();
    parsed.sort_unstable();
    parsed.dedup();

    let v4 = parsed.iter().filter(|address| address.is_ipv4());
    let v6 = parsed.iter().filter(|address| address.is_ipv6());
    v4.take(MAX_ADDRESSES_PER_FAMILY)
        .chain(v6.take(MAX_ADDRESSES_PER_FAMILY))
        .copied()
        .collect()
}

/// Returns a Service's own addresses: its cluster IPs, or for a headless
/// Service every ready endpoint's addresses.
fn service_addresses<S: Borrow<EndpointSlice>>(
    service: &Service,
    owner: &OwnerKey,
    slices: &[S],
    headless: bool,
) -> Vec<IpAddr> {
    if headless {
        return addresses(ready_endpoints(owner, slices).flat_map(|endpoint| &endpoint.addresses));
    }
    let spec = service.spec.as_ref();
    let cluster_ips = spec.and_then(|spec| spec.cluster_ips.as_ref());
    match cluster_ips {
        Some(ips) if !ips.is_empty() => addresses(ips),
        _ => addresses(spec.and_then(|spec| spec.cluster_ip.as_ref())),
    }
}

/// Reads and parses one of the record annotations, if present.
fn annotation_rrsets(
    service: &Service,
    key: &str,
    binding_type: BindingType,
    service_name: &Fqdn,
) -> Result<Option<RRsets>, ConfigError> {
    service
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(key))
        .map(|text| parse_rrsets(text, binding_type, service_name))
        .transpose()
}

/// Fills hints and additional-section addresses for every ServiceMode record
/// whose effective target is a name with known cluster addresses.
fn attach_addresses(records: &mut RecordSet, known: &BTreeMap<Fqdn, Vec<IpAddr>>) {
    for (owner, record) in records.iter_mut() {
        let mut additional = Vec::new();
        for binding in record.https.iter_mut().chain(record.svcb.iter_mut()) {
            if binding.is_alias() {
                continue;
            }
            let Some((target, found)) = binding
                .effective_target(owner)
                .and_then(|target| known.get_key_value(target))
            else {
                continue;
            };
            fill_hints(binding, found);
            for address in found {
                let entry = (target.clone(), *address);
                if !additional.contains(&entry) {
                    additional.push(entry);
                }
            }
        }
        record.additional = additional;
    }
}

/// Builds the complete record set for `service`.
///
/// Where the `HTTPS` RRset at the Service name comes from, in priority order:
///
/// 1. the `dns.k8s.io/https` annotation, verbatim;
/// 2. an ALPN trigger (the `dns.k8s.io/alpn` annotation or the port
///    signature), which generates `1 . alpn="…"` — one record per HTTP/3 port,
///    with `port` set when it is not 443.
///
/// The `dns.k8s.io/svcb` annotation adds `SVCB` RRsets at attrleaf names under
/// the Service name, and `HTTPS` annotation lines with an `_<port>._https`
/// prefix land at that attrleaf name. Either annotation alone is a trigger.
///
/// * A `ClusterIP` Service's records use the 30s TTL.
/// * A headless Service uses the 5s TTL, and each ready endpoint with a
///   `hostname` also gets the Service's ServiceMode `HTTPS` records whose
///   target is `.`, at its own name.
///
/// Endpoints without a `hostname` get no per-pod record deliberately: the
/// Kubernetes DNS specification only defines
/// `<hostname>.<service>.<ns>.svc.<zone>` when the pod sets one, which in
/// practice means `StatefulSet` pods. Inventing a name from `targetRef` would
/// publish records that no `A` record backs.
///
/// Every ServiceMode record whose effective target is the Service or one of
/// its pods gets `ipv4hint`/`ipv6hint` from the cluster IPs or endpoint
/// addresses unless it sets a hint itself, and those addresses are kept for the
/// additional section.
///
/// `slices` may contain slices for unrelated Services; they are filtered out.
/// It is generic over `Borrow<EndpointSlice>` so the watch loop can hand over
/// the `Arc`s the reflector already holds, rather than deep-copying every
/// endpoint address on each reconcile.
///
/// # Errors
///
/// Returns a [`ConfigError`] if one of the Service's annotations is malformed,
/// or if a generated name is not a valid FQDN — for instance a pod `hostname`
/// long enough to push the total past 253 bytes.
pub fn derive_records<S: Borrow<EndpointSlice>>(
    service: &Service,
    slices: &[S],
    ctx: &DeriveContext,
) -> Result<RecordSet, ConfigError> {
    let Some(owner) = owner_key(service) else {
        return Ok(RecordSet::new());
    };
    if is_external_name(service) {
        return Ok(RecordSet::new());
    }

    let service_name = Fqdn::service(&owner.name, &owner.namespace, &ctx.cluster_domain)?;
    let https = annotation_rrsets(
        service,
        &ctx.https_annotation,
        BindingType::Https,
        &service_name,
    )?;
    let svcb = annotation_rrsets(
        service,
        &ctx.svcb_annotation,
        BindingType::Svcb,
        &service_name,
    )?;
    let trigger = classify(service, ctx)?;

    let headless = is_headless(service);
    if https.is_none() && svcb.is_none() && trigger == Trigger::None {
        return Ok(RecordSet::new());
    }
    // The `HTTPS` annotation replaces the generated record only where it says
    // something about the Service name itself: one that only adds attrleaf
    // names such as `_8443._https` keeps the generated record alongside.
    let mut https = https.unwrap_or_default();
    let base = https
        .remove(&service_name)
        .unwrap_or_else(|| match &trigger {
            Trigger::Annotation(alpn) => generated_rrset(service, Some(alpn), &owner, slices),
            Trigger::PortSignature => generated_rrset(service, None, &owner, slices),
            Trigger::None => Vec::new(),
        });

    let base_kind = if headless {
        RecordKind::Headless
    } else {
        RecordKind::ClusterIp
    };

    let mut known = BTreeMap::new();
    let own = service_addresses(service, &owner, slices, headless);
    if !own.is_empty() {
        known.insert(service_name.clone(), own);
    }

    let mut records = RecordSet::new();
    let mut add = |name: Fqdn, kind: RecordKind, binding_type: BindingType, rrset: Vec<_>| {
        records
            .entry(name)
            .or_insert_with(|| SvcRecord::empty(kind, &ctx.ttl))
            .rrset_mut(binding_type)
            .extend(rrset);
    };

    // Per-pod records repeat the Service's ServiceMode records that target the
    // owner name; an AliasMode RRset, or records naming another host, describe
    // the Service as a whole and stay at its name.
    // An alias is always alone in its RRset (`validate_rrset`), so filtering
    // it out leaves nothing to copy.
    let per_pod: Vec<ServiceBinding> = base
        .iter()
        .filter(|binding| !binding.is_alias() && binding.target.is_none())
        .cloned()
        .collect();

    if !base.is_empty() {
        add(service_name.clone(), base_kind, BindingType::Https, base);
    }
    for (name, rrset) in https {
        add(name, base_kind, BindingType::Https, rrset);
    }
    for (name, rrset) in svcb.unwrap_or_default() {
        add(name, base_kind, BindingType::Svcb, rrset);
    }

    if headless && !per_pod.is_empty() {
        // One pod can appear in several slices: one per address family on a
        // dual-stack Service, and in both slices while the EndpointSlice
        // controller migrates endpoints. Group by hostname first, so each pod
        // gets one RRset and the union of its addresses.
        let mut pods: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
        for endpoint in ready_endpoints(&owner, slices) {
            let Some(hostname) = endpoint.hostname.as_deref().filter(|h| !h.is_empty()) else {
                continue;
            };
            pods.entry(hostname)
                .or_default()
                .extend(&endpoint.addresses);
        }

        for (hostname, raw) in pods {
            let name =
                Fqdn::endpoint(hostname, &owner.name, &owner.namespace, &ctx.cluster_domain)?;
            let pod = addresses(raw);
            if !pod.is_empty() {
                known.insert(name.clone(), pod);
            }
            add(
                name,
                RecordKind::Endpoint,
                BindingType::Https,
                per_pod.clone(),
            );
        }
    }

    attach_addresses(&mut records, &known);
    check_encodable(&records)?;
    Ok(records)
}

/// Rejects records that cannot be put on the wire.
///
/// Parsing bounds each value only by the annotation size limit, but RDATA and
/// each SvcParam value are capped at 65,535 octets (RFC 9460 §2.2). A record
/// over that would fail on every query and come back as an error per lookup;
/// failing here turns it into a config error, retracted and counted like any
/// other.
fn check_encodable(records: &RecordSet) -> Result<(), ConfigError> {
    use hickory_proto::serialize::binary::BinEncodable as _;

    for (owner, record) in records {
        for (binding_type, binding) in record.bindings() {
            let encoded = binding
                .to_wire()
                .and_then(|wire| wire.to_bytes())
                .map_err(|error| error.to_string())
                .and_then(|bytes| {
                    u16::try_from(bytes.len())
                        .map(|_| ())
                        .map_err(|_| format!("RDATA is {} octets, above 65535", bytes.len()))
                });
            if let Err(reason) = encoded {
                return Err(ConfigError::InvalidServiceBindingSet {
                    record_type: binding_type.as_str(),
                    owner: owner.to_string(),
                    reason: format!("record cannot be encoded: {reason}"),
                });
            }
        }
    }
    Ok(())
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
            https_annotation: super::DEFAULT_HTTPS_ANNOTATION.to_owned(),
            svcb_annotation: super::DEFAULT_SVCB_ANNOTATION.to_owned(),
            ttl: TtlPolicy::default(),
        }
    }

    fn names(records: &RecordSet) -> Vec<String> {
        records.keys().map(|k| k.as_str().to_owned()).collect()
    }

    // --- Trigger classification ---------------------------------------------

    /// The ALPN list of the first record published at the Service name.
    fn published_alpn(service: &Service, ctx: &DeriveContext) -> String {
        let name = Fqdn::service(
            service.metadata.name.as_deref().unwrap(),
            service.metadata.namespace.as_deref().unwrap(),
            &ctx.cluster_domain,
        )
        .unwrap();
        derive_records(service, NO_SLICES, ctx).unwrap()[&name].alpn_text()
    }

    #[test]
    fn annotation_triggers_discovery() {
        let service = annotated(service("prod", "api", vec![]), "h3,h2");
        let trigger = classify(&service, &context()).unwrap();

        assert_eq!(
            trigger,
            Trigger::Annotation(AlpnList::parse("h3,h2").unwrap())
        );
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

        assert!(matches!(
            classify(&service, &ctx).unwrap(),
            Trigger::Annotation(_)
        ));
        // The default key is inert when a custom one is configured.
        let default_keyed = annotated(service.clone(), "h2");
        assert_eq!(published_alpn(&default_keyed, &ctx), "h3");
    }

    #[test]
    fn matching_tcp_and_udp_ports_trigger_discovery() {
        let service = service(
            "prod",
            "api",
            vec![port(443, "TCP", Some("h2")), port(443, "UDP", Some("h3"))],
        );
        let trigger = classify(&service, &context()).unwrap();

        assert_eq!(trigger, Trigger::PortSignature);
        assert_eq!(published_alpn(&service, &context()), "h3,h2");
    }

    #[test]
    fn quic_is_accepted_as_an_h3_app_protocol() {
        let service = service(
            "prod",
            "api",
            vec![port(443, "TCP", Some("h2")), port(443, "UDP", Some("quic"))],
        );
        assert_eq!(published_alpn(&service, &context()), "h3,h2");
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
        assert_eq!(published_alpn(&service, &context()), "h3");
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
        assert_eq!(published_alpn(&service, &context()), "h3");
    }

    #[test]
    fn protocol_defaults_to_tcp_when_unset() {
        let mut ports = vec![port(443, "UDP", Some("h3")), port(443, "TCP", Some("h2"))];
        // Drop the explicit TCP marker; Kubernetes defaults it to TCP.
        if let Some(tcp) = ports.get_mut(1) {
            tcp.protocol = None;
        }
        let service = service("prod", "api", ports);

        assert_eq!(published_alpn(&service, &context()), "h3,h2");
    }

    #[test]
    fn several_port_pairs_each_advertise_their_own_protocols() {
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
        let records = derive_records(&service, NO_SLICES, &context()).unwrap();
        assert_eq!(
            rendered(&records, API),
            "30 IN HTTPS 1 . alpn=\"h3,h2\"\n\
             30 IN HTTPS 2 . alpn=\"h3,h2\" port=8443\n\
             30 IN HTTPS 3 . alpn=\"h3,http/1.1\" port=9443"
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
            assert_eq!(record.alpn_text(), "h3,h2");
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
        if let Some(endpoints) = ipv6.endpoints.as_mut() {
            endpoints[0].addresses = vec!["fd00::1".to_owned()];
        }

        let expected = r#"5 IN HTTPS 1 . alpn="h3,h2" ipv4hint=10.0.0.1 ipv6hint=fd00::1"#;
        // The result must not depend on which slice the index lists first.
        for slices in [[ipv4.clone(), ipv6.clone()], [ipv6, ipv4]] {
            let records = derive_records(&example_service(), &slices, &context()).unwrap();
            assert_eq!(records.len(), 2);
            let pod = Fqdn::parse("web-0.http3-backend.prod.svc.cluster.local.").unwrap();
            let record = &records[&pod];
            assert_eq!(
                record.https.len(),
                1,
                "one pod is one record, not one per slice"
            );
            assert_eq!(record.to_string(), expected);
            assert_eq!(record.additional.len(), 2);
        }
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

    // --- RFC 9460: general records, ports and hints ---------------------------

    fn with_cluster_ips(mut service: Service, ips: &[&str]) -> Service {
        if let Some(spec) = service.spec.as_mut() {
            spec.cluster_ip = ips.first().map(|ip| (*ip).to_owned());
            spec.cluster_ips = Some(ips.iter().map(|ip| (*ip).to_owned()).collect());
        }
        service
    }

    fn rendered(records: &RecordSet, name: &str) -> String {
        records
            .get(&Fqdn::parse(name).unwrap())
            .unwrap()
            .to_string()
    }

    const API: &str = "api.prod.svc.cluster.local.";

    #[test]
    fn a_port_other_than_443_is_carried_in_the_record() {
        let svc = service(
            "prod",
            "api",
            vec![port(8443, "TCP", Some("h2")), port(8443, "UDP", Some("h3"))],
        );
        let records = derive_records(&svc, NO_SLICES, &context()).unwrap();
        assert_eq!(
            rendered(&records, API),
            r#"30 IN HTTPS 1 . alpn="h3,h2" port=8443"#
        );
    }

    #[test]
    fn several_http3_ports_yield_one_record_each_with_443_first() {
        let svc = service(
            "prod",
            "api",
            vec![
                port(8443, "TCP", Some("h2")),
                port(8443, "UDP", Some("h3")),
                port(443, "TCP", Some("h2")),
                port(443, "UDP", Some("h3")),
            ],
        );
        let records = derive_records(&svc, NO_SLICES, &context()).unwrap();
        assert_eq!(
            rendered(&records, API),
            "30 IN HTTPS 1 . alpn=\"h3,h2\"\n30 IN HTTPS 2 . alpn=\"h3,h2\" port=8443"
        );
    }

    #[test]
    fn the_alpn_annotation_takes_unpaired_http3_ports() {
        let svc = annotated(
            service("prod", "api", vec![port(9443, "UDP", Some("h3"))]),
            "h3",
        );
        let records = derive_records(&svc, NO_SLICES, &context()).unwrap();
        assert_eq!(
            rendered(&records, API),
            r#"30 IN HTTPS 1 . alpn="h3" port=9443"#
        );
    }

    #[test]
    fn cluster_ips_become_hints_and_additional_addresses() {
        let svc = with_cluster_ips(
            annotated(service("prod", "api", vec![]), "h3"),
            &["10.96.0.10", "fd00::10"],
        );
        let records = derive_records(&svc, NO_SLICES, &context()).unwrap();
        assert_eq!(
            rendered(&records, API),
            r#"30 IN HTTPS 1 . alpn="h3" ipv4hint=10.96.0.10 ipv6hint=fd00::10"#
        );
        let record = records.get(&Fqdn::parse(API).unwrap()).unwrap();
        assert_eq!(record.additional.len(), 2);
    }

    #[test]
    fn a_single_cluster_ip_is_used_when_cluster_ips_is_unset() {
        let mut svc = annotated(service("prod", "api", vec![]), "h3");
        svc.spec.as_mut().unwrap().cluster_ip = Some("10.96.0.11".to_owned());
        let records = derive_records(&svc, NO_SLICES, &context()).unwrap();
        assert_eq!(
            rendered(&records, API),
            r#"30 IN HTTPS 1 . alpn="h3" ipv4hint=10.96.0.11"#
        );
    }

    #[test]
    fn the_https_annotation_replaces_the_generated_rrset() {
        let svc = with_cluster_ips(
            annotated_with(
                annotated(service("prod", "api", vec![]), "h3"),
                DEFAULT_HTTPS_ANNOTATION,
                "1 . alpn=h3,h2 ech=AEn+DQ==\n2 backup.example.com. alpn=h2\n_8443._https 1 api.prod.svc.cluster.local. alpn=h3 port=8443",
            ),
            &["10.96.0.10"],
        );
        let records = derive_records(&svc, NO_SLICES, &context()).unwrap();
        assert_eq!(
            rendered(&records, API),
            "30 IN HTTPS 1 . alpn=\"h3,h2\" ipv4hint=10.96.0.10 ech=AEn+DQ==\n30 IN HTTPS 2 backup.example.com. alpn=\"h2\""
        );
        // An explicit target naming the Service gets its hints too.
        assert_eq!(
            rendered(&records, "_8443._https.api.prod.svc.cluster.local."),
            r#"30 IN HTTPS 1 api.prod.svc.cluster.local. alpn="h3" port=8443 ipv4hint=10.96.0.10"#
        );
    }

    #[test]
    fn the_svcb_annotation_alone_is_a_trigger() {
        let svc = annotated_with(
            service("prod", "api", vec![]),
            DEFAULT_SVCB_ANNOTATION,
            "_853._dns 1 api.prod.svc.cluster.local. alpn=dot port=853\n_dns 1 doh.example.net. alpn=h2 dohpath=/dns-query{?dns}",
        );
        let records = derive_records(&svc, NO_SLICES, &context()).unwrap();
        assert_eq!(
            names(&records),
            [
                "_853._dns.api.prod.svc.cluster.local.",
                "_dns.api.prod.svc.cluster.local."
            ]
        );
        assert_eq!(
            rendered(&records, "_dns.api.prod.svc.cluster.local."),
            r#"30 IN SVCB 1 doh.example.net. alpn="h2" dohpath="/dns-query{?dns}""#
        );
    }

    #[test]
    fn explicit_hints_win_over_cluster_addresses() {
        let svc = with_cluster_ips(
            annotated_with(
                service("prod", "api", vec![]),
                DEFAULT_HTTPS_ANNOTATION,
                "1 . alpn=h3 ipv4hint=192.0.2.1",
            ),
            &["10.96.0.10"],
        );
        let records = derive_records(&svc, NO_SLICES, &context()).unwrap();
        assert_eq!(
            rendered(&records, API),
            r#"30 IN HTTPS 1 . alpn="h3" ipv4hint=192.0.2.1"#
        );
    }

    #[test]
    fn headless_pods_repeat_owner_targeted_records_with_their_own_addresses() {
        let svc = headless(annotated_with(
            service("prod", "api", vec![]),
            DEFAULT_HTTPS_ANNOTATION,
            "1 . alpn=h3 port=8443\n2 backup.example.com. alpn=h2",
        ));
        let mut slices = [slice("prod", "api", &[(Some("web-0"), None), (None, None)])];
        if let Some(endpoints) = slices[0].endpoints.as_mut() {
            endpoints[1].addresses = vec!["10.0.0.2".to_owned()];
        }
        let records = derive_records(&svc, &slices, &context()).unwrap();
        assert_eq!(
            rendered(&records, API),
            "5 IN HTTPS 1 . alpn=\"h3\" port=8443 ipv4hint=10.0.0.1,10.0.0.2\n5 IN HTTPS 2 backup.example.com. alpn=\"h2\""
        );
        assert_eq!(
            rendered(&records, "web-0.api.prod.svc.cluster.local."),
            r#"5 IN HTTPS 1 . alpn="h3" port=8443 ipv4hint=10.0.0.1"#
        );
    }

    #[test]
    fn an_alias_mode_rrset_is_not_repeated_per_pod() {
        let svc = headless(annotated_with(
            service("prod", "api", vec![]),
            DEFAULT_HTTPS_ANNOTATION,
            "0 lb.example.net.",
        ));
        let slices = [slice("prod", "api", &[(Some("web-0"), None)])];
        let records = derive_records(&svc, &slices, &context()).unwrap();
        assert_eq!(names(&records), [API]);
        assert_eq!(rendered(&records, API), "5 IN HTTPS 0 lb.example.net.");
        assert!(records.values().all(|record| record.additional.is_empty()));
    }

    #[test]
    fn hint_lists_are_bounded_per_family() {
        let svc = headless(annotated(service("prod", "api", vec![]), "h3"));
        let mut slices = [slice("prod", "api", &[])];
        slices[0].endpoints = Some(
            (1..=20)
                .map(|i| Endpoint {
                    addresses: vec![format!("10.0.0.{i}")],
                    ..Endpoint::default()
                })
                .collect(),
        );
        let records = derive_records(&svc, &slices, &context()).unwrap();
        let record = records.get(&Fqdn::parse(API).unwrap()).unwrap();
        assert_eq!(record.additional.len(), MAX_ADDRESSES_PER_FAMILY);
    }

    #[test]
    fn malformed_record_annotations_are_config_errors() {
        let svc = annotated_with(
            service("prod", "api", vec![]),
            DEFAULT_HTTPS_ANNOTATION,
            "1 . port=x",
        );
        assert!(matches!(
            derive_records(&svc, NO_SLICES, &context()),
            Err(ConfigError::InvalidServiceBinding { line: 1, .. })
        ));
        let svc = annotated_with(
            service("prod", "api", vec![]),
            DEFAULT_SVCB_ANNOTATION,
            "1 a.example.",
        );
        assert!(derive_records(&svc, NO_SLICES, &context()).is_err());
    }

    #[test]
    fn external_name_services_publish_nothing_even_when_annotated() {
        let svc = with_type(
            annotated_with(
                service("prod", "api", vec![]),
                DEFAULT_HTTPS_ANNOTATION,
                "1 . alpn=h3",
            ),
            "ExternalName",
        );
        assert!(
            derive_records(&svc, NO_SLICES, &context())
                .unwrap()
                .is_empty()
        );
    }

    fn named(mut port: ServicePort, name: &str, target: Option<IntOrString>) -> ServicePort {
        port.name = Some(name.to_owned());
        port.target_port = target;
        port
    }

    #[test]
    fn a_headless_service_advertises_its_numeric_target_port() {
        let svc = headless(service(
            "prod",
            "api",
            vec![
                named(
                    port(443, "TCP", Some("h2")),
                    "tcp",
                    Some(IntOrString::Int(8443)),
                ),
                named(
                    port(443, "UDP", Some("h3")),
                    "udp",
                    Some(IntOrString::Int(8443)),
                ),
            ],
        ));
        let records = derive_records(&svc, NO_SLICES, &context()).unwrap();
        assert_eq!(
            rendered(&records, API),
            r#"5 IN HTTPS 1 . alpn="h3,h2" port=8443"#
        );
    }

    #[test]
    fn a_headless_service_resolves_a_named_target_port_from_its_slices() {
        use k8s_openapi::api::discovery::v1::EndpointPort;

        let svc = headless(service(
            "prod",
            "api",
            vec![
                named(port(443, "TCP", Some("h2")), "tcp", None),
                named(
                    port(443, "UDP", Some("h3")),
                    "udp",
                    Some(IntOrString::String("quic".to_owned())),
                ),
            ],
        ));
        let mut slices = [slice("prod", "api", &[(None, None)])];
        slices[0].ports = Some(vec![
            EndpointPort {
                name: Some("udp".to_owned()),
                port: Some(9443),
                protocol: Some("UDP".to_owned()),
                ..EndpointPort::default()
            },
            EndpointPort {
                name: Some("tcp".to_owned()),
                port: Some(9443),
                protocol: Some("TCP".to_owned()),
                ..EndpointPort::default()
            },
        ]);
        let records = derive_records(&svc, &slices, &context()).unwrap();
        assert_eq!(
            rendered(&records, API),
            r#"5 IN HTTPS 1 . alpn="h3,h2" port=9443 ipv4hint=10.0.0.1"#
        );
    }

    #[test]
    fn a_cluster_ip_service_keeps_advertising_the_service_port() {
        let svc = service(
            "prod",
            "api",
            vec![
                named(
                    port(443, "TCP", Some("h2")),
                    "tcp",
                    Some(IntOrString::Int(8443)),
                ),
                named(
                    port(443, "UDP", Some("h3")),
                    "udp",
                    Some(IntOrString::Int(8443)),
                ),
            ],
        );
        let records = derive_records(&svc, NO_SLICES, &context()).unwrap();
        assert_eq!(rendered(&records, API), r#"30 IN HTTPS 1 . alpn="h3,h2""#);
    }

    #[test]
    fn each_http3_port_advertises_its_own_protocols() {
        let svc = service(
            "prod",
            "api",
            vec![
                port(443, "TCP", Some("h2")),
                port(443, "UDP", Some("h3")),
                port(8443, "TCP", None),
                port(8443, "UDP", Some("h3")),
            ],
        );
        let records = derive_records(&svc, NO_SLICES, &context()).unwrap();
        assert_eq!(
            rendered(&records, API),
            "30 IN HTTPS 1 . alpn=\"h3,h2\"\n30 IN HTTPS 2 . alpn=\"h3\" port=8443"
        );
    }

    #[test]
    fn a_record_too_large_to_encode_is_a_config_error() {
        let svc = annotated_with(
            service("prod", "api", vec![]),
            DEFAULT_HTTPS_ANNOTATION,
            &format!("1 . key9999={}", "a".repeat(70_000)),
        );
        let error = derive_records(&svc, NO_SLICES, &context()).unwrap_err();
        assert!(
            matches!(&error, ConfigError::InvalidServiceBindingSet { reason, .. } if reason.contains("cannot be encoded")),
            "{error}"
        );
    }

    #[test]
    fn a_headless_service_drops_tcp_protocols_served_on_another_pod_port() {
        let svc = headless(service(
            "prod",
            "api",
            vec![
                named(
                    port(443, "TCP", Some("h2")),
                    "tcp",
                    Some(IntOrString::Int(8443)),
                ),
                named(
                    port(443, "UDP", Some("h3")),
                    "udp",
                    Some(IntOrString::Int(9443)),
                ),
            ],
        ));
        let records = derive_records(&svc, NO_SLICES, &context()).unwrap();
        assert_eq!(
            rendered(&records, API),
            r#"5 IN HTTPS 1 . alpn="h3" port=9443"#
        );
    }

    #[test]
    fn an_unnamed_port_matches_the_slice_port_the_controller_wrote_as_empty() {
        use k8s_openapi::api::discovery::v1::EndpointPort;

        let mut udp = port(443, "UDP", Some("h3"));
        udp.target_port = Some(IntOrString::String("quic".to_owned()));
        let svc = annotated(headless(service("prod", "api", vec![udp])), "h3");
        let mut slices = [slice("prod", "api", &[(None, None)])];
        slices[0].ports = Some(vec![EndpointPort {
            name: Some(String::new()),
            port: Some(9443),
            protocol: Some("UDP".to_owned()),
            ..EndpointPort::default()
        }]);
        let records = derive_records(&svc, &slices, &context()).unwrap();
        assert_eq!(
            rendered(&records, API),
            r#"5 IN HTTPS 1 . alpn="h3" port=9443 ipv4hint=10.0.0.1"#
        );
    }

    #[test]
    fn an_https_annotation_with_only_attrleaf_names_keeps_the_generated_record() {
        let svc = annotated_with(
            example_service(),
            DEFAULT_HTTPS_ANNOTATION,
            "_8443._https 1 http3-backend.prod.svc.cluster.local. alpn=h3 port=8443",
        );
        let records = derive_records(&svc, NO_SLICES, &context()).unwrap();
        assert!(
            rendered(&records, "http3-backend.prod.svc.cluster.local.")
                .contains("IN HTTPS 1 . alpn=\"h3,h2\"")
        );
        assert!(records.contains_key(
            &Fqdn::parse("_8443._https.http3-backend.prod.svc.cluster.local").unwrap()
        ));
    }
}

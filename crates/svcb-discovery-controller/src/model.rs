//! The data the controller publishes, and the identity of what owns it.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

#[cfg(test)]
use crate::alpn::AlpnList;
use crate::fqdn::Fqdn;
use crate::svcb::{BindingType, ServiceBinding};
#[cfg(test)]
use crate::svcb::{KEY_ALPN, SvcParam};

/// Identifies the Service a set of records was derived from.
///
/// Every record in the store is owned by exactly one Service. Deleting a
/// Service, or having it stop matching the HTTP/3 signature, retracts precisely
/// the records carrying its key — see [`crate::state::RecordStore::apply`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnerKey {
    /// The Service's namespace.
    pub namespace: String,
    /// The Service's name.
    pub name: String,
}

impl OwnerKey {
    /// Creates an owner key from a namespace and name.
    pub fn new(namespace: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            name: name.into(),
        }
    }
}

impl fmt::Display for OwnerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.namespace, self.name)
    }
}

/// Identifies one `EndpointSlice` object.
///
/// Structurally identical to [`OwnerKey`], and deliberately a separate type: an
/// `OwnerKey` names the Service that *owns* records, a `SliceKey` names an
/// object that contributes to them. Conflating them would let a slice name be
/// used as an owner key without the compiler objecting.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SliceKey {
    /// The slice's namespace.
    pub namespace: String,
    /// The slice's name.
    pub name: String,
}

impl SliceKey {
    /// Creates a slice key from a namespace and name.
    pub fn new(namespace: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            name: name.into(),
        }
    }
}

impl fmt::Display for SliceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.namespace, self.name)
    }
}

/// Which flavour of record an entry is, which fixes its TTL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordKind {
    /// The record for a `ClusterIP` Service.
    ///
    /// Backed by a stable virtual IP, so a long TTL is safe.
    ClusterIp,

    /// The base record for a headless (`clusterIP: None`) Service.
    ///
    /// Shares the short TTL of its endpoints: the set of pods behind it turns
    /// over, so a client that caches for 30s can hold a stale view.
    Headless,

    /// A per-endpoint record for one ready pod behind a headless Service.
    Endpoint,
}

impl RecordKind {
    /// Returns the TTL for this kind under `policy`.
    #[must_use]
    pub fn ttl(self, policy: &TtlPolicy) -> u32 {
        match self {
            Self::ClusterIp => policy.cluster_ip,
            Self::Headless | Self::Endpoint => policy.headless,
        }
    }

    /// Returns a short label for logs and metrics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClusterIp => "cluster_ip",
            Self::Headless => "headless",
            Self::Endpoint => "endpoint",
        }
    }
}

/// The TTLs applied to generated records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtlPolicy {
    /// TTL for `ClusterIP` Service records. Defaults to 30 seconds.
    pub cluster_ip: u32,
    /// TTL for headless and per-endpoint records. Defaults to 5 seconds, which
    /// bounds how long a client can hold a record for a pod that has restarted.
    pub headless: u32,
}

impl Default for TtlPolicy {
    fn default() -> Self {
        Self {
            cluster_ip: 30,
            headless: 5,
        }
    }
}

/// Everything published at one owner name: its `HTTPS` (type 65) and `SVCB`
/// (type 64) RRsets, and the addresses that go in the additional section.
///
/// The RRsets come either from the operator's `dns.k8s.io/https` and
/// `dns.k8s.io/svcb` annotations or, for the HTTP/3 triggers, from a generated
/// ServiceMode record `1 . alpn="…"` — see [`crate::derive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvcRecord {
    /// The `HTTPS` RRset. Empty if none is published at this name.
    pub https: Vec<ServiceBinding>,
    /// The `SVCB` RRset. Empty if none is published at this name.
    pub svcb: Vec<ServiceBinding>,
    /// `A`/`AAAA` data for in-cluster targets of the ServiceMode records, for
    /// the additional section (RFC 9460 §4.2).
    pub additional: Vec<(Fqdn, IpAddr)>,
    /// The TTL of every record at this name, in seconds.
    pub ttl: u32,
    /// Which flavour of record this is.
    pub kind: RecordKind,
}

impl SvcRecord {
    /// Creates an entry with no records, with the TTL for `kind` under `policy`.
    #[must_use]
    pub fn empty(kind: RecordKind, policy: &TtlPolicy) -> Self {
        Self {
            https: Vec::new(),
            svcb: Vec::new(),
            additional: Vec::new(),
            ttl: kind.ttl(policy),
            kind,
        }
    }

    /// Creates an entry holding the single record `1 . alpn="…"`.
    #[must_use]
    #[cfg(test)]
    #[expect(
        clippy::needless_pass_by_value,
        reason = "by value like the rest of the constructors; the list is a few short strings"
    )]
    pub fn new(alpn: AlpnList, kind: RecordKind, policy: &TtlPolicy) -> Self {
        let params = BTreeMap::from([(KEY_ALPN, SvcParam::Alpn(alpn.to_wire()))]);
        Self {
            https: vec![ServiceBinding::service(1, params)],
            ..Self::empty(kind, policy)
        }
    }

    /// Returns every record, `HTTPS` first, each with its type.
    pub fn bindings(&self) -> impl Iterator<Item = (BindingType, &ServiceBinding)> {
        self.https
            .iter()
            .map(|binding| (BindingType::Https, binding))
            .chain(self.svcb.iter().map(|binding| (BindingType::Svcb, binding)))
    }

    /// Returns the RRset of `binding_type`.
    #[must_use]
    pub fn rrset(&self, binding_type: BindingType) -> &[ServiceBinding] {
        match binding_type {
            BindingType::Https => &self.https,
            BindingType::Svcb => &self.svcb,
        }
    }

    /// Returns the first `HTTPS` record's ALPN list as `h3,h2`, for assertions.
    #[cfg(test)]
    pub(crate) fn alpn_text(&self) -> String {
        match self
            .https
            .first()
            .and_then(|binding| binding.params.get(&KEY_ALPN))
        {
            Some(SvcParam::Alpn(protocols)) => protocols.join(","),
            _ => String::new(),
        }
    }

    /// Returns the RRset of `binding_type`, mutably.
    pub fn rrset_mut(&mut self, binding_type: BindingType) -> &mut Vec<ServiceBinding> {
        match binding_type {
            BindingType::Https => &mut self.https,
            BindingType::Svcb => &mut self.svcb,
        }
    }
}

impl fmt::Display for SvcRecord {
    /// Renders every record in zone-file presentation form, one per line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut lines = self.bindings();

        if let Some((binding_type, binding)) = lines.next() {
            write!(f, "{} IN {binding_type} {binding}", self.ttl)?;
        }
        for (binding_type, binding) in lines {
            write!(f, "\n{} IN {binding_type} {binding}", self.ttl)?;
        }
        Ok(())
    }
}

/// The complete set of records derived from one Service.
///
/// A `BTreeMap` rather than a `HashMap` so that diffs, logs and test assertions
/// are deterministically ordered.
pub type RecordSet = BTreeMap<Fqdn, SvcRecord>;

#[cfg(test)]
mod tests {
    use super::*;

    fn alpn() -> AlpnList {
        AlpnList::parse("h3,h2").unwrap()
    }

    #[test]
    fn default_ttls_are_thirty_and_five() {
        let policy = TtlPolicy::default();
        assert_eq!(policy.cluster_ip, 30);
        assert_eq!(policy.headless, 5);
    }

    #[test]
    fn ttl_is_selected_by_record_kind() {
        let policy = TtlPolicy::default();
        assert_eq!(RecordKind::ClusterIp.ttl(&policy), 30);
        assert_eq!(RecordKind::Headless.ttl(&policy), 5);
        assert_eq!(RecordKind::Endpoint.ttl(&policy), 5);
    }

    #[test]
    fn ttl_policy_is_configurable() {
        let policy = TtlPolicy {
            cluster_ip: 120,
            headless: 1,
        };
        assert_eq!(RecordKind::ClusterIp.ttl(&policy), 120);
        assert_eq!(RecordKind::Endpoint.ttl(&policy), 1);
    }

    #[test]
    fn record_renders_the_zone_file_presentation_form() {
        let record = SvcRecord::new(alpn(), RecordKind::ClusterIp, &TtlPolicy::default());
        assert_eq!(record.to_string(), "30 IN HTTPS 1 . alpn=\"h3,h2\"");

        let endpoint = SvcRecord::new(alpn(), RecordKind::Endpoint, &TtlPolicy::default());
        assert_eq!(endpoint.to_string(), "5 IN HTTPS 1 . alpn=\"h3,h2\"");
    }

    #[test]
    fn record_kinds_have_stable_labels() {
        assert_eq!(RecordKind::ClusterIp.as_str(), "cluster_ip");
        assert_eq!(RecordKind::Headless.as_str(), "headless");
        assert_eq!(RecordKind::Endpoint.as_str(), "endpoint");
    }

    #[test]
    fn owner_keys_display_as_namespace_slash_name() {
        let owner = OwnerKey::new("prod", "http3-backend");
        assert_eq!(owner.to_string(), "prod/http3-backend");
        assert_eq!(owner, OwnerKey::new("prod".to_owned(), "http3-backend"));
        assert_ne!(owner, OwnerKey::new("dev", "http3-backend"));
    }

    #[test]
    fn slice_keys_display_as_namespace_slash_name() {
        let key = SliceKey::new("prod", "http3-backend-abc");
        assert_eq!(key.to_string(), "prod/http3-backend-abc");
        assert_eq!(key, SliceKey::new("prod".to_owned(), "http3-backend-abc"));
        assert_ne!(key, SliceKey::new("staging", "http3-backend-abc"));
    }

    #[test]
    fn slice_keys_order_by_namespace_then_name() {
        assert!(SliceKey::new("a", "z") < SliceKey::new("b", "a"));
        assert!(SliceKey::new("a", "a") < SliceKey::new("a", "b"));
    }

    #[test]
    fn owner_keys_order_by_namespace_then_name() {
        assert!(OwnerKey::new("a", "z") < OwnerKey::new("b", "a"));
        assert!(OwnerKey::new("a", "a") < OwnerKey::new("a", "b"));
    }

    #[test]
    fn records_compare_by_value() {
        let policy = TtlPolicy::default();
        let a = SvcRecord::new(alpn(), RecordKind::ClusterIp, &policy);
        assert_eq!(a.clone(), a);
        assert_ne!(a, SvcRecord::new(alpn(), RecordKind::Headless, &policy));
    }
}

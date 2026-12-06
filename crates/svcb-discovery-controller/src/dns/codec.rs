//! Wire-format DNS request handling.
//!
//! CoreDNS's `grpc` plugin is a *proxy*: it hands us a serialised DNS query and
//! forwards whatever DNS response we hand back, unmodified, to the client. That
//! makes this module responsible for producing a correct authoritative
//! response, not merely a payload — including response codes, the AA bit, and
//! an SOA for negative caching.
//!
//! Nothing here touches the Kubernetes API or blocks; a lookup is one
//! [`RecordStore`] read, which is what keeps the `< 1ms` budget realistic.

use std::net::IpAddr;
use std::sync::Arc;

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, HTTPS, SOA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};

use crate::fqdn::Fqdn;
use crate::state::RecordStore;
use crate::svcb::BindingType;

/// Serial number for the synthetic SOA.
///
/// The SOA exists purely to bound negative caching (RFC 2308 §5). We serve no
/// zone transfers and are not a secondary for anything, so nothing ever compares
/// serials and a constant is correct rather than merely convenient.
const SOA_SERIAL: u32 = 1;

/// SOA refresh interval, in seconds. Unused by resolvers for negative caching.
const SOA_REFRESH: i32 = 7200;

/// SOA retry interval, in seconds. Unused by resolvers for negative caching.
const SOA_RETRY: i32 = 1800;

/// SOA expiry, in seconds. Unused by resolvers for negative caching.
const SOA_EXPIRE: i32 = 86400;

/// Smallest EDNS0 payload size we will advertise back (RFC 6891 §6.2.3).
const MIN_EDNS_PAYLOAD: u16 = 512;

/// Largest EDNS0 payload size we will advertise back.
///
/// 1232 is the DNS Flag Day 2020 recommendation: it fits inside the smallest
/// plausible path MTU without fragmentation.
const MAX_EDNS_PAYLOAD: u16 = 1232;

/// A failure to decode or encode a DNS message.
#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    /// A response could not be serialised back to wire format.
    #[error("failed to encode DNS response")]
    Encode(#[from] hickory_proto::ProtoError),

    /// The configured zone is not a usable DNS name.
    #[error("invalid zone name {zone:?}")]
    Zone {
        /// The rejected zone.
        zone: String,
        /// The underlying parse failure.
        #[source]
        source: hickory_proto::ProtoError,
    },
}

/// How a query was answered, for logging and metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// `HTTPS` or `SVCB` records were returned.
    Answered,
    /// The name is ours but has no record of the queried type: `NOERROR` with no answers.
    NoData,
    /// The name is outside our zone: `REFUSED`.
    Refused,
    /// The query could not be parsed: `FORMERR`.
    FormatError,
    /// The query used an opcode or class we do not implement: `NOTIMP`.
    NotImplemented,
}

impl Outcome {
    /// Returns a stable label for metrics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Answered => "answered",
            Self::NoData => "nodata",
            Self::Refused => "refused",
            Self::FormatError => "formerr",
            Self::NotImplemented => "notimp",
        }
    }
}

/// Answers `HTTPS` and `SVCB` queries from the record store.
#[derive(Debug)]
pub struct Responder {
    /// The published records.
    store: Arc<RecordStore>,
    /// The zone we are authoritative for, e.g. `cluster.local.`.
    zone: Fqdn,
    /// The zone as a DNS name, used as the SOA owner.
    zone_name: Name,
    /// The synthetic SOA returned with negative answers.
    soa: SOA,
    /// TTL applied to negative answers.
    negative_ttl: u32,
    /// Shadow-domain label to strip from query names, if configured.
    shadow_suffix: Option<String>,
}

impl Responder {
    /// Builds a responder authoritative for `zone`.
    ///
    /// `shadow_suffix` enables shadow-domain suffix stripping. It is optional
    /// because the shipped CoreDNS configuration routes `HTTPS` queries here
    /// with the `view` plugin, which does not rewrite the name; the suffix is
    /// only needed by the alternate `template`-based configuration.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Zone`] if `zone` cannot be expressed as a DNS name.
    pub fn new(
        store: Arc<RecordStore>,
        zone: Fqdn,
        negative_ttl: u32,
        shadow_suffix: Option<String>,
    ) -> Result<Self, DnsError> {
        let zone_name = Name::from_utf8(zone.as_str()).map_err(|source| DnsError::Zone {
            zone: zone.as_str().to_owned(),
            source,
        })?;

        let soa = SOA::new(
            prefixed(&zone_name, "ns.dns", zone.as_str())?,
            prefixed(&zone_name, "hostmaster", zone.as_str())?,
            SOA_SERIAL,
            SOA_REFRESH,
            SOA_RETRY,
            SOA_EXPIRE,
            negative_ttl,
        );

        Ok(Self {
            store,
            zone,
            zone_name,
            soa,
            negative_ttl,
            shadow_suffix,
        })
    }

    /// Answers one wire-format query, returning the wire-format response.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Encode`] if the response cannot be serialised. A
    /// malformed *request* is not an error: it produces a `FORMERR` response,
    /// which is what a DNS client expects.
    pub fn respond(&self, wire: &[u8]) -> Result<(Vec<u8>, Outcome), DnsError> {
        let Ok(request) = Message::from_vec(wire) else {
            return format_error(wire);
        };

        let Some(query) = request.queries.first() else {
            return format_error(wire);
        };

        let mut response = Message::response(request.metadata.id, request.metadata.op_code);
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.add_query(query.clone());

        if let Some(edns) = echo_edns(&request) {
            response.set_edns(edns);
        }

        // A non-QUERY opcode or a non-IN class is not something an authoritative
        // HTTPS-record server has any business answering.
        if request.metadata.op_code != OpCode::Query
            || !matches!(query.query_class(), DNSClass::IN | DNSClass::ANY)
        {
            response.metadata.response_code = ResponseCode::NotImp;
            return Ok((response.to_vec()?, Outcome::NotImplemented));
        }

        let Some(name) = self.lookup_key(query.name()) else {
            response.metadata.response_code = ResponseCode::Refused;
            return Ok((response.to_vec()?, Outcome::Refused));
        };

        response.metadata.authoritative = true;

        // Any other type for a name we serve is a legitimate NODATA, not an
        // error: the `kubernetes` plugin owns A/AAAA/SRV for these names.
        let binding_type = match query.query_type() {
            RecordType::HTTPS => BindingType::Https,
            RecordType::SVCB => BindingType::Svcb,
            _ => return Ok((self.no_data(response)?, Outcome::NoData)),
        };

        let Some(record) = self.store.lookup(&name) else {
            return Ok((self.no_data(response)?, Outcome::NoData));
        };
        let rrset = record.rrset(binding_type);
        if rrset.is_empty() {
            return Ok((self.no_data(response)?, Outcome::NoData));
        }

        // The owner name echoes the question verbatim: the same bytes, the same
        // casing (RFC 4343), and any shadow-domain suffix that was stripped for
        // the lookup. A resolver that asked for `x.cluster.local.h3.` must be
        // answered for that name, not for the name we keyed on internally.
        for binding in rrset {
            let svcb = binding.to_wire()?;
            let rdata = match binding_type {
                BindingType::Https => RData::HTTPS(HTTPS(svcb)),
                BindingType::Svcb => RData::SVCB(svcb),
            };
            response.add_answer(Record::from_rdata(query.name().clone(), record.ttl, rdata));
        }

        // Additional-section addresses are an optimisation (RFC 9460 §4.2), so
        // they are dropped rather than pushing the response past the client's
        // buffer: 512 bytes without EDNS, else the clamped size `echo_edns`
        // advertised. The common case encodes once.
        //
        // An answer section that is too big by itself is sent whole. The
        // controller cannot tell a UDP client from a TCP one through gRPC, and
        // CoreDNS's server wraps every reply in a ScrubWriter that truncates
        // to the client's actual buffer and sets TC; setting TC here would
        // also truncate the TCP retry, which reaches us the same way.
        for (target, address) in &record.additional {
            let owner = if *target == name {
                query.name().clone()
            } else {
                Name::from_ascii(target.as_str())?
            };
            let rdata = match address {
                IpAddr::V4(v4) => RData::A(A(*v4)),
                IpAddr::V6(v6) => RData::AAAA(AAAA(*v6)),
            };
            response.add_additional(Record::from_rdata(owner, record.ttl, rdata));
        }

        let full = response.to_vec()?;
        if record.additional.is_empty() || full.len() <= usize::from(response.max_payload()) {
            return Ok((full, Outcome::Answered));
        }
        response.additionals.clear();
        Ok((response.to_vec()?, Outcome::Answered))
    }

    /// Maps a query name onto a record-store key.
    ///
    /// Strips the shadow-domain label when configured, then rejects anything
    /// outside our zone. Returns `None` for names we are not authoritative for,
    /// including names that are not valid DNS names at all.
    fn lookup_key(&self, name: &Name) -> Option<Fqdn> {
        let parsed = Fqdn::parse(&presentation(name)).ok()?;

        let stripped = match self.shadow_suffix.as_deref() {
            Some(suffix) => parsed.strip_shadow_suffix(suffix).unwrap_or(parsed),
            None => parsed,
        };

        stripped.is_under(&self.zone).then_some(stripped)
    }

    /// Finishes `response` as a `NOERROR`/NODATA answer with an SOA.
    ///
    /// Returning NXDOMAIN here would be a serious bug: the name almost always
    /// *does* exist for `A`/`AAAA`, and a cached NXDOMAIN would suppress those
    /// lookups too (RFC 2308 §5).
    fn no_data(&self, mut response: Message) -> Result<Vec<u8>, DnsError> {
        response.add_authority(Record::from_rdata(
            self.zone_name.clone(),
            self.negative_ttl,
            RData::SOA(self.soa.clone()),
        ));
        Ok(response.to_vec()?)
    }
}

/// Renders `name` in presentation form, as `Name`'s `Display` does.
///
/// The hot path: a query name is almost always plain hostname bytes, which
/// need no escaping, so they are joined directly — `Display` goes through a
/// formatter and per-byte escape checks, about 15% of a whole query. Any other
/// byte takes `Display`, so the result is identical either way.
fn presentation(name: &Name) -> String {
    let plain = |label: &[u8]| {
        label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    if !name.is_fqdn() || !name.iter().all(plain) {
        return name.to_string();
    }

    let mut out = String::with_capacity(name.len());
    for label in name {
        // Checked above: every byte is ASCII.
        out.extend(label.iter().map(|&byte| char::from(byte)));
        out.push('.');
    }
    if out.is_empty() {
        out.push('.');
    }
    out
}

/// Builds a `FORMERR` response, salvaging the request ID if possible.
///
/// A truncated or corrupt query still has a usable ID in its first two bytes,
/// and echoing it lets the client match the error to its request instead of
/// timing out.
fn format_error(wire: &[u8]) -> Result<(Vec<u8>, Outcome), DnsError> {
    let id = match wire {
        [high, low, ..] => u16::from_be_bytes([*high, *low]),
        _ => 0,
    };

    let response = Message::error_msg(id, OpCode::Query, ResponseCode::FormErr);
    Ok((response.to_vec()?, Outcome::FormatError))
}

/// Mirrors the request's EDNS0 record, clamped to a safe payload size.
///
/// Returns `None` when the request carried no OPT record, in which case the
/// response must not carry one either.
fn echo_edns(request: &Message) -> Option<hickory_proto::op::Edns> {
    let requested = request.edns.as_ref()?;

    let mut edns = hickory_proto::op::Edns::new();
    edns.set_version(0);
    edns.set_max_payload(
        requested
            .max_payload()
            .clamp(MIN_EDNS_PAYLOAD, MAX_EDNS_PAYLOAD),
    );
    Some(edns)
}

/// Builds `<prefix>.<zone>` as a DNS name.
fn prefixed(zone: &Name, prefix: &str, zone_text: &str) -> Result<Name, DnsError> {
    Name::from_utf8(prefix)
        .and_then(|label| label.append_domain(zone))
        .map_err(|source| DnsError::Zone {
            zone: zone_text.to_owned(),
            source,
        })
}

/// Builds a wire-format query, for tests and for the integration suite.
///
/// Exposed rather than duplicated in `tests/` so that the request shape the unit
/// tests exercise is byte-identical to the one the gRPC integration test sends.
///
/// # Errors
///
/// Returns [`DnsError::Encode`] if `name` is not a valid DNS name or the query
/// cannot be serialised.
pub fn encode_query(
    id: u16,
    name: &str,
    query_type: RecordType,
) -> Result<Vec<u8>, hickory_proto::ProtoError> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(hickory_proto::op::Query::query(
        Name::from_utf8(name)?,
        query_type,
    ));
    message.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::svcb::{Alpn, SvcParamKey, SvcParamValue};

    use crate::alpn::AlpnList;
    use crate::model::{OwnerKey, RecordKind, RecordSet, SvcRecord, TtlPolicy};
    use crate::svcb::parse_rrsets;

    fn zone() -> Fqdn {
        Fqdn::parse("cluster.local").unwrap()
    }

    fn store_with(entries: &[(&str, RecordKind)]) -> Arc<RecordStore> {
        let store = Arc::new(RecordStore::new());
        let mut desired = RecordSet::new();
        for (name, kind) in entries {
            desired.insert(
                Fqdn::parse(name).unwrap(),
                SvcRecord::new(
                    AlpnList::parse("h3,h2").unwrap(),
                    *kind,
                    &TtlPolicy::default(),
                ),
            );
        }
        store.apply(&OwnerKey::new("prod", "http3-backend"), desired);
        store
    }

    fn responder(shadow: Option<&str>) -> Responder {
        Responder::new(
            store_with(&[
                ("http3-backend.prod.svc.cluster.local", RecordKind::Headless),
                (
                    "web-0.http3-backend.prod.svc.cluster.local",
                    RecordKind::Endpoint,
                ),
            ]),
            zone(),
            5,
            shadow.map(ToOwned::to_owned),
        )
        .unwrap()
    }

    fn ask(responder: &Responder, name: &str, qtype: RecordType) -> (Message, Outcome) {
        let query = encode_query(0x1234, name, qtype).unwrap();
        let (wire, outcome) = responder.respond(&query).unwrap();
        (Message::from_vec(&wire).unwrap(), outcome)
    }

    fn alpn_of(message: &Message) -> Option<Vec<String>> {
        let record = message.answers.first()?;
        let RData::HTTPS(https) = &record.data else {
            return None;
        };
        https
            .svc_params
            .iter()
            .find_map(|(key, value)| match value {
                SvcParamValue::Alpn(Alpn(protocols)) if *key == SvcParamKey::Alpn => {
                    Some(protocols.clone())
                }
                _ => None,
            })
    }

    #[test]
    fn answers_a_known_name_with_an_https_record() {
        let responder = responder(None);
        let (message, outcome) = ask(
            &responder,
            "http3-backend.prod.svc.cluster.local.",
            RecordType::HTTPS,
        );

        assert_eq!(outcome, Outcome::Answered);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.metadata.authoritative);
        assert_eq!(message.metadata.id, 0x1234);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(alpn_of(&message).unwrap(), vec!["h3", "h2"]);
    }

    #[test]
    fn the_answer_carries_the_record_ttl_and_service_mode_parameters() {
        let responder = responder(None);
        let (message, _) = ask(
            &responder,
            "web-0.http3-backend.prod.svc.cluster.local.",
            RecordType::HTTPS,
        );

        let record = message.answers.first().unwrap();
        assert_eq!(record.ttl, 5);
        let RData::HTTPS(https) = &record.data else {
            panic!("expected an HTTPS record");
        };
        assert_eq!(https.svc_priority, 1);
        assert_eq!(https.target_name, Name::root());
    }

    /// Builds a wire-format `HTTPS` query by hand, preserving label casing.
    ///
    /// `Name::from_utf8` lowercases as it parses, so a query built through
    /// [`encode_query`] cannot exercise case preservation. Assembling the
    /// bytes directly is the only way to see what a mixed-case query from a
    /// real resolver does.
    fn raw_https_query(id: u16, labels: &[&str]) -> Vec<u8> {
        let mut wire = Vec::new();
        wire.extend_from_slice(&id.to_be_bytes());
        wire.extend_from_slice(&[0x01, 0x00]); // RD set
        wire.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT
        wire.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR counts

        for label in labels {
            wire.push(u8::try_from(label.len()).unwrap());
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0); // root label

        wire.extend_from_slice(&65_u16.to_be_bytes()); // QTYPE = HTTPS
        wire.extend_from_slice(&1_u16.to_be_bytes()); // QCLASS = IN
        wire
    }

    #[test]
    fn lookups_are_case_insensitive_and_the_answer_echoes_the_query_casing() {
        let responder = responder(None);
        let query = raw_https_query(
            0x4321,
            &["HTTP3-Backend", "Prod", "SVC", "Cluster", "Local"],
        );

        let (wire, outcome) = responder.respond(&query).unwrap();
        let message = Message::from_vec(&wire).unwrap();

        assert_eq!(outcome, Outcome::Answered, "the lookup must ignore casing");
        assert_eq!(
            message.answers.first().unwrap().name.to_string(),
            "HTTP3-Backend.Prod.SVC.Cluster.Local.",
            "the answer owner name must echo the question byte for byte (RFC 4343)"
        );
    }

    #[test]
    fn an_unknown_name_in_zone_is_nodata_not_nxdomain() {
        let responder = responder(None);
        let (message, outcome) = ask(
            &responder,
            "absent.prod.svc.cluster.local.",
            RecordType::HTTPS,
        );

        assert_eq!(outcome, Outcome::NoData);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.answers.is_empty());
        assert_eq!(message.authorities.len(), 1);
    }

    #[test]
    fn negative_answers_carry_an_soa_that_bounds_caching() {
        let responder = responder(None);
        let (message, _) = ask(&responder, "absent.cluster.local.", RecordType::HTTPS);

        let authority = message.authorities.first().unwrap();
        assert_eq!(authority.name.to_string(), "cluster.local.");
        assert_eq!(authority.ttl, 5);

        let RData::SOA(soa) = &authority.data else {
            panic!("expected an SOA record");
        };
        assert_eq!(soa.minimum, 5);
        assert_eq!(soa.mname.to_string(), "ns.dns.cluster.local.");
        assert_eq!(soa.rname.to_string(), "hostmaster.cluster.local.");
    }

    #[test]
    fn non_https_types_for_a_known_name_are_nodata() {
        let responder = responder(None);
        for qtype in [RecordType::A, RecordType::AAAA, RecordType::SRV] {
            let (message, outcome) =
                ask(&responder, "http3-backend.prod.svc.cluster.local.", qtype);
            assert_eq!(outcome, Outcome::NoData, "{qtype:?}");
            assert!(message.answers.is_empty(), "{qtype:?}");
            assert_eq!(message.authorities.len(), 1, "{qtype:?}");
        }
    }

    #[test]
    fn names_outside_the_zone_are_refused() {
        let responder = responder(None);
        let (message, outcome) = ask(&responder, "api.example.com.", RecordType::HTTPS);

        assert_eq!(outcome, Outcome::Refused);
        assert_eq!(message.metadata.response_code, ResponseCode::Refused);
        assert!(!message.metadata.authoritative);
    }

    #[test]
    fn a_name_merely_ending_in_the_zone_text_is_refused() {
        let responder = responder(None);
        let (_, outcome) = ask(&responder, "notcluster.local.", RecordType::HTTPS);
        assert_eq!(outcome, Outcome::Refused);
    }

    #[test]
    fn a_query_name_we_cannot_key_on_is_refused() {
        // A wildcard label is a valid DNS name but never a record-store key.
        let responder = responder(None);
        let query = encode_query(1, "*.prod.svc.cluster.local.", RecordType::HTTPS).unwrap();
        let (wire, outcome) = responder.respond(&query).unwrap();

        assert_eq!(outcome, Outcome::Refused);
        assert_eq!(
            Message::from_vec(&wire).unwrap().metadata.response_code,
            ResponseCode::Refused
        );
    }

    // --- Shadow-domain suffix ------------------------------------------------

    #[test]
    fn strips_the_shadow_suffix_before_lookup() {
        let responder = responder(Some("h3"));
        let (message, outcome) = ask(
            &responder,
            "http3-backend.prod.svc.cluster.local.h3.",
            RecordType::HTTPS,
        );

        assert_eq!(outcome, Outcome::Answered);
        // The answer is owned by the name that was asked for, suffix included.
        assert_eq!(
            message.answers.first().unwrap().name.to_string(),
            "http3-backend.prod.svc.cluster.local.h3."
        );
    }

    #[test]
    fn resolves_unsuffixed_names_even_when_a_suffix_is_configured() {
        let responder = responder(Some("h3"));
        let (_, outcome) = ask(
            &responder,
            "http3-backend.prod.svc.cluster.local.",
            RecordType::HTTPS,
        );
        assert_eq!(outcome, Outcome::Answered);
    }

    #[test]
    fn a_suffixed_name_is_refused_when_no_suffix_is_configured() {
        let responder = responder(None);
        let (_, outcome) = ask(
            &responder,
            "http3-backend.prod.svc.cluster.local.h3.",
            RecordType::HTTPS,
        );
        assert_eq!(outcome, Outcome::Refused);
    }

    #[test]
    fn stripping_a_suffix_can_still_land_outside_the_zone() {
        let responder = responder(Some("h3"));
        let (_, outcome) = ask(&responder, "api.example.com.h3.", RecordType::HTTPS);
        assert_eq!(outcome, Outcome::Refused);
    }

    // --- Malformed and unsupported requests --------------------------------

    #[test]
    fn undecodable_input_yields_formerr_with_the_salvaged_id() {
        let responder = responder(None);
        let (wire, outcome) = responder.respond(&[0xAB, 0xCD, 0xFF]).unwrap();
        let message = Message::from_vec(&wire).unwrap();

        assert_eq!(outcome, Outcome::FormatError);
        assert_eq!(message.metadata.response_code, ResponseCode::FormErr);
        assert_eq!(message.metadata.id, 0xABCD);
    }

    #[test]
    fn input_too_short_to_hold_an_id_yields_formerr_with_id_zero() {
        let responder = responder(None);
        for truncated in [&[][..], &[0x01][..]] {
            let (wire, outcome) = responder.respond(truncated).unwrap();
            let message = Message::from_vec(&wire).unwrap();
            assert_eq!(outcome, Outcome::FormatError);
            assert_eq!(message.metadata.id, 0);
        }
    }

    #[test]
    fn a_query_with_no_question_yields_formerr() {
        let responder = responder(None);
        let empty = Message::new(0x0042, MessageType::Query, OpCode::Query)
            .to_vec()
            .unwrap();

        let (wire, outcome) = responder.respond(&empty).unwrap();
        assert_eq!(outcome, Outcome::FormatError);
        assert_eq!(
            Message::from_vec(&wire).unwrap().metadata.id,
            0x0042,
            "the id is recoverable from the header"
        );
    }

    #[test]
    fn a_non_query_opcode_is_not_implemented() {
        let responder = responder(None);
        let mut message = Message::new(1, MessageType::Query, OpCode::Status);
        message.add_query(hickory_proto::op::Query::query(
            Name::from_utf8("http3-backend.prod.svc.cluster.local.").unwrap(),
            RecordType::HTTPS,
        ));

        let (wire, outcome) = responder.respond(&message.to_vec().unwrap()).unwrap();
        assert_eq!(outcome, Outcome::NotImplemented);
        assert_eq!(
            Message::from_vec(&wire).unwrap().metadata.response_code,
            ResponseCode::NotImp
        );
    }

    #[test]
    fn a_chaos_class_query_is_not_implemented() {
        let responder = responder(None);
        let mut message = Message::new(1, MessageType::Query, OpCode::Query);
        let mut query = hickory_proto::op::Query::query(
            Name::from_utf8("version.bind.").unwrap(),
            RecordType::TXT,
        );
        query.set_query_class(DNSClass::CH);
        message.add_query(query);

        let (_, outcome) = responder.respond(&message.to_vec().unwrap()).unwrap();
        assert_eq!(outcome, Outcome::NotImplemented);
    }

    // --- EDNS0 --------------------------------------------------------------

    #[test]
    fn no_opt_record_is_added_when_the_query_had_none() {
        let responder = responder(None);
        let (message, _) = ask(
            &responder,
            "http3-backend.prod.svc.cluster.local.",
            RecordType::HTTPS,
        );
        assert!(message.edns.is_none());
    }

    #[test]
    fn an_opt_record_is_echoed_with_a_clamped_payload_size() {
        let responder = responder(None);

        for (requested, expected) in [
            (0_u16, MIN_EDNS_PAYLOAD),
            (4096, MAX_EDNS_PAYLOAD),
            (1024, 1024),
        ] {
            let mut message = Message::new(7, MessageType::Query, OpCode::Query);
            message.add_query(hickory_proto::op::Query::query(
                Name::from_utf8("http3-backend.prod.svc.cluster.local.").unwrap(),
                RecordType::HTTPS,
            ));
            let mut edns = hickory_proto::op::Edns::new();
            edns.set_max_payload(requested);
            message.set_edns(edns);

            let (wire, outcome) = responder.respond(&message.to_vec().unwrap()).unwrap();
            let response = Message::from_vec(&wire).unwrap();

            assert_eq!(outcome, Outcome::Answered);
            let echoed = response.edns.as_ref().unwrap();
            assert_eq!(echoed.max_payload(), expected, "requested {requested}");
            assert_eq!(echoed.version(), 0);
        }
    }

    #[test]
    fn the_recursion_desired_flag_is_echoed_and_recursion_is_not_offered() {
        let responder = responder(None);
        let (message, _) = ask(
            &responder,
            "http3-backend.prod.svc.cluster.local.",
            RecordType::HTTPS,
        );

        assert!(message.metadata.recursion_desired);
        assert!(!message.metadata.recursion_available);
    }

    // --- Construction -------------------------------------------------------

    #[test]
    fn a_custom_negative_ttl_is_applied_to_the_soa() {
        let responder = Responder::new(Arc::new(RecordStore::new()), zone(), 60, None).unwrap();
        let (message, _) = ask(&responder, "absent.cluster.local.", RecordType::HTTPS);

        let RData::SOA(soa) = &message.authorities.first().unwrap().data else {
            panic!("expected an SOA record");
        };
        assert_eq!(soa.minimum, 60);
        assert_eq!(message.authorities.first().unwrap().ttl, 60);
    }

    #[test]
    fn a_custom_zone_is_served_and_scopes_refusals() {
        let responder = Responder::new(
            Arc::new(RecordStore::new()),
            Fqdn::parse("k8s.internal").unwrap(),
            5,
            None,
        )
        .unwrap();

        assert_eq!(
            ask(
                &responder,
                "api.default.svc.k8s.internal.",
                RecordType::HTTPS
            )
            .1,
            Outcome::NoData
        );
        assert_eq!(
            ask(
                &responder,
                "api.default.svc.cluster.local.",
                RecordType::HTTPS
            )
            .1,
            Outcome::Refused
        );
    }

    #[test]
    fn outcomes_have_stable_metric_labels() {
        assert_eq!(Outcome::Answered.as_str(), "answered");
        assert_eq!(Outcome::NoData.as_str(), "nodata");
        assert_eq!(Outcome::Refused.as_str(), "refused");
        assert_eq!(Outcome::FormatError.as_str(), "formerr");
        assert_eq!(Outcome::NotImplemented.as_str(), "notimp");
    }

    /// A responder over one entry built from annotation-style text.
    fn responder_with(name: &str, https: &str, svcb: &str, additional: &[&str]) -> Responder {
        let service = Fqdn::parse("api.prod.svc.cluster.local.").unwrap();
        let mut desired = RecordSet::new();
        for (binding_type, text) in [(BindingType::Https, https), (BindingType::Svcb, svcb)] {
            for (owner, rrset) in parse_rrsets(text, binding_type, &service).unwrap() {
                desired
                    .entry(owner)
                    .or_insert_with(|| {
                        SvcRecord::empty(RecordKind::ClusterIp, &TtlPolicy::default())
                    })
                    .rrset_mut(binding_type)
                    .extend(rrset);
            }
        }
        let entry = desired.get_mut(&Fqdn::parse(name).unwrap()).unwrap();
        entry.additional = additional
            .iter()
            .map(|address| (service.clone(), address.parse().unwrap()))
            .collect();

        let store = Arc::new(RecordStore::new());
        store.apply(&OwnerKey::new("prod", "api"), desired);
        Responder::new(store, zone(), 5, None).unwrap()
    }

    #[test]
    fn answers_svcb_queries_at_attrleaf_names() {
        let responder = responder_with(
            "_853._dns.api.prod.svc.cluster.local.",
            "",
            "_853._dns 1 api.prod.svc.cluster.local. alpn=dot",
            &[],
        );
        let (message, outcome) = ask(
            &responder,
            "_853._DNS.api.prod.svc.cluster.local.",
            RecordType::SVCB,
        );
        assert_eq!(outcome, Outcome::Answered);
        let RData::SVCB(svcb) = &message.answers[0].data else {
            panic!("expected an SVCB record");
        };
        assert_eq!(svcb.svc_priority, 1);
        assert_eq!(svcb.target_name.to_string(), "api.prod.svc.cluster.local.");
        assert_eq!(
            message.answers[0].name.to_string(),
            "_853._DNS.api.prod.svc.cluster.local."
        );

        // The same name has no HTTPS RRset.
        let (_, outcome) = ask(
            &responder,
            "_853._dns.api.prod.svc.cluster.local.",
            RecordType::HTTPS,
        );
        assert_eq!(outcome, Outcome::NoData);
    }

    #[test]
    fn returns_every_record_of_a_service_mode_rrset_with_additional_addresses() {
        let responder = responder_with(
            "api.prod.svc.cluster.local.",
            "1 . alpn=h3 ipv4hint=10.0.0.1\n2 backup.example.com. alpn=h2",
            "",
            &["10.0.0.1", "fd00::1"],
        );
        let (message, outcome) = ask(&responder, "api.prod.svc.cluster.local.", RecordType::HTTPS);
        assert_eq!(outcome, Outcome::Answered);
        assert_eq!(message.answers.len(), 2);
        assert_eq!(message.additionals.len(), 2);
        assert!(matches!(message.additionals[0].data, RData::A(_)));
        assert!(matches!(message.additionals[1].data, RData::AAAA(_)));
        assert_eq!(message.additionals[0].ttl, 30);

        // An SVCB query for a name with only HTTPS records is NODATA.
        let (_, outcome) = ask(&responder, "api.prod.svc.cluster.local.", RecordType::SVCB);
        assert_eq!(outcome, Outcome::NoData);
    }

    #[test]
    fn serves_alias_mode() {
        let responder = responder_with("api.prod.svc.cluster.local.", "0 lb.example.net.", "", &[]);
        let (message, _) = ask(&responder, "api.prod.svc.cluster.local.", RecordType::HTTPS);
        let RData::HTTPS(https) = &message.answers[0].data else {
            panic!("expected an HTTPS record");
        };
        assert_eq!(https.svc_priority, 0);
        assert_eq!(https.target_name.to_string(), "lb.example.net.");
        assert!(https.svc_params.is_empty());
        assert!(message.additionals.is_empty());
    }

    #[test]
    fn additional_records_are_dropped_rather_than_overflow_the_buffer() {
        let addresses: Vec<String> = (1..=40).map(|i| format!("fd00::{i:x}")).collect();
        let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
        let responder =
            responder_with("api.prod.svc.cluster.local.", "1 . alpn=h3", "", &addresses);
        let (message, outcome) = ask(&responder, "api.prod.svc.cluster.local.", RecordType::HTTPS);
        assert_eq!(outcome, Outcome::Answered);
        assert_eq!(message.answers.len(), 1);
        assert!(
            message.additionals.is_empty(),
            "40 AAAA records exceed 512 bytes"
        );
    }

    #[test]
    fn presentation_matches_display_for_plain_and_escaped_names() {
        for raw in [
            ".",
            "api.prod.svc.cluster.local.",
            "_853._dns.api.prod.svc.cluster.local.",
            "API.Prod.svc.cluster.local.",
            "web-0.api.prod.svc.cluster.local.",
        ] {
            let name = Name::from_ascii(raw).unwrap();
            assert_eq!(presentation(&name), name.to_string(), "{raw}");
        }
        let odd = Name::from_labels([&b"a.b"[..], b"c d", b"\xff"]).unwrap();
        assert_eq!(presentation(&odd), odd.to_string());
        let relative = Name::from_ascii("api.prod").unwrap();
        assert_eq!(presentation(&relative), relative.to_string());
    }
}

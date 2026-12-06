//! ALPN protocol identifier parsing, validation and ordering.
//!
//! Two things produce an ALPN list:
//!
//! 1. the explicit `dns.k8s.io/alpn` annotation, parsed by [`AlpnList::parse`];
//! 2. the implicit port signature, mapped from `appProtocol` values by
//!    [`AlpnProtocol::from_app_protocol`].
//!
//! Either way the result is normalised so that HTTP/3 sorts first, because a
//! client reading the `alpn` SvcParam is expected to prefer the earliest
//! protocol it supports.

use std::fmt;

use crate::error::ConfigError;

/// Maximum length of one ALPN protocol identifier (RFC 7301 §3.1).
pub const MAX_ALPN_LEN: usize = 255;

/// The HTTP/3 ALPN identifier (RFC 9114 §3.1).
pub const H3: &str = "h3";

/// The HTTP/2-over-TLS ALPN identifier (RFC 7540 §3.1).
pub const H2: &str = "h2";

/// The HTTP/1.1 ALPN identifier (RFC 7301 §6).
pub const HTTP11: &str = "http/1.1";

/// A single validated ALPN protocol identifier.
///
/// Construction is fallible and total: an `AlpnProtocol` that exists is always
/// safe to emit into an `alpn` SvcParam.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlpnProtocol(String);

impl AlpnProtocol {
    /// Validates `raw` as an RFC 7301 protocol identifier.
    ///
    /// RFC 7301 defines the identifier as an opaque byte string of length
    /// 1..=255. RFC 9460 §7.1.1 serialises `alpn` values as a comma-separated
    /// list with backslash escaping, so we additionally reject the two
    /// characters that would require escaping, plus any non-printable or
    /// non-ASCII byte. This keeps the presentation form unambiguous and means
    /// the wire encoder can never fail.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::EmptyAlpnProtocol`] for an empty identifier,
    /// [`ConfigError::AlpnProtocolTooLong`] past 255 bytes, and
    /// [`ConfigError::AlpnProtocolInvalidByte`] for a disallowed character.
    pub fn new(raw: &str, position: usize) -> Result<Self, ConfigError> {
        if raw.is_empty() {
            return Err(ConfigError::EmptyAlpnProtocol { position });
        }

        if raw.len() > MAX_ALPN_LEN {
            return Err(ConfigError::AlpnProtocolTooLong {
                protocol: raw.chars().take(64).collect(),
                length: raw.len(),
            });
        }

        if let Some(byte) = raw
            .chars()
            .find(|c| !c.is_ascii_graphic() || *c == ',' || *c == '\\')
        {
            return Err(ConfigError::AlpnProtocolInvalidByte {
                protocol: raw.to_owned(),
                byte,
            });
        }

        Ok(Self(raw.to_owned()))
    }

    /// Maps a Kubernetes `appProtocol` value onto an ALPN identifier.
    ///
    /// Returns `None` for values that carry no HTTP semantics — those ports are
    /// simply not part of the HTTP/3 signature. Matching is case-insensitive
    /// because `appProtocol` is free-form text, and the `kubernetes.io/` prefix
    /// used by the standard values is stripped before comparison.
    #[must_use]
    pub fn from_app_protocol(app_protocol: &str) -> Option<Self> {
        let normalised = app_protocol.trim().to_ascii_lowercase();
        let bare = normalised
            .strip_prefix("kubernetes.io/")
            .unwrap_or(&normalised);

        let mapped = match bare {
            "h3" | "quic" | "http/3" | "http3" => H3,
            "h2" | "h2c" | "http/2" | "http2" => H2,
            "http" | "https" | "http/1.1" | "http1.1" => HTTP11,
            // Draft HTTP/3 identifiers (`h3-29`, `h3-Q050`, …) are real ALPN
            // tokens and are preserved verbatim rather than folded into `h3`.
            other if other.starts_with("h3-") => return Self::new(other, 0).ok(),
            _ => return None,
        };

        Some(Self(mapped.to_owned()))
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if this identifier belongs to the HTTP/3 family.
    ///
    /// Covers both the final `h3` identifier and the `h3-*` draft identifiers,
    /// all of which must sort ahead of everything else.
    #[must_use]
    pub fn is_h3(&self) -> bool {
        self.0 == H3 || self.0.starts_with("h3-")
    }
}

impl fmt::Display for AlpnProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A non-empty, duplicate-free, HTTP/3-first list of ALPN identifiers.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlpnList(Vec<AlpnProtocol>);

impl AlpnList {
    /// Parses the comma-separated form used by the `dns.k8s.io/alpn` annotation.
    ///
    /// Surrounding whitespace around each token is tolerated (`"h3, h2"` is
    /// accepted) because annotations are hand-written. The result is normalised
    /// by [`AlpnList::new`].
    ///
    /// # Errors
    ///
    /// Propagates any [`AlpnProtocol::new`] failure, and returns
    /// [`ConfigError::EmptyAlpnList`] if no tokens remain.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let protocols = raw
            .split(',')
            .enumerate()
            .map(|(position, token)| AlpnProtocol::new(token.trim(), position))
            .collect::<Result<Vec<_>, _>>()?;

        Self::new(protocols)
    }

    /// Normalises an already-validated set of protocols.
    ///
    /// Rejects duplicates rather than silently de-duplicating: a repeated entry
    /// means the operator's intent is unclear, and a DNS record is not the place
    /// to guess. Ordering is a *stable partition* that hoists the HTTP/3 family
    /// to the front while preserving the caller's relative order elsewhere, so
    /// `"h2,h3"` becomes `"h3,h2"` but `"h3,h2,http/1.1"` is left untouched.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::EmptyAlpnList`] if `protocols` is empty, or
    /// [`ConfigError::DuplicateAlpnProtocol`] on a repeat.
    pub fn new(protocols: Vec<AlpnProtocol>) -> Result<Self, ConfigError> {
        if protocols.is_empty() {
            return Err(ConfigError::EmptyAlpnList);
        }

        for (index, protocol) in protocols.iter().enumerate() {
            if protocols.iter().take(index).any(|seen| seen == protocol) {
                return Err(ConfigError::DuplicateAlpnProtocol {
                    protocol: protocol.as_str().to_owned(),
                });
            }
        }

        let (h3, rest): (Vec<_>, Vec<_>) = protocols.into_iter().partition(AlpnProtocol::is_h3);
        let ordered = h3.into_iter().chain(rest).collect();

        Ok(Self(ordered))
    }

    /// Returns the protocols in wire order, HTTP/3 first.
    #[must_use]
    pub fn protocols(&self) -> &[AlpnProtocol] {
        &self.0
    }

    /// Returns the protocols as owned strings, ready for an `alpn` SvcParam.
    #[must_use]
    pub fn to_wire(&self) -> Vec<String> {
        self.0.iter().map(|p| p.as_str().to_owned()).collect()
    }

    /// Returns `true` if the list advertises HTTP/3.
    ///
    /// A Service whose ALPN list has no HTTP/3 entry is not an HTTP/3 endpoint,
    /// and publishing an `HTTPS` record for it would be misleading.
    #[must_use]
    pub fn advertises_h3(&self) -> bool {
        self.0.iter().any(AlpnProtocol::is_h3)
    }
}

impl fmt::Display for AlpnList {
    /// Renders the RFC 9460 §7.1.1 presentation form, e.g. `h3,h2`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, protocol) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(",")?;
            }
            write!(f, "{protocol}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_ok(raw: &str) -> String {
        AlpnList::parse(raw).unwrap().to_string()
    }

    #[test]
    fn parses_the_documented_example() {
        assert_eq!(parse_ok("h3,h2"), "h3,h2");
    }

    #[test]
    fn tolerates_whitespace_around_tokens() {
        assert_eq!(parse_ok("  h3 ,  h2  "), "h3,h2");
    }

    #[test]
    fn hoists_h3_to_the_front_stably() {
        assert_eq!(parse_ok("h2,h3"), "h3,h2");
        assert_eq!(parse_ok("http/1.1,h2,h3"), "h3,http/1.1,h2");
        assert_eq!(parse_ok("h3,h2,http/1.1"), "h3,h2,http/1.1");
    }

    #[test]
    fn treats_draft_h3_identifiers_as_h3() {
        assert_eq!(parse_ok("h2,h3-29"), "h3-29,h2");
        assert!(AlpnList::parse("h3-29").unwrap().advertises_h3());
    }

    #[test]
    fn rejects_an_empty_token() {
        assert_eq!(
            AlpnList::parse("h3,,h2"),
            Err(ConfigError::EmptyAlpnProtocol { position: 1 })
        );
        assert_eq!(
            AlpnList::parse(""),
            Err(ConfigError::EmptyAlpnProtocol { position: 0 })
        );
    }

    #[test]
    fn rejects_duplicates() {
        assert_eq!(
            AlpnList::parse("h3,h2,h3"),
            Err(ConfigError::DuplicateAlpnProtocol {
                protocol: H3.to_owned()
            })
        );
    }

    #[test]
    fn rejects_oversized_identifiers() {
        let long = "a".repeat(256);
        let error = AlpnProtocol::new(&long, 0).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::AlpnProtocolTooLong { length: 256, .. }
        ));

        // 255 is the RFC 7301 maximum and must be accepted.
        assert!(AlpnProtocol::new(&"a".repeat(255), 0).is_ok());
    }

    #[test]
    fn rejects_characters_that_would_need_escaping() {
        for (raw, byte) in [("h\\3", '\\'), ("h 3", ' '), ("h\t3", '\t'), ("h³", '³')] {
            assert_eq!(
                AlpnProtocol::new(raw, 0),
                Err(ConfigError::AlpnProtocolInvalidByte {
                    protocol: raw.to_owned(),
                    byte,
                }),
                "expected {raw:?} to be rejected"
            );
        }

        // A bare comma cannot reach `AlpnProtocol::new` through `parse`, since
        // `parse` splits on it first — but the guard still holds directly.
        assert!(AlpnProtocol::new("h,3", 0).is_err());
    }

    #[test]
    fn rejects_an_empty_protocol_list() {
        assert_eq!(AlpnList::new(Vec::new()), Err(ConfigError::EmptyAlpnList));
    }

    #[test]
    fn maps_app_protocols_onto_alpn_identifiers() {
        let cases = [
            ("h3", Some(H3)),
            ("H3", Some(H3)),
            ("quic", Some(H3)),
            ("http/3", Some(H3)),
            ("http3", Some(H3)),
            ("h3-29", Some("h3-29")),
            ("h2", Some(H2)),
            ("kubernetes.io/h2c", Some(H2)),
            ("h2c", Some(H2)),
            ("HTTP/2", Some(H2)),
            ("http", Some(HTTP11)),
            ("https", Some(HTTP11)),
            ("http/1.1", Some(HTTP11)),
            ("  https  ", Some(HTTP11)),
            ("kubernetes.io/ws", None),
            ("grpc", None),
            ("", None),
        ];

        for (app_protocol, expected) in cases {
            let actual = AlpnProtocol::from_app_protocol(app_protocol);
            assert_eq!(
                actual.as_ref().map(AlpnProtocol::as_str),
                expected,
                "appProtocol {app_protocol:?}"
            );
        }
    }

    #[test]
    fn rejects_an_unrepresentable_draft_h3_identifier() {
        // Exercises the `.ok()` fallback in the `h3-` arm: the prefix matches
        // but the identifier is not a valid ALPN token.
        assert_eq!(
            AlpnProtocol::from_app_protocol(&format!("h3-{}", "x".repeat(300))),
            None
        );
    }

    #[test]
    fn advertises_h3_only_when_an_h3_identifier_is_present() {
        assert!(AlpnList::parse("h3,h2").unwrap().advertises_h3());
        assert!(!AlpnList::parse("h2,http/1.1").unwrap().advertises_h3());
    }

    #[test]
    fn exposes_protocols_and_wire_form() {
        let list = AlpnList::parse("h3,h2").unwrap();
        assert_eq!(list.protocols().len(), 2);
        assert_eq!(list.to_wire(), vec!["h3".to_owned(), "h2".to_owned()]);
        assert_eq!(list.protocols().first().unwrap().to_string(), "h3");
    }

    #[test]
    fn lists_have_a_total_order_for_deterministic_diffing() {
        let a = AlpnList::parse("h3,h2").unwrap();
        let b = AlpnList::parse("h3,http/1.1").unwrap();
        assert!(a < b);
        assert_eq!(a.clone(), a);
    }
}

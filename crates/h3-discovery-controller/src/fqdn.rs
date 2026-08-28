//! Fully-qualified domain names used as record-store keys.
//!
//! [`Fqdn`] is a *lookup key*, not a wire representation: it is always
//! lowercased and always carries an explicit root label, so that two spellings
//! of the same name (`Web-0.Svc.NS.svc.cluster.local` and
//! `web-0.svc.ns.svc.cluster.local.`) collapse onto one entry. DNS names on the
//! wire are matched case-insensitively (RFC 4343), and answers echo the
//! question's original casing, which the DNS codec handles separately.

use std::fmt;

use crate::error::ConfigError;

/// Maximum length of a domain name in presentation form, excluding the root
/// label (RFC 1035 §2.3.4).
const MAX_NAME_LEN: usize = 253;

/// Maximum length of a single DNS label (RFC 1035 §2.3.4).
const MAX_LABEL_LEN: usize = 63;

/// A normalised, validated fully-qualified domain name with a trailing dot.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fqdn(String);

impl Fqdn {
    /// Normalises and validates `raw` into an `Fqdn`.
    ///
    /// Accepts names with or without a trailing dot and of any casing. Labels
    /// must be 1..=63 bytes of ASCII alphanumerics, `-` or `_`; the underscore
    /// is permitted because Kubernetes emits `_tcp`-style names for SRV and the
    /// same parser is used for arbitrary query names arriving off the wire.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::FqdnTooLong`], [`ConfigError::InvalidDnsLabel`] or
    /// [`ConfigError::InvalidDnsLabelCharacter`] as appropriate.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let trimmed = raw.strip_suffix('.').unwrap_or(raw);

        if trimmed.len() > MAX_NAME_LEN {
            return Err(ConfigError::FqdnTooLong {
                name: trimmed.chars().take(64).collect(),
                length: trimmed.len(),
            });
        }

        for label in trimmed.split('.') {
            if label.is_empty() || label.len() > MAX_LABEL_LEN {
                return Err(ConfigError::InvalidDnsLabel {
                    label: label.to_owned(),
                    name: trimmed.to_owned(),
                    length: label.len(),
                });
            }

            if let Some(character) = label
                .chars()
                .find(|c| !c.is_ascii_alphanumeric() && *c != '-' && *c != '_')
            {
                return Err(ConfigError::InvalidDnsLabelCharacter {
                    label: label.to_owned(),
                    character,
                });
            }
        }

        Ok(Self(format!("{}.", trimmed.to_ascii_lowercase())))
    }

    /// Builds the FQDN of a Service: `<service>.<namespace>.svc.<cluster-domain>.`
    ///
    /// # Errors
    ///
    /// Propagates validation failures from [`Fqdn::parse`].
    pub fn service(
        service: &str,
        namespace: &str,
        cluster_domain: &Fqdn,
    ) -> Result<Self, ConfigError> {
        Self::parse(&format!(
            "{service}.{namespace}.svc.{}",
            cluster_domain.as_str()
        ))
    }

    /// Builds the FQDN of a headless-Service endpoint:
    /// `<hostname>.<service>.<namespace>.svc.<cluster-domain>.`
    ///
    /// # Errors
    ///
    /// Propagates validation failures from [`Fqdn::parse`].
    pub fn endpoint(
        hostname: &str,
        service: &str,
        namespace: &str,
        cluster_domain: &Fqdn,
    ) -> Result<Self, ConfigError> {
        Self::parse(&format!(
            "{hostname}.{service}.{namespace}.svc.{}",
            cluster_domain.as_str()
        ))
    }

    /// Returns the name in normalised presentation form, including the trailing dot.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the labels of the name, excluding the root label.
    pub fn labels(&self) -> impl Iterator<Item = &str> {
        self.0.split('.').filter(|label| !label.is_empty())
    }

    /// Returns `true` if this name sits at or below `suffix`.
    ///
    /// Comparison is label-wise, so `notcluster.local.` is *not* considered to
    /// be under `cluster.local.`.
    #[must_use]
    pub fn is_under(&self, suffix: &Fqdn) -> bool {
        if self == suffix {
            return true;
        }
        self.0.ends_with(&format!(".{}", suffix.as_str()))
    }

    /// Removes a trailing shadow-domain label, if present.
    ///
    /// The alternate CoreDNS configuration has the `template` interceptor append
    /// CoreDNS `template` interceptor appends. That section's sketch uses
    /// `trim_end_matches("h3.")`, which is wrong twice over: `trim_end_matches`
    /// strips *repeatedly*, and it matches on bytes rather than labels, so
    /// `foo-h3.svc.cluster.local.h3.h3.` and `…local.h3.` are mangled
    /// differently than intended. This performs a single label-wise removal.
    ///
    /// Returns `None` if the final label is not `suffix`, or if `suffix` is the
    /// whole name — stripping the separating dot fails in that case, since a
    /// validated `Fqdn` never contains an empty label.
    #[must_use]
    pub fn strip_shadow_suffix(&self, suffix: &str) -> Option<Self> {
        let bare = self.0.strip_suffix('.')?;
        let stripped = bare.strip_suffix(suffix)?.strip_suffix('.')?;

        Some(Self(format!("{stripped}.")))
    }
}

impl fmt::Display for Fqdn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cluster_local() -> Fqdn {
        Fqdn::parse("cluster.local").unwrap()
    }

    #[test]
    fn normalises_case_and_the_root_label() {
        assert_eq!(Fqdn::parse("Example.COM").unwrap().as_str(), "example.com.");
        assert_eq!(
            Fqdn::parse("example.com.").unwrap().as_str(),
            "example.com."
        );
        assert_eq!(
            Fqdn::parse("example.com").unwrap(),
            Fqdn::parse("EXAMPLE.com.").unwrap()
        );
    }

    #[test]
    fn builds_a_service_fqdn() {
        assert_eq!(
            Fqdn::service("http3-backend", "prod", &cluster_local())
                .unwrap()
                .as_str(),
            "http3-backend.prod.svc.cluster.local."
        );
    }

    #[test]
    fn builds_an_endpoint_fqdn() {
        assert_eq!(
            Fqdn::endpoint("web-0", "http3-backend", "prod", &cluster_local())
                .unwrap()
                .as_str(),
            "web-0.http3-backend.prod.svc.cluster.local."
        );
    }

    #[test]
    fn honours_a_custom_cluster_domain() {
        let domain = Fqdn::parse("k8s.internal").unwrap();
        assert_eq!(
            Fqdn::service("api", "default", &domain).unwrap().as_str(),
            "api.default.svc.k8s.internal."
        );
    }

    #[test]
    fn rejects_empty_labels() {
        let error = Fqdn::parse("foo..bar").unwrap_err();
        assert!(matches!(
            error,
            ConfigError::InvalidDnsLabel { length: 0, .. }
        ));
        assert!(Fqdn::parse("").is_err());
        assert!(Fqdn::parse(".").is_err());
    }

    #[test]
    fn rejects_oversized_labels_and_names() {
        let long_label = "a".repeat(64);
        assert!(matches!(
            Fqdn::parse(&long_label).unwrap_err(),
            ConfigError::InvalidDnsLabel { length: 64, .. }
        ));

        // 63 is the maximum and must be accepted.
        assert!(Fqdn::parse(&"a".repeat(63)).is_ok());

        let long_name = vec!["a".repeat(50); 6].join(".");
        assert!(matches!(
            Fqdn::parse(&long_name).unwrap_err(),
            ConfigError::FqdnTooLong { .. }
        ));
    }

    #[test]
    fn rejects_disallowed_characters() {
        assert!(matches!(
            Fqdn::parse("foo$bar.com").unwrap_err(),
            ConfigError::InvalidDnsLabelCharacter { character: '$', .. }
        ));
        // Underscores are allowed: Kubernetes emits `_tcp` style names.
        assert!(Fqdn::parse("_tcp.svc.cluster.local").is_ok());
    }

    #[test]
    fn strips_a_single_shadow_label() {
        let name = Fqdn::parse("web-0.svc.prod.svc.cluster.local.h3").unwrap();
        assert_eq!(
            name.strip_shadow_suffix("h3").unwrap().as_str(),
            "web-0.svc.prod.svc.cluster.local."
        );
    }

    #[test]
    fn strips_only_one_shadow_label_unlike_trim_end_matches() {
        // `"…h3.h3.".trim_end_matches("h3.")` would strip both labels.
        let name = Fqdn::parse("api.cluster.local.h3.h3").unwrap();
        assert_eq!(
            name.strip_shadow_suffix("h3").unwrap().as_str(),
            "api.cluster.local.h3."
        );
    }

    #[test]
    fn does_not_strip_a_partial_label_match() {
        // `trim_end_matches` would turn `foo-h3.` into `foo-`.
        let name = Fqdn::parse("api.foo-h3").unwrap();
        assert_eq!(name.strip_shadow_suffix("h3"), None);
    }

    #[test]
    fn does_not_strip_when_it_would_empty_the_name() {
        assert_eq!(Fqdn::parse("h3").unwrap().strip_shadow_suffix("h3"), None);
    }

    #[test]
    fn returns_none_when_the_suffix_is_absent() {
        let name = Fqdn::parse("api.cluster.local").unwrap();
        assert_eq!(name.strip_shadow_suffix("h3"), None);
    }

    #[test]
    fn detects_names_under_a_zone() {
        let zone = cluster_local();
        assert!(
            Fqdn::parse("a.b.svc.cluster.local")
                .unwrap()
                .is_under(&zone)
        );
        assert!(zone.is_under(&zone));
        assert!(!Fqdn::parse("notcluster.local").unwrap().is_under(&zone));
        assert!(!Fqdn::parse("example.com").unwrap().is_under(&zone));
    }

    #[test]
    fn exposes_labels_without_the_root() {
        let name = Fqdn::parse("a.b.c").unwrap();
        assert_eq!(name.labels().collect::<Vec<_>>(), vec!["a", "b", "c"]);
    }

    #[test]
    fn displays_in_presentation_form() {
        assert_eq!(cluster_local().to_string(), "cluster.local.");
    }

    #[test]
    fn orders_deterministically() {
        let a = Fqdn::parse("a.cluster.local").unwrap();
        let b = Fqdn::parse("b.cluster.local").unwrap();
        assert!(a < b);
    }
}

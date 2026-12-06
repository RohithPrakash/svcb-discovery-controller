//! Error types for the controller.
//!
//! Errors are split into two families:
//!
//! * [`ConfigError`] — a malformed *user input* (an annotation, a port spec, an
//!   FQDN). These are expected during normal operation, are attributable to a
//!   specific Kubernetes object, and must never take the process down.
//! * [`Error`] — a failure of the process itself (bind failure, API connection
//!   loss, protobuf decode). These propagate to `main` and terminate the run.

use std::net::SocketAddr;

/// A rejected piece of user-supplied configuration.
///
/// Every variant carries enough context to be logged against the offending
/// object without further lookup.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// An ALPN protocol identifier was empty after trimming.
    #[error("empty ALPN protocol identifier at position {position}")]
    EmptyAlpnProtocol {
        /// Zero-based index of the offending token in the comma-separated list.
        position: usize,
    },

    /// An ALPN protocol identifier exceeded the 255-byte RFC 7301 limit.
    #[error(
        "ALPN protocol identifier {protocol:?} is {length} bytes, exceeding the 255-byte limit"
    )]
    AlpnProtocolTooLong {
        /// The offending identifier, truncated for logging.
        protocol: String,
        /// Its length in bytes.
        length: usize,
    },

    /// An ALPN protocol identifier contained a byte that cannot be represented.
    #[error("ALPN protocol identifier {protocol:?} contains invalid byte {byte:?}")]
    AlpnProtocolInvalidByte {
        /// The offending identifier.
        protocol: String,
        /// The first byte that failed validation.
        byte: char,
    },

    /// The same protocol appeared twice in one ALPN list.
    #[error("duplicate ALPN protocol identifier {protocol:?}")]
    DuplicateAlpnProtocol {
        /// The repeated identifier.
        protocol: String,
    },

    /// The ALPN list contained no protocols at all.
    #[error("ALPN list is empty")]
    EmptyAlpnList,

    /// A DNS name exceeded the 253-byte limit from RFC 1035.
    #[error("DNS name {name:?} is {length} bytes, exceeding the 253-byte limit")]
    FqdnTooLong {
        /// The offending name.
        name: String,
        /// Its length in bytes, excluding the root label.
        length: usize,
    },

    /// A single DNS label was empty or longer than 63 bytes.
    #[error("DNS label {label:?} in {name:?} must be 1..=63 bytes, found {length}")]
    InvalidDnsLabel {
        /// The offending label.
        label: String,
        /// The full name the label belongs to.
        name: String,
        /// The label's length in bytes.
        length: usize,
    },

    /// A DNS label contained a character outside the permitted set.
    #[error("DNS label {label:?} contains invalid character {character:?}")]
    InvalidDnsLabelCharacter {
        /// The offending label.
        label: String,
        /// The first character that failed validation.
        character: char,
    },

    /// One line of an `SVCB`/`HTTPS` annotation is not a valid record.
    #[error("invalid {record_type} record on line {line}: {reason}")]
    InvalidServiceBinding {
        /// `SVCB` or `HTTPS`.
        record_type: &'static str,
        /// One-based line number within the annotation.
        line: usize,
        /// What is wrong, citing the RFC rule where there is one.
        reason: String,
    },

    /// The records at one owner name break an RRset-wide rule.
    #[error("invalid {record_type} records at {owner}: {reason}")]
    InvalidServiceBindingSet {
        /// `SVCB` or `HTTPS`.
        record_type: &'static str,
        /// The owner name of the offending RRset.
        owner: String,
        /// What is wrong, citing the RFC rule where there is one.
        reason: String,
    },
}

/// A fatal error that ends the process.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The Kubernetes client could not be constructed or lost its connection.
    #[error("kubernetes client error")]
    Kube(#[from] kube::Error),

    /// A listening socket could not be bound.
    #[error("failed to bind {purpose} listener on {address}")]
    Bind {
        /// Human-readable name of the listener, e.g. `"gRPC"`.
        purpose: &'static str,
        /// The address the bind was attempted on.
        address: SocketAddr,
        /// The underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// The DNS responder could not be built, or failed to encode a response.
    #[error("DNS codec error")]
    Dns(#[from] crate::dns::DnsError),

    /// The gRPC server terminated unexpectedly.
    #[error("gRPC server error")]
    Grpc(#[from] tonic::transport::Error),

    /// The HTTP observability server terminated unexpectedly.
    #[error("HTTP server error")]
    Http(#[source] std::io::Error),

    /// A controller task panicked.
    #[error("a controller task stopped unexpectedly")]
    Task(#[source] tokio::task::JoinError),

    /// The tracing subscriber could not be installed.
    #[error("failed to install tracing subscriber: {0}")]
    Telemetry(String),
}

/// Convenience alias for fallible operations that end the process on failure.
pub type Result<T> = std::result::Result<T, Error>;

/// Renders an error together with its full source chain.
///
/// `tracing`'s `Display` formatting stops at the outermost frame, which for a
/// `kube::Error` is the useless part — the actionable detail ("connection
/// refused", "certificate expired") is two or three `source()` hops down.
#[must_use]
pub fn render_chain(error: &dyn std::error::Error) -> String {
    let mut chain = vec![error.to_string()];
    let mut source = error.source();

    while let Some(cause) = source {
        chain.push(cause.to_string());
        source = cause.source();
    }

    chain.join(": ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_errors_render_actionable_messages() {
        let cases: Vec<(ConfigError, &str)> = vec![
            (ConfigError::EmptyAlpnProtocol { position: 2 }, "position 2"),
            (
                ConfigError::AlpnProtocolTooLong {
                    protocol: "x".repeat(300),
                    length: 300,
                },
                "exceeding the 255-byte limit",
            ),
            (
                ConfigError::AlpnProtocolInvalidByte {
                    protocol: "h 3".into(),
                    byte: ' ',
                },
                "invalid byte",
            ),
            (
                ConfigError::DuplicateAlpnProtocol {
                    protocol: "h3".into(),
                },
                "duplicate ALPN protocol identifier \"h3\"",
            ),
            (ConfigError::EmptyAlpnList, "ALPN list is empty"),
            (
                ConfigError::FqdnTooLong {
                    name: "a".into(),
                    length: 999,
                },
                "exceeding the 253-byte limit",
            ),
            (
                ConfigError::InvalidDnsLabel {
                    label: String::new(),
                    name: "a..b".into(),
                    length: 0,
                },
                "must be 1..=63 bytes",
            ),
            (
                ConfigError::InvalidDnsLabelCharacter {
                    label: "a_b".into(),
                    character: '_',
                },
                "invalid character",
            ),
        ];

        for (error, expected_fragment) in cases {
            let rendered = error.to_string();
            assert!(
                rendered.contains(expected_fragment),
                "{rendered:?} should contain {expected_fragment:?}"
            );
        }
    }

    #[test]
    fn bind_error_exposes_its_source() {
        let error = Error::Bind {
            purpose: "gRPC",
            address: "0.0.0.0:8053".parse().unwrap(),
            source: std::io::Error::from(std::io::ErrorKind::AddrInUse),
        };

        assert!(error.to_string().contains("0.0.0.0:8053"));
        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn telemetry_error_carries_its_message() {
        let error = Error::Telemetry("bad filter".into());
        assert_eq!(
            error.to_string(),
            "failed to install tracing subscriber: bad filter"
        );
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn dns_errors_convert_into_fatal_errors() {
        let zone = crate::dns::DnsError::Zone {
            zone: "bad".into(),
            source: hickory_proto::ProtoError::from("nope"),
        };
        let error = Error::from(zone);

        assert_eq!(error.to_string(), "DNS codec error");
        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn http_error_renders_and_exposes_source() {
        let error = Error::Http(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        assert_eq!(error.to_string(), "HTTP server error");
        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn render_chain_walks_every_source() {
        let error = Error::Bind {
            purpose: "gRPC",
            address: "0.0.0.0:8053".parse().unwrap(),
            source: std::io::Error::from(std::io::ErrorKind::AddrInUse),
        };

        let rendered = render_chain(&error);
        assert!(rendered.starts_with("failed to bind gRPC listener on 0.0.0.0:8053: "));
        assert!(
            rendered.matches(": ").count() >= 1,
            "the source must be appended, not dropped: {rendered}"
        );
    }

    #[test]
    fn render_chain_handles_a_sourceless_error() {
        assert_eq!(
            render_chain(&Error::Telemetry("nope".into())),
            "failed to install tracing subscriber: nope"
        );
    }

    #[test]
    fn config_errors_are_comparable_and_cloneable() {
        let error = ConfigError::EmptyAlpnList;
        assert_eq!(error.clone(), error);
        assert_ne!(error, ConfigError::EmptyAlpnProtocol { position: 0 });
    }
}

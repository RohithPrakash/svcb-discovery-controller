//! `h3-discovery-controller` — automated DNS `HTTPS` (RFC 9460 type 65) records
//! for HTTP/3 Services in Kubernetes.

// Tests assert on known-good values, where an unwrap or an `assert!` failing is
// the intended signal. These lints remain in force for the shipped build, which
// is not compiled with `cfg(test)`.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod alpn;
pub mod config;
pub mod derive;
pub mod dns;
pub mod error;
pub mod fqdn;
pub mod metrics;
pub mod model;
pub mod state;
pub mod watch;

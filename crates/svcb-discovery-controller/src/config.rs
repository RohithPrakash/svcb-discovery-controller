//! Command-line and environment configuration.
//!
//! Every option is settable by flag *and* by environment variable so that the
//! Deployment manifest can express configuration as env vars — the shape
//! Kubernetes tooling (ConfigMap references, Kustomize patches) works with —
//! without giving up a usable `--help`.

use std::net::SocketAddr;

use clap::{Parser, ValueEnum};

use crate::derive::{
    DEFAULT_ALPN_ANNOTATION, DEFAULT_HTTPS_ANNOTATION, DEFAULT_SVCB_ANNOTATION, DeriveContext,
};
use crate::fqdn::Fqdn;
use crate::model::TtlPolicy;

/// How log records are formatted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    /// Line-delimited JSON, for log collectors.
    Json,
    /// Human-readable, for `kubectl logs` during development.
    Pretty,
}

/// Runtime configuration for the controller.
#[derive(Debug, Clone, Parser)]
#[command(name = "svcb-discovery-controller", version, about, long_about = None)]
pub struct Config {
    /// The cluster's DNS domain.
    #[arg(
        long,
        env = "SVCB_CLUSTER_DOMAIN",
        default_value = "cluster.local",
        value_parser = parse_fqdn
    )]
    pub cluster_domain: Fqdn,

    /// Annotation key that explicitly enables HTTP/3 discovery.
    #[arg(long, env = "SVCB_ALPN_ANNOTATION", default_value = DEFAULT_ALPN_ANNOTATION)]
    pub alpn_annotation: String,

    /// Annotation key holding RFC 9460 presentation-format `HTTPS` records.
    #[arg(long, env = "SVCB_HTTPS_ANNOTATION", default_value = DEFAULT_HTTPS_ANNOTATION)]
    pub https_annotation: String,

    /// Annotation key holding RFC 9460 presentation-format `SVCB` records.
    #[arg(long, env = "SVCB_SVCB_ANNOTATION", default_value = DEFAULT_SVCB_ANNOTATION)]
    pub svcb_annotation: String,

    /// Restrict the watch to these namespaces. Watches all namespaces if unset.
    ///
    /// Repeatable, and comma-separated so a single environment variable can
    /// carry a list: `--namespace prod --namespace staging`, `--namespace
    /// prod,staging` and `SVCB_NAMESPACE=prod,staging` are equivalent.
    ///
    /// Each namespace gets its own watch stream and its own reflector cache — a
    /// reflector `Writer` cannot be shared between streams — so keep the list to
    /// the namespaces that actually run HTTP/3 workloads. Restricting the watch
    /// does *not* by itself restrict RBAC; see `deploy/overlays/namespaced` for
    /// the Role-based install that matches.
    #[arg(long = "namespace", env = "SVCB_NAMESPACE", value_delimiter = ',')]
    pub namespaces: Vec<String>,

    /// TTL for `ClusterIP` Service records, in seconds.
    #[arg(long, env = "SVCB_TTL_CLUSTER_IP", default_value_t = 30)]
    pub ttl_cluster_ip: u32,

    /// TTL for headless and per-endpoint records, in seconds.
    #[arg(long, env = "SVCB_TTL_HEADLESS", default_value_t = 5)]
    pub ttl_headless: u32,

    /// TTL applied to negative (NODATA) answers, in seconds.
    #[arg(long, env = "SVCB_TTL_NEGATIVE", default_value_t = 5)]
    pub ttl_negative: u32,

    /// Shadow-domain label to strip from incoming query names.
    ///
    /// Leave unset for the `view`-based CoreDNS configuration, which is the
    /// shipped default. Set to `h3` for the alternate `template`-based
    /// configuration, which rewrites the query name before proxying.
    #[arg(long, env = "SVCB_SHADOW_SUFFIX")]
    pub shadow_suffix: Option<String>,

    /// Address for the gRPC server CoreDNS proxies to.
    #[arg(long, env = "SVCB_GRPC_ADDR", default_value = "0.0.0.0:8053")]
    pub grpc_addr: SocketAddr,

    /// Seconds to keep serving after `SIGTERM`, with readiness already
    /// failing, before the servers stop. Gives kube-proxy and CoreDNS time to
    /// move to another replica; keep it below the pod's termination grace
    /// period minus five seconds of shutdown grace.
    #[arg(long, env = "SVCB_DRAIN_DELAY", default_value_t = 5)]
    pub drain_delay: u64,

    /// Address for the health and metrics server.
    #[arg(long, env = "SVCB_HTTP_ADDR", default_value = "0.0.0.0:8080")]
    pub http_addr: SocketAddr,

    /// Log output format.
    #[arg(long, env = "SVCB_LOG_FORMAT", value_enum, default_value_t = LogFormat::Json)]
    pub log_format: LogFormat,

    /// Tracing filter directives, in `RUST_LOG` syntax.
    #[arg(long, env = "SVCB_LOG_FILTER", default_value = "info")]
    pub log_filter: String,
}

impl Config {
    /// Returns the TTL policy these settings describe.
    #[must_use]
    pub fn ttl_policy(&self) -> TtlPolicy {
        TtlPolicy {
            cluster_ip: self.ttl_cluster_ip,
            headless: self.ttl_headless,
        }
    }

    /// Returns the namespaces to watch, as the scopes the watch loop needs.
    ///
    /// An empty `--namespace` list means cluster-wide, which is one scope of
    /// `None` rather than zero scopes — returning an empty vector here would
    /// start no watchers at all and the controller would sit idle and ready.
    #[must_use]
    pub fn watch_scopes(&self) -> Vec<Option<String>> {
        if self.namespaces.is_empty() {
            return vec![None];
        }

        let mut scopes: Vec<String> = self.namespaces.clone();
        // A repeated namespace would otherwise open a duplicate watch stream
        // and double every event.
        scopes.sort_unstable();
        scopes.dedup();
        scopes.into_iter().map(Some).collect()
    }

    /// Returns the derivation context these settings describe.
    #[must_use]
    pub fn derive_context(&self) -> DeriveContext {
        DeriveContext {
            cluster_domain: self.cluster_domain.clone(),
            annotation: self.alpn_annotation.clone(),
            https_annotation: self.https_annotation.clone(),
            svcb_annotation: self.svcb_annotation.clone(),
            ttl: self.ttl_policy(),
        }
    }
}

/// Parses and validates a cluster domain from the command line.
fn parse_fqdn(raw: &str) -> Result<Fqdn, String> {
    Fqdn::parse(raw).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;

    /// Parses from an explicit argv, ignoring the ambient environment.
    ///
    /// `Parser::parse_from` still consults `env`, so tests only assert on values
    /// this crate's own flags set; the environment fallback is covered by
    /// `clap`'s own test suite.
    fn parse(args: &[&str]) -> Config {
        Config::parse_from(std::iter::once("svcb-discovery-controller").chain(args.iter().copied()))
    }

    #[test]
    fn the_command_definition_is_internally_consistent() {
        Config::command().debug_assert();
    }

    #[test]
    fn defaults_are_the_documented_values() {
        let config = parse(&[]);

        assert_eq!(config.cluster_domain.as_str(), "cluster.local.");
        assert_eq!(config.alpn_annotation, "dns.k8s.io/alpn");
        assert_eq!(config.https_annotation, "dns.k8s.io/https");
        assert_eq!(config.svcb_annotation, "dns.k8s.io/svcb");
        assert_eq!(config.ttl_cluster_ip, 30);
        assert_eq!(config.ttl_headless, 5);
        assert_eq!(config.grpc_addr.port(), 8053);
        assert_eq!(config.http_addr.port(), 8080);
        assert!(config.namespaces.is_empty());
        assert_eq!(
            config.shadow_suffix, None,
            "the shipped Corefile uses the view plugin, which does not rewrite names"
        );
    }

    #[test]
    fn the_ttl_policy_reflects_the_flags() {
        let config = parse(&["--ttl-cluster-ip", "120", "--ttl-headless", "2"]);
        let policy = config.ttl_policy();

        assert_eq!(policy.cluster_ip, 120);
        assert_eq!(policy.headless, 2);
    }

    #[test]
    fn the_derive_context_reflects_the_flags() {
        let config = parse(&[
            "--cluster-domain",
            "K8s.Internal",
            "--alpn-annotation",
            "example.com/alpn",
            "--https-annotation",
            "example.com/https",
            "--svcb-annotation",
            "example.com/svcb",
            "--ttl-headless",
            "1",
        ]);
        let context = config.derive_context();

        assert_eq!(context.cluster_domain.as_str(), "k8s.internal.");
        assert_eq!(context.annotation, "example.com/alpn");
        assert_eq!(context.https_annotation, "example.com/https");
        assert_eq!(context.svcb_annotation, "example.com/svcb");
        assert_eq!(context.ttl.headless, 1);
    }

    #[test]
    fn an_invalid_cluster_domain_is_rejected() {
        let error = Config::try_parse_from([
            "svcb-discovery-controller",
            "--cluster-domain",
            "not..valid",
        ])
        .unwrap_err();

        assert!(error.to_string().contains("DNS label"));
    }

    #[test]
    fn an_invalid_listen_address_is_rejected() {
        assert!(
            Config::try_parse_from(["svcb-discovery-controller", "--grpc-addr", "not-an-addr"])
                .is_err()
        );
    }

    #[test]
    fn addresses_and_the_shadow_suffix_are_configurable() {
        let config = parse(&[
            "--grpc-addr",
            "127.0.0.1:9053",
            "--http-addr",
            "127.0.0.1:9090",
            "--shadow-suffix",
            "h3",
            "--namespace",
            "prod",
        ]);

        assert_eq!(config.grpc_addr.to_string(), "127.0.0.1:9053");
        assert_eq!(config.http_addr.to_string(), "127.0.0.1:9090");
        assert_eq!(config.shadow_suffix.as_deref(), Some("h3"));
        assert_eq!(config.namespaces, vec!["prod".to_owned()]);
    }

    #[test]
    fn an_unset_namespace_list_watches_the_whole_cluster() {
        let config = parse(&[]);
        assert!(config.namespaces.is_empty());
        assert_eq!(
            config.watch_scopes(),
            vec![None],
            "one cluster-wide scope, not zero scopes — zero would start no \
             watchers and the controller would sit idle and ready"
        );
    }

    #[test]
    fn namespaces_are_accepted_repeated_or_comma_separated() {
        let repeated = parse(&["--namespace", "prod", "--namespace", "staging"]);
        let delimited = parse(&["--namespace", "prod,staging"]);

        assert_eq!(repeated.namespaces, delimited.namespaces);
        assert_eq!(
            delimited.watch_scopes(),
            vec![Some("prod".to_owned()), Some("staging".to_owned())]
        );
    }

    #[test]
    fn scopes_are_deduplicated_and_ordered() {
        let config = parse(&["--namespace", "staging,prod,staging"]);

        assert_eq!(
            config.watch_scopes(),
            vec![Some("prod".to_owned()), Some("staging".to_owned())],
            "a repeated namespace would otherwise open a duplicate watch \
             stream and double every event"
        );
    }

    #[test]
    fn the_log_format_is_selectable() {
        assert_eq!(parse(&[]).log_format, LogFormat::Json);
        assert_eq!(
            parse(&["--log-format", "pretty"]).log_format,
            LogFormat::Pretty
        );
        assert!(
            Config::try_parse_from(["svcb-discovery-controller", "--log-format", "xml"]).is_err()
        );
    }

    #[test]
    fn the_negative_ttl_is_configurable() {
        assert_eq!(parse(&[]).ttl_negative, 5);
        assert_eq!(parse(&["--ttl-negative", "30"]).ttl_negative, 30);
    }

    #[test]
    fn the_drain_delay_is_configurable() {
        assert_eq!(parse(&[]).drain_delay, 5);
        assert_eq!(parse(&["--drain-delay", "0"]).drain_delay, 0);
    }
}

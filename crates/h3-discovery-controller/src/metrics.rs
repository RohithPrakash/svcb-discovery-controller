//! Prometheus metrics, exported in the text exposition format.
//!
//! Hand-rolled on top of [`std::sync::atomic`] rather than pulled from a
//! metrics crate. The full set is a handful of counters, two gauges and one
//! histogram; a dependency would add supply-chain surface — which this project
//! scans for — in exchange for no expressiveness we need here.
//!
//! Every counter is `Relaxed`-ordered: metrics carry no happens-before
//! relationship with the data they describe, and the scrape is a snapshot
//! either way.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use crate::dns::Outcome;
use crate::state::RecordStore;

/// Upper bounds, in seconds, of the DNS latency histogram buckets.
///
/// Chosen around the `< 1ms` resolution budget so that the SLO can be read
/// straight off `h3_dns_query_duration_seconds_bucket{le="0.001"}`.
const LATENCY_BUCKETS: [f64; 7] = [0.000_1, 0.000_25, 0.000_5, 0.001, 0.002_5, 0.005, 0.01];

/// Counters and gauges describing controller behaviour.
#[derive(Debug, Default)]
pub struct Metrics {
    /// DNS queries answered with an `HTTPS` record.
    dns_answered: AtomicU64,
    /// DNS queries answered `NOERROR` with no data.
    dns_nodata: AtomicU64,
    /// DNS queries refused as out-of-zone.
    dns_refused: AtomicU64,
    /// DNS queries rejected as malformed.
    dns_formerr: AtomicU64,
    /// DNS queries for an unimplemented opcode or class.
    dns_notimp: AtomicU64,
    /// Cumulative bucket counts for query latency.
    latency_buckets: [AtomicU64; LATENCY_BUCKETS.len()],
    /// Total observations in the latency histogram.
    latency_count: AtomicU64,
    /// Sum of observed latencies, in nanoseconds.
    ///
    /// Accumulated as an integer and converted at scrape time so that repeated
    /// addition cannot drift the way a running `f64` sum would.
    latency_nanos: AtomicU64,
    /// Reconciles that published or retracted records successfully.
    reconcile_ok: AtomicU64,
    /// Reconciles rejected because the Service was misconfigured.
    reconcile_invalid: AtomicU64,
    /// Watch events received, by resource.
    service_events: AtomicU64,
    /// Watch events received for `EndpointSlice`s.
    endpoint_slice_events: AtomicU64,
    /// Watch stream restarts.
    watch_restarts: AtomicU64,
    /// Whether both reflector caches have completed their initial list.
    ready: AtomicBool,
}

impl Metrics {
    /// Creates a zeroed metric set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a DNS query and how long answering it took.
    pub fn observe_query(&self, outcome: Outcome, elapsed: Duration) {
        let counter = match outcome {
            Outcome::Answered => &self.dns_answered,
            Outcome::NoData => &self.dns_nodata,
            Outcome::Refused => &self.dns_refused,
            Outcome::FormatError => &self.dns_formerr,
            Outcome::NotImplemented => &self.dns_notimp,
        };
        counter.fetch_add(1, Ordering::Relaxed);

        let seconds = elapsed.as_secs_f64();
        for (bucket, bound) in self.latency_buckets.iter().zip(LATENCY_BUCKETS) {
            if seconds <= bound {
                bucket.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.latency_count.fetch_add(1, Ordering::Relaxed);
        self.latency_nanos.fetch_add(
            u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// Records a successful reconcile.
    pub fn observe_reconcile_ok(&self) {
        self.reconcile_ok.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a reconcile rejected for a misconfigured Service.
    pub fn observe_reconcile_invalid(&self) {
        self.reconcile_invalid.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a `Service` watch event.
    pub fn observe_service_event(&self) {
        self.service_events.fetch_add(1, Ordering::Relaxed);
    }

    /// Records an `EndpointSlice` watch event.
    pub fn observe_endpoint_slice_event(&self) {
        self.endpoint_slice_events.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a watch stream restart.
    pub fn observe_watch_restart(&self) {
        self.watch_restarts.fetch_add(1, Ordering::Relaxed);
    }

    /// Marks the controller ready once both caches have listed.
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Relaxed);
    }

    /// Returns whether the controller is ready to serve.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }

    /// Renders the Prometheus text exposition format.
    ///
    /// `store` supplies the two gauges, read at scrape time rather than
    /// mirrored into an atomic, so they cannot drift from the served state.
    #[must_use]
    pub fn render(&self, store: &RecordStore) -> String {
        let mut out = String::with_capacity(2048);

        counter(
            &mut out,
            "h3_dns_queries_total",
            "DNS queries handled, by outcome.",
            &[
                ("answered", self.dns_answered.load(Ordering::Relaxed)),
                ("nodata", self.dns_nodata.load(Ordering::Relaxed)),
                ("refused", self.dns_refused.load(Ordering::Relaxed)),
                ("formerr", self.dns_formerr.load(Ordering::Relaxed)),
                ("notimp", self.dns_notimp.load(Ordering::Relaxed)),
            ],
            "outcome",
        );

        let _ = writeln!(
            out,
            "# HELP h3_dns_query_duration_seconds Time spent resolving a DNS query.\n\
             # TYPE h3_dns_query_duration_seconds histogram"
        );
        for (bucket, bound) in self.latency_buckets.iter().zip(LATENCY_BUCKETS) {
            let _ = writeln!(
                out,
                "h3_dns_query_duration_seconds_bucket{{le=\"{bound}\"}} {}",
                bucket.load(Ordering::Relaxed)
            );
        }
        let count = self.latency_count.load(Ordering::Relaxed);
        let nanos = self.latency_nanos.load(Ordering::Relaxed);
        #[expect(
            clippy::cast_precision_loss,
            reason = "a Prometheus sum is f64 by definition; nanosecond totals stay well inside its exact-integer range"
        )]
        let sum = nanos as f64 / 1e9;
        let _ = writeln!(
            out,
            "h3_dns_query_duration_seconds_bucket{{le=\"+Inf\"}} {count}"
        );
        let _ = writeln!(out, "h3_dns_query_duration_seconds_sum {sum}");
        let _ = writeln!(out, "h3_dns_query_duration_seconds_count {count}");

        counter(
            &mut out,
            "h3_reconcile_total",
            "Reconciles performed, by result.",
            &[
                ("ok", self.reconcile_ok.load(Ordering::Relaxed)),
                ("invalid", self.reconcile_invalid.load(Ordering::Relaxed)),
            ],
            "result",
        );

        counter(
            &mut out,
            "h3_watch_events_total",
            "Watch events received, by resource.",
            &[
                ("service", self.service_events.load(Ordering::Relaxed)),
                (
                    "endpointslice",
                    self.endpoint_slice_events.load(Ordering::Relaxed),
                ),
            ],
            "resource",
        );

        gauge(
            &mut out,
            "h3_watch_restarts_total",
            "Watch streams that have been re-established.",
            self.watch_restarts.load(Ordering::Relaxed),
        );
        gauge(
            &mut out,
            "h3_records",
            "DNS HTTPS records currently published.",
            store.len() as u64,
        );
        gauge(
            &mut out,
            "h3_owner_services",
            "Services currently publishing records.",
            store.owner_count() as u64,
        );
        gauge(
            &mut out,
            "h3_ready",
            "1 when both reflector caches have completed their initial list.",
            u64::from(self.is_ready()),
        );

        out
    }
}

/// Writes a labelled counter family.
fn counter(out: &mut String, name: &str, help: &str, series: &[(&str, u64)], label: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} counter");
    for (value, count) in series {
        let _ = writeln!(out, "{name}{{{label}=\"{value}\"}} {count}");
    }
}

/// Writes a single unlabelled gauge.
fn gauge(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} gauge");
    let _ = writeln!(out, "{name} {value}");
}

/// Shared handle to the process-wide metric set.
pub type SharedMetrics = Arc<Metrics>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alpn::AlpnList;
    use crate::fqdn::Fqdn;
    use crate::model::{H3Record, OwnerKey, RecordKind, RecordSet, TtlPolicy};

    fn line<'a>(rendered: &'a str, prefix: &str) -> &'a str {
        rendered
            .lines()
            .find(|line| line.starts_with(prefix))
            .unwrap_or_else(|| panic!("no line starting with {prefix:?} in:\n{rendered}"))
    }

    fn populated_store() -> RecordStore {
        let store = RecordStore::new();
        let mut desired = RecordSet::new();
        desired.insert(
            Fqdn::parse("api.prod.svc.cluster.local").unwrap(),
            H3Record::new(
                AlpnList::parse("h3").unwrap(),
                RecordKind::ClusterIp,
                &TtlPolicy::default(),
            ),
        );
        store.apply(&OwnerKey::new("prod", "api"), desired);
        store
    }

    #[test]
    fn starts_at_zero_and_not_ready() {
        let metrics = Metrics::new();
        let rendered = metrics.render(&RecordStore::new());

        assert!(!metrics.is_ready());
        assert_eq!(line(&rendered, "h3_ready "), "h3_ready 0");
        assert_eq!(line(&rendered, "h3_records "), "h3_records 0");
        assert_eq!(
            line(&rendered, "h3_dns_queries_total{outcome=\"answered\"}"),
            "h3_dns_queries_total{outcome=\"answered\"} 0"
        );
    }

    #[test]
    fn counts_each_dns_outcome_separately() {
        let metrics = Metrics::new();
        metrics.observe_query(Outcome::Answered, Duration::from_micros(50));
        metrics.observe_query(Outcome::Answered, Duration::from_micros(50));
        metrics.observe_query(Outcome::NoData, Duration::from_micros(50));
        metrics.observe_query(Outcome::Refused, Duration::from_micros(50));
        metrics.observe_query(Outcome::FormatError, Duration::from_micros(50));
        metrics.observe_query(Outcome::NotImplemented, Duration::from_micros(50));

        let rendered = metrics.render(&RecordStore::new());
        for (outcome, expected) in [
            ("answered", 2),
            ("nodata", 1),
            ("refused", 1),
            ("formerr", 1),
            ("notimp", 1),
        ] {
            assert_eq!(
                line(
                    &rendered,
                    &format!("h3_dns_queries_total{{outcome=\"{outcome}\"}}")
                ),
                format!("h3_dns_queries_total{{outcome=\"{outcome}\"}} {expected}")
            );
        }
    }

    #[test]
    fn latency_histogram_buckets_are_cumulative() {
        let metrics = Metrics::new();
        metrics.observe_query(Outcome::Answered, Duration::from_nanos(50)); // 0.00000005s
        metrics.observe_query(Outcome::Answered, Duration::from_micros(600)); // 0.0006s
        metrics.observe_query(Outcome::Answered, Duration::from_millis(50)); // over +Inf bound

        let rendered = metrics.render(&RecordStore::new());

        // Only the 50ns sample is under 0.0001s.
        assert!(
            line(
                &rendered,
                "h3_dns_query_duration_seconds_bucket{le=\"0.0001\"}"
            )
            .ends_with(" 1")
        );
        // 50ns and 600us are both under 0.001s — this is the SLO bucket.
        assert!(
            line(
                &rendered,
                "h3_dns_query_duration_seconds_bucket{le=\"0.001\"}"
            )
            .ends_with(" 2")
        );
        // Everything lands in +Inf.
        assert!(
            line(
                &rendered,
                "h3_dns_query_duration_seconds_bucket{le=\"+Inf\"}"
            )
            .ends_with(" 3")
        );
        assert!(line(&rendered, "h3_dns_query_duration_seconds_count").ends_with(" 3"));
    }

    #[test]
    fn latency_sum_is_reported_in_seconds() {
        let metrics = Metrics::new();
        metrics.observe_query(Outcome::Answered, Duration::from_millis(1));
        metrics.observe_query(Outcome::Answered, Duration::from_millis(3));

        let rendered = metrics.render(&RecordStore::new());
        assert_eq!(
            line(&rendered, "h3_dns_query_duration_seconds_sum"),
            "h3_dns_query_duration_seconds_sum 0.004"
        );
    }

    #[test]
    fn an_absurd_latency_saturates_rather_than_wrapping() {
        let metrics = Metrics::new();
        metrics.observe_query(Outcome::Answered, Duration::from_secs(u64::MAX / 1_000));

        let rendered = metrics.render(&RecordStore::new());
        assert!(line(&rendered, "h3_dns_query_duration_seconds_count").ends_with(" 1"));
    }

    #[test]
    fn counts_reconciles_and_watch_events() {
        let metrics = Metrics::new();
        metrics.observe_reconcile_ok();
        metrics.observe_reconcile_ok();
        metrics.observe_reconcile_invalid();
        metrics.observe_service_event();
        metrics.observe_endpoint_slice_event();
        metrics.observe_endpoint_slice_event();
        metrics.observe_watch_restart();

        let rendered = metrics.render(&RecordStore::new());
        assert!(line(&rendered, "h3_reconcile_total{result=\"ok\"}").ends_with(" 2"));
        assert!(line(&rendered, "h3_reconcile_total{result=\"invalid\"}").ends_with(" 1"));
        assert!(line(&rendered, "h3_watch_events_total{resource=\"service\"}").ends_with(" 1"));
        assert!(
            line(
                &rendered,
                "h3_watch_events_total{resource=\"endpointslice\"}"
            )
            .ends_with(" 2")
        );
        assert!(line(&rendered, "h3_watch_restarts_total ").ends_with(" 1"));
    }

    #[test]
    fn gauges_read_through_to_the_store() {
        let metrics = Metrics::new();
        metrics.set_ready(true);
        let rendered = metrics.render(&populated_store());

        assert_eq!(line(&rendered, "h3_records "), "h3_records 1");
        assert_eq!(line(&rendered, "h3_owner_services "), "h3_owner_services 1");
        assert_eq!(line(&rendered, "h3_ready "), "h3_ready 1");

        metrics.set_ready(false);
        assert!(!metrics.is_ready());
    }

    #[test]
    fn every_family_declares_help_and_type() {
        let rendered = Metrics::new().render(&RecordStore::new());
        for family in [
            "h3_dns_queries_total",
            "h3_dns_query_duration_seconds",
            "h3_reconcile_total",
            "h3_watch_events_total",
            "h3_watch_restarts_total",
            "h3_records",
            "h3_owner_services",
            "h3_ready",
        ] {
            assert!(
                rendered.contains(&format!("# HELP {family} ")),
                "missing HELP for {family}"
            );
            assert!(
                rendered.contains(&format!("# TYPE {family} ")),
                "missing TYPE for {family}"
            );
        }
    }
}

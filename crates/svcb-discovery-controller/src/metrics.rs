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

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::dns::Outcome;
use crate::model::OwnerKey;
use crate::state::RecordStore;

/// Upper bounds, in seconds, of the DNS latency histogram buckets.
///
/// Chosen around the `< 1ms` resolution budget so that the SLO can be read
/// straight off `svcb_dns_query_duration_seconds_bucket{le="0.001"}`. The
/// microsecond buckets cover where queries actually land (a few µs in
/// process), so a regression is visible long before it threatens the budget.
const LATENCY_BUCKETS: [f64; 13] = [
    0.000_001,
    0.000_002_5,
    0.000_005,
    0.000_01,
    0.000_025,
    0.000_05,
    0.000_1,
    0.000_25,
    0.000_5,
    0.001,
    0.002_5,
    0.005,
    0.01,
];

/// Readiness states held in [`Metrics::ready`].
const NOT_READY: u8 = 0;
const READY: u8 = 1;
const DRAINING: u8 = 2;

/// Counters and gauges describing controller behaviour.
#[derive(Debug, Default)]
pub struct Metrics {
    /// DNS queries answered with `HTTPS` or `SVCB` records.
    dns_answered: AtomicU64,
    /// DNS queries answered `NOERROR` with no data.
    dns_nodata: AtomicU64,
    /// DNS queries refused as out-of-zone.
    dns_refused: AtomicU64,
    /// DNS queries rejected as malformed.
    dns_formerr: AtomicU64,
    /// DNS queries for an unimplemented opcode or class.
    dns_notimp: AtomicU64,
    /// Per-bucket (non-cumulative) query latency counts, summed at render time
    /// so a query touches one bucket rather than every bucket above it.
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
    /// Errors yielded by a watch stream, each retried with backoff.
    watch_errors: AtomicU64,
    /// Readiness: `NOT_READY`, `READY` or `DRAINING`. One atomic rather than
    /// two flags, so a late "ready" from the watch loop cannot overwrite
    /// "draining" between a check and a store.
    ready: AtomicU8,
    /// Unix time, in seconds, of the last event any watch stream delivered.
    last_watch_event: AtomicU64,
    /// Services whose configuration is currently rejected.
    invalid_services: Mutex<BTreeSet<OwnerKey>>,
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
        if let Some(bucket) = self
            .latency_buckets
            .iter()
            .zip(LATENCY_BUCKETS)
            .find_map(|(bucket, bound)| (seconds <= bound).then_some(bucket))
        {
            bucket.fetch_add(1, Ordering::Relaxed);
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

    /// Records a watch stream error, which is retried rather than fatal.
    pub fn observe_watch_error(&self) {
        self.watch_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Records that a watch stream delivered an event just now.
    pub fn observe_watch_event(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        self.last_watch_event.store(now, Ordering::Relaxed);
    }

    /// Marks `owner`'s configuration as rejected or accepted.
    ///
    /// Exported per Service so an alert can name the Service whose records
    /// were withdrawn, which a log line or an aggregate counter cannot.
    pub fn set_service_invalid(&self, owner: &OwnerKey, invalid: bool) {
        let mut services = self
            .invalid_services
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if invalid {
            services.insert(owner.clone());
        } else {
            services.remove(owner);
        }
    }

    /// Forgets rejected Services that are no longer live, after a relist
    /// retracted them without a `Delete` event.
    pub fn retain_invalid(&self, live: &BTreeSet<OwnerKey>) {
        self.invalid_services
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|owner| live.contains(owner));
    }

    /// Marks the controller ready once both caches have listed. Has no
    /// effect once draining has begun.
    pub fn mark_ready(&self) {
        let _ = self
            .ready
            .compare_exchange(NOT_READY, READY, Ordering::Relaxed, Ordering::Relaxed);
    }

    /// Fails readiness for good: the process is shutting down.
    pub fn begin_draining(&self) {
        self.ready.store(DRAINING, Ordering::Relaxed);
    }

    /// Returns whether the controller is ready to serve.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed) == READY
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
            "svcb_dns_queries_total",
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

        self.render_latency(&mut out);

        counter(
            &mut out,
            "svcb_reconcile_total",
            "Reconciles performed, by result.",
            &[
                ("ok", self.reconcile_ok.load(Ordering::Relaxed)),
                ("invalid", self.reconcile_invalid.load(Ordering::Relaxed)),
            ],
            "result",
        );

        counter(
            &mut out,
            "svcb_watch_events_total",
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

        scalar(
            &mut out,
            "counter",
            "svcb_watch_restarts_total",
            "Watch streams that have been re-established.",
            self.watch_restarts.load(Ordering::Relaxed),
        );
        scalar(
            &mut out,
            "counter",
            "svcb_watch_errors_total",
            "Watch stream errors, each retried with backoff instead of ending the process.",
            self.watch_errors.load(Ordering::Relaxed),
        );
        scalar(
            &mut out,
            "gauge",
            "svcb_records",
            "Names with published HTTPS or SVCB records.",
            store.len() as u64,
        );
        scalar(
            &mut out,
            "gauge",
            "svcb_owner_services",
            "Services currently publishing records.",
            store.owner_count() as u64,
        );
        scalar(
            &mut out,
            "gauge",
            "svcb_ready",
            "1 when both reflector caches have completed their initial list.",
            u64::from(self.is_ready()),
        );
        scalar(
            &mut out,
            "gauge",
            "svcb_last_watch_event_timestamp_seconds",
            "Unix time of the last Service or EndpointSlice event. It stands still on a quiet cluster, so alert on it only together with svcb_watch_errors_total rising.",
            self.last_watch_event.load(Ordering::Relaxed),
        );

        self.render_invalid_services(&mut out);

        out
    }
}

impl Metrics {
    /// Writes the DNS latency histogram.
    fn render_latency(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "# HELP svcb_dns_query_duration_seconds Time spent resolving a DNS query.\n\
             # TYPE svcb_dns_query_duration_seconds histogram"
        );
        let mut cumulative = 0_u64;
        for (bucket, bound) in self.latency_buckets.iter().zip(LATENCY_BUCKETS) {
            cumulative = cumulative.saturating_add(bucket.load(Ordering::Relaxed));
            let _ = writeln!(
                out,
                "svcb_dns_query_duration_seconds_bucket{{le=\"{bound}\"}} {cumulative}"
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
            "svcb_dns_query_duration_seconds_bucket{{le=\"+Inf\"}} {count}"
        );
        let _ = writeln!(out, "svcb_dns_query_duration_seconds_sum {sum}");
        let _ = writeln!(out, "svcb_dns_query_duration_seconds_count {count}");
    }

    /// Writes one `svcb_service_config_invalid` series per rejected Service.
    fn render_invalid_services(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "# HELP svcb_service_config_invalid 1 for each Service whose records are withdrawn because its configuration is rejected.\n\
             # TYPE svcb_service_config_invalid gauge"
        );
        let invalid = self
            .invalid_services
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for owner in invalid.iter() {
            let _ = writeln!(
                out,
                "svcb_service_config_invalid{{namespace=\"{}\",name=\"{}\"}} 1",
                owner.namespace, owner.name
            );
        }
        drop(invalid);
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

/// Writes a single unlabelled metric of `kind` (`counter` or `gauge`).
fn scalar(out: &mut String, kind: &str, name: &str, help: &str, value: u64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
    let _ = writeln!(out, "{name} {value}");
}

/// Shared handle to the process-wide metric set.
pub type SharedMetrics = Arc<Metrics>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alpn::AlpnList;
    use crate::fqdn::Fqdn;
    use crate::model::{OwnerKey, RecordKind, RecordSet, SvcRecord, TtlPolicy};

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
            SvcRecord::new(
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
        assert_eq!(line(&rendered, "svcb_ready "), "svcb_ready 0");
        assert_eq!(line(&rendered, "svcb_records "), "svcb_records 0");
        assert_eq!(
            line(&rendered, "svcb_dns_queries_total{outcome=\"answered\"}"),
            "svcb_dns_queries_total{outcome=\"answered\"} 0"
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
                    &format!("svcb_dns_queries_total{{outcome=\"{outcome}\"}}")
                ),
                format!("svcb_dns_queries_total{{outcome=\"{outcome}\"}} {expected}")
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
                "svcb_dns_query_duration_seconds_bucket{le=\"0.0001\"}"
            )
            .ends_with(" 1")
        );
        // 50ns and 600us are both under 0.001s — this is the SLO bucket.
        assert!(
            line(
                &rendered,
                "svcb_dns_query_duration_seconds_bucket{le=\"0.001\"}"
            )
            .ends_with(" 2")
        );
        // Everything lands in +Inf.
        assert!(
            line(
                &rendered,
                "svcb_dns_query_duration_seconds_bucket{le=\"+Inf\"}"
            )
            .ends_with(" 3")
        );
        assert!(line(&rendered, "svcb_dns_query_duration_seconds_count").ends_with(" 3"));
    }

    #[test]
    fn latency_sum_is_reported_in_seconds() {
        let metrics = Metrics::new();
        metrics.observe_query(Outcome::Answered, Duration::from_millis(1));
        metrics.observe_query(Outcome::Answered, Duration::from_millis(3));

        let rendered = metrics.render(&RecordStore::new());
        assert_eq!(
            line(&rendered, "svcb_dns_query_duration_seconds_sum"),
            "svcb_dns_query_duration_seconds_sum 0.004"
        );
    }

    #[test]
    fn an_absurd_latency_saturates_rather_than_wrapping() {
        let metrics = Metrics::new();
        metrics.observe_query(Outcome::Answered, Duration::from_secs(u64::MAX / 1_000));

        let rendered = metrics.render(&RecordStore::new());
        assert!(line(&rendered, "svcb_dns_query_duration_seconds_count").ends_with(" 1"));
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
        assert!(line(&rendered, "svcb_reconcile_total{result=\"ok\"}").ends_with(" 2"));
        assert!(line(&rendered, "svcb_reconcile_total{result=\"invalid\"}").ends_with(" 1"));
        assert!(line(&rendered, "svcb_watch_events_total{resource=\"service\"}").ends_with(" 1"));
        assert!(
            line(
                &rendered,
                "svcb_watch_events_total{resource=\"endpointslice\"}"
            )
            .ends_with(" 2")
        );
        assert!(line(&rendered, "svcb_watch_restarts_total ").ends_with(" 1"));
    }

    #[test]
    fn gauges_read_through_to_the_store() {
        let metrics = Metrics::new();
        metrics.mark_ready();
        let rendered = metrics.render(&populated_store());

        assert_eq!(line(&rendered, "svcb_records "), "svcb_records 1");
        assert_eq!(
            line(&rendered, "svcb_owner_services "),
            "svcb_owner_services 1"
        );
        assert_eq!(line(&rendered, "svcb_ready "), "svcb_ready 1");
    }

    #[test]
    fn draining_cannot_be_overwritten_by_a_late_ready() {
        let metrics = Metrics::new();
        metrics.mark_ready();
        metrics.begin_draining();
        metrics.mark_ready();
        assert!(!metrics.is_ready());
    }

    #[test]
    fn every_family_declares_help_and_type() {
        let rendered = Metrics::new().render(&RecordStore::new());
        for family in [
            "svcb_dns_queries_total",
            "svcb_dns_query_duration_seconds",
            "svcb_reconcile_total",
            "svcb_watch_events_total",
            "svcb_watch_restarts_total",
            "svcb_records",
            "svcb_owner_services",
            "svcb_ready",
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

    #[test]
    fn latency_buckets_render_cumulatively_from_single_increments() {
        let metrics = Metrics::new();
        metrics.observe_query(Outcome::Answered, Duration::from_micros(3));
        metrics.observe_query(Outcome::Answered, Duration::from_micros(300));
        metrics.observe_query(Outcome::Answered, Duration::from_millis(50));
        let rendered = metrics.render(&RecordStore::new());

        assert!(rendered.contains("svcb_dns_query_duration_seconds_bucket{le=\"0.000001\"} 0"));
        assert!(rendered.contains("svcb_dns_query_duration_seconds_bucket{le=\"0.000005\"} 1"));
        assert!(rendered.contains("svcb_dns_query_duration_seconds_bucket{le=\"0.0005\"} 2"));
        assert!(rendered.contains("svcb_dns_query_duration_seconds_bucket{le=\"0.01\"} 2"));
        assert!(rendered.contains("svcb_dns_query_duration_seconds_bucket{le=\"+Inf\"} 3"));
    }

    #[test]
    fn invalid_services_are_listed_by_name_until_fixed() {
        let metrics = Metrics::new();
        let owner = OwnerKey::new("prod", "api");
        metrics.set_service_invalid(&owner, true);
        let rendered = metrics.render(&RecordStore::new());
        assert!(
            rendered.contains("svcb_service_config_invalid{namespace=\"prod\",name=\"api\"} 1")
        );

        metrics.set_service_invalid(&owner, false);
        let rendered = metrics.render(&RecordStore::new());
        assert!(!rendered.contains("svcb_service_config_invalid{"));
    }

    #[test]
    fn watch_events_advance_the_staleness_timestamp() {
        let metrics = Metrics::new();
        metrics.observe_watch_event();
        let rendered = metrics.render(&RecordStore::new());
        let value: u64 = line(&rendered, "svcb_last_watch_event_timestamp_seconds ")
            .rsplit(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(value > 1_700_000_000);
    }
}

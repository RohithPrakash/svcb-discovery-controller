//! The control plane: watching `Service` and `EndpointSlice`, and keeping the
//! record store in sync with them.
//!
//! # Why raw watchers rather than `Controller`
//!
//! Records must be retracted the moment a `Delete` event arrives.
//! [`kube::runtime::Controller`] resolves each trigger against its reflector
//! cache and skips the reconcile when the object is already gone, so deletions
//! would be dropped unless every matching Service carried a finalizer. Blocking
//! Service deletion on our own liveness is a poor trade for a DNS cache, so the
//! watch streams are consumed directly instead.
//!
//! # The single reconcile path
//!
//! Every event — a Service create, an annotation edit, a Service delete, an
//! `EndpointSlice` update, a scale-down, a ready→unready transition — funnels
//! into [`Reconciler::reconcile`] for the owning Service, which recomputes that
//! Service's records from scratch and hands the result to
//! [`RecordStore::apply`]. There is no incremental-update path to get wrong.

use std::collections::BTreeSet;
use std::sync::Arc;

use futures::{FutureExt as _, Stream, StreamExt as _, TryStreamExt as _};
use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::runtime::reflector::{ObjectRef, Store};
use kube::runtime::{WatchStreamExt as _, reflector, watcher};
use kube::{Api, Client, Resource};

use crate::config::Config;
use crate::derive::{DeriveContext, derive_records, owner_key};
use crate::index::SliceIndex;
use crate::metrics::SharedMetrics;
use crate::model::OwnerKey;
use crate::state::RecordStore;

/// The reflector caches for one resource kind.
///
/// Cluster scope is a single cache. Namespace scope is one cache per watched
/// namespace, because a reflector `Writer` is consumed by the stream it feeds
/// and cannot be shared between them.
///
/// Lookups probe each cache in turn. That is a hash miss per non-matching
/// namespace, and the list is the operator's own `--namespace` argument, so it
/// is short by construction.
#[derive(Clone)]
pub struct Caches<K: 'static + Resource + Clone>
where
    K::DynamicType: std::hash::Hash + Eq + Clone + Default,
{
    /// One cache per watched scope.
    stores: Vec<Store<K>>,
}

impl<K: 'static + Resource + Clone> std::fmt::Debug for Caches<K>
where
    K::DynamicType: std::hash::Hash + Eq + Clone + Default,
{
    /// Reports only the number of caches: `Store` has no `Debug` bound we can
    /// satisfy generically, and the contents would be unreadable anyway.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Caches")
            .field("scopes", &self.stores.len())
            .finish()
    }
}

impl<K: 'static + Resource + Clone> Caches<K>
where
    K::DynamicType: std::hash::Hash + Eq + Clone + Default,
{
    /// Bundles the per-scope caches.
    #[must_use]
    pub fn new(stores: Vec<Store<K>>) -> Self {
        Self { stores }
    }

    /// Returns the object `reference` names, from whichever cache holds it.
    #[must_use]
    pub fn get(&self, reference: &ObjectRef<K>) -> Option<Arc<K>> {
        self.stores.iter().find_map(|store| store.get(reference))
    }

    /// Returns every cached object across all scopes.
    #[must_use]
    pub fn state(&self) -> Vec<Arc<K>> {
        self.stores.iter().flat_map(Store::state).collect()
    }

    /// Returns `true` once every cache has completed its initial list.
    ///
    /// A non-blocking check: the main loop calls it after each event, so that
    /// readiness follows the resync that publishes records rather than racing it.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.stores
            .iter()
            .all(|store| matches!(store.wait_until_ready().now_or_never(), Some(Ok(()))))
    }
}

/// Recomputes and publishes records from the reflector caches.
#[derive(Debug, Clone)]
pub struct Reconciler {
    /// Caches of watched Services, one per scope.
    services: Caches<Service>,
    /// Caches of watched `EndpointSlice`s, one per scope.
    endpoint_slices: Caches<EndpointSlice>,
    /// Service-name index over those caches.
    slice_index: Arc<SliceIndex>,
    /// The published records.
    records: Arc<RecordStore>,
    /// Counters.
    metrics: SharedMetrics,
    /// Cluster domain, annotation key and TTLs.
    context: DeriveContext,
}

impl Reconciler {
    /// Builds a reconciler over two reflector caches.
    #[must_use]
    pub fn new(
        services: Caches<Service>,
        endpoint_slices: Caches<EndpointSlice>,
        slice_index: Arc<SliceIndex>,
        records: Arc<RecordStore>,
        metrics: SharedMetrics,
        context: DeriveContext,
    ) -> Self {
        Self {
            services,
            endpoint_slices,
            slice_index,
            records,
            metrics,
            context,
        }
    }

    /// Recomputes every record owned by `owner`.
    ///
    /// A Service missing from the cache — deleted, or filtered out of the watch
    /// — has all of its records retracted. A Service that fails validation is
    /// also retracted rather than left at its previous value: continuing to
    /// serve records the operator has since made invalid would be worse than
    /// serving none.
    pub fn reconcile(&self, owner: &OwnerKey) {
        let reference = ObjectRef::<Service>::new(&owner.name).within(&owner.namespace);

        let Some(service) = self.services.get(&reference) else {
            self.metrics.set_service_invalid(owner, false);
            let removed = self.records.remove_owner(owner);
            if removed > 0 {
                tracing::info!(%owner, removed, "retracted records for a departed Service");
            }
            return;
        };

        // One hash lookup for the names, then one cache lookup each — linear in
        // this Service's own slices rather than in every slice in the cluster.
        // The `Arc`s go to `derive_records` as-is; nothing is deep-copied.
        //
        // A name the index knows but the cache has already dropped is skipped
        // rather than treated as an error: the two are updated from the same
        // event stream, so any skew is momentary and self-correcting.
        let slices: Vec<Arc<EndpointSlice>> = self
            .slice_index
            .slice_names(owner)
            .iter()
            .filter_map(|name| {
                self.endpoint_slices
                    .get(&ObjectRef::<EndpointSlice>::new(name).within(&owner.namespace))
            })
            .collect();

        match derive_records(&service, &slices, &self.context) {
            Ok(desired) => {
                let stats = self.records.apply(owner, desired);
                self.metrics.observe_reconcile_ok();
                self.metrics.set_service_invalid(owner, false);

                if !stats.is_noop() {
                    tracing::info!(
                        %owner,
                        added = stats.added,
                        updated = stats.updated,
                        removed = stats.removed,
                        "published records"
                    );
                }
            }
            Err(error) => {
                self.metrics.observe_reconcile_invalid();
                self.metrics.set_service_invalid(owner, true);
                let removed = self.records.remove_owner(owner);
                tracing::warn!(
                    %owner,
                    %error,
                    removed,
                    "Service's DNS record configuration is invalid; records retracted"
                );
            }
        }
    }

    /// Recomputes every Service and retracts owners that no longer exist.
    ///
    /// Run after a watch relist. A Service deleted while the watch was
    /// disconnected produces no `Delete` event, so its records would otherwise
    /// be served indefinitely.
    pub fn resync(&self) {
        // Rebuild the index first: incremental maintenance cannot survive a
        // relist, because a slice deleted while the watch was disconnected
        // produces no `Delete` event to remove it.
        let cached = self.endpoint_slices.state();
        self.slice_index.rebuild(cached.iter().map(AsRef::as_ref));

        let live: BTreeSet<OwnerKey> = self
            .services
            .state()
            .iter()
            .filter_map(|service| owner_key(service))
            .collect();

        for owner in &live {
            self.reconcile(owner);
        }

        let retracted = self.records.retain_owners(&live);
        self.metrics.retain_invalid(&live);
        tracing::info!(
            services = live.len(),
            retracted,
            records = self.records.len(),
            indexed_slices = self.slice_index.len(),
            "resynchronised after a watch relist"
        );
    }

    /// Resyncs once every cache has listed.
    ///
    /// Each stream ends its list with `InitDone`, so at startup there are two
    /// per scope. Resyncing on each would recompute the whole cluster that
    /// many times, mostly against caches that are still empty; waiting for the
    /// last one does it once. A later relist of a single stream finds every
    /// cache ready and resyncs straight away.
    fn resync_if_synced(&self) {
        if self.caches_synced() {
            self.resync();
        }
    }

    /// Returns `true` once every Service and EndpointSlice cache has listed.
    fn caches_synced(&self) -> bool {
        self.services.is_ready() && self.endpoint_slices.is_ready()
    }

    /// Applies a `Service` watch event.
    fn on_service_event(&self, event: &watcher::Event<Service>) {
        self.metrics.observe_service_event();

        match event {
            watcher::Event::Apply(service) | watcher::Event::Delete(service) => {
                if let Some(owner) = owner_key(service) {
                    self.reconcile(&owner);
                }
            }
            // During a (re)list the reflector buffers objects and only swaps
            // them into the store at `InitDone`, so a reconcile here would read
            // the old store. The resync at `InitDone` covers every object.
            watcher::Event::InitApply(_) => {}
            watcher::Event::Init => {
                self.metrics.observe_watch_restart();
                tracing::info!("Service watch (re)started");
            }
            watcher::Event::InitDone => self.resync_if_synced(),
        }
    }

    /// Applies an `EndpointSlice` watch event.
    fn on_endpoint_slice_event(&self, event: &watcher::Event<EndpointSlice>) {
        self.metrics.observe_endpoint_slice_event();

        // The index is updated before reconciling, and it — not the object's
        // label — decides which owners are affected. That is what makes a
        // relabelled slice correct: `apply` returns both the new owner and the
        // one it was taken from, so the old Service stops publishing a pod
        // record it no longer backs.
        let affected = match event {
            watcher::Event::Apply(slice) => self.slice_index.apply(slice),
            // See `on_service_event`: the resync at `InitDone` rebuilds the
            // index from the new store.
            watcher::Event::InitApply(_) => Vec::new(),
            watcher::Event::Delete(slice) => self.slice_index.remove(slice),
            watcher::Event::Init => {
                self.metrics.observe_watch_restart();
                tracing::info!("EndpointSlice watch (re)started");
                Vec::new()
            }
            watcher::Event::InitDone => {
                self.resync_if_synced();
                Vec::new()
            }
        };

        for owner in &affected {
            self.reconcile(owner);
        }
    }
}

/// An event from either watch stream.
#[derive(Debug)]
enum Trigger {
    /// A `Service` changed.
    Service(Box<watcher::Event<Service>>),
    /// An `EndpointSlice` changed.
    EndpointSlice(Box<watcher::Event<EndpointSlice>>),
}

/// Watches both resources until the process is asked to stop.
///
/// Watch errors are never fatal. [`mod@watcher`] yields every failure (an API
/// server restart, a `410 Gone` on resume, a dropped connection) as an item and
/// recovers on the next poll; `default_backoff` spaces those polls out. Ending
/// the process instead would take both replicas down together, since they see
/// the same API server failures at the same moment, and leave CoreDNS with no
/// upstream at all. Records keep being served from the last known state, and a
/// recovered watch surfaces as `Init` and a resync.
pub async fn run(
    client: Client,
    config: &Config,
    records: Arc<RecordStore>,
    metrics: SharedMetrics,
) {
    let scopes = config.watch_scopes();

    let mut service_stores = Vec::with_capacity(scopes.len());
    let mut slice_stores = Vec::with_capacity(scopes.len());
    let mut streams: Vec<TriggerStream> = Vec::with_capacity(scopes.len() * 2);

    // The caches hold every Service and EndpointSlice in scope, not just the
    // HTTP/3 ones, so strip what derivation never reads before it is stored:
    // `managedFields` and annotations such as kubectl's last-applied copy of
    // the whole object can outweigh the rest of it.
    let context = config.derive_context();
    let wanted = context.annotation_keys().map(str::to_owned);

    // One watch stream, and one reflector cache, per scope and resource. The
    // cluster-wide case is simply the single scope `None`.
    for scope in &scopes {
        let wanted = wanted.clone();
        let (services, service_writer) = reflector::store::<Service>();
        let (slices, slice_writer) = reflector::store::<EndpointSlice>();

        let service_api: Api<Service> = scoped(&client, scope.as_deref());
        let slice_api: Api<EndpointSlice> = scoped(&client, scope.as_deref());

        // Boxed because the watch streams are `!Unpin` and have distinct
        // concrete types; `select_all` needs one uniform, `Unpin` type.
        streams.push(Box::pin(
            watcher(service_api, watcher::Config::default())
                .default_backoff()
                .modify(move |service: &mut Service| {
                    service.metadata.managed_fields = None;
                    if let Some(annotations) = service.metadata.annotations.as_mut() {
                        annotations.retain(|key, _| wanted.contains(key));
                    }
                })
                .reflect(service_writer)
                .map_ok(|event| Trigger::Service(Box::new(event))),
        ));
        streams.push(Box::pin(
            watcher(slice_api, watcher::Config::default())
                .default_backoff()
                .modify(|slice: &mut EndpointSlice| {
                    slice.metadata.managed_fields = None;
                    slice.metadata.annotations = None;
                })
                .reflect(slice_writer)
                .map_ok(|event| Trigger::EndpointSlice(Box::new(event))),
        ));

        service_stores.push(services);
        slice_stores.push(slices);
    }

    let services = Caches::new(service_stores);
    let endpoint_slices = Caches::new(slice_stores);

    let reconciler = Reconciler::new(
        services.clone(),
        endpoint_slices.clone(),
        Arc::new(SliceIndex::new()),
        records,
        Arc::clone(&metrics),
        config.derive_context(),
    );

    tracing::info!(
        scopes = scopes.len(),
        namespaces = %describe(&scopes),
        "watching Services and EndpointSlices"
    );

    let mut stream = futures::stream::select_all(streams);

    while let Some(item) = stream.next().await {
        if item.is_ok() {
            metrics.observe_watch_event();
        }
        match item {
            Ok(Trigger::Service(event)) => reconciler.on_service_event(&event),
            Ok(Trigger::EndpointSlice(event)) => reconciler.on_endpoint_slice_event(&event),
            Err(error) => {
                metrics.observe_watch_error();
                tracing::warn!(
                    error = %crate::error::render_chain(&error),
                    "watch error; retrying with backoff and serving the last known records"
                );
            }
        }

        // Readiness waits for every cache's initial list *and* for the resync
        // that list's `InitDone` triggers, which this loop has just run. The
        // reflector marks a store ready before that event reaches us, so
        // checking from a separate task would announce readiness while the
        // record store is still empty, and CoreDNS would cache NODATA for
        // every name. With several namespaces every scope must be listed: a
        // replica that has listed two of three would serve a partial view.
        if !metrics.is_ready() && reconciler.caches_synced() {
            metrics.mark_ready();
            tracing::info!(
                records = reconciler.records.len(),
                "initial sync complete; ready to serve"
            );
        }
    }
}

/// A boxed watch stream, uniform across resources and scopes.
type TriggerStream =
    std::pin::Pin<Box<dyn Stream<Item = std::result::Result<Trigger, watcher::Error>> + Send>>;

/// Renders the watched scopes for a log line.
fn describe(scopes: &[Option<String>]) -> String {
    let named: Vec<&str> = scopes.iter().filter_map(Option::as_deref).collect();

    if named.is_empty() {
        "<all>".to_owned()
    } else {
        named.join(",")
    }
}

/// Builds an `Api` scoped to one namespace, or to the whole cluster.
fn scoped<K>(client: &Client, namespace: Option<&str>) -> Api<K>
where
    K: kube::Resource<Scope = k8s_openapi::NamespaceResourceScope>,
    K::DynamicType: Default,
{
    match namespace {
        Some(namespace) => Api::namespaced(client.clone(), namespace),
        None => Api::all(client.clone()),
    }
}

#[cfg(test)]
mod tests {
    use kube::runtime::reflector::store::Writer;

    use super::*;
    use crate::derive::DEFAULT_ALPN_ANNOTATION;
    use crate::derive::fixtures::{annotated, example_service, headless, port, service, slice};
    use crate::derive::slice_owner;
    use crate::fqdn::Fqdn;
    use crate::metrics::Metrics;
    use crate::model::TtlPolicy;

    /// A reconciler plus direct write access to both reflector caches.
    struct Harness {
        reconciler: Reconciler,
        services: Writer<Service>,
        slices: Writer<EndpointSlice>,
        index: Arc<SliceIndex>,
        records: Arc<RecordStore>,
        metrics: SharedMetrics,
    }

    impl Harness {
        fn new() -> Self {
            // Both caches start listed, as they are once the controller is up;
            // the tests then drive relists explicitly.
            let mut services = Writer::<Service>::default();
            services.apply_watcher_event(&watcher::Event::InitDone);
            let mut slices = Writer::<EndpointSlice>::default();
            slices.apply_watcher_event(&watcher::Event::InitDone);
            let index = Arc::new(SliceIndex::new());
            let records = Arc::new(RecordStore::new());
            let metrics: SharedMetrics = Arc::new(Metrics::new());

            let reconciler = Reconciler::new(
                Caches::new(vec![services.as_reader()]),
                Caches::new(vec![slices.as_reader()]),
                Arc::clone(&index),
                Arc::clone(&records),
                Arc::clone(&metrics),
                DeriveContext {
                    cluster_domain: Fqdn::parse("cluster.local").unwrap(),
                    annotation: DEFAULT_ALPN_ANNOTATION.to_owned(),
                    https_annotation: crate::derive::DEFAULT_HTTPS_ANNOTATION.to_owned(),
                    svcb_annotation: crate::derive::DEFAULT_SVCB_ANNOTATION.to_owned(),
                    ttl: TtlPolicy::default(),
                },
            );

            Self {
                reconciler,
                services,
                slices,
                index,
                records,
                metrics,
            }
        }

        fn apply_service(&mut self, service: Service) {
            let event = watcher::Event::Apply(service);
            self.services.apply_watcher_event(&event);
            self.reconciler.on_service_event(&event);
        }

        fn delete_service(&mut self, service: Service) {
            let event = watcher::Event::Delete(service);
            self.services.apply_watcher_event(&event);
            self.reconciler.on_service_event(&event);
        }

        fn apply_slice(&mut self, slice: EndpointSlice) {
            let event = watcher::Event::Apply(slice);
            self.slices.apply_watcher_event(&event);
            self.reconciler.on_endpoint_slice_event(&event);
        }

        fn delete_slice(&mut self, slice: EndpointSlice) {
            let event = watcher::Event::Delete(slice);
            self.slices.apply_watcher_event(&event);
            self.reconciler.on_endpoint_slice_event(&event);
        }

        fn names(&self) -> Vec<String> {
            self.records
                .snapshot()
                .keys()
                .map(|name| name.as_str().to_owned())
                .collect()
        }

        fn metric(&self, prefix: &str) -> String {
            let rendered = self.metrics.render(&self.records);
            rendered
                .lines()
                .find(|line| line.starts_with(prefix))
                .unwrap_or_else(|| panic!("no line starting with {prefix:?}"))
                .to_owned()
        }
    }

    #[test]
    fn publishes_records_when_a_matching_service_appears() {
        let mut harness = Harness::new();
        harness.apply_service(annotated(service("prod", "api", vec![]), "h3,h2"));

        assert_eq!(harness.names(), vec!["api.prod.svc.cluster.local."]);
        assert_eq!(
            harness
                .metric("svcb_reconcile_total{result=\"ok\"}")
                .split(' ')
                .next_back(),
            Some("1")
        );
    }

    #[test]
    fn ignores_services_without_the_http3_signature() {
        let mut harness = Harness::new();
        harness.apply_service(service("prod", "plain", vec![]));

        assert!(harness.records.is_empty());
        // A non-matching Service still counts as a successful reconcile: there
        // was nothing wrong with it, it simply publishes nothing.
        assert!(
            harness
                .metric("svcb_reconcile_total{result=\"ok\"}")
                .ends_with(" 1")
        );
    }

    #[test]
    fn deleting_a_service_retracts_its_records_immediately() {
        let mut harness = Harness::new();
        let service = annotated(service("prod", "api", vec![]), "h3");

        harness.apply_service(service.clone());
        assert_eq!(harness.records.len(), 1);

        harness.delete_service(service);
        assert!(harness.records.is_empty(), "removal must be instant");
        assert_eq!(harness.records.owner_count(), 0);
    }

    #[test]
    fn removing_the_annotation_retracts_the_records() {
        let mut harness = Harness::new();
        harness.apply_service(annotated(service("prod", "api", vec![]), "h3"));
        assert_eq!(harness.records.len(), 1);

        harness.apply_service(service("prod", "api", vec![]));
        assert!(harness.records.is_empty());
    }

    #[test]
    fn a_malformed_annotation_retracts_records_and_is_counted() {
        let mut harness = Harness::new();
        harness.apply_service(annotated(service("prod", "api", vec![]), "h3,h2"));
        assert_eq!(harness.records.len(), 1);

        harness.apply_service(annotated(service("prod", "api", vec![]), "h3,,h2"));

        assert!(
            harness.records.is_empty(),
            "serving records the operator has since invalidated would be worse than serving none"
        );
        assert!(
            harness
                .metric("svcb_reconcile_total{result=\"invalid\"}")
                .ends_with(" 1")
        );
    }

    #[test]
    fn endpoint_slices_produce_per_pod_records_for_a_headless_service() {
        let mut harness = Harness::new();
        harness.apply_service(example_service());
        assert_eq!(
            harness.names(),
            vec!["http3-backend.prod.svc.cluster.local."]
        );

        harness.apply_slice(slice(
            "prod",
            "http3-backend",
            &[(Some("web-0"), Some(true)), (Some("web-1"), Some(true))],
        ));

        assert_eq!(
            harness.names(),
            vec![
                "http3-backend.prod.svc.cluster.local.",
                "web-0.http3-backend.prod.svc.cluster.local.",
                "web-1.http3-backend.prod.svc.cluster.local.",
            ],
            "a base record plus one per ready endpoint"
        );
    }

    #[test]
    fn scaling_down_retracts_the_departed_pod_record() {
        let mut harness = Harness::new();
        harness.apply_service(example_service());
        harness.apply_slice(slice(
            "prod",
            "http3-backend",
            &[(Some("web-0"), Some(true)), (Some("web-1"), Some(true))],
        ));
        assert_eq!(harness.records.len(), 3);

        harness.apply_slice(slice(
            "prod",
            "http3-backend",
            &[(Some("web-0"), Some(true))],
        ));

        assert_eq!(
            harness.names(),
            vec![
                "http3-backend.prod.svc.cluster.local.",
                "web-0.http3-backend.prod.svc.cluster.local.",
            ]
        );
    }

    #[test]
    fn an_endpoint_going_unready_retracts_its_record() {
        let mut harness = Harness::new();
        harness.apply_service(example_service());
        harness.apply_slice(slice(
            "prod",
            "http3-backend",
            &[(Some("web-0"), Some(true)), (Some("web-1"), Some(true))],
        ));

        harness.apply_slice(slice(
            "prod",
            "http3-backend",
            &[(Some("web-0"), Some(true)), (Some("web-1"), Some(false))],
        ));

        assert_eq!(harness.records.len(), 2);
        assert!(
            !harness
                .names()
                .iter()
                .any(|name| name.starts_with("web-1."))
        );
    }

    #[test]
    fn deleting_an_endpoint_slice_retracts_its_pod_records() {
        let mut harness = Harness::new();
        harness.apply_service(example_service());
        let slice = slice("prod", "http3-backend", &[(Some("web-0"), Some(true))]);

        harness.apply_slice(slice.clone());
        assert_eq!(harness.records.len(), 2);

        harness.delete_slice(slice);
        assert_eq!(
            harness.names(),
            vec!["http3-backend.prod.svc.cluster.local."],
            "the base record survives; only the pod record goes"
        );
    }

    #[test]
    fn a_slice_for_an_unwatched_service_is_harmless() {
        let mut harness = Harness::new();
        harness.apply_slice(slice("prod", "nobody", &[(Some("web-0"), Some(true))]));
        assert!(harness.records.is_empty());
    }

    #[test]
    fn a_slice_without_the_service_name_label_is_ignored() {
        let mut harness = Harness::new();
        let mut unlabelled = slice("prod", "http3-backend", &[(Some("web-0"), Some(true))]);
        unlabelled.metadata.labels = None;

        harness.apply_slice(unlabelled);
        assert!(harness.records.is_empty());
        assert!(
            harness
                .metric("svcb_watch_events_total{resource=\"endpointslice\"}")
                .ends_with(" 1")
        );
    }

    #[test]
    fn slices_arriving_before_their_service_are_picked_up_on_the_service_event() {
        let mut harness = Harness::new();
        harness.apply_slice(slice(
            "prod",
            "http3-backend",
            &[(Some("web-0"), Some(true))],
        ));
        assert!(harness.records.is_empty());

        harness.apply_service(example_service());
        assert_eq!(
            harness.records.len(),
            2,
            "the cached slice is used immediately"
        );
    }

    #[test]
    fn the_port_signature_alone_triggers_publication() {
        let mut harness = Harness::new();
        harness.apply_service(headless(service(
            "prod",
            "api",
            vec![port(443, "TCP", Some("h2")), port(443, "UDP", Some("h3"))],
        )));

        assert_eq!(harness.names(), vec!["api.prod.svc.cluster.local."]);
        let record = harness
            .records
            .lookup(&Fqdn::parse("api.prod.svc.cluster.local").unwrap())
            .unwrap();
        assert_eq!(record.alpn_text(), "h3,h2");
        assert_eq!(record.ttl, 5, "headless services use the short TTL");
    }

    #[test]
    fn services_are_isolated_from_one_another() {
        let mut harness = Harness::new();
        let a = annotated(service("prod", "a", vec![]), "h3");
        harness.apply_service(a.clone());
        harness.apply_service(annotated(service("prod", "b", vec![]), "h3"));
        assert_eq!(harness.records.len(), 2);

        harness.delete_service(a);
        assert_eq!(harness.names(), vec!["b.prod.svc.cluster.local."]);
    }

    // --- Relist handling ----------------------------------------------------

    #[test]
    fn a_relist_retracts_services_that_disappeared_while_disconnected() {
        let mut harness = Harness::new();
        harness.apply_service(annotated(service("prod", "gone", vec![]), "h3"));
        harness.apply_service(annotated(service("prod", "kept", vec![]), "h3"));
        assert_eq!(harness.records.len(), 2);

        // A relist that only lists `kept`: no Delete event ever arrives for
        // `gone`, so only the resync can retract it.
        let kept = annotated(service("prod", "kept", vec![]), "h3");
        for event in [
            watcher::Event::Init,
            watcher::Event::InitApply(kept),
            watcher::Event::InitDone,
        ] {
            harness.services.apply_watcher_event(&event);
            harness.reconciler.on_service_event(&event);
        }

        assert_eq!(harness.names(), vec!["kept.prod.svc.cluster.local."]);
        assert!(harness.metric("svcb_watch_restarts_total ").ends_with(" 1"));
    }

    #[test]
    fn an_endpoint_slice_relist_resyncs_without_disturbing_services() {
        let mut harness = Harness::new();
        harness.apply_service(example_service());
        harness.apply_slice(slice(
            "prod",
            "http3-backend",
            &[(Some("web-0"), Some(true))],
        ));
        assert_eq!(harness.records.len(), 2);

        for event in [
            watcher::Event::<EndpointSlice>::Init,
            watcher::Event::InitDone,
        ] {
            harness.slices.apply_watcher_event(&event);
            harness.reconciler.on_endpoint_slice_event(&event);
        }

        // `Init` resets the slice cache, so the pod record is correctly dropped;
        // the Service and its base record are untouched.
        assert_eq!(
            harness.names(),
            vec!["http3-backend.prod.svc.cluster.local."]
        );
    }

    #[test]
    fn resync_is_idempotent() {
        let mut harness = Harness::new();
        harness.apply_service(example_service());
        harness.apply_slice(slice(
            "prod",
            "http3-backend",
            &[(Some("web-0"), Some(true))],
        ));
        let before = harness.records.snapshot();

        harness.reconciler.resync();
        harness.reconciler.resync();

        assert_eq!(harness.records.snapshot(), before);
    }

    #[test]
    fn watch_events_are_counted_per_resource() {
        let mut harness = Harness::new();
        harness.apply_service(annotated(service("prod", "api", vec![]), "h3"));
        harness.apply_slice(slice("prod", "api", &[(Some("web-0"), Some(true))]));
        harness.apply_slice(slice("prod", "api", &[(Some("web-0"), Some(true))]));

        assert!(
            harness
                .metric("svcb_watch_events_total{resource=\"service\"}")
                .ends_with(" 1")
        );
        assert!(
            harness
                .metric("svcb_watch_events_total{resource=\"endpointslice\"}")
                .ends_with(" 2")
        );
    }

    #[test]
    fn the_index_tracks_slices_as_events_arrive() {
        let mut harness = Harness::new();
        harness.apply_service(example_service());
        assert_eq!(harness.index.len(), 0);

        let subject = slice("prod", "http3-backend", &[(Some("web-0"), Some(true))]);
        harness.apply_slice(subject.clone());
        assert_eq!(harness.index.len(), 1);
        assert_eq!(harness.index.owner_count(), 1);

        harness.delete_slice(subject);
        assert_eq!(harness.index.len(), 0);
        assert_eq!(
            harness.index.owner_count(),
            0,
            "the owner entry is dropped once its last slice goes"
        );
    }

    #[test]
    fn relabelling_a_slice_retracts_the_old_services_pod_record() {
        let mut harness = Harness::new();

        // Two headless Services, and one slice that moves from the first to
        // the second. Without the index's reverse map the old Service would
        // keep publishing `web-0`, because no event ever names it again.
        let mut donor = example_service();
        donor.metadata.name = Some("donor".to_owned());
        harness.apply_service(donor);
        harness.apply_service(example_service());

        let mut moving = slice("prod", "donor", &[(Some("web-0"), Some(true))]);
        harness.apply_slice(moving.clone());
        assert!(
            harness
                .names()
                .contains(&"web-0.donor.prod.svc.cluster.local.".to_owned())
        );

        if let Some(labels) = moving.metadata.labels.as_mut() {
            labels.insert(
                crate::derive::SERVICE_NAME_LABEL.to_owned(),
                "http3-backend".to_owned(),
            );
        }
        harness.apply_slice(moving);

        let names = harness.names();
        assert!(
            !names.contains(&"web-0.donor.prod.svc.cluster.local.".to_owned()),
            "the donor must stop publishing the pod record: {names:?}"
        );
        assert!(
            names.contains(&"web-0.http3-backend.prod.svc.cluster.local.".to_owned()),
            "the new owner must pick it up: {names:?}"
        );
    }

    #[test]
    fn a_relist_rebuilds_the_index_from_the_cache() {
        let mut harness = Harness::new();
        harness.apply_service(example_service());
        harness.apply_slice(slice(
            "prod",
            "http3-backend",
            &[(Some("web-0"), Some(true))],
        ));
        assert_eq!(harness.index.len(), 1);

        // `Init` resets the reflector cache; the index still holds the stale
        // entry until `InitDone` rebuilds it from what the cache now contains.
        for event in [
            watcher::Event::<EndpointSlice>::Init,
            watcher::Event::InitDone,
        ] {
            harness.slices.apply_watcher_event(&event);
            harness.reconciler.on_endpoint_slice_event(&event);
        }

        assert_eq!(
            harness.index.len(),
            0,
            "a slice that vanished during the relist produces no Delete event, \
             so only the rebuild can drop it"
        );
        assert_eq!(
            harness.names(),
            vec!["http3-backend.prod.svc.cluster.local."],
            "the base record survives; the orphaned pod record does not"
        );
    }

    #[test]
    fn an_index_entry_whose_slice_left_the_cache_is_skipped() {
        let mut harness = Harness::new();
        harness.apply_service(example_service());

        // File a slice in the index without ever putting it in the cache, the
        // skew a delete-then-reconcile race would produce.
        harness.index.apply(&slice(
            "prod",
            "http3-backend",
            &[(Some("web-0"), Some(true))],
        ));

        harness
            .reconciler
            .reconcile(&OwnerKey::new("prod", "http3-backend"));

        assert_eq!(
            harness.names(),
            vec!["http3-backend.prod.svc.cluster.local."],
            "a name the cache no longer has must be skipped, not error"
        );
    }

    #[test]
    fn caches_span_every_scope() {
        // Two writers standing in for two namespace-scoped watches.
        let prod = Writer::<Service>::default();
        let staging = Writer::<Service>::default();
        let caches = Caches::new(vec![prod.as_reader(), staging.as_reader()]);

        let mut prod = prod;
        let mut staging = staging;
        prod.apply_watcher_event(&watcher::Event::Apply(annotated(
            service("prod", "api", vec![]),
            "h3",
        )));
        staging.apply_watcher_event(&watcher::Event::Apply(annotated(
            service("staging", "api", vec![]),
            "h3",
        )));

        assert_eq!(caches.state().len(), 2, "state spans both scopes");
        assert!(
            caches
                .get(&ObjectRef::<Service>::new("api").within("staging"))
                .is_some(),
            "a lookup must probe every cache, not just the first"
        );
        assert!(
            caches
                .get(&ObjectRef::<Service>::new("api").within("other"))
                .is_none()
        );
        assert!(format!("{caches:?}").contains("scopes: 2"));
    }

    #[test]
    fn scopes_are_described_for_the_startup_log() {
        assert_eq!(describe(&[None]), "<all>");
        assert_eq!(describe(&[Some("prod".to_owned())]), "prod");
        assert_eq!(
            describe(&[Some("prod".to_owned()), Some("staging".to_owned())]),
            "prod,staging"
        );
    }

    #[test]
    fn slice_owner_requires_a_namespace_and_label() {
        let mut orphan = slice("prod", "api", &[]);
        orphan.metadata.namespace = None;
        assert_eq!(slice_owner(&orphan), None);

        let good = slice("prod", "api", &[]);
        assert_eq!(slice_owner(&good), Some(OwnerKey::new("prod", "api")));
    }

    #[test]
    fn startup_publishes_once_every_cache_has_listed() {
        let mut services = Writer::<Service>::default();
        let mut slices = Writer::<EndpointSlice>::default();
        let records = Arc::new(RecordStore::new());
        let metrics: SharedMetrics = Arc::new(Metrics::new());
        let reconciler = Reconciler::new(
            Caches::new(vec![services.as_reader()]),
            Caches::new(vec![slices.as_reader()]),
            Arc::new(SliceIndex::new()),
            Arc::clone(&records),
            Arc::clone(&metrics),
            Harness::new().reconciler.context.clone(),
        );

        let initial = annotated(service("prod", "api", vec![]), "h3");
        for event in [
            watcher::Event::Init,
            watcher::Event::InitApply(initial),
            watcher::Event::InitDone,
        ] {
            services.apply_watcher_event(&event);
            reconciler.on_service_event(&event);
        }
        assert!(
            records.is_empty(),
            "the slice cache has not listed yet, so nothing is published"
        );

        for event in [
            watcher::Event::<EndpointSlice>::Init,
            watcher::Event::InitDone,
        ] {
            slices.apply_watcher_event(&event);
            reconciler.on_endpoint_slice_event(&event);
        }
        assert_eq!(records.len(), 1, "the last InitDone runs the one resync");
        assert!(
            metrics
                .render(&records)
                .contains("svcb_reconcile_total{result=\"ok\"} 1")
        );
    }

    #[test]
    fn a_relist_clears_the_invalid_flag_of_a_service_deleted_while_disconnected() {
        let mut harness = Harness::new();
        harness.apply_service(annotated(service("prod", "broken", vec![]), "h3,,h2"));
        assert!(
            harness
                .metric("svcb_service_config_invalid{")
                .contains("name=\"broken\"")
        );

        for event in [watcher::Event::<Service>::Init, watcher::Event::InitDone] {
            harness.services.apply_watcher_event(&event);
            harness.reconciler.on_service_event(&event);
        }

        assert!(
            !harness
                .metrics
                .render(&harness.records)
                .contains("svcb_service_config_invalid{")
        );
    }
}

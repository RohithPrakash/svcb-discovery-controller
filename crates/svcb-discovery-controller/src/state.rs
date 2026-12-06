//! The in-memory DNS record store.
//!
//! `ConfigMap` syncing is deliberately not used for DNS state: records must be
//! visible to the data plane as soon as the API server delivers the event that
//! produced them.
//! This module is that store — a lock-striped [`DashMap`] keyed by [`Fqdn`],
//! plus an owner index that lets a Service retract exactly its own records.
//!
//! # Locking discipline
//!
//! `DashMap` guards are per-shard and re-entrant acquisition deadlocks. Every
//! method here therefore takes at most one guard at a time: the owner index is
//! read into an owned value and its guard dropped *before* the record map is
//! touched. Do not restructure these methods to hold a guard across another
//! `DashMap` call.

use std::collections::BTreeSet;
use std::sync::Arc;

use dashmap::DashMap;

use crate::fqdn::Fqdn;
use crate::model::{OwnerKey, RecordSet, SvcRecord};

/// What one [`RecordStore::apply`] changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApplyStats {
    /// Names that did not previously exist.
    pub added: usize,
    /// Names that existed with different data.
    pub updated: usize,
    /// Names that existed with identical data.
    pub unchanged: usize,
    /// Names retracted because they are no longer desired.
    pub removed: usize,
}

impl ApplyStats {
    /// Returns `true` if the store was left unchanged.
    ///
    /// Used to skip logging for the steady-state resyncs that a relist causes.
    #[must_use]
    pub fn is_noop(self) -> bool {
        self.added == 0 && self.updated == 0 && self.removed == 0
    }
}

/// Concurrent map of FQDN to `HTTPS` record, with a Service-owner index.
///
/// Cloning is not supported by design: the store is shared by `Arc`, so that the
/// control plane and every gRPC worker observe the same state.
#[derive(Debug, Default)]
pub struct RecordStore {
    /// The served records. Read on every DNS query.
    ///
    /// Values are `Arc`s so a lookup is a reference-count bump, not a deep
    /// copy of every binding, while no shard lock outlives the call.
    records: DashMap<Fqdn, Arc<SvcRecord>>,
    /// Which names each Service currently owns.
    ///
    /// Names are globally unique per owner: a Service FQDN embeds the Service's
    /// own namespace and name, and an endpoint FQDN prefixes that with a pod
    /// hostname. Since Kubernetes object names are RFC 1035 labels and cannot
    /// contain dots, no two Services can ever derive the same FQDN — so a
    /// retraction never needs to check ownership before removing a key.
    owners: DashMap<OwnerKey, BTreeSet<Fqdn>>,
}

impl RecordStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolves `name` to its record, if one is published.
    ///
    /// This is the data-plane hot path, budgeted at `< 1ms`. It returns a
    /// shared handle rather than a guard so that no shard lock is held while
    /// the caller encodes a DNS response.
    #[must_use]
    pub fn lookup(&self, name: &Fqdn) -> Option<Arc<SvcRecord>> {
        self.records
            .get(name)
            .map(|entry| Arc::clone(entry.value()))
    }

    /// Makes `desired` the complete set of records owned by `owner`.
    ///
    /// This single operation covers every lifecycle event: a create
    /// or update supplies a fuller `desired`, and a scale-down, a ready→unready
    /// transition or an annotation removal supplies a smaller one. Anything the
    /// owner previously published and no longer wants is retracted in the same
    /// call.
    ///
    /// Passing an empty `desired` is equivalent to [`RecordStore::remove_owner`].
    #[expect(
        clippy::must_use_candidate,
        reason = "a command whose return value is advisory telemetry, not a result"
    )]
    pub fn apply(&self, owner: &OwnerKey, desired: RecordSet) -> ApplyStats {
        // Clone the previous key set and release the index guard before
        // touching `records` — see the module-level locking discipline.
        let previous: BTreeSet<Fqdn> = self
            .owners
            .get(owner)
            .map(|entry| entry.value().clone())
            .unwrap_or_default();

        let mut stats = ApplyStats::default();
        let names: BTreeSet<Fqdn> = desired.keys().cloned().collect();

        // Consumed, so changed records move into their `Arc` uncopied.
        for (name, record) in desired {
            // Compare under a read guard first: on a resync or a slice event
            // most records are unchanged, and rewriting them would take a
            // shard write lock per record and block queries on that shard.
            let unchanged = self
                .records
                .get(&name)
                .is_some_and(|current| **current == record);
            if unchanged {
                stats.unchanged += 1;
                continue;
            }
            match self.records.insert(name, Arc::new(record)) {
                None => stats.added += 1,
                Some(_) => stats.updated += 1,
            }
        }

        for stale in previous.difference(&names) {
            if self.records.remove(stale).is_some() {
                stats.removed += 1;
            }
        }

        if names.is_empty() {
            self.owners.remove(owner);
        } else {
            self.owners.insert(owner.clone(), names);
        }

        stats
    }

    /// Retracts every record owned by `owner`, returning how many were removed.
    ///
    /// Called when a Service is deleted, or when it stops matching the HTTP/3
    /// signature.
    #[expect(
        clippy::must_use_candidate,
        reason = "a command whose return value is advisory telemetry, not a result"
    )]
    pub fn remove_owner(&self, owner: &OwnerKey) -> usize {
        let Some((_, names)) = self.owners.remove(owner) else {
            return 0;
        };

        names
            .iter()
            .filter(|name| self.records.remove(*name).is_some())
            .count()
    }

    /// Retracts every owner not present in `live`, returning how many were removed.
    ///
    /// Used after a watch relist: if a Service was deleted while the watch was
    /// disconnected, no `Delete` event will ever arrive for it, so the full
    /// owner set is reconciled against the refreshed reflector cache instead.
    #[expect(
        clippy::must_use_candidate,
        reason = "a command whose return value is advisory telemetry, not a result"
    )]
    pub fn retain_owners(&self, live: &BTreeSet<OwnerKey>) -> usize {
        let stale: Vec<OwnerKey> = self
            .owners
            .iter()
            .map(|entry| entry.key().clone())
            .filter(|owner| !live.contains(owner))
            .collect();

        stale.iter().map(|owner| self.remove_owner(owner)).sum()
    }

    /// Returns the number of published records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` if no records are published.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Returns the number of Services currently publishing records.
    #[must_use]
    pub fn owner_count(&self) -> usize {
        self.owners.len()
    }

    /// Returns a deterministically ordered copy of the whole store.
    ///
    /// For diagnostics and tests only — it is `O(n)` and takes every shard lock
    /// in turn, so it must not be called from the query path.
    #[must_use]
    #[cfg(test)]
    pub fn snapshot(&self) -> RecordSet {
        self.records
            .iter()
            .map(|entry| (entry.key().clone(), SvcRecord::clone(entry.value())))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alpn::AlpnList;
    use crate::model::{RecordKind, TtlPolicy};

    fn fqdn(raw: &str) -> Fqdn {
        Fqdn::parse(raw).unwrap()
    }

    fn record(alpn: &str, kind: RecordKind) -> SvcRecord {
        SvcRecord::new(AlpnList::parse(alpn).unwrap(), kind, &TtlPolicy::default())
    }

    fn set(entries: &[(&str, SvcRecord)]) -> RecordSet {
        entries
            .iter()
            .map(|(name, record)| (fqdn(name), record.clone()))
            .collect()
    }

    #[test]
    fn starts_empty() {
        let store = RecordStore::new();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert_eq!(store.owner_count(), 0);
        assert_eq!(store.snapshot(), RecordSet::new());
    }

    #[test]
    fn publishes_and_resolves_records() {
        let store = RecordStore::new();
        let owner = OwnerKey::new("prod", "http3-backend");

        let stats = store.apply(
            &owner,
            set(&[
                (
                    "http3-backend.prod.svc.cluster.local",
                    record("h3,h2", RecordKind::Headless),
                ),
                (
                    "web-0.http3-backend.prod.svc.cluster.local",
                    record("h3,h2", RecordKind::Endpoint),
                ),
            ]),
        );

        assert_eq!(
            stats,
            ApplyStats {
                added: 2,
                ..ApplyStats::default()
            }
        );
        assert!(!stats.is_noop());
        assert_eq!(store.len(), 2);
        assert_eq!(store.owner_count(), 1);

        let found = store
            .lookup(&fqdn("web-0.http3-backend.prod.svc.cluster.local"))
            .unwrap();
        assert_eq!(found.ttl, 5);
        assert_eq!(found.alpn_text(), "h3,h2");
    }

    #[test]
    fn lookup_is_case_insensitive_via_fqdn_normalisation() {
        let store = RecordStore::new();
        store.apply(
            &OwnerKey::new("prod", "api"),
            set(&[(
                "api.prod.svc.cluster.local",
                record("h3", RecordKind::ClusterIp),
            )]),
        );

        assert!(store.lookup(&fqdn("API.Prod.SVC.Cluster.Local.")).is_some());
    }

    #[test]
    fn lookup_misses_return_none() {
        let store = RecordStore::new();
        assert_eq!(store.lookup(&fqdn("absent.cluster.local")), None);
    }

    #[test]
    fn reapplying_identical_records_is_a_noop() {
        let store = RecordStore::new();
        let owner = OwnerKey::new("prod", "api");
        let desired = set(&[(
            "api.prod.svc.cluster.local",
            record("h3", RecordKind::ClusterIp),
        )]);

        store.apply(&owner, desired.clone());
        let stats = store.apply(&owner, desired);

        assert_eq!(
            stats,
            ApplyStats {
                unchanged: 1,
                ..ApplyStats::default()
            }
        );
        assert!(stats.is_noop());
    }

    #[test]
    fn changed_alpn_counts_as_an_update() {
        let store = RecordStore::new();
        let owner = OwnerKey::new("prod", "api");

        store.apply(
            &owner,
            set(&[(
                "api.prod.svc.cluster.local",
                record("h3", RecordKind::ClusterIp),
            )]),
        );
        let stats = store.apply(
            &owner,
            set(&[(
                "api.prod.svc.cluster.local",
                record("h3,h2", RecordKind::ClusterIp),
            )]),
        );

        assert_eq!(
            stats,
            ApplyStats {
                updated: 1,
                ..ApplyStats::default()
            }
        );
        assert_eq!(
            store
                .lookup(&fqdn("api.prod.svc.cluster.local"))
                .unwrap()
                .alpn_text(),
            "h3,h2"
        );
    }

    #[test]
    fn scaling_down_retracts_only_the_departed_endpoint() {
        let store = RecordStore::new();
        let owner = OwnerKey::new("prod", "http3-backend");
        let base = (
            "http3-backend.prod.svc.cluster.local",
            record("h3,h2", RecordKind::Headless),
        );
        let web0 = (
            "web-0.http3-backend.prod.svc.cluster.local",
            record("h3,h2", RecordKind::Endpoint),
        );
        let web1 = (
            "web-1.http3-backend.prod.svc.cluster.local",
            record("h3,h2", RecordKind::Endpoint),
        );

        store.apply(&owner, set(&[base.clone(), web0.clone(), web1]));
        assert_eq!(store.len(), 3);

        let stats = store.apply(&owner, set(&[base, web0]));

        assert_eq!(
            stats,
            ApplyStats {
                unchanged: 2,
                removed: 1,
                ..ApplyStats::default()
            }
        );
        assert_eq!(store.len(), 2);
        assert!(
            store
                .lookup(&fqdn("web-1.http3-backend.prod.svc.cluster.local"))
                .is_none()
        );
    }

    #[test]
    fn applying_an_empty_set_retracts_everything_and_drops_the_owner() {
        let store = RecordStore::new();
        let owner = OwnerKey::new("prod", "api");

        store.apply(
            &owner,
            set(&[(
                "api.prod.svc.cluster.local",
                record("h3", RecordKind::ClusterIp),
            )]),
        );
        let stats = store.apply(&owner, RecordSet::new());

        assert_eq!(
            stats,
            ApplyStats {
                removed: 1,
                ..ApplyStats::default()
            }
        );
        assert!(store.is_empty());
        assert_eq!(store.owner_count(), 0);
    }

    #[test]
    fn remove_owner_retracts_every_record_it_published() {
        let store = RecordStore::new();
        let owner = OwnerKey::new("prod", "http3-backend");

        store.apply(
            &owner,
            set(&[
                (
                    "http3-backend.prod.svc.cluster.local",
                    record("h3", RecordKind::Headless),
                ),
                (
                    "web-0.http3-backend.prod.svc.cluster.local",
                    record("h3", RecordKind::Endpoint),
                ),
            ]),
        );

        assert_eq!(store.remove_owner(&owner), 2);
        assert!(store.is_empty());
        assert_eq!(store.owner_count(), 0);
    }

    #[test]
    fn removing_an_unknown_owner_is_harmless() {
        let store = RecordStore::new();
        assert_eq!(store.remove_owner(&OwnerKey::new("prod", "absent")), 0);
    }

    #[test]
    fn owners_are_isolated_from_one_another() {
        let store = RecordStore::new();
        let a = OwnerKey::new("prod", "a");
        let b = OwnerKey::new("prod", "b");

        store.apply(
            &a,
            set(&[(
                "a.prod.svc.cluster.local",
                record("h3", RecordKind::ClusterIp),
            )]),
        );
        store.apply(
            &b,
            set(&[(
                "b.prod.svc.cluster.local",
                record("h3", RecordKind::ClusterIp),
            )]),
        );

        store.remove_owner(&a);

        assert_eq!(store.len(), 1);
        assert!(store.lookup(&fqdn("b.prod.svc.cluster.local")).is_some());
    }

    #[test]
    fn retain_owners_prunes_services_that_vanished_during_a_relist() {
        let store = RecordStore::new();
        let live_owner = OwnerKey::new("prod", "kept");
        let dead_owner = OwnerKey::new("prod", "gone");

        store.apply(
            &live_owner,
            set(&[(
                "kept.prod.svc.cluster.local",
                record("h3", RecordKind::ClusterIp),
            )]),
        );
        store.apply(
            &dead_owner,
            set(&[
                (
                    "gone.prod.svc.cluster.local",
                    record("h3", RecordKind::Headless),
                ),
                (
                    "web-0.gone.prod.svc.cluster.local",
                    record("h3", RecordKind::Endpoint),
                ),
            ]),
        );

        let removed = store.retain_owners(&BTreeSet::from([live_owner]));

        assert_eq!(removed, 2);
        assert_eq!(store.len(), 1);
        assert!(store.lookup(&fqdn("kept.prod.svc.cluster.local")).is_some());
    }

    #[test]
    fn retain_owners_keeps_everything_when_all_owners_are_live() {
        let store = RecordStore::new();
        let owner = OwnerKey::new("prod", "api");
        store.apply(
            &owner,
            set(&[(
                "api.prod.svc.cluster.local",
                record("h3", RecordKind::ClusterIp),
            )]),
        );

        assert_eq!(store.retain_owners(&BTreeSet::from([owner])), 0);
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn snapshot_is_deterministically_ordered() {
        let store = RecordStore::new();
        store.apply(
            &OwnerKey::new("prod", "z"),
            set(&[(
                "z.prod.svc.cluster.local",
                record("h3", RecordKind::ClusterIp),
            )]),
        );
        store.apply(
            &OwnerKey::new("prod", "a"),
            set(&[(
                "a.prod.svc.cluster.local",
                record("h3", RecordKind::ClusterIp),
            )]),
        );

        let names: Vec<String> = store
            .snapshot()
            .keys()
            .map(|name| name.as_str().to_owned())
            .collect();
        assert_eq!(
            names,
            vec![
                "a.prod.svc.cluster.local.".to_owned(),
                "z.prod.svc.cluster.local.".to_owned()
            ]
        );
    }

    #[tokio::test]
    async fn concurrent_writers_and_readers_do_not_deadlock() {
        let store = Arc::new(RecordStore::new());
        let mut handles = Vec::new();

        for index in 0..16_u32 {
            let store = Arc::clone(&store);
            handles.push(tokio::spawn(async move {
                let owner = OwnerKey::new("prod", format!("svc-{index}"));
                let name = format!("svc-{index}.prod.svc.cluster.local");

                for generation in 0..64 {
                    let alpn = if generation % 2 == 0 { "h3" } else { "h3,h2" };
                    store.apply(
                        &owner,
                        set(&[(name.as_str(), record(alpn, RecordKind::ClusterIp))]),
                    );
                    assert!(store.lookup(&fqdn(&name)).is_some());
                }

                store.remove_owner(&owner);
            }));
        }

        for handle in handles {
            handle.await.unwrap();
        }

        assert!(store.is_empty());
        assert_eq!(store.owner_count(), 0);
    }

    #[test]
    fn reapplying_identical_records_leaves_the_stored_entries_untouched() {
        let store = RecordStore::new();
        let owner = OwnerKey::new("prod", "api");
        let desired = set(&[(
            "api.prod.svc.cluster.local",
            record("h3", RecordKind::ClusterIp),
        )]);

        assert_eq!(store.apply(&owner, desired.clone()).added, 1);
        let before = store.lookup(&fqdn("api.prod.svc.cluster.local")).unwrap();

        let stats = store.apply(&owner, desired);
        assert_eq!(stats.unchanged, 1);
        assert!(stats.is_noop());
        let after = store.lookup(&fqdn("api.prod.svc.cluster.local")).unwrap();
        assert!(
            Arc::ptr_eq(&before, &after),
            "an unchanged record is not rewritten"
        );
    }
}

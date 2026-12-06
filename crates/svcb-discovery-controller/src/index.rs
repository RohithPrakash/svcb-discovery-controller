//! A Service-name index over the watched `EndpointSlice`s.
//!
//! Without it, finding the slices belonging to one Service means scanning every
//! slice in the reflector cache — on *every* watch event, for either resource.
//! On a cluster with thousands of slices that is a linear pass per event, and
//! the events that trigger it are exactly the ones that arrive in bursts
//! (a rollout, a scale-up).
//!
//! The index turns that into one hash lookup plus one cache lookup per slice
//! the Service actually owns. It is maintained from the same watch events that
//! drive reconciliation, so it can never be staler than the cache it indexes.
//!
//! # Locking discipline
//!
//! Same rule as [`crate::state`]: a [`DashMap`] guard is per-shard and a nested
//! acquisition on the same map deadlocks. Every method here holds at most one
//! guard at a time, and the one place that needs to read a set and then remove
//! its now-empty entry does so in two steps with an explicit scope.

use std::collections::BTreeSet;

use dashmap::DashMap;
use k8s_openapi::api::discovery::v1::EndpointSlice;

use crate::derive::{slice_key, slice_owner};
use crate::model::{OwnerKey, SliceKey};

/// Maps each Service to the `EndpointSlice`s that belong to it.
#[derive(Debug, Default)]
pub struct SliceIndex {
    /// Owner → the names of its slices.
    ///
    /// Only names are stored, not full [`SliceKey`]s: every slice of a Service
    /// lives in that Service's namespace, so the namespace is already known
    /// from the owner. A `BTreeSet` keeps iteration deterministic.
    by_service: DashMap<OwnerKey, BTreeSet<String>>,

    /// Slice → the Service it currently belongs to.
    ///
    /// The reverse direction exists for one case: a slice being *relabelled*
    /// onto a different Service. Without it, the update would add the slice to
    /// its new owner and silently leave it attached to the old one, so the old
    /// Service would keep publishing a pod record it no longer backs.
    owner_of: DashMap<SliceKey, OwnerKey>,
}

impl SliceIndex {
    /// Creates an empty index.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `slice` under its Service.
    ///
    /// Returns every owner whose record set may now be stale: the slice's
    /// current Service, plus its previous one if the slice moved between them.
    /// The caller reconciles each. An unlabelled slice belongs to no Service
    /// and yields nothing.
    #[expect(
        clippy::must_use_candidate,
        reason = "callers that only need the index updated may ignore the affected owners"
    )]
    pub fn apply(&self, slice: &EndpointSlice) -> Vec<OwnerKey> {
        let Some(key) = slice_key(slice) else {
            return Vec::new();
        };
        let new_owner = slice_owner(slice);

        // Read the previous association and drop the guard before touching
        // either map — see the module-level locking discipline.
        let previous = self.owner_of.get(&key).map(|entry| entry.value().clone());

        let mut affected = Vec::new();

        if previous != new_owner
            && let Some(old) = previous
        {
            self.detach(&old, &key.name);
            affected.push(old);
        }

        match new_owner {
            Some(owner) => {
                self.by_service
                    .entry(owner.clone())
                    .or_default()
                    .insert(key.name.clone());
                self.owner_of.insert(key, owner.clone());
                affected.push(owner);
            }
            None => {
                self.owner_of.remove(&key);
            }
        }

        affected
    }

    /// Forgets `slice`, returning the owner whose records may now be stale.
    ///
    /// Reads the association from the index rather than from the object's
    /// label, so a slice deleted after being relabelled is still detached from
    /// wherever the index actually filed it.
    #[expect(
        clippy::must_use_candidate,
        reason = "callers that only need the index updated may ignore the affected owners"
    )]
    pub fn remove(&self, slice: &EndpointSlice) -> Vec<OwnerKey> {
        let Some(key) = slice_key(slice) else {
            return Vec::new();
        };

        let Some((_, owner)) = self.owner_of.remove(&key) else {
            return Vec::new();
        };

        self.detach(&owner, &key.name);
        vec![owner]
    }

    /// Rebuilds the index from scratch.
    ///
    /// Run after a watch relist. Incremental maintenance cannot survive one,
    /// because a slice deleted while the watch was disconnected produces no
    /// `Delete` event — the same reason [`crate::state::RecordStore`] needs
    /// `retain_owners`. Rebuilding is `O(slices)`, which is affordable at the
    /// rate relists happen and is the only `O(n)` pass left in the controller.
    pub fn rebuild<'a>(&self, slices: impl IntoIterator<Item = &'a EndpointSlice>) {
        self.by_service.clear();
        self.owner_of.clear();

        for slice in slices {
            self.apply(slice);
        }
    }

    /// Returns the names of the slices belonging to `owner`.
    ///
    /// Cloned rather than returned behind a guard so the caller can hit the
    /// reflector cache without holding a shard lock.
    #[must_use]
    pub fn slice_names(&self, owner: &OwnerKey) -> BTreeSet<String> {
        self.by_service
            .get(owner)
            .map(|entry| entry.value().clone())
            .unwrap_or_default()
    }

    /// Returns the number of indexed slices.
    #[must_use]
    pub fn len(&self) -> usize {
        self.owner_of.len()
    }

    /// Returns `true` if no slices are indexed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.owner_of.is_empty()
    }

    /// Returns the number of Services with at least one slice.
    #[must_use]
    pub fn owner_count(&self) -> usize {
        self.by_service.len()
    }

    /// Removes `name` from `owner`'s set, dropping the entry once it is empty.
    ///
    /// The two steps are deliberately separate: `get_mut` holds a shard guard,
    /// and calling `remove` on the same map while it is alive would deadlock.
    /// The explicit scope is what releases it first.
    fn detach(&self, owner: &OwnerKey, name: &str) {
        let now_empty = {
            let Some(mut names) = self.by_service.get_mut(owner) else {
                return;
            };
            names.remove(name);
            names.is_empty()
        };

        if now_empty {
            self.by_service.remove(owner);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    use super::*;
    use crate::derive::SERVICE_NAME_LABEL;

    /// Builds a slice named `name` in `namespace`, labelled for `service`.
    ///
    /// `service` of `None` produces an unlabelled slice — one Kubernetes does
    /// not manage.
    fn slice(namespace: &str, name: &str, service: Option<&str>) -> EndpointSlice {
        EndpointSlice {
            metadata: ObjectMeta {
                name: Some(name.to_owned()),
                namespace: Some(namespace.to_owned()),
                labels: service.map(|service| {
                    BTreeMap::from([(SERVICE_NAME_LABEL.to_owned(), service.to_owned())])
                }),
                ..ObjectMeta::default()
            },
            address_type: "IPv4".to_owned(),
            endpoints: None,
            ports: None,
        }
    }

    fn names(index: &SliceIndex, namespace: &str, service: &str) -> Vec<String> {
        index
            .slice_names(&OwnerKey::new(namespace, service))
            .into_iter()
            .collect()
    }

    #[test]
    fn starts_empty() {
        let index = SliceIndex::new();
        assert!(index.is_empty());
        assert_eq!(index.len(), 0);
        assert_eq!(index.owner_count(), 0);
        assert!(names(&index, "prod", "api").is_empty());
    }

    #[test]
    fn files_a_slice_under_its_service() {
        let index = SliceIndex::new();
        let affected = index.apply(&slice("prod", "api-abc", Some("api")));

        assert_eq!(affected, vec![OwnerKey::new("prod", "api")]);
        assert_eq!(names(&index, "prod", "api"), vec!["api-abc"]);
        assert_eq!(index.len(), 1);
        assert_eq!(index.owner_count(), 1);
    }

    #[test]
    fn groups_several_slices_under_one_service() {
        let index = SliceIndex::new();
        index.apply(&slice("prod", "api-bbb", Some("api")));
        index.apply(&slice("prod", "api-aaa", Some("api")));

        assert_eq!(
            names(&index, "prod", "api"),
            vec!["api-aaa", "api-bbb"],
            "a BTreeSet keeps the order deterministic"
        );
        assert_eq!(index.len(), 2);
        assert_eq!(index.owner_count(), 1);
    }

    #[test]
    fn separates_services_and_namespaces() {
        let index = SliceIndex::new();
        index.apply(&slice("prod", "api-abc", Some("api")));
        index.apply(&slice("prod", "web-abc", Some("web")));
        index.apply(&slice("staging", "api-abc", Some("api")));

        assert_eq!(names(&index, "prod", "api"), vec!["api-abc"]);
        assert_eq!(names(&index, "prod", "web"), vec!["web-abc"]);
        assert_eq!(names(&index, "staging", "api"), vec!["api-abc"]);
        assert_eq!(index.owner_count(), 3);
    }

    #[test]
    fn reapplying_the_same_slice_is_idempotent() {
        let index = SliceIndex::new();
        index.apply(&slice("prod", "api-abc", Some("api")));
        let affected = index.apply(&slice("prod", "api-abc", Some("api")));

        assert_eq!(affected, vec![OwnerKey::new("prod", "api")]);
        assert_eq!(names(&index, "prod", "api"), vec!["api-abc"]);
        assert_eq!(index.len(), 1);
    }

    #[test]
    fn an_unlabelled_slice_is_filed_nowhere() {
        let index = SliceIndex::new();
        assert!(index.apply(&slice("prod", "orphan", None)).is_empty());
        assert!(index.is_empty());
    }

    #[test]
    fn a_slice_without_a_name_or_namespace_is_ignored() {
        let index = SliceIndex::new();

        let mut anonymous = slice("prod", "api-abc", Some("api"));
        anonymous.metadata.name = None;
        assert!(index.apply(&anonymous).is_empty());

        let mut unscoped = slice("prod", "api-abc", Some("api"));
        unscoped.metadata.namespace = None;
        assert!(index.apply(&unscoped).is_empty());

        assert!(index.is_empty());
    }

    #[test]
    fn relabelling_a_slice_reports_both_services() {
        let index = SliceIndex::new();
        index.apply(&slice("prod", "shared", Some("old")));

        let affected = index.apply(&slice("prod", "shared", Some("new")));

        assert_eq!(
            affected,
            vec![OwnerKey::new("prod", "old"), OwnerKey::new("prod", "new")],
            "the previous owner must be reconciled too, or it keeps publishing \
             a pod record it no longer backs"
        );
        assert!(names(&index, "prod", "old").is_empty());
        assert_eq!(names(&index, "prod", "new"), vec!["shared"]);
        assert_eq!(index.len(), 1, "the slice moved, it was not duplicated");
    }

    #[test]
    fn removing_a_slices_label_detaches_it() {
        let index = SliceIndex::new();
        index.apply(&slice("prod", "api-abc", Some("api")));

        let affected = index.apply(&slice("prod", "api-abc", None));

        assert_eq!(affected, vec![OwnerKey::new("prod", "api")]);
        assert!(names(&index, "prod", "api").is_empty());
        assert!(index.is_empty());
    }

    #[test]
    fn deleting_a_slice_detaches_it_and_reports_its_service() {
        let index = SliceIndex::new();
        let subject = slice("prod", "api-abc", Some("api"));
        index.apply(&subject);

        let affected = index.remove(&subject);

        assert_eq!(affected, vec![OwnerKey::new("prod", "api")]);
        assert!(index.is_empty());
        assert_eq!(index.owner_count(), 0, "the empty owner entry is dropped");
    }

    #[test]
    fn deleting_uses_the_recorded_owner_not_the_current_label() {
        let index = SliceIndex::new();
        index.apply(&slice("prod", "shared", Some("old")));

        // The object arrives with a label that disagrees with what the index
        // recorded. The index is the authority: it knows where it filed it.
        let affected = index.remove(&slice("prod", "shared", Some("relabelled")));

        assert_eq!(affected, vec![OwnerKey::new("prod", "old")]);
        assert!(index.is_empty());
    }

    #[test]
    fn deleting_an_unknown_slice_is_harmless() {
        let index = SliceIndex::new();
        assert!(
            index
                .remove(&slice("prod", "absent", Some("api")))
                .is_empty()
        );

        let mut anonymous = slice("prod", "api-abc", Some("api"));
        anonymous.metadata.name = None;
        assert!(index.remove(&anonymous).is_empty());
    }

    #[test]
    fn one_slice_of_several_can_be_removed() {
        let index = SliceIndex::new();
        let first = slice("prod", "api-aaa", Some("api"));
        index.apply(&first);
        index.apply(&slice("prod", "api-bbb", Some("api")));

        index.remove(&first);

        assert_eq!(names(&index, "prod", "api"), vec!["api-bbb"]);
        assert_eq!(index.owner_count(), 1, "the owner still has a slice");
    }

    #[test]
    fn rebuild_replaces_the_whole_index() {
        let index = SliceIndex::new();
        index.apply(&slice("prod", "gone", Some("api")));
        index.apply(&slice("prod", "also-gone", Some("web")));

        let live = [
            slice("prod", "kept", Some("api")),
            slice("staging", "new", Some("api")),
        ];
        index.rebuild(live.iter());

        assert_eq!(
            names(&index, "prod", "api"),
            vec!["kept"],
            "entries absent from the rebuild source are dropped"
        );
        assert!(names(&index, "prod", "web").is_empty());
        assert_eq!(names(&index, "staging", "api"), vec!["new"]);
        assert_eq!(index.len(), 2);
    }

    #[test]
    fn rebuild_from_nothing_empties_the_index() {
        let index = SliceIndex::new();
        index.apply(&slice("prod", "api-abc", Some("api")));

        index.rebuild(std::iter::empty());

        assert!(index.is_empty());
        assert_eq!(index.owner_count(), 0);
    }

    #[test]
    fn concurrent_writers_do_not_deadlock() {
        // `detach` reads a set and then removes the now-empty entry from the
        // same DashMap. Doing that under one guard would deadlock; this would
        // catch a regression that reintroduced it.
        let index = Arc::new(SliceIndex::new());
        let mut handles = Vec::new();

        for worker in 0..8_u32 {
            let index = Arc::clone(&index);
            handles.push(std::thread::spawn(move || {
                let service = format!("svc-{worker}");
                for generation in 0..128 {
                    let name = format!("{service}-{generation}");
                    let subject = slice("prod", &name, Some(&service));
                    index.apply(&subject);
                    assert!(
                        !index
                            .slice_names(&OwnerKey::new("prod", &service))
                            .is_empty()
                    );
                    index.remove(&subject);
                }
            }));
        }

        for handle in handles {
            handle.join().expect("worker panicked");
        }

        assert!(index.is_empty());
        assert_eq!(index.owner_count(), 0);
    }
}

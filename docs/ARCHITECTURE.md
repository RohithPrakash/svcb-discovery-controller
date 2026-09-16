# Architecture

The decisions worth explaining, and what would break without them.

## Two planes, one store

```text
   Kubernetes API                                              CoreDNS
        │                                                          │
        │ watch Service, EndpointSlice                    gRPC DnsService
        ▼                                                          ▼
   ┌──────────┐      ┌───────────┐      ┌───────────┐      ┌──────────────┐
   │ watch.rs │─────▶│ derive.rs │─────▶│  state.rs │◀─────│ dns/codec.rs │
   │  (I/O)   │      │  (pure)   │      │ (DashMap) │      │   (pure)     │
   └──────────┘      └───────────┘      └───────────┘      └──────────────┘
     control plane                        shared state          data plane
```

The two planes share only the record store. A DNS query never touches the
Kubernetes API, and a watch event never blocks on a DNS response.

`derive.rs` is a set of total functions over plain data — no clock, no network,
no shared state. That is what makes the interesting behaviour (trigger
detection, ALPN aggregation, record generation) testable against hand-built
objects rather than a cluster, and it is where new logic should go.

## Why raw watchers instead of `kube::runtime::Controller`

Records must be retracted the moment a `Delete` event arrives.

`Controller` resolves each trigger against its reflector cache and skips the
reconcile when the object is already gone — so deletions are silently dropped
unless every matching Service carries a finalizer. Blocking a Service's deletion
on the liveness of a DNS cache is a bad trade: a wedged controller would make
Services undeletable.

So the watch streams are consumed directly. Every event funnels into one
function:

```rust
fn reconcile(&self, owner: &OwnerKey) {
    // Service gone from the cache? retract everything it owned.
    // Service present? re-derive from (Service + its EndpointSlices) and apply.
}
```

Create, update, delete, scale-down, ready→unready and annotation-removal all
take that path. There is no incremental-update path to get wrong, and
`RecordStore::apply` makes the desired set the complete set — anything the owner
previously published and no longer wants is retracted in the same call.

## Relists

A watch that reconnects emits `Init`, a burst of `InitApply`, then `InitDone`.
A Service deleted while the watch was disconnected produces **no** `Delete`
event, so `InitDone` triggers a full resync that reconciles every live Service
and prunes owners that no longer exist. Without it, a Service deleted during a
network partition would be served forever.

## Ownership and retraction

Every record carries an `OwnerKey` (namespace + Service name), and the store
keeps an owner→names index alongside the records.

This is only sound because names are globally unique per owner: a Service FQDN
embeds its own namespace and name, and an endpoint FQDN prefixes that with a pod
hostname. Kubernetes object names are RFC 1035 labels and cannot contain dots,
so no two Services can ever derive the same FQDN. That is why a retraction can
remove a key without first checking who owns it.

## Lock discipline

`DashMap` guards are per-shard, and acquiring a second one while holding the
first can deadlock. Every method in `state.rs` therefore takes at most one guard
at a time — the owner index is read into an owned value and its guard dropped
*before* the record map is touched.

`lookup` clones the record rather than returning a guard, so no shard lock is
held while a DNS response is encoded.

## DNS response semantics

The `grpc` plugin is a proxy: whatever we return is forwarded to the client
unmodified. So the controller is responsible for a correct authoritative
response, not merely a payload.

**A miss is NODATA, never NXDOMAIN.** The name almost always *does* exist for
`A`/`AAAA` — it is a real Service — and per RFC 2308 §5 a cached NXDOMAIN
applies to the whole name, not just the queried type. Returning it would
suppress every other lookup for that Service for the duration of the negative
cache. A synthetic SOA accompanies the NODATA to bound how long it is cached.

**Non-`HTTPS` types are also NODATA**, leaving `A`, `AAAA` and `SRV` to the
`kubernetes` plugin, which owns them.

**Out-of-zone names are REFUSED.** We are not authoritative for them. The `view`
expression means this should never happen in the shipped configuration; making
it loud rather than silent turns a misconfiguration into an obvious failure.

**A malformed query is FORMERR with the request ID salvaged** from the first two
bytes, so the client can match the error to its request instead of timing out.

## Why the `view` plugin

The `kubernetes` plugin does not answer type-65 queries **and does not fall
through for them**. From `plugin/kubernetes/handler.go`:

```go
default:
    // Do a fake A lookup, so we can distinguish between NODATA and NXDOMAIN
    fake := state.NewWithQuestion(state.QName(), dns.TypeA)
    _, _, err = plugin.A(ctx, &k, zone, fake, nil, plugin.Options{})
}

if k.IsNameError(err) {
    if k.Fall.Through(state.Name()) { ... }   // only reached for NXDOMAIN
}
if len(records) == 0 {
    return plugin.BackendError(ctx, &k, zone, dns.RcodeSuccess, ...)  // NODATA, chain ends
}
```

An HTTPS query for an existing Service takes the `len(records) == 0` path:
authoritative NODATA, `fallthrough` never consulted. Adding `fallthrough` to the
`kubernetes` plugin does not help.

The plugin *order* is fixed at compile time by `plugin.cfg` — `kubernetes` is
line 70, `grpc` is line 77 — so no Corefile ordering can put `grpc` first within
a block.

`view` operates one level up: server blocks sharing a zone and port are
evaluated top to bottom, and the first whose expression matches handles the
query. Routing on `type() == 'HTTPS'` diverts type-65 before the `kubernetes`
plugin runs at all.

### The upstream has to be an IP

`grpc FROM TO` runs `TO` through `parse.HostPortOrFile`, which accepts an IP
address, a `unix://` socket or a resolv.conf-style file — and rejects anything
else with *"not an IP address or file"*, at config-parse time, so CoreDNS
crash-loops rather than degrading. That rules out the obvious
`grpc . h3-discovery-controller.kube-system.svc.cluster.local:8053`.

The Corefile must therefore name the controller Service by address, which in
turn means the Service needs a pinned `clusterIP` — otherwise the address would
change on every reinstall and the Corefile would rot. `scripts/kind-up.sh`
substitutes the allocated address so a cluster with a different service CIDR
still works without editing the manifest.

### Why not the shadow domain

The other candidate is to intercept with the `template` plugin and CNAME into a
`.h3.` zone. `template` returns a bare CNAME — and nothing chases it. CoreDNS
does not chase CNAMEs across server blocks, and a pod's stub resolver (glibc,
musl) does not chase at all, since that is a recursive resolver's job. The
client gets a CNAME and no `HTTPS` record.

It is preserved as a documented alternate, and the controller supports it
(`--shadow-suffix=h3`), because it works where a full recursive resolver sits in
front of CoreDNS.

## Two replicas, no leader election

The controller writes nothing to the cluster — RBAC has no write verbs at all.
Each replica independently derives the same records from the same watch stream,
so both can serve simultaneously. Leader election would add a lease, a failover
gap and a dependency, and buy nothing.

CoreDNS load-balances across the Service endpoints, and `maxUnavailable: 0`
plus a `PodDisruptionBudget` keeps at least one replica answering through a
rollout.

## Failure posture

**A misconfigured Service is retracted, not frozen.** If an annotation becomes
invalid, the previous records are withdrawn rather than left in place. Serving
records the operator has since invalidated is worse than serving none — the
operator can see a missing record; they cannot see a stale one.

**Readiness is gated on reflector sync.** `/readyz` fails until both caches have
completed their initial list, so CoreDNS is never routed to a replica that would
answer NODATA for records it simply has not learned yet.

**No CPU limit.** Throttling a component on the DNS hot path turns a busy moment
into cluster-wide latency. The memory limit is a real bound: the record store is
the only thing that grows, and it grows with the number of HTTP/3 Services, not
with query volume.

**`dnsPolicy: Default`.** The controller's own DNS resolution must not depend on
the DNS path it serves.

## The Service-name index

Finding the slices that belong to one Service used to mean scanning every
cached `EndpointSlice` — on every watch event, for either resource. The events
that trigger it arrive in bursts (a rollout, a scale-up), which is the worst
time to be doing a linear pass.

[`index.rs`](../crates/h3-discovery-controller/src/index.rs) maintains two maps:

```text
by_service: OwnerKey -> BTreeSet<slice name>     the lookup
owner_of:   SliceKey -> OwnerKey                 the reverse
```

`reconcile` now does one hash lookup for the names and one cache lookup each,
linear in the Service's own slices rather than in the cluster's. The `Arc`s go
to `derive_records` untouched — it is generic over `Borrow<EndpointSlice>` — so
nothing is deep-copied either.

**Why the reverse map.** A slice can be *relabelled* onto a different Service.
Without `owner_of` the update would file it under its new owner and silently
leave it attached to the old one, so the old Service would keep publishing a pod
record it no longer backs. `apply` returns both owners, and the caller
reconciles each.

**Why rebuild on relist.** Incremental maintenance cannot survive a watch
restart, for the same reason `RecordStore` needs `retain_owners`: a slice
deleted while the watch was disconnected produces no `Delete` event. `InitDone`
rebuilds the index from the caches. That is `O(slices)` — the only linear pass
left, and it now happens per relist rather than per event.

**Skew is tolerated.** The index and the reflector caches are updated from the
same event stream, so a name the index knows but the cache has dropped is
momentary. `reconcile` skips it rather than treating it as an error.

## Namespace scoping

`--namespace` takes a list. Each entry gets its own watch stream and its own
reflector cache: a reflector `Writer` is consumed by the stream it feeds, so N
namespaces cannot share one store. `Caches<K>` wraps the resulting `Vec<Store>`
and probes each on lookup — a hash miss per non-matching namespace, over a list
the operator wrote by hand.

Readiness waits for every cache. A replica that had listed two of three
namespaces would answer NODATA for the third and look authoritative doing it.

Scoping the watch is not the same as scoping permissions. The base install
keeps its `ClusterRole`, so `--namespace` alone is a client-side filter over
access the controller still has. `deploy/overlays/namespaced` replaces the
cluster-wide RBAC with a `Role` per watched namespace, which is what makes the
restriction real.

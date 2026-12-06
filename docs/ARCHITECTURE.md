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

`InitApply` events reconcile nothing: the reflector buffers a relist and swaps
it into the store only at `InitDone`, so a reconcile then would read the old
store. The resync also waits until *every* cache has listed — at startup that is
one resync rather than one per stream, most of them against empty caches.

The caches strip what derivation never reads (`managedFields`, and every
annotation but the three the controller is configured to read) before storing an
object, since they hold every Service and EndpointSlice in scope, not only the
HTTP/3 ones.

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

Records are stored as `Arc`s: `lookup` bumps a reference count rather than
returning a guard or copying the record, so no shard lock is held while a DNS
response is encoded. `apply` compares under a read guard first and writes only
records that changed, so a resync or a slice event over mostly unchanged state
takes no write locks on the shards queries are reading.

## DNS response semantics

The `grpc` plugin is a proxy: whatever we return is forwarded to the client
unmodified. So the controller is responsible for a correct authoritative
response, not merely a payload.

**A miss is NODATA, never NXDOMAIN.** The name almost always *does* exist for
`A`/`AAAA` — it is a real Service — and per RFC 2308 §5 a cached NXDOMAIN
applies to the whole name, not just the queried type. Returning it would
suppress every other lookup for that Service for the duration of the negative
cache. A synthetic SOA accompanies the NODATA to bound how long it is cached.

**Other types are also NODATA**, leaving `A`, `AAAA` and `SRV` to the
`kubernetes` plugin, which owns them. So is an `SVCB` query for a name that only
has `HTTPS` records, and the reverse.

**Additional records are optional.** RFC 9460 §4.2 lets an authoritative
server include the target's `A`/`AAAA` records. We include the addresses we
derived from the cluster, but if they would push the response past the
client's buffer (512 bytes, or the EDNS size we echo) they are dropped, never
the answer truncated.

## RFC 9460 coverage

`src/svcb.rs` holds the model, parser and validator; `src/derive.rs` decides
what is published; `src/dns/codec.rs` serves it.

| RFC 9460 | Where |
|---|---|
| §2.1, Appendix A presentation format and escapes | `svcb::parse_rrsets`, `Display for ServiceBinding` |
| §2.2 wire format, keys in ascending order | `ServiceBinding::to_wire` (params live in a `BTreeMap`) |
| §2.3 attrleaf owner names | owner prefixes in `svcb::parse_rrsets` |
| §2.4 AliasMode and ServiceMode, §2.5 `.` targets | `svcb::validate_rrset`, `ServiceBinding::effective_target` |
| §4.2 additional-section addresses | `derive::attach_addresses`, `Responder::respond` |
| §7 `alpn`, `no-default-alpn`, `port`, hints, §8 `mandatory` | `svcb::parse_value`, `svcb::validate_record` |
| §9.1 `HTTPS` ports other than 443 | `derive::generated_https` adds `port` |
| RFC 9461 `dohpath`, RFC 9540 `ohttp`, generic `keyNNNNN` | `svcb::parse_value` |

Out of scope, because this is an authoritative source and not a client: the
client-side selection rules of §3 and the resolver behaviour of §4.1, and
DNSSEC. The parser was written here rather than borrowed from `hickory-proto`'s
zone parser, which does not implement the Appendix A escapes or reject repeated
keys.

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
query. Routing on the query type diverts types 65 and 64 before the
`kubernetes` plugin runs at all.

### The upstream has to be an IP

`grpc FROM TO` runs `TO` through `parse.HostPortOrFile`, which accepts an IP
address, a `unix://` socket or a resolv.conf-style file — and rejects anything
else with *"not an IP address or file"*, at config-parse time, so CoreDNS
crash-loops rather than degrading. That rules out the obvious
`grpc . svcb-discovery-controller.kube-system.svc.cluster.local:8053`.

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

CoreDNS reaches the replicas through the Service, but holds one long-lived
HTTP/2 connection to whichever replica it reached first. The gRPC server sends
`GOAWAY` after five minutes (`max_connection_age`), so CoreDNS reconnects
through the Service. That gives every replica a fresh chance at the traffic each
cycle, not an even split: kube-proxy picks at random, so two CoreDNS pods land
on the same replica about half the time (seen on kind), and a new replica may
wait more than one cycle.
`maxUnavailable: 0` plus a `PodDisruptionBudget` keeps at least one replica
answering through a rollout.

The replicas watch independently, so they can briefly disagree: after a change,
each publishes once its own watch delivers the event, typically within
milliseconds of the other. A client whose CoreDNS reaches the lagging replica
sees the old record for at most that gap, plus whatever TTL it then caches.

## Failure posture

**A misconfigured Service is retracted, not frozen.** If an annotation becomes
invalid, the previous records are withdrawn rather than left in place. Serving
records the operator has since invalidated is worse than serving none — the
operator can see a missing record; they cannot see a stale one.

**Readiness is gated on the first publish, not just reflector sync.** `/readyz`
fails until every cache has completed its initial list *and* the resync that
list triggers has published records. The reflector marks its store ready before
the `InitDone` event reaches the reconcile loop, so readiness is set from that
loop after the resync; checking it from a separate task let a probe through
while the record store was still empty, and CoreDNS cached NODATA for every name.

**Watch errors are retried, never fatal.** Every watcher runs with
`default_backoff()`, and the reconcile loop logs and counts a stream error
(`svcb_watch_errors_total`) instead of returning it. Both replicas see the same
API server failure at the same moment — an upgrade, a `410 Gone`, a dropped
connection — so exiting on one would take down every upstream CoreDNS has.
While the API server is unreachable the last known records keep being served.

**Shutdown drains.** On `SIGTERM` the watch loop stops, `/readyz` fails, and
the servers keep answering for `--drain-delay` (5s) while kube-proxy and CoreDNS
move to the other replica; they then stop gracefully — gRPC sends `GOAWAY` — and
in-flight queries get up to 5s more. The two add up to less than the 15s
termination grace period.

**Tasks are isolated.** The watch loop, the gRPC server and the HTTP server are
separate tasks, so a large resync never delays an answer or a probe. If any of
them ends or panics, the process exits rather than running without it.

**Per-Service failure is visible.** `svcb_service_config_invalid{namespace,name}`
names every Service whose records are withdrawn for an invalid configuration,
and `svcb_last_watch_event_timestamp_seconds` shows when the records stopped
tracking the API server.

**No CPU limit.** Throttling a component on the DNS hot path turns a busy moment
into cluster-wide latency. The memory limit is a real bound: query volume
allocates nothing that outlives the query. What grows is the reflector caches
(every Service and EndpointSlice in scope, stripped of `managedFields` and
unread annotations) and the record store (HTTP/3 Services only). For very large
clusters, scope the controller with `--namespace` or raise the limit.

**`dnsPolicy: Default`.** The controller's own DNS resolution must not depend on
the DNS path it serves.

## Tenant isolation

Annotation text is written by whoever can edit a Service, in any namespace,
and every Service is reconciled on the one watch loop. Work per Service is
therefore bounded rather than trusted:

- a record's owner name is always the Service's own name or an attrleaf name
  under it, so one namespace cannot publish for another;
- additional-section addresses come only from the Service's own ClusterIPs and
  endpoints;
- an annotation holds at most 64 records (`svcb::MAX_RECORDS`), keeping the
  per-reconcile cost and the quadratic duplicate check trivial;
- a record too large to encode is rejected at reconcile, not per query.

The alternative — a reconcile loop per namespace, or per Service — would
isolate cost without limits, but makes retraction ordering, relist resyncs and
readiness much harder to reason about, for a threat the cap already removes.

**Port 443 origins only.** The generated record sits at the Service name, which
RFC 9460 §9.1 ties to origin port 443; it carries `port=` so 443 clients reach
HTTP/3 on another port. A client of an origin on another port (for example
`https://svc:8443/`) queries `_8443._https.<svc>` instead, which the operator
publishes with the `dns.k8s.io/https` annotation.

## The Service-name index

Finding the slices that belong to one Service used to mean scanning every
cached `EndpointSlice` — on every watch event, for either resource. The events
that trigger it arrive in bursts (a rollout, a scale-up), which is the worst
time to be doing a linear pass.

[`index.rs`](../crates/svcb-discovery-controller/src/index.rs) maintains two maps:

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

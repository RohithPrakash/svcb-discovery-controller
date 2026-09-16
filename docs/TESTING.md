# Testing

207 tests, ~98.6% line coverage, no mocking of the controller's own code.

```bash
cargo nextest run --all-features
cargo llvm-cov nextest --all-features --fail-under-lines 97
```

## Three layers

**Unit tests** (`src/**`, 186 tests) cover the pure logic — ALPN parsing and
ordering, FQDN construction and suffix stripping, trigger classification, record
generation, store semantics, DNS wire encoding, metrics rendering. These are
fast because `derive.rs` and `codec.rs` have no I/O; they take hand-built
`Service` and `EndpointSlice` values and assert on the result.

**Watch-loop tests** (`src/watch.rs`) drive `Reconciler` through a real
`reflector::Writer`, feeding it the same `watcher::Event` values the API server
produces. That exercises the actual event dispatch — including `Init`/`InitDone`
relist handling — without HTTP.

**End-to-end tests** (`tests/end_to_end.rs`, 16 tests) start the whole
controller against a fake API server and drive it the way CoreDNS and the
kubelet do: real gRPC `DnsService` calls and real HTTP probes. Nothing inside
the controller is stubbed. One test goes further and spawns the compiled binary
as a subprocess with a `KUBECONFIG`, then terminates it with `SIGTERM` — which
covers `main`, argument parsing, `Client::try_default` and graceful shutdown.

## Why the end-to-end tests run one at a time

`.config/nextest.toml` puts the `end_to_end` binary in a single-threaded test
group. Each of its tests starts a controller and a fake API server on ephemeral
ports, and a port is reserved by binding it, reading the number and closing it —
so there is a window before the real server binds for real.

Nextest gives every test its own process, which means no in-process registry can
coordinate the allocation; two concurrently running tests really were handed the
same port, and the loser's controller exited with a bind error. That surfaced
only as *"timed out waiting for the controller to report ready"*, in a different
test each time, at roughly one run in four.

Serialising costs about a second — the suite goes from 0.19s to 1.24s — and the
unit tests still run fully parallel. The tests also now poll `Child::try_wait`
while waiting for readiness, so a controller that dies during startup reports
its exit status instead of timing out silently.

## Why a fake API server rather than mocks

`tests/common/mod.rs` implements the four list/watch endpoints the controller
uses, over real HTTP. The controller therefore runs the same `kube` client stack
production runs — connection handling, list/watch protocol, resource-version
tracking, JSON decoding.

That paid for itself immediately: the first end-to-end run panicked inside
`rustls` with *"could not determine the process-level CryptoProvider from crate
features"*. `kube` was declared with `default-features = false`, which dropped
its `ring` feature — the one that selects rustls's crypto provider. Every unit
test passed, and the controller would have panicked on its first TLS handshake
with a real API server. A mocked client would not have found it.

## What the tests assert

Requirements, not mechanisms. Test names read as claims about behaviour:

```text
deleting_a_service_retracts_its_records_immediately
an_unknown_name_is_nodata_with_an_soa_rather_than_nxdomain
a_relist_retracts_services_that_disappeared_while_disconnected
scaling_down_retracts_the_departed_pod_record
lookups_are_case_insensitive_and_the_answer_echoes_the_query_casing
a_malformed_annotation_retracts_records_and_is_counted
```

The example manifest in `deploy/examples/` is asserted to produce its exact
expected record set, at the documented TTLs, through a real gRPC call.

`dns_resolution_stays_inside_the_one_millisecond_budget` asserts the latency
target by reading the histogram: every observation must land in the
`le="0.001"` bucket.

Some tests exist to pin down a subtlety rather than a feature:

- `strips_only_one_shadow_label_unlike_trim_end_matches` and
  `does_not_strip_a_partial_label_match` pin the two ways a naive
  `trim_end_matches` gets shadow-suffix stripping wrong.
- `lookups_are_case_insensitive_and_the_answer_echoes_the_query_casing` builds
  the DNS query byte by byte, because `Name::from_utf8` lowercases as it parses
  and would hide the property under test.
- `relabelling_a_slice_retracts_the_old_services_pod_record` and
  `deleting_uses_the_recorded_owner_not_the_current_label` pin the case the
  index's reverse map exists for. A scan over the cache gets both wrong.
- `concurrent_writers_do_not_deadlock` in `index.rs` guards the one place that
  reads a `DashMap` entry and then removes it — doing that under a single guard
  deadlocks.

## Coverage

| File | Lines |
|---|---|
| `alpn.rs`, `config.rs`, `derive.rs`, `error.rs`, `health.rs`, `fqdn.rs`, `model.rs`, `state.rs`, `telemetry.rs` | 100% |
| `index.rs` | 99.6% |
| `metrics.rs` | 99.6% |
| `watch.rs` | 98.3% |
| `dns/codec.rs` | 97.2% |
| `dns/grpc.rs` | 96.4% |
| `lib.rs` | 84.3% |
| `main.rs` | 79.5% |
| **Total** | **98.6%** |

### What is not covered, and why

The remaining ~45 lines are branches that cannot be reached from outside the
process:

- **`DnsError::Zone` construction** (`codec.rs`). Building the SOA's owner name
  can only fail if the zone is not a valid DNS name — but the zone is an `Fqdn`,
  which has already validated it. The error path is kept because `Name::from_utf8`
  is fallible and `unwrap` is denied, not because it can fire.
- **`DnsError::Encode`** (`grpc.rs`). Serialising our own response can only fail
  on a message we constructed and know to be well-formed and bounded.
- **The SIGTERM-handler-install failure branch** (`lib.rs`). Reachable only if
  the kernel refuses to install a signal handler.
- **A few error arms in `run`/`serve_http`** that need a listener to fail after
  a successful bind.

The CI gate is set at 97% rather than at the measured 98.5%, so a genuine
regression fails the build without a one-line refactor doing so.

Coverage was also useful as a *review* tool: it flagged an `is_empty()` guard in
`Fqdn::strip_shadow_suffix` as unreachable, which turned out to be correct — a
validated `Fqdn` never contains an empty label, so the preceding `?` already
returns. The dead branch was removed rather than tested.

## Cluster verification

`scripts/e2e.sh` runs against a live kind cluster and asserts through `dig`,
exactly as a workload would — nothing talks to the controller directly. It
covers record content and TTLs for both Service types, per-pod records, that
non-matching Services publish nothing, that `A`/`SRV` still resolve through the
`kubernetes` plugin, that external `HTTPS` queries bypass the view block, and
that scaling down retracts a pod record.

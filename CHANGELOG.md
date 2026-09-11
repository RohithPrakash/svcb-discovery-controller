# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
See [CONTRIBUTING.md](CONTRIBUTING.md#versioning--semver-20) for what counts as
a breaking change for an operator.

## [Unreleased]

### Added

- **`--namespace` accepts a list.** Repeatable or comma-separated
  (`--namespace prod,staging`, `H3_NAMESPACE=prod,staging`). Each namespace gets
  its own watch stream and reflector cache, since a reflector `Writer` cannot be
  shared between streams, and readiness waits for all of them so a replica never
  serves a partial view.
- **`deploy/overlays/namespaced`** — a namespace-scoped install. `--namespace`
  alone narrows what the controller *watches*, not what it is *permitted* to
  read; the base `ClusterRole` still covers every namespace. The overlay deletes
  the cluster-wide RBAC and installs a `Role`/`RoleBinding` per watched
  namespace instead.
- **A Service-name index over the `EndpointSlice` caches** (`index.rs`).
  Reconciling a Service used to scan every cached slice, on every event for
  either resource — a linear pass exactly when events arrive in bursts. It is
  now one hash lookup plus one cache lookup per slice the Service owns. A
  reverse map handles a slice being relabelled onto a different Service, which
  the old scan got wrong: the previous owner is reported so it stops publishing
  a pod record it no longer backs. The index is rebuilt on relist, for the same
  reason the record store needs `retain_owners`.

### Changed

- `scripts/index-benchmark.sh` — an A/B against the pre-index build that
  isolates the cost of finding a Service's slices. No query load (it saturates
  a core and buries the reconcile path) and the cache inflated with synthetic
  EndpointSlice objects rather than pods (a pod-backed fleet cannot reach
  enough slices to tell a scan from a lookup). CPU per 100 reconciles: the scan
  goes 90 → 242 → 413 at 200/1000/3000 cached slices, the index 15 → 24 → 23.
  18× cheaper at 3000 slices, and flat where the scan is linear.
- `scripts/load-sweep.sh` and CSV output from the load test, for charting.
- `scripts/load-test.sh` and `examples/dns_load.rs` — a churn load test that
  rolls and rescales a fleet of HTTP/3 `StatefulSet`s while querying the records
  they produce. Measured on a 2-node kind cluster: 40 Services under continuous
  rollout, 3,150 reconciles, 4.1M queries at 22.8k qps, 20.8µs mean resolution,
  nothing above 5ms, 3–4 MiB resident, no restarts. See docs/LOAD-TESTING.md.
- `derive_records` is generic over `Borrow<EndpointSlice>`, so the watch loop
  hands over the `Arc`s the reflector already holds instead of deep-copying
  every endpoint address on each reconcile. Existing callers are unaffected.
- The test API server now filters namespaced watch endpoints by namespace, so a
  multi-namespace test can tell scoping from its absence.

### Fixed

- The end-to-end tests were intermittently flaky — roughly one run in four, in a
  different test each time. Each starts a controller on a port reserved by
  binding, reading the number and closing it, and nextest runs every test in its
  own process, so two concurrent tests could be handed the same port; the loser's
  controller exited with a bind error and the test reported only a readiness
  timeout. The `end_to_end` binary now runs single-threaded via
  `.config/nextest.toml`, and the tests detect a controller that exits during
  startup instead of waiting out the timeout.

### Security

- The example `StatefulSet` in `deploy/examples/` now carries the same hardened
  security context as the controller — non-root, read-only root filesystem, all
  capabilities dropped, `RuntimeDefault` seccomp. Trivy's misconfiguration
  scanner flagged it, and an example manifest gets copied, so it should not be
  the thing that teaches someone to ship a default security context.

## [0.1.1] — 2026-08-28

Deployment fixes found by running 0.1.0 on a live cluster. The controller
binary is unchanged.

### Fixed

- **CoreDNS crash-looped against the shipped Corefile.** The `grpc` plugin
  resolves its upstream with `parse.HostPortOrFile`, which requires
  `net.ParseIP` to succeed — it accepts an IP address, a `unix://` socket or a
  resolv.conf-style file, and never a DNS name. The obvious
  `grpc . h3-discovery-controller.kube-system.svc.cluster.local:8053` is
  rejected at config-parse time with *"not an IP address or file"*. The
  controller Service now has a pinned `clusterIP` and both Corefiles address it
  by IP; `scripts/kind-up.sh` substitutes the allocated address so the setup
  also works on a cluster with a different service CIDR.
- **The `view` expression's regex was under-escaped.** The Caddyfile lexer
  consumes one level of escaping inside a quoted token before expr-lang sees
  it, so `'\.svc\.cluster\.local\.$'` reached the matcher as `.svc.cluster.local.$`
  — where each `.` matches any character, silently widening the match.
  Backslashes are now doubled, as the `view` plugin documents.
- **The container build failed on its dependency-cache layer.** The stub
  `build.rs` and `lib.rs` used to warm the layer had no doc comments, which
  does not compile under the workspace's own `missing_docs` lint.
- **`scripts/e2e.sh` asserted two things incorrectly.** It required an exact
  TTL, which cannot hold once CoreDNS has cached the answer and begun
  decrementing it; and it looked for an empty response or NXDOMAIN to detect a
  retracted record, when the correct — and intended — reply is NOERROR/NODATA
  carrying an SOA. Both assertions now match the designed behaviour.


## [0.1.0] — 2026-08-28

Initial release of the HTTP/3 DNS discovery controller. Everything in scope is
implemented except the optional validating admission webhook.

### Added

- **Trigger detection** — the explicit `dns.k8s.io/alpn` annotation,
  and the implicit signature of a TCP and a UDP port sharing a number where the
  UDP port declares `appProtocol: h3` or `quic`. The annotation takes precedence
  so it can narrow what the ports imply.
- **Record generation** — one `HTTPS` record per `ClusterIP` Service; a base
  record plus one per ready endpoint for headless Services and `StatefulSet`s.
  ALPN lists are normalised with HTTP/3 first.
- **TTL policy** — 30s for `ClusterIP`, 5s for headless and per-pod records;
  all configurable.
- **Fast removal** — deletes, scale-downs and ready→unready transitions
  retract records on the watch event, with no resync delay.
- **gRPC data plane** — CoreDNS's `DnsService` contract, backed by a
  lock-striped `DashMap`. No `ConfigMap` syncing.
- **Shadow-suffix support** — `--shadow-suffix` strips a trailing label before
  lookup, for the alternate CoreDNS configuration.
- **CoreDNS configurations** — a `view`-plugin Corefile as the default, and a
  `template`/CNAME Corefile as a documented alternate.
- **Observability** — `/healthz`, `/readyz` gated on reflector sync, and
  Prometheus metrics including a latency histogram bucketed around the `< 1ms`
  resolution budget.
- **Deployment** — Kustomize base with least-privilege RBAC, a hardened pod
  security context, a `NetworkPolicy` and a `PodDisruptionBudget`.
- **Supply chain** — `cargo deny`, `cargo audit` and Trivy in CI, with a
  CycloneDX SBOM per build.

### Changed

- **The default CoreDNS configuration is not the shadow-domain pattern.** That
  approach has the `template` plugin answer with a bare CNAME to `<name>.h3.`,
  and nothing chases it: CoreDNS does not chase CNAMEs across server blocks, and
  pod stub resolvers do not chase at all. A client would receive a CNAME and no
  `HTTPS` record. The `view` plugin routes on `type() == 'HTTPS'` before the
  `kubernetes` plugin runs and needs no CNAME chase. The shadow-domain Corefile
  ships as a documented alternate.
- **Shadow-suffix stripping is label-wise.** The obvious
  `trim_end_matches("h3.")` strips repeatedly and matches on bytes rather than
  labels, so `…local.h3.h3.` and `foo-h3.` are both mangled. A single label-wise
  removal is used instead.

### Security

- Static musl binary on `distroless/static:nonroot`; rustls with `ring`, so
  nothing links OpenSSL.
- `#![forbid(unsafe_code)]`; `unwrap`, `expect`, `panic!` and slice indexing are
  denied outside tests.
- RBAC is `list`/`watch` only, with no write verbs anywhere.

### Not implemented

- **Validating admission webhook** (optional). Its validation rules are
  enforced by the controller at reconcile time — a malformed annotation
  retracts the Service's records and is logged and counted — but rejection is
  asynchronous rather than at admission.

[Unreleased]: https://github.com/rohithp/h3-discovery-controller/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/rohithp/h3-discovery-controller/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/rohithp/h3-discovery-controller/releases/tag/v0.1.0

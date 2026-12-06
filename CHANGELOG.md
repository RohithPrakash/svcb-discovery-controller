# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
See [CONTRIBUTING.md](CONTRIBUTING.md#versioning--semver-20) for what counts as
a breaking change for an operator.

## [Unreleased]

## [1.0.0] — 2026-12-06

### Added

- **The rest of RFC 9460.** `SVCB` (type 64) records alongside `HTTPS`, written
  in zone-file presentation format in two new annotations, `dns.k8s.io/https`
  and `dns.k8s.io/svcb` (keys configurable with `--https-annotation` and
  `--svcb-annotation`). AliasMode and ServiceMode, several records per name,
  attrleaf owner names such as `_853._dns.<svc>`, and every registered
  parameter — `mandatory`, `alpn`, `no-default-alpn`, `port`, `ipv4hint`,
  `ech`, `ipv6hint`, `dohpath` (RFC 9461), `ohttp` (RFC 9540) — plus generic
  `keyNNNNN`. The RFC's validation rules are enforced and an error names the
  offending line.
- **Address hints and additional records.** ServiceMode records that target a
  Service or pod get `ipv4hint`/`ipv6hint` from its ClusterIPs or endpoint
  addresses unless they set hints themselves, and the addresses are returned
  as `A`/`AAAA` in the additional section.
- **Graceful shutdown.** On `SIGTERM`, readiness fails at once and the servers
  keep answering for `--drain-delay` (default 5s) before stopping gracefully,
  so a rollout no longer cuts off in-flight queries.
- **Metrics for alerting:** `h3_service_config_invalid{namespace,name}` names
  each Service whose records are withdrawn for an invalid configuration, and
  `h3_last_watch_event_timestamp_seconds` shows when the records stopped
  tracking the API server. The latency histogram gains microsecond buckets.
- **Container images are published to GHCR.** `ghcr.io/rohithprakash/h3-discovery-controller`
  now receives the image CI builds, after every gate has passed — lint, tests,
  docs, dependency audit, the Trivy scan, e2e on kind and manifest validation.
  A version tag publishes the semver tags and moves `latest`; a merge to `main`
  publishes `main` and an immutable `sha-<short>`. The manifests in
  `deploy/base` have always referenced this image; until now nothing ever
  pushed it, so a plain `kubectl apply -k deploy/base` could not pull.

### Changed

- **Renamed to `svcb-discovery-controller`**, since it now serves every RFC 9460
  record, not only HTTP/3. **Breaking:** the crate, binary, image
  (`ghcr.io/rohithprakash/svcb-discovery-controller`), Kubernetes object names,
  environment variables (`H3_*` → `SVCB_*`) and metrics (`h3_*` → `svcb_*`) all
  change. Update dashboards, alerts and any env-based configuration.

- **An annotation holds at most 64 records.** Annotation text comes from
  anyone who can edit a Service, and every Service shares one reconcile loop;
  without a bound, one namespace could stall record publishing for all.
- **A `dns.k8s.io/https` annotation that only adds attrleaf names**
  (`_8443._https …`) now keeps the generated record at the Service name instead
  of silently replacing it with nothing.
- `h3_watch_restarts_total` and `h3_watch_errors_total` are exported as
  counters, not gauges.
- **The generated `HTTPS` record carries address hints** for Services that have
  addresses: `1 . alpn="h3,h2"` becomes `1 . alpn="h3,h2" ipv4hint=…`.
- **Each HTTP/3 port advertises its own protocols.** A Service with `h3`+`h2`
  on 443 and only `h3` on 8443 now gets `alpn="h3,h2"` and `alpn="h3"
  port=8443`, rather than one list combined across every port.
- The shipped Corefiles route `SVCB` queries to the controller as well as
  `HTTPS`. **Re-apply `deploy/coredns/corefile-view.yaml`** to serve `SVCB`.
- gRPC connections are recycled every five minutes, so CoreDNS spreads over
  every replica instead of staying pinned to the first one it reached.
- The reflector caches drop `managedFields` and unread annotations, cutting
  memory on clusters with many Services.

### Security

- **Dependencies updated past 15 advisories**, among them `hickory-proto`
  memory amplification from record counts in the header of an incoming query
  (the controller parses queries from every cluster client). The minimum
  `hickory-proto` is now 0.26.2.

### Fixed

- **On headless Services, `h2` could be advertised on the HTTP/3 port** when the
  TCP and UDP target ports differ. Only protocols served on the same pod port
  are listed together now.
- **Readiness could come back during shutdown** if the signal arrived while the
  initial sync was running. Draining is now a sticky state.
- **Headless Services advertised the Service port, not the target port.**
  Clients of a headless Service connect straight to the pods, with no
  kube-proxy to translate, so a `port: 443`/`targetPort: 8443` Service sent
  them to a port nothing listens on. The record now carries the port the
  EndpointSlice resolves, named target ports included.
- **An annotation value too large to encode failed every query for its name**
  instead of being rejected. It is now a configuration error, retracted and
  counted like any other.
- **Re-applying unchanged records took a write lock per record**, contending
  with queries on every resync and EndpointSlice event; unchanged records are
  now skipped. Startup also resynced once per watch stream instead of once.
- **A long resync could delay DNS answers and probes**, since the watch loop
  and both servers shared one task. They now run separately, and a panic in
  any of them exits the process instead of leaving it half-running.
- **A single watch error killed the controller, on every replica at once.** The
  watchers had no backoff and the reconcile loop returned the first stream
  error, so an API server restart or a `410 Gone` ended the process on both
  replicas together and CoreDNS returned SERVFAIL until they relisted. Errors
  are now retried with backoff and counted in the new `h3_watch_errors_total`,
  and the last known records keep being served meanwhile.
- **Readiness could be reported before any record was published**, routing
  CoreDNS to a replica that answered NODATA for everything. It is now set after
  the initial resync rather than when the reflector caches fill.
- **gRPC connections ran with Nagle's algorithm on**, stalling responses on
  CoreDNS's shared HTTP/2 connection by about 40 ms at the tail.
  `serve_with_incoming` bypassed tonic's TCP_NODELAY default; it is now set.

- **HTTP/3 on a port other than 443 was advertised on 443.** The generated
  `HTTPS` record never carried `port`, and an `HTTPS` record without one tells
  clients to use 443 (RFC 9460 §9.1). It now carries `port=<n>`, and a Service
  with several HTTP/3 ports gets one record per port.

- **CI names two actions that could not be resolved**, so the image scan and
  the manifest validation had never run: `aquasecurity/trivy-action` tags its
  releases with a leading `v`, and `yannh/kubeconform-action` does not exist.
  kubeconform is now installed from its release archive, pinned by version and
  sha256, and validates against the same API version the controller compiles
  against. The namespaced overlay is validated too.
- **Version tags triggered no CI at all** — the workflow listened on
  `push.branches` with no `push.tags`.

## [0.2.0] — 2026-09-16

Namespace scoping that is real rather than cosmetic, and a Service-name index
that replaces a per-event scan of the whole slice cache.

Existing deployments are unaffected: `--namespace prod` and `H3_NAMESPACE=prod`
parse exactly as before, and the base install is unchanged.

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
- **`scripts/load-test.sh` and `examples/dns_load.rs`** — a churn load test that
  rolls and rescales a fleet of HTTP/3 `StatefulSet`s while querying the records
  they produce. On a 2-node kind cluster: 40 Services under continuous rollout,
  3,150 reconciles, 4.1M queries at 22.8k qps, 20.8µs mean resolution, nothing
  above 5ms, 3–4 MiB resident, no restarts.
- **`scripts/index-benchmark.sh`** — an A/B against the pre-index build that
  isolates the cost of finding a Service's slices. CPU per 100 reconciles: the
  scan goes 90 → 242 → 413 at 200/1000/3000 cached slices, the index
  15 → 24 → 23. 18× cheaper at 3000 slices, and flat where the scan is linear.
- **`scripts/load-sweep.sh`** and CSV output from the load test, with the raw
  data for both experiments committed under `docs/`.

### Changed

- `derive_records` is generic over `Borrow<EndpointSlice>`, so the watch loop
  hands over the `Arc`s the reflector already holds instead of deep-copying
  every endpoint address on each reconcile. Existing callers are unaffected.
- The test API server now filters namespaced watch endpoints by namespace, so a
  multi-namespace test can tell scoping from its absence.
- Documentation no longer cites an external specification the repository does
  not contain.

### Fixed

- The end-to-end tests were intermittently flaky — roughly one run in four, in a
  different test each time. Each starts a controller on a port reserved by
  binding, reading the number and closing it, and nextest runs every test in its
  own process, so two concurrent tests could be handed the same port; the loser's
  controller exited with a bind error and the test reported only a readiness
  timeout. The `end_to_end` binary now runs single-threaded via
  `.config/nextest.toml`, and the tests detect a controller that exits during
  startup instead of waiting out the timeout.
- `scripts/e2e.sh` installed `bind-tools` into Alpine at test time, putting a
  package mirror on the critical path of every assertion — when the CDN was
  briefly unreachable the whole suite exited silently, because `set -e` turned
  the failed install into an early exit with no output. It now uses an image
  that already ships a modern `dig`; `jessie-dnsutils` is not an option, as its
  `dig` predates RFC 9460 and rejects type `HTTPS` outright.
- `scripts/e2e.sh` read query output with `kubectl run --rm --attach`, which
  races a container that runs `dig` and exits immediately: attach could connect
  after the output was gone, so a random assertion would fail with "no record
  returned". Installing a package had been masking it by giving attach time to
  connect. Queries now run to completion and are read from the pod log.
- Two measurement bugs in the benchmark tooling, both of which produced
  plausible wrong numbers: a dropped `port-forward` read as an empty string that
  the wait loop took for "not yet", and fetching each histogram bucket with its
  own request meant a CSV row was not a snapshot — at 23k qps that made
  per-interval latency come out negative.

### Security

- **rustls updated to 0.23.45** for RUSTSEC-2026-0285: TLS 1.3 handshake
  messages were accepted across encryption-level boundaries, so a peer could
  send in plaintext messages that should have been encrypted. The handshake
  transcript stays authenticated, so this is not a path to altering or
  completing a handshake, but rustls is on the controller's API-server
  connection and the fix was available. Caught by the release gate.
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

[Unreleased]: https://github.com/RohithPrakash/svcb-discovery-controller/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/RohithPrakash/svcb-discovery-controller/compare/v0.2.0...v1.0.0
[0.2.0]: https://github.com/RohithPrakash/svcb-discovery-controller/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/RohithPrakash/svcb-discovery-controller/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/RohithPrakash/svcb-discovery-controller/releases/tag/v0.1.0

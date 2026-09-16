# h3-discovery-controller

Automated DNS `HTTPS` (RFC 9460, type 65) records for HTTP/3 Services in
Kubernetes.

A client that wants HTTP/3 normally has to connect over TCP first and read an
`Alt-Svc` header before it learns that QUIC is available — a full round trip
spent discovering that the round trip was avoidable. An `HTTPS` record carries
the same information in DNS, so the client can go straight to QUIC.

CoreDNS cannot generate those records from Service definitions on its own. This
controller does: it watches `Service` and `EndpointSlice` objects for an HTTP/3
signature, derives the records they imply, and serves them back to CoreDNS over
the `grpc` plugin.

```text
  Service / EndpointSlice          in-memory record store            CoreDNS
  ───────────────────────          ────────────────────              ───────
        kube-rs watch  ──────────▶  DashMap<Fqdn, H3Record>  ◀──────  gRPC
        (control plane)                                              (data plane)
```

Written in Rust: no GC pauses on the DNS path, a static ~10 MB binary, and a
`distroless/static` image with no shell and no libc.

---

## Quick start

```bash
scripts/kind-up.sh && scripts/e2e.sh
```

That creates a two-node kind cluster, builds and loads the image, patches
CoreDNS, deploys the example workload and verifies the whole path with `dig`.

## Images

Published to `ghcr.io/rohithprakash/h3-discovery-controller`, built and scanned
by CI and pushed only after every gate has passed.

| Tag | Moves | Use |
| --- | --- | --- |
| `0.2.0` | never | pin a deployment to a release |
| `0.2` | with each patch release | track patches within a minor |
| `latest` | with each release | evaluation only |
| `main` | with each merge | the current development head |
| `sha-<short>` | never | pin to one exact `main` build |

Pull requests are built and scanned but never published, so every tag in the
registry corresponds to a commit that reached `main` or was released.

## What triggers a record

Either signature on a `Service` is enough:

**Explicit annotation** — the operator states the ALPN list directly:

```yaml
metadata:
  annotations:
    dns.k8s.io/alpn: "h3,h2"
```

**Implicit port signature** — a TCP port and a UDP port share a number, and the
UDP port declares `appProtocol: h3` (or `quic`):

```yaml
ports:
  - name: https-tcp
    port: 443
    protocol: TCP
    appProtocol: h2
  - name: https-udp
    port: 443
    protocol: UDP
    appProtocol: h3
```

The annotation wins when both are present, so it can *narrow* what the ports
imply. The ALPN list is always normalised with HTTP/3 first, since clients
prefer the earliest protocol they support.

## What gets published

| Service | Records | TTL |
|---|---|---|
| `ClusterIP` | `<svc>.<ns>.svc.cluster.local` | 30s |
| Headless | `<svc>.<ns>.svc.cluster.local` | 5s |
| Headless | `<pod>.<svc>.<ns>.svc.cluster.local`, per ready endpoint | 5s |

Each is `1 . alpn="…"` — ServiceMode, targeting the owner name, so the endpoint
is reached at the same name and port the `A` and `SRV` records already describe.

The short TTL on headless records bounds how long a client can hold a record for
a pod that has since restarted.

Per-pod records require the endpoint to have a `hostname`, which in practice
means a `StatefulSet`. That follows the Kubernetes DNS specification: inventing
a name from `targetRef` would publish records that no `A` record backs.

## CoreDNS integration

The `kubernetes` plugin does not answer type-65 queries **and does not fall
through for them**. In `plugin/kubernetes/handler.go`, an HTTPS query reaches
the `default:` arm, which does a fake `A` lookup only to tell NODATA from
NXDOMAIN; when the Service exists it returns an authoritative NODATA that ends
the plugin chain without consulting `fallthrough`.

The shipped fix uses the `view` plugin to route on query type, *before* the
`kubernetes` plugin runs:

```corefile
.:53 {
    view h3 {
        expr type() == 'HTTPS' && name() matches '\\.svc\\.cluster\\.local\\.$'
    }
    grpc . h3-discovery-controller.kube-system.svc.cluster.local:8053
    cache 30
}

.:53 {
    # the stock cluster configuration, unmodified
}
```

Apply with [`deploy/coredns/corefile-view.yaml`](deploy/coredns/corefile-view.yaml).

Two details are easy to get wrong, and both fail loudly:

- **The `grpc` upstream must be an IP, not a name.** CoreDNS parses it with
  `parse.HostPortOrFile`, which requires `net.ParseIP` to succeed. Naming the
  Service instead is rejected at config-parse time with *"not an IP address or
  file"*, and CoreDNS crash-loops. The controller Service therefore
  has a pinned `clusterIP`, and `scripts/kind-up.sh` substitutes the address the
  cluster actually allocated.
- **Backslashes in the regex are doubled.** The Caddyfile lexer consumes one
  level of escaping before expr-lang sees the pattern, so a single `\.` would
  arrive as a bare `.` and match any character.

External names are unaffected: the view expression is scoped to
`svc.cluster.local`, so an `HTTPS` query for `api.example.com` never enters the
first block and resolves through `forward` as usual.

> **On the shadow-domain alternative.** A different approach is to intercept
> HTTPS queries with the `template` plugin and CNAME them into a `.h3.` shadow
> zone. It does not resolve end to end: `template` returns a bare CNAME, and
> nothing chases it — CoreDNS does not chase CNAMEs across server blocks, and pod
> stub resolvers do not chase at all. `dig HTTPS my-svc…` would return a CNAME
> and no HTTPS record. It is kept in
> [`corefile-shadow-domain.yaml`](deploy/coredns/corefile-shadow-domain.yaml)
> with that caveat documented, since it does work behind a full recursive
> resolver, and the controller still supports it via `--shadow-suffix=h3`.

## Answering behaviour

- **Hit** — one `HTTPS` record at the record's TTL, `AA` set.
- **Miss, name in zone** — `NOERROR` with no answers, plus a synthetic SOA.
  Never `NXDOMAIN`: the name almost always *does* exist for `A`/`AAAA`, and a
  cached NXDOMAIN would suppress those lookups too (RFC 2308 §5).
- **Non-`HTTPS` type** — also NODATA, leaving those types to the `kubernetes`
  plugin.
- **Out of zone** — `REFUSED`. We are not authoritative for it.
- **Malformed query** — `FORMERR`, with the request ID salvaged from the first
  two bytes so the client can match it rather than time out.

Query names are matched case-insensitively (RFC 4343) and answers echo the
question byte for byte.

## Configuration

Every flag has an environment variable, so the Deployment can express
configuration the way Kubernetes tooling expects.

| Flag | Env | Default |
|---|---|---|
| `--cluster-domain` | `H3_CLUSTER_DOMAIN` | `cluster.local` |
| `--alpn-annotation` | `H3_ALPN_ANNOTATION` | `dns.k8s.io/alpn` |
| `--namespace` | `H3_NAMESPACE` | all namespaces (repeatable, comma-separated) |
| `--ttl-cluster-ip` | `H3_TTL_CLUSTER_IP` | `30` |
| `--ttl-headless` | `H3_TTL_HEADLESS` | `5` |
| `--ttl-negative` | `H3_TTL_NEGATIVE` | `5` |
| `--shadow-suffix` | `H3_SHADOW_SUFFIX` | unset |
| `--grpc-addr` | `H3_GRPC_ADDR` | `0.0.0.0:8053` |
| `--http-addr` | `H3_HTTP_ADDR` | `0.0.0.0:8080` |
| `--log-format` | `H3_LOG_FORMAT` | `json` |
| `--log-filter` | `H3_LOG_FILTER` | `info` |

## Scoping the watch

By default the controller watches every namespace. `--namespace` narrows that,
and is repeatable or comma-separated:

```bash
--namespace prod --namespace staging     # equivalent to
--namespace prod,staging                 # equivalent to
H3_NAMESPACE=prod,staging
```

Each namespace gets its own watch stream and its own reflector cache, because a
reflector `Writer` is consumed by the stream it feeds and cannot be shared.
Readiness waits for *every* cache, so a replica never serves a partial view.

The flag narrows what the controller **watches**, not what it is **permitted**
to read — the base install grants cluster-wide `list`/`watch`. To narrow both,
use the overlay:

```bash
kubectl apply -k deploy/overlays/namespaced
```

It deletes the `ClusterRole`/`ClusterRoleBinding` and installs a `Role` and
`RoleBinding` in each watched namespace instead. If you previously applied the
base to this cluster, remove its cluster-wide RBAC afterwards — `kubectl apply`
never deletes what it is not given, so it would survive and the controller would
still hold cluster-wide read access while looking scoped:

```bash
kubectl delete clusterrole,clusterrolebinding h3-discovery-controller
```
 Edit both `rbac.yaml` and the
`--namespace` argument in its `kustomization.yaml` to change the set — a
namespace in the argument without a matching `Role` makes the watch fail with a
403.

## Observability

`GET /healthz` (liveness), `GET /readyz` (fails until both reflector caches have
listed) and `GET /metrics` on port 8080.

`h3_dns_query_duration_seconds` is bucketed around the `< 1ms` resolution
budget, so the SLO is readable directly off `…_bucket{le="0.001"}`. Also
exported:
`h3_dns_queries_total{outcome}`, `h3_reconcile_total{result}`,
`h3_watch_events_total{resource}`, `h3_records`, `h3_owner_services`,
`h3_watch_restarts_total` and `h3_ready`.

## Security posture

- Static musl binary on `distroless/static:nonroot` — no shell, no libc, no
  package manager. rustls with `ring`, so nothing links OpenSSL.
- RBAC is `list`/`watch` on `services` and `endpointslices`. No write verbs at
  all; the controller never mutates cluster state.
- `runAsNonRoot`, read-only root filesystem, all capabilities dropped,
  `RuntimeDefault` seccomp, no privilege escalation.
- A `NetworkPolicy` opens the gRPC port to CoreDNS only and the metrics port to
  the scraper only, with egress restricted to the API server.
- `#![forbid(unsafe_code)]`, and `unwrap`/`expect`/`panic` are denied outside
  tests — a panic in this process is a cluster-wide DNS outage.
- `cargo deny`, `cargo audit` and Trivy (filesystem and image) run in CI, with a
  CycloneDX SBOM published per build.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo nextest run --all-features
cargo llvm-cov nextest --all-features --fail-under-lines 97
scripts/security-scan.sh
```

207 tests, ~98.6% line coverage. See [docs/TESTING.md](docs/TESTING.md) for the
strategy and what the remaining uncovered lines are.

```bash
scripts/load-test.sh     # churn load test against a live kind cluster
```

40 Services under continuous rollout sustained 22.8k qps with a 20.8µs mean
resolution and no restarts — see [docs/LOAD-TESTING.md](docs/LOAD-TESTING.md).

Contribution conventions — git flow, Conventional Commits, SemVer — are in
[CONTRIBUTING.md](CONTRIBUTING.md).

## Documents

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — design decisions and why
- [docs/TESTING.md](docs/TESTING.md) — test strategy and coverage
- [docs/LOAD-TESTING.md](docs/LOAD-TESTING.md) — churn load test and results
- [docs/CILIUM.md](docs/CILIUM.md) — running on a Cilium eBPF data plane
- [CHANGELOG.md](CHANGELOG.md)

## Licence

Apache-2.0. See [LICENSE](LICENSE).

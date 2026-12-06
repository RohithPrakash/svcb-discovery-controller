# Cilium and the QUIC data plane

This controller is designed to run alongside Cilium as a full `kube-proxy`
replacement, for SocketLB and Maglev consistent hashing on UDP flows. This note
explains what that buys, and why the e2e suite does not require it.

## What Cilium changes, and what it does not

The controller's job ends at DNS: it tells a client *that* an endpoint speaks
HTTP/3 and at what name. Cilium's job begins after that: it decides how the
client's QUIC packets reach a pod.

| Concern | Owner |
|---|---|
| Does this Service speak HTTP/3? What ALPN, at what name, with what TTL? | this controller |
| Which pod does this UDP datagram go to, and does it keep going there? | Cilium |

They do not interact. The controller derives records from `Service` and
`EndpointSlice` objects, which the API server produces identically with or
without `kube-proxy`. That is why `scripts/kind-config.yaml` uses a default kind
cluster: it exercises every line of the controller and its CoreDNS integration,
and adding Cilium would not exercise a single additional branch.

What Cilium *does* affect is whether an HTTP/3 connection stays useful once
established — which matters a great deal in production, and not at all to the
correctness of a DNS record.

## Why it matters for QUIC specifically

**Connection affinity.** QUIC connections are identified by a Connection ID, not
by the 4-tuple, and they survive client IP and port changes — that is the point
of connection migration. `kube-proxy`'s iptables backend load-balances UDP with
a random selection and a short conntrack entry (30s by default for unreplied
UDP). A migrated QUIC connection, or one that idles past the conntrack timeout,
can be rehashed to a different pod, which has no state for that Connection ID
and will drop it. Maglev consistent hashing keeps a flow on the same backend
across both rehash events and backend-set changes.

**Datapath cost.** iptables UDP load-balancing walks a chain per packet, which
grows linearly with the number of Services. QUIC sends many more small datagrams
than an equivalent TCP flow, so that per-packet cost is paid far more often.
eBPF replaces the chain walk with a hash lookup.

**SocketLB.** For pod-to-pod traffic, Cilium performs the load-balancing
translation at `connect()`/`sendmsg()` time in the socket layer, so packets are
addressed to the backend directly and no per-packet DNAT happens at all. For a
UDP-heavy protocol this removes the translation from the hot path entirely.

Together these are what near-bare-metal QUIC performance rests on.

## Running the controller on a Cilium cluster

Nothing in the controller changes. Create the cluster without `kube-proxy`:

```yaml
# kind-config-cilium.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: svcb-discovery
networking:
  disableDefaultCNI: true
  kubeProxyMode: none
nodes:
  - role: control-plane
  - role: worker
```

```bash
kind create cluster --config kind-config-cilium.yaml

# The API server must be reachable by address, since kube-proxy is not there to
# provide the kubernetes.default Service.
API="$(kubectl get node svcb-discovery-control-plane \
    -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')"

helm repo add cilium https://helm.cilium.io
helm install cilium cilium/cilium --namespace kube-system \
    --set kubeProxyReplacement=true \
    --set k8sServiceHost="${API}" \
    --set k8sServicePort=6443 \
    --set loadBalancer.algorithm=maglev \
    --set loadBalancer.mode=dsr \
    --set socketLB.enabled=true

cilium status --wait
```

Then `scripts/kind-up.sh` and `scripts/e2e.sh` as usual. Verify the datapath
separately from the DNS assertions:

```bash
# SocketLB and Maglev are active
kubectl -n kube-system exec ds/cilium -- cilium-dbg status --verbose \
    | grep -E 'KubeProxyReplacement|Socket LB|Algorithm'

# UDP service entries are programmed in the eBPF LB map
kubectl -n kube-system exec ds/cilium -- cilium-dbg service list | grep UDP
```

## Caveat

`loadBalancer.mode=dsr` returns traffic directly from the backend to the client,
bypassing the load balancer on the return path. It requires the underlying
network to permit asymmetric routing; on a cloud provider that filters by source
address, use `mode=hybrid` (DSR for TCP, SNAT for UDP) or `mode=snat` instead.

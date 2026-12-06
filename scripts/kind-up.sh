#!/usr/bin/env bash
#
# Creates the kind cluster, builds the controller image, loads it, patches
# CoreDNS and deploys everything. Idempotent: safe to re-run to pick up a code
# change.
set -euo pipefail

readonly CLUSTER="${CLUSTER:-svcb-discovery}"
# A local tag, so a dev build never shadows a released image in the local
# Docker cache under the release's name.
readonly IMAGE="${IMAGE:-svcb-discovery-controller:dev}"
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }

require() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "error: $1 is required but not installed" >&2
        exit 1
    }
}

require kind
require kubectl
require docker

if kind get clusters 2>/dev/null | grep -qx "${CLUSTER}"; then
    log "cluster ${CLUSTER} already exists"
else
    log "creating kind cluster ${CLUSTER}"
    kind create cluster --config "${ROOT}/scripts/kind-config.yaml" --wait 120s
fi

log "building ${IMAGE}"
docker build --tag "${IMAGE}" "${ROOT}"

log "loading the image into kind"
kind load docker-image "${IMAGE}" --name "${CLUSTER}"

log "deploying the controller"
kubectl --context "kind-${CLUSTER}" apply --kustomize "${ROOT}/deploy/base"
kubectl --context "kind-${CLUSTER}" -n kube-system set image \
    deployment/svcb-discovery-controller "controller=${IMAGE}"

# The `grpc` plugin only accepts an IP upstream, so the Corefile has to carry
# the controller Service's address literally. It is pinned in service.yaml, but
# substituting the address the cluster actually allocated keeps this working on
# a cluster with a different service CIDR.
CLUSTER_IP="$(kubectl --context "kind-${CLUSTER}" -n kube-system get svc \
    svcb-discovery-controller -o jsonpath='{.spec.clusterIP}')"
log "controller Service is at ${CLUSTER_IP}"

log "patching CoreDNS (view plugin)"
sed "s|grpc \. [0-9.]*:8053|grpc . ${CLUSTER_IP}:8053|" \
    "${ROOT}/deploy/coredns/corefile-view.yaml" \
    | kubectl --context "kind-${CLUSTER}" apply -f -
kubectl --context "kind-${CLUSTER}" -n kube-system rollout restart deployment/coredns

log "waiting for rollouts"
kubectl --context "kind-${CLUSTER}" -n kube-system rollout status \
    deployment/svcb-discovery-controller --timeout=180s
kubectl --context "kind-${CLUSTER}" -n kube-system rollout status \
    deployment/coredns --timeout=180s

log "applying the example workload"
kubectl --context "kind-${CLUSTER}" apply -f "${ROOT}/deploy/examples/http3-backend.yaml"
kubectl --context "kind-${CLUSTER}" -n prod rollout status statefulset/web --timeout=180s

log "ready — run scripts/e2e.sh to verify"

#!/usr/bin/env bash
#
# Isolates the cost of finding a Service's EndpointSlices.
#
# The churn load test cannot answer this. Its DNS load saturates a core, which
# buries the reconcile path, and a fleet backed by real pods tops out at a
# couple of hundred slices — far too few for a linear scan to look different
# from a hash lookup.
#
# So: no query load at all, and the slice cache is inflated with synthetic
# EndpointSlice objects rather than pods. The controller watches API objects
# and does not care whether anything backs them, so a cluster with 2000 slices
# looks the same to it either way.
#
# The measurement is sustained slice churn at varying cache size, with CPU
# sampled across the window. Scanning the cache costs O(events x cached); an
# index costs O(events). So CPU per reconcile should rise with cache size for
# the scan and stay flat for the index.
#
# A single burst is not enough: the kubelet averages CPU over roughly ten
# seconds, so a few milliseconds of extra work disappears into the noise.
#
#   scripts/index-benchmark.sh
#   SIZES="200 800 2000" BURST=100 WINDOW=60 scripts/index-benchmark.sh
set -euo pipefail

readonly CLUSTER="${CLUSTER:-svcb-discovery}"
readonly CTX="kind-${CLUSTER}"
readonly NS="${NS:-idxbench}"
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

readonly SIZES="${SIZES:-200 800 2000}"
readonly BURST="${BURST:-100}"
readonly WINDOW="${WINDOW:-60}"
readonly OUT="${OUT:-${ROOT}/index-bench.csv}"
readonly IMAGES="${IMAGES:-preindex=h3-controller:preindex indexed=ghcr.io/rohithprakash/svcb-discovery-controller:1.0.0}"

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }

PORT=18099
PF_PID=""

cleanup() {
    [ -n "${PF_PID}" ] && kill "${PF_PID}" 2>/dev/null || true
    kubectl --context "${CTX}" delete namespace "${NS}" --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Reads one metric, re-establishing the tunnel if it has dropped.
#
# The API server's pod-proxy would avoid needing a tunnel at all, but the
# NetworkPolicy only admits Prometheus-labelled pods to the metrics port, so
# the proxy gets denied. `kubectl port-forward` goes via the kubelet into the
# pod's netns and bypasses the policy — but it is a long-lived process that
# does drop, and a silent drop turns every later read into an empty string.
# That is what made the first attempt at this benchmark produce identical
# numbers for every round.
metric() {
    local value
    value="$(curl -s --max-time 5 "http://127.0.0.1:${PORT}/metrics" 2>/dev/null \
        | awk -v n="$1" '$1 == n { print $2; exit }')"

    if [ -z "${value}" ]; then
        attach
        value="$(curl -s --max-time 5 "http://127.0.0.1:${PORT}/metrics" 2>/dev/null \
            | awk -v n="$1" '$1 == n { print $2; exit }')"
    fi

    printf '%s' "${value:-}"
}

# Total CPU-nanoseconds consumed by the controller, from the kubelet.
cpu_nanocores() {
    local node total=0 value
    for node in $(kubectl --context "${CTX}" get nodes -o name | cut -d/ -f2); do
        value="$(kubectl --context "${CTX}" get --raw \
            "/api/v1/nodes/${node}/proxy/stats/summary" 2>/dev/null \
            | python3 -c '
import json, sys
try:
    summary = json.load(sys.stdin)
except (ValueError, OSError):
    print(0); raise SystemExit
total = 0
for pod in summary.get("pods", []):
    if pod.get("podRef", {}).get("name", "").startswith("svcb-discovery-controller"):
        total += pod.get("cpu", {}).get("usageNanoCores") or 0
print(total)
' 2>/dev/null)"
        total=$((total + ${value:-0}))
    done
    printf '%s' "${total}"
}

attach() {
    [ -n "${PF_PID}" ] && kill "${PF_PID}" 2>/dev/null || true
    local pod
    # Skip pods that are Terminating: they keep phase Running for a while
    # after a rollout and a port-forward to one never answers.
    pod="$(kubectl --context "${CTX}" -n kube-system get pods \
        -l app.kubernetes.io/name=svcb-discovery-controller \
        --field-selector=status.phase=Running -o json 2>/dev/null \
        | python3 -c '
import json, sys
listing = json.load(sys.stdin)
for pod in listing.get("items", []):
    if not pod["metadata"].get("deletionTimestamp"):
        print(pod["metadata"]["name"]); break
')"
    kubectl --context "${CTX}" -n kube-system port-forward "pod/${pod}" \
        "${PORT}:8080" >/dev/null 2>&1 &
    PF_PID=$!
    sleep 3
}

use_image() {
    kubectl --context "${CTX}" -n kube-system set image \
        deployment/svcb-discovery-controller "controller=$1" >/dev/null
    kubectl --context "${CTX}" -n kube-system rollout status \
        deployment/svcb-discovery-controller --timeout=240s >/dev/null
    sleep 5
    attach
}

# Renders `count` annotated Services, each with one EndpointSlice carrying two
# endpoints. No pods: the objects alone are what the controller watches.
render() {
    local count="$1" i
    printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n' "${NS}"
    for i in $(seq 1 "${count}"); do
        cat <<EOF
---
apiVersion: v1
kind: Service
metadata:
  name: s${i}
  namespace: ${NS}
  annotations:
    dns.k8s.io/alpn: "h3,h2"
spec:
  clusterIP: None
  selector: { app: s${i} }
  ports:
    - { name: https, port: 443, protocol: TCP, appProtocol: h2 }
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata:
  name: s${i}-slice
  namespace: ${NS}
  labels:
    kubernetes.io/service-name: s${i}
addressType: IPv4
ports:
  - { name: https, port: 443, protocol: TCP }
endpoints:
  - addresses: ["10.244.9.1"]
    hostname: pod-0
    conditions: { ready: true }
  - addresses: ["10.244.9.2"]
    hostname: pod-1
    conditions: { ready: true }
EOF
    done
}

echo "build,cached_slices,window_s,reconciles,reconcile_rate,cpu_milli_mean,cpu_per_100_reconciles" > "${OUT}"
printf 'sustained churn for %ss at each cache size: %s\n' "${WINDOW}" "${SIZES}"

for pair in ${IMAGES}; do
    label="${pair%%=*}"
    image="${pair#*=}"

    log "switching to ${label}"
    use_image "${image}"

    for size in ${SIZES}; do
        log "${label}: building a cache of ${size} slices"
        kubectl --context "${CTX}" delete namespace "${NS}" --wait=true >/dev/null 2>&1 || true
        render "${size}" | kubectl --context "${CTX}" apply -f - >/dev/null

        for _ in $(seq 1 120); do
            published="$(metric svcb_records)"
            [ -n "${published}" ] && [ "${published}" -ge "${size}" ] && break
            sleep 2
        done
        sleep 8

        names="$(seq 1 "${BURST}" | sed 's/^/s/;s/$/-slice/' | tr '\n' ' ')"
        attach
        before_rec="$(metric 'svcb_reconcile_total{result="ok"}')"
        if [ -z "${before_rec}" ]; then
            log "${label}/${size}: metrics unreachable, skipped"
            continue
        fi

        # Churn continuously in the background for the whole window. A single
        # burst is too small to rise above the kubelet's ~10s CPU averaging;
        # sustained load makes the per-event cost the dominant term.
        end_at=$(( $(date +%s) + WINDOW ))
        (
            round=0
            while [ "$(date +%s)" -lt "${end_at}" ]; do
                round=$((round + 1))
                kubectl --context "${CTX}" -n "${NS}" annotate endpointslice \
                    ${names} "bench=r${round}" --overwrite >/dev/null 2>&1 || true
            done
        ) &
        churn_pid=$!

        # Sample CPU across the window and average.
        samples=0
        cpu_total=0
        while [ "$(date +%s)" -lt "${end_at}" ]; do
            sleep 6
            value="$(cpu_nanocores)"
            cpu_total=$((cpu_total + value / 1000000))
            samples=$((samples + 1))
        done
        wait "${churn_pid}" 2>/dev/null || true

        after_rec="$(metric 'svcb_reconcile_total{result="ok"}')"
        [ -n "${after_rec}" ] || { log "${label}/${size}: lost metrics, skipped"; continue; }

        reconciles=$((after_rec - before_rec))
        cpu_mean=$((samples > 0 ? cpu_total / samples : 0))
        rate="$(awk -v r="${reconciles}" -v w="${WINDOW}" 'BEGIN { printf "%.1f", r / w }')"
        per100="$(awk -v c="${cpu_mean}" -v r="${reconciles}" -v w="${WINDOW}" \
            'BEGIN { if (r > 0) printf "%.2f", 100 * c * w / r; else print 0 }')"

        echo "${label},${size},${WINDOW},${reconciles},${rate},${cpu_mean},${per100}" >> "${OUT}"
        printf '    %s slices: %s reconciles (%s/s), %s millicores mean, %s cpu-ms per 100 reconciles\n' \
            "${size}" "${reconciles}" "${rate}" "${cpu_mean}" "${per100}"
    done
done

log "wrote $(($(wc -l < "${OUT}") - 1)) measurements to ${OUT}"

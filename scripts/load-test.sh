#!/usr/bin/env bash
#
# Churn load test.
#
# Rolls and rescales a fleet of HTTP/3 StatefulSets continuously while querying
# the records they produce, then checks that the controller converged on the
# right answer and stayed inside its latency budget.
#
# The interesting load here is on the *control* plane: a rolling restart of N
# StatefulSets is a burst of EndpointSlice updates, which is exactly the shape
# that used to trigger a full scan of the slice cache per event.
#
#   scripts/load-test.sh                 # defaults below
#   SERVICES=60 DURATION=300 scripts/load-test.sh
#   KEEP=1 scripts/load-test.sh          # leave the fleet up afterwards
set -euo pipefail

readonly CLUSTER="${CLUSTER:-svcb-discovery}"
readonly CTX="kind-${CLUSTER}"
readonly NS="${NS:-loadtest}"

# Fleet size. A StatefulSet rolling restart replaces a pod in place rather than
# surging, so peak pod count is SERVICES * REPLICAS with no extra headroom
# needed. What does bite is scheduling: kind taints the control-plane node, so
# by default only the worker is schedulable. The fleet tolerates that taint to
# use both nodes, and `check_capacity` refuses to start if it still will not
# fit — otherwise pods sit Pending and the run fails minutes later as a
# readiness timeout with no explanation.
readonly SERVICES="${SERVICES:-40}"
readonly REPLICAS="${REPLICAS:-3}"
readonly DURATION="${DURATION:-180}"
readonly SAMPLE_EVERY="${SAMPLE_EVERY:-15}"
readonly KEEP="${KEEP:-0}"
# Per-sample metrics, for charting. Every counter is cumulative since the pod
# started, so a consumer differences consecutive rows to get rates.
readonly CSV="${CSV:-}"
readonly LABEL="${LABEL:-run}"

readonly IMAGE="${IMAGE:-registry.k8s.io/pause:3.10}"
# Ships `dig` already: installing `bind-tools` at test time puts a package
# mirror on the critical path, and a modern dig is required for type 65.
readonly DIG_IMAGE="${DIG_IMAGE:-docker.io/internetsystemsconsortium/bind9:9.20}"
readonly WORK="$(mktemp -d)"

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '  \033[1;32mPASS\033[0m %s\n' "$*"; }
bad()  { printf '  \033[1;31mFAIL\033[0m %s\n' "$*"; failures=$((failures + 1)); }

failures=0
declare -a PIDS=()

cleanup() {
    for pid in "${PIDS[@]:-}"; do kill "${pid}" 2>/dev/null || true; done
    wait 2>/dev/null || true
    if [ "${KEEP}" != "1" ]; then
        kubectl --context "${CTX}" delete namespace "${NS}" --wait=false >/dev/null 2>&1 || true
    fi
    rm -rf "${WORK}"
}
trap cleanup EXIT

# --- fleet ------------------------------------------------------------------

render_fleet() {
    cat <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: ${NS}
EOF
    for i in $(seq 1 "${SERVICES}"); do
        cat <<EOF
---
apiVersion: v1
kind: Service
metadata:
  name: h3-${i}
  namespace: ${NS}
  annotations:
    dns.k8s.io/alpn: "h3,h2"
spec:
  clusterIP: None
  selector:
    app: h3-${i}
  ports:
    - name: https-tcp
      port: 443
      protocol: TCP
      appProtocol: h2
    - name: https-udp
      port: 443
      protocol: UDP
      appProtocol: h3
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: h3-${i}
  namespace: ${NS}
spec:
  serviceName: h3-${i}
  replicas: ${REPLICAS}
  # Parallel management makes a restart a burst rather than a queue, which is
  # the point of the exercise.
  podManagementPolicy: Parallel
  selector:
    matchLabels:
      app: h3-${i}
  template:
    metadata:
      labels:
        app: h3-${i}
    spec:
      terminationGracePeriodSeconds: 0
      # Spread across every node, including kind's tainted control-plane. One
      # schedulable node caps the fleet at that node's pod limit.
      tolerations:
        - key: node-role.kubernetes.io/control-plane
          operator: Exists
          effect: NoSchedule
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: ${IMAGE}
          resources:
            requests: { cpu: 1m, memory: 4Mi }
            limits: { memory: 16Mi }
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: ["ALL"] }
EOF
    done
}

# Refuses to start a fleet that cannot be scheduled.
check_capacity() {
    local wanted=$((SERVICES * REPLICAS)) free=0 node used cap
    for node in $(kubectl --context "${CTX}" get nodes -o name | cut -d/ -f2); do
        used="$(kubectl --context "${CTX}" get pods -A \
            --field-selector "spec.nodeName=${node}" --no-headers 2>/dev/null | wc -l)"
        cap="$(kubectl --context "${CTX}" get node "${node}" \
            -o jsonpath='{.status.allocatable.pods}')"
        free=$((free + cap - used))
    done

    log "fleet needs ${wanted} pods; ${free} slots free across the cluster"
    if [ "${wanted}" -gt "${free}" ]; then
        cat >&2 <<EOF
error: ${wanted} pods requested but only ${free} slots are free.

  Lower the fleet:  SERVICES=$((free / REPLICAS - 2)) scripts/load-test.sh
  Or add a node:    kind create cluster --config scripts/kind-config.yaml
EOF
        exit 1
    fi
}

# --- metrics ----------------------------------------------------------------

# Sums a metric across both controller replicas. Gauges are summed too, which
# is correct here: each replica indexes the same objects, so a divergence shows
# up as a doubled value rather than being hidden.
# Summed with awk, not bash arithmetic: `_sum` metrics are floats, and `$(( ))`
# rejects them outright.
metric() {
    local name="$1" values=""
    for port in "${PORTS[@]}"; do
        values+="$(curl -s --max-time 3 "http://127.0.0.1:${port}/metrics" 2>/dev/null \
            | awk -v n="${name}" '$1 == n { print $2; exit }') "
    done
    awk '{ for (i = 1; i <= NF; i++) total += $i }
         END { if (total == int(total)) printf "%d", total; else printf "%s", total }' \
        <<<"${values:-0}"
}

# Reads the per-replica value of a gauge, so replicas can be compared.
metric_each() {
    local name="$1" out=""
    for port in "${PORTS[@]}"; do
        out+="$(curl -s --max-time 3 "http://127.0.0.1:${port}/metrics" 2>/dev/null \
            | awk -v n="${name}" '$1 == n { print $2; exit }')/"
    done
    printf '%s' "${out%/}"
}

# Total container restarts across the controller replicas.
controller_restarts() {
    kubectl --context "${CTX}" -n kube-system get pods \
        -l app.kubernetes.io/name=svcb-discovery-controller \
        -o jsonpath='{range .items[*]}{.status.containerStatuses[*].restartCount}{"\n"}{end}' \
        2>/dev/null | awk '{ total += $1 } END { print total + 0 }'
}

# Working-set memory and CPU per controller replica, from the kubelet.
#
# `kubectl top` needs metrics-server, which a stock kind cluster does not have.
# The kubelet's own summary API is always there. Emits one "MiB:milliCores"
# pair per replica, space separated.
controller_stats() {
    local node out=""
    for node in $(kubectl --context "${CTX}" get nodes -o name | cut -d/ -f2); do
        out+="$(kubectl --context "${CTX}" get --raw \
            "/api/v1/nodes/${node}/proxy/stats/summary" 2>/dev/null \
            | python3 -c '
import json, sys
try:
    summary = json.load(sys.stdin)
except (ValueError, OSError):
    sys.exit()
for pod in summary.get("pods", []):
    if pod.get("podRef", {}).get("name", "").startswith("svcb-discovery-controller"):
        mib = (pod.get("memory", {}).get("workingSetBytes") or 0) / 1048576
        milli = (pod.get("cpu", {}).get("usageNanoCores") or 0) / 1e6
        print(f"{mib:.1f}:{milli:.0f}", end=" ")
' 2>/dev/null)"
    done
    printf '%s' "${out:-0:0}"
}

# Just the memory figures, for the human-readable summary.
controller_memory() {
    local pair out=""
    for pair in $(controller_stats); do out+="${pair%%:*}MiB "; done
    printf '%s' "${out:-unavailable}"
}

# Names of the controller pods actually serving traffic.
#
# A plain label selector also returns pods that are Terminating — after a
# scale-down or a rollout they linger for a while with phase Running — and a
# port-forward to one of those never answers.
serving_pods() {
    kubectl --context "${CTX}" -n kube-system get pods \
        -l app.kubernetes.io/name=svcb-discovery-controller -o json 2>/dev/null \
        | python3 -c '
import json, sys
try:
    listing = json.load(sys.stdin)
except (ValueError, OSError):
    raise SystemExit
for pod in listing.get("items", []):
    meta, status = pod.get("metadata", {}), pod.get("status", {})
    if meta.get("deletionTimestamp"):
        continue
    if status.get("phase") != "Running":
        continue
    if all(c.get("ready") for c in status.get("containerStatuses", []) or [{}]):
        print(meta["name"])
'
}

start_port_forwards() {
    PORTS=()
    local base=18080 i=0
    while read -r pod; do
        local port=$((base + i))
        kubectl --context "${CTX}" -n kube-system port-forward "pod/${pod}" \
            "${port}:8080" >/dev/null 2>&1 &
        PIDS+=($!)
        PORTS+=("${port}")
        i=$((i + 1))
    done < <(serving_pods)

    sleep 3
    for port in "${PORTS[@]}"; do
        curl -sf --max-time 3 "http://127.0.0.1:${port}/metrics" >/dev/null \
            || { echo "error: metrics port-forward on ${port} is not answering" >&2; exit 1; }
    done
}

# Captures /metrics from every replica into one file.
#
# A CSV row must come from a single instant. Fetching each counter with its own
# request looks harmless but is not: at twenty thousand queries a second, the
# few milliseconds between two requests is a thousand queries, and differencing
# buckets read at different instants produces impossible values — a cumulative
# bucket appearing to grow faster than the total that contains it.
snapshot() {
    : > "${WORK}/snap"
    local port
    for port in "${PORTS[@]}"; do
        curl -s --max-time 3 "http://127.0.0.1:${port}/metrics" >> "${WORK}/snap" 2>/dev/null
    done
}

# Reads a metric from the current snapshot, summed across replicas.
snap() {
    awk -v n="$1" '$1 == n { total += $2 }
        END { if (total == int(total)) printf "%d", total; else printf "%s", total }' \
        "${WORK}/snap"
}

# Writes one row of every counter worth charting.
csv_header() {
    [ -n "${CSV}" ] || return 0
    printf 'label,services,replicas,elapsed,records,reconcile_ok,reconcile_invalid,'          > "${CSV}"
    printf 'svc_events,es_events,watch_restarts,answered,nodata,refused,formerr,'            >> "${CSV}"
    printf 'lat_100us,lat_250us,lat_500us,lat_1ms,lat_2500us,lat_5ms,lat_10ms,lat_count,'    >> "${CSV}"
    printf 'lat_sum,mem_mib,cpu_milli\n'                                                     >> "${CSV}"
}

csv_row() {
    [ -n "${CSV}" ] || return 0
    local elapsed="$1" mem=0 cpu=0 pair
    for pair in $(controller_stats); do
        mem="$(awk -v a="${mem}" -v b="${pair%%:*}" 'BEGIN { print a + b }')"
        cpu=$((cpu + ${pair##*:}))
    done

    snapshot

    printf '%s,%s,%s,%s,' "${LABEL}" "${SERVICES}" "${REPLICAS}" "${elapsed}"     >> "${CSV}"
    printf '%s,%s,%s,' "$(snap svcb_records)" \
        "$(snap 'svcb_reconcile_total{result="ok"}')" \
        "$(snap 'svcb_reconcile_total{result="invalid"}')"                          >> "${CSV}"
    printf '%s,%s,%s,' "$(snap 'svcb_watch_events_total{resource="service"}')" \
        "$(snap 'svcb_watch_events_total{resource="endpointslice"}')" \
        "$(snap svcb_watch_restarts_total)"                                         >> "${CSV}"
    printf '%s,%s,%s,%s,' "$(snap 'svcb_dns_queries_total{outcome="answered"}')" \
        "$(snap 'svcb_dns_queries_total{outcome="nodata"}')" \
        "$(snap 'svcb_dns_queries_total{outcome="refused"}')" \
        "$(snap 'svcb_dns_queries_total{outcome="formerr"}')"                       >> "${CSV}"
    printf '%s,%s,%s,%s,%s,%s,%s,%s,' \
        "$(snap 'svcb_dns_query_duration_seconds_bucket{le="0.0001"}')" \
        "$(snap 'svcb_dns_query_duration_seconds_bucket{le="0.00025"}')" \
        "$(snap 'svcb_dns_query_duration_seconds_bucket{le="0.0005"}')" \
        "$(snap 'svcb_dns_query_duration_seconds_bucket{le="0.001"}')" \
        "$(snap 'svcb_dns_query_duration_seconds_bucket{le="0.0025"}')" \
        "$(snap 'svcb_dns_query_duration_seconds_bucket{le="0.005"}')" \
        "$(snap 'svcb_dns_query_duration_seconds_bucket{le="0.01"}')" \
        "$(snap 'svcb_dns_query_duration_seconds_bucket{le="+Inf"}')"               >> "${CSV}"
    printf '%s,%s,%s\n' "$(snap svcb_dns_query_duration_seconds_sum)" \
        "${mem}" "${cpu}"                                                         >> "${CSV}"
}

# --- load generators --------------------------------------------------------

# Restarts and rescales the fleet until the deadline. Each wave picks a random
# third of the Services so restarts overlap rather than marching in lockstep.
churn_loop() {
    local deadline="$1" waves=0
    while [ "$(date +%s)" -lt "${deadline}" ]; do
        for i in $(seq 1 "${SERVICES}" | shuf | head -n $((SERVICES / 3 + 1))); do
            kubectl --context "${CTX}" -n "${NS}" rollout restart "statefulset/h3-${i}" \
                >/dev/null 2>&1 || true
        done
        waves=$((waves + 1))

        # Every other wave, also move the endpoint set itself rather than just
        # replacing pods — a scale change adds and removes records.
        if [ $((waves % 2)) -eq 0 ]; then
            for i in $(seq 1 "${SERVICES}" | shuf | head -n 5); do
                kubectl --context "${CTX}" -n "${NS}" scale "statefulset/h3-${i}" \
                    --replicas=$((REPLICAS - 1)) >/dev/null 2>&1 || true
            done
            sleep 5
            for i in $(seq 1 "${SERVICES}"); do
                kubectl --context "${CTX}" -n "${NS}" scale "statefulset/h3-${i}" \
                    --replicas="${REPLICAS}" >/dev/null 2>&1 || true
            done
        fi
        sleep 10
    done
    echo "${waves}" > "${WORK}/waves"
}

# Queries every published name in a loop, from inside the cluster, through the
# real CoreDNS path. `dig -f` runs a whole batch in one process, which is the
# difference between tens and thousands of queries per pass.
query_loop() {
    local deadline="$1"
    kubectl --context "${CTX}" -n "${NS}" run querier \
        --restart=Never --quiet --image="${DIG_IMAGE}" --command -- \
        sh -c "while [ \"\$(date +%s)\" -lt ${deadline} ]; do
                   dig -f /dev/stdin +tries=1 +time=2 +noall +answer <<'Q' >/dev/null 2>&1
$(query_file)
Q
               done" >/dev/null 2>&1 || true
}

query_file() {
    for i in $(seq 1 "${SERVICES}"); do
        echo "h3-${i}.${NS}.svc.cluster.local HTTPS"
        for r in $(seq 0 $((REPLICAS - 1))); do
            echo "h3-${i}-${r}.h3-${i}.${NS}.svc.cluster.local HTTPS"
        done
    done
}

# --- run --------------------------------------------------------------------

log "attaching to controller metrics"
start_port_forwards
readonly PRE_EXISTING="$(metric_each svcb_records | cut -d/ -f1)"
readonly BASELINE_WATCH_RESTARTS="$(metric svcb_watch_restarts_total)"
baseline_memory="$(controller_memory)"
log "cluster already publishes ${PRE_EXISTING} records"

check_capacity

log "deploying ${SERVICES} Services x ${REPLICAS} replicas into ${NS}"
render_fleet | kubectl --context "${CTX}" apply -f - >/dev/null

log "waiting for the fleet to become ready"
for i in $(seq 1 "${SERVICES}"); do
    kubectl --context "${CTX}" -n "${NS}" rollout status "statefulset/h3-${i}" \
        --timeout=300s >/dev/null
done

readonly EXPECTED=$((PRE_EXISTING + SERVICES * (1 + REPLICAS)))
log "waiting for ${EXPECTED} records to converge"
for _ in $(seq 1 60); do
    published="$(metric_each svcb_records | cut -d/ -f1)"
    [ "${published:-0}" -ge "${EXPECTED}" ] && break
    sleep 2
done

baseline_answered="$(metric 'svcb_dns_queries_total{outcome="answered"}')"
baseline_reconciles="$(metric 'svcb_reconcile_total{result="ok"}')"
baseline_restarts="$(controller_restarts)"

log "baseline: records=$(metric_each svcb_records) reconciles=${baseline_reconciles}"

# The gRPC data plane, reachable directly so the load bypasses CoreDNS's cache.
GRPC_POD="$(kubectl --context "${CTX}" -n kube-system get pods \
    -l app.kubernetes.io/name=svcb-discovery-controller \
    -o jsonpath='{.items[0].metadata.name}')"
kubectl --context "${CTX}" -n kube-system port-forward "pod/${GRPC_POD}" \
    18053:8053 >/dev/null 2>&1 &
PIDS+=($!)
sleep 3

query_file > "${WORK}/names"
sed -i 's/ HTTPS$//' "${WORK}/names"

csv_header
csv_row 0

deadline=$(( $(date +%s) + DURATION ))
log "running churn + in-cluster dig + direct gRPC load for ${DURATION}s"
churn_loop "${deadline}" &
PIDS+=($!)
query_loop "${deadline}" &
PIDS+=($!)

# Client-side latency and throughput land in this file; the controller's own
# histogram is read from /metrics afterwards.
(cargo run --quiet --release --example dns_load -- \
    127.0.0.1:18053 "${DURATION}" "${GRPC_CONCURRENCY:-32}" \
    < "${WORK}/names" > "${WORK}/grpc.txt" 2>"${WORK}/grpc.err" || true) &
PIDS+=($!)

printf '\n  %7s  %-13s  %-11s  %9s  %9s  %8s  %7s\n' \
    ELAPSED RECORDS/REPLICA READY/REPLICA RECONCILE INVALID QUERIES RESTARTS
while [ "$(date +%s)" -lt "${deadline}" ]; do
    sleep "${SAMPLE_EVERY}"
    now=$(date +%s)
    csv_row "$((DURATION - (deadline - now)))"
    printf '  %7s  %-13s  %-11s  %9s  %9s  %8s  %7s\n' \
        "$((DURATION - (deadline - now)))s" \
        "$(metric_each svcb_records)" \
        "$(metric_each svcb_ready)" \
        "$(( $(metric 'svcb_reconcile_total{result="ok"}') - baseline_reconciles ))" \
        "$(metric 'svcb_reconcile_total{result="invalid"}')" \
        "$(( $(metric 'svcb_dns_queries_total{outcome="answered"}') - baseline_answered ))" \
        "$(( $(metric svcb_watch_restarts_total) - BASELINE_WATCH_RESTARTS ))"
done

log "churn stopped; waiting for the fleet to quiesce"
kubectl --context "${CTX}" -n "${NS}" delete pod querier --ignore-not-found --wait=false >/dev/null 2>&1 || true
for i in $(seq 1 "${SERVICES}"); do
    kubectl --context "${CTX}" -n "${NS}" rollout status "statefulset/h3-${i}" \
        --timeout=300s >/dev/null 2>&1 || true
done
sleep 15
csv_row "$((DURATION + 30))"

# --- results ----------------------------------------------------------------

printf '\n'
log "results"

final_each="$(metric_each svcb_records)"
first="$(cut -d/ -f1 <<<"${final_each}")"
second="$(cut -d/ -f2 <<<"${final_each}")"

if [ "${first}" = "${second}" ]; then
    ok "both replicas converged on the same record count (${first})"
else
    bad "replicas disagree: ${final_each}"
fi

if [ "${first}" -ge "${EXPECTED}" ]; then
    ok "converged on ${first} records (expected at least ${EXPECTED})"
else
    bad "converged on ${first} records, expected at least ${EXPECTED}"
fi

invalid="$(metric 'svcb_reconcile_total{result="invalid"}')"
if [ "${invalid}" -eq 0 ]; then
    ok "no reconcile rejected a Service as misconfigured"
else
    bad "${invalid} reconciles rejected a Service"
fi

final_restarts="$(controller_restarts)"
if [ "${final_restarts}" -eq "${baseline_restarts}" ]; then
    ok "controller did not restart (${final_restarts} lifetime restarts)"
else
    bad "controller restarted during the run (${baseline_restarts} -> ${final_restarts})"
fi

# Latency. The buckets are cumulative, so each is the share of queries at or
# under its bound.
#
# The SLO is a percentile, not an absolute. "Every query under 1ms" is not a
# property any system has — an OS scheduling slice or a page fault is enough to
# miss it — and asserting it would make the test fail on noise rather than on
# regressions. What matters is that the bulk sits far inside the budget and the
# tail stays bounded.
total_q="$(metric 'svcb_dns_query_duration_seconds_bucket{le="+Inf"}')"
if [ "${total_q}" -gt 0 ]; then
    printf '\n  resolution latency, controller-side (%s samples)\n' "${total_q}"
    for bound in 0.0001 0.00025 0.0005 0.001 0.0025 0.005 0.01; do
        count="$(metric "svcb_dns_query_duration_seconds_bucket{le=\"${bound}\"}")"
        printf '    <= %-8s %12s  %7.4f%%\n' "${bound}s" "${count}" \
            "$(awk -v a="${count}" -v b="${total_q}" 'BEGIN { print 100 * a / b }')"
    done

    sum="$(metric svcb_dns_query_duration_seconds_sum)"
    printf '    mean       %12s\n\n' \
        "$(awk -v s="${sum}" -v n="${total_q}" 'BEGIN { printf "%.1fus", 1e6 * s / n }')"

    under_1ms="$(metric 'svcb_dns_query_duration_seconds_bucket{le="0.001"}')"
    pct="$(awk -v a="${under_1ms}" -v b="${total_q}" 'BEGIN { printf "%.4f", 100 * a / b }')"
    if awk -v p="${pct}" 'BEGIN { exit !(p >= 99.9) }'; then
        ok "${pct}% of resolutions were under 1ms (SLO: 99.9%)"
    else
        bad "${pct}% of resolutions were under 1ms, below the 99.9% SLO"
    fi

    # A bounded tail is the other half of the claim: no query may take longer
    # than the top bucket, which would mean something blocked the hot path.
    over_10ms=$((total_q - $(metric 'svcb_dns_query_duration_seconds_bucket{le="0.01"}')))
    if [ "${over_10ms}" -eq 0 ]; then
        ok "no resolution exceeded 10ms"
    else
        bad "${over_10ms} resolutions exceeded 10ms"
    fi
fi

if [ -s "${WORK}/grpc.txt" ]; then
    printf '\n'
    log "direct gRPC load (client-side, includes transport)"
    sed 's/^/  /' "${WORK}/grpc.txt"
elif [ -s "${WORK}/grpc.err" ]; then
    printf '\n'
    log "direct gRPC load did not run"
    sed 's/^/  /' "${WORK}/grpc.err" | head -5
fi

printf '\n  reconciles:      %s\n' "$(( $(metric 'svcb_reconcile_total{result="ok"}') - baseline_reconciles ))"
printf '  queries served:  %s\n' "$(( $(metric 'svcb_dns_queries_total{outcome="answered"}') - baseline_answered ))"
printf '  churn waves:     %s\n' "$(cat "${WORK}/waves" 2>/dev/null || echo '?')"
printf '  watch restarts:  %s during the run\n' \
    "$(( $(metric svcb_watch_restarts_total) - BASELINE_WATCH_RESTARTS ))"
printf '  memory:          %s (baseline %s)\n' "$(controller_memory)" "${baseline_memory}"

printf '\n'
[ "${failures}" -eq 0 ] && log "load test passed" || log "load test: ${failures} failure(s)"
[ "${failures}" -eq 0 ]

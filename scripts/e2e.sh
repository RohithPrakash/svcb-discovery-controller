#!/usr/bin/env bash
#
# End-to-end verification against a live cluster.
#
# Every assertion goes through CoreDNS with `dig`, exactly as a workload would —
# nothing here talks to the controller directly. Run `scripts/kind-up.sh` first.
set -euo pipefail

readonly CLUSTER="${CLUSTER:-h3-discovery}"
readonly CTX="kind-${CLUSTER}"
readonly NS=prod
readonly DIG_IMAGE="${DIG_IMAGE:-docker.io/library/alpine:3.21}"

readonly BASE="http3-backend.${NS}.svc.cluster.local"
readonly IMPLICIT="implicit-h3.${NS}.svc.cluster.local"
readonly PLAIN="plain-http.${NS}.svc.cluster.local"

pass=0
fail=0

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '  \033[1;32mPASS\033[0m %s\n' "$*"; pass=$((pass + 1)); }
bad()  { printf '  \033[1;31mFAIL\033[0m %s\n' "$*"; fail=$((fail + 1)); }

# Runs dig inside the cluster, so queries traverse the real CoreDNS path.
dig_in_cluster() {
    local name="$1" type="${2:-HTTPS}"
    kubectl --context "${CTX}" -n "${NS}" run "dig-$RANDOM" \
        --rm --attach --restart=Never --quiet \
        --image="${DIG_IMAGE}" --command -- \
        sh -c "apk add --quiet bind-tools >/dev/null 2>&1 && dig +noall +answer +authority -t ${type} ${name}" \
        2>/dev/null
}

# Asserts that a dig result contains a pattern.
expect_contains() {
    local description="$1" name="$2" type="$3" pattern="$4"
    local output
    output="$(dig_in_cluster "${name}" "${type}")"
    if grep -qE "${pattern}" <<<"${output}"; then
        ok "${description}"
    else
        bad "${description}"
        printf '       expected /%s/ in:\n%s\n' "${pattern}" "${output//$'\n'/$'\n'       }"
    fi
}

# Asserts that a dig result does NOT contain a pattern.
expect_absent() {
    local description="$1" name="$2" type="$3" pattern="$4"
    local output
    output="$(dig_in_cluster "${name}" "${type}")"
    if grep -qE "${pattern}" <<<"${output}"; then
        bad "${description}"
        printf '       unexpected /%s/ in:\n%s\n' "${pattern}" "${output//$'\n'/$'\n'       }"
    else
        ok "${description}"
    fi
}

# Retries until a pattern appears, to absorb watch propagation delay.
wait_for() {
    local description="$1" name="$2" pattern="$3" attempts="${4:-30}"
    for _ in $(seq "${attempts}"); do
        if grep -qE "${pattern}" <<<"$(dig_in_cluster "${name}" HTTPS)"; then
            ok "${description}"
            return 0
        fi
        sleep 2
    done
    bad "${description} (timed out)"
    return 0
}

log "ClusterIP and headless service records"
expect_contains "headless Service resolves with alpn=\"h3,h2\"" \
    "${BASE}" HTTPS 'IN[[:space:]]+HTTPS[[:space:]]+1 \. alpn="h3,h2"'
expect_contains "headless Service record carries the 5s TTL" \
    "${BASE}" HTTPS "^${BASE}\.[[:space:]]+5[[:space:]]+IN[[:space:]]+HTTPS"

log "implicit port signature, no annotation"
expect_contains "ClusterIP Service matched by port signature resolves" \
    "${IMPLICIT}" HTTPS 'IN[[:space:]]+HTTPS[[:space:]]+1 \. alpn="h3,h2"'
expect_contains "ClusterIP record carries the 30s TTL" \
    "${IMPLICIT}" HTTPS "^${IMPLICIT}\.[[:space:]]+30[[:space:]]+IN[[:space:]]+HTTPS"

log "per-pod records for StatefulSet endpoints"
for pod in web-0 web-1; do
    expect_contains "${pod} resolves to an HTTPS record" \
        "${pod}.${BASE}" HTTPS 'IN[[:space:]]+HTTPS[[:space:]]+1 \. alpn="h3,h2"'
done

log "non-matching Services publish nothing"
expect_absent "Service without an HTTP/3 signature has no HTTPS record" \
    "${PLAIN}" HTTPS 'IN[[:space:]]+HTTPS'

log "A and SRV still resolve through the kubernetes plugin"
expect_contains "A record for the ClusterIP Service still resolves" \
    "${IMPLICIT}" A 'IN[[:space:]]+A[[:space:]]+'
expect_contains "SRV record still resolves" \
    "_https-tcp._tcp.${IMPLICIT}" SRV 'IN[[:space:]]+SRV[[:space:]]+'

log "external HTTPS queries bypass the view block"
expect_absent "external HTTPS query is not answered by the controller" \
    "cloudflare.com" HTTPS 'REFUSED'

log "fast removal on scale-down"
kubectl --context "${CTX}" -n "${NS}" scale statefulset/web --replicas=1 >/dev/null
kubectl --context "${CTX}" -n "${NS}" wait --for=delete pod/web-1 --timeout=90s >/dev/null 2>&1 || true
wait_for "web-1 record is retracted after scale-down" \
    "web-1.${BASE}" '^$|NXDOMAIN' 30
expect_contains "web-0 record survives the scale-down" \
    "web-0.${BASE}" HTTPS 'IN[[:space:]]+HTTPS'

log "restoring replicas"
kubectl --context "${CTX}" -n "${NS}" scale statefulset/web --replicas=2 >/dev/null
kubectl --context "${CTX}" -n "${NS}" rollout status statefulset/web --timeout=120s >/dev/null
wait_for "web-1 record returns after scale-up" \
    "web-1.${BASE}" 'IN[[:space:]]+HTTPS' 30

printf '\n\033[1m%d passed, %d failed\033[0m\n' "${pass}" "${fail}"
[ "${fail}" -eq 0 ]

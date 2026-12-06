#!/usr/bin/env bash
#
# End-to-end verification against a live cluster.
#
# Every assertion goes through CoreDNS with `dig`, exactly as a workload would —
# nothing here talks to the controller directly. Run `scripts/kind-up.sh` first.
set -euo pipefail

readonly CLUSTER="${CLUSTER:-svcb-discovery}"
readonly CTX="kind-${CLUSTER}"
readonly NS=prod
# An image that already ships `dig`. The previous default installed
# `bind-tools` into Alpine at test time, which puts a package mirror on the
# critical path of every assertion — when the CDN was briefly unreachable the
# suite failed with no output at all, because `set -e` turned the failed
# install into a silent exit. It also has to be a *modern* dig:
# `jessie-dnsutils` predates RFC 9460 and answers `ignoring invalid type HTTPS`.
readonly DIG_IMAGE="${DIG_IMAGE:-docker.io/internetsystemsconsortium/bind9:9.20}"

readonly BASE="http3-backend.${NS}.svc.cluster.local"
readonly IMPLICIT="implicit-h3.${NS}.svc.cluster.local"
readonly PLAIN="plain-http.${NS}.svc.cluster.local"
readonly DEMO="rfc9460-demo.${NS}.svc.cluster.local"

pass=0
fail=0

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '  \033[1;32mPASS\033[0m %s\n' "$*"; pass=$((pass + 1)); }
bad()  { printf '  \033[1;31mFAIL\033[0m %s\n' "$*"; fail=$((fail + 1)); }

# Runs dig inside the cluster, so queries traverse the real CoreDNS path.
#
# Deliberately run-then-read-logs rather than `--rm --attach`. The container
# runs dig and exits immediately, and attach can connect after that has already
# happened — which loses the output and shows up as a random assertion failing
# with "no record returned". The previous image hid this by installing a package
# first, which gave attach time to connect.
dig_in_cluster() {
    local name="$1" type="${2:-HTTPS}" pod="dig-${RANDOM}${RANDOM}"

    kubectl --context "${CTX}" -n "${NS}" run "${pod}" \
        --restart=Never --image="${DIG_IMAGE}" --command -- \
        dig +noall +answer +authority +tries=2 +time=3 -t "${type}" "${name}" \
        >/dev/null 2>&1 || true

    # Either terminal phase is fine: dig exits non-zero when it cannot reach a
    # server, and that is a result the caller should see rather than a hang.
    kubectl --context "${CTX}" -n "${NS}" wait --for=jsonpath='{.status.phase}'=Succeeded \
        "pod/${pod}" --timeout=90s >/dev/null 2>&1 \
        || kubectl --context "${CTX}" -n "${NS}" wait --for=jsonpath='{.status.phase}'=Failed \
            "pod/${pod}" --timeout=10s >/dev/null 2>&1 || true

    kubectl --context "${CTX}" -n "${NS}" logs "${pod}" 2>/dev/null || true
    kubectl --context "${CTX}" -n "${NS}" delete pod "${pod}" \
        --wait=false --ignore-not-found >/dev/null 2>&1 || true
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

# Asserts an HTTPS record's TTL never exceeds its configured maximum.
#
# The exact TTL cannot be asserted here: CoreDNS caches the answer and
# decrements the TTL as it ages, so a 30s record legitimately appears as 26.
# What must hold is that it never *exceeds* the configured value. The exact
# values are asserted at the source, over gRPC, by the Rust suite in
# crates/svcb-discovery-controller/tests/end_to_end.rs.
expect_ttl_at_most() {
    local description="$1" name="$2" max="$3"
    local ttl
    ttl="$(dig_in_cluster "${name}" HTTPS \
        | awk -v n="${name}." '$1 == n && $4 == "HTTPS" { print $2; exit }')"

    if [ -z "${ttl}" ]; then
        bad "${description} (no HTTPS record returned)"
    elif [ "${ttl}" -ge 1 ] && [ "${ttl}" -le "${max}" ]; then
        ok "${description} (TTL ${ttl} <= ${max})"
    else
        bad "${description} (TTL ${ttl}, expected 1..${max})"
    fi
}

# Retries until an HTTPS record appears for a name.
wait_for_record() {
    local description="$1" name="$2" attempts="${3:-45}"
    for _ in $(seq "${attempts}"); do
        if dig_in_cluster "${name}" HTTPS | grep -qE "[[:space:]]HTTPS[[:space:]]"; then
            ok "${description}"
            return 0
        fi
        sleep 2
    done
    bad "${description} (timed out)"
    return 0
}

# Retries until a name stops returning an HTTPS record.
#
# Absence means no HTTPS record in the answer — not an empty response and not
# NXDOMAIN. A retracted name still resolves for A and AAAA, so the correct
# reply is NOERROR/NODATA carrying an SOA in the authority section.
wait_for_retraction() {
    local description="$1" name="$2" attempts="${3:-45}"
    for _ in $(seq "${attempts}"); do
        if ! dig_in_cluster "${name}" HTTPS | grep -qE "[[:space:]]HTTPS[[:space:]]"; then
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
expect_ttl_at_most "headless Service record uses the short TTL" "${BASE}" 5

log "implicit port signature, no annotation"
expect_contains "ClusterIP Service matched by port signature resolves" \
    "${IMPLICIT}" HTTPS 'IN[[:space:]]+HTTPS[[:space:]]+1 \. alpn="h3,h2"'
expect_ttl_at_most "ClusterIP record uses the long TTL" "${IMPLICIT}" 30

log "general RFC 9460 records from annotations"
expect_contains "HTTPS annotation publishes a non-default port with an address hint" \
    "${DEMO}" HTTPS 'IN[[:space:]]+HTTPS[[:space:]]+1 \. alpn="h3,h2" port=8443 ipv4hint='
expect_contains "HTTPS annotation publishes the fallback ServiceMode record" \
    "${DEMO}" HTTPS "IN[[:space:]]+HTTPS[[:space:]]+2 ${BASE}\\. alpn=\"h2\""
expect_contains "SVCB annotation publishes at the attrleaf owner name" \
    "_853._dns.${DEMO}" SVCB "IN[[:space:]]+SVCB[[:space:]]+1 ${DEMO}\\. alpn=\"dot\" port=853"
expect_absent "the Service name itself has no SVCB record" \
    "${DEMO}" SVCB 'IN[[:space:]]+SVCB'

log "per-pod records for StatefulSet endpoints"
for pod in web-0 web-1; do
    wait_for_record "${pod} resolves to an HTTPS record" "${pod}.${BASE}"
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
wait_for_retraction "web-1 record is retracted after scale-down" "web-1.${BASE}"
expect_contains "web-0 record survives the scale-down" \
    "web-0.${BASE}" HTTPS 'IN[[:space:]]+HTTPS'

log "restoring replicas"
kubectl --context "${CTX}" -n "${NS}" scale statefulset/web --replicas=2 >/dev/null
kubectl --context "${CTX}" -n "${NS}" rollout status statefulset/web --timeout=120s >/dev/null
wait_for_record "web-1 record returns after scale-up" "web-1.${BASE}"

printf '\n\033[1m%d passed, %d failed\033[0m\n' "${pass}" "${fail}"
[ "${fail}" -eq 0 ]

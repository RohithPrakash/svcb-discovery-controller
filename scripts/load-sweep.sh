#!/usr/bin/env bash
#
# Runs the churn load test across a range of fleet sizes, optionally against
# more than one controller image, and collects every sample into one CSV.
#
# The point is the shape of the curve, not any single run: cost per reconcile
# should be flat in fleet size once slices are indexed, and linear before.
#
#   scripts/load-sweep.sh
#   SIZES="10 25 50" IMAGES="h3-controller:preindex ghcr.io/...:0.2.0" scripts/load-sweep.sh
set -euo pipefail

readonly CLUSTER="${CLUSTER:-svcb-discovery}"
readonly CTX="kind-${CLUSTER}"
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

readonly SIZES="${SIZES:-10 25 50}"
readonly REPLICAS="${REPLICAS:-3}"
readonly DURATION="${DURATION:-90}"
readonly OUT="${OUT:-${ROOT}/sweep.csv}"

# `label=image` pairs. The label is what lands in the CSV.
readonly IMAGES="${IMAGES:-preindex=h3-controller:preindex indexed=ghcr.io/rohithprakash/svcb-discovery-controller:0.2.0}"

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }

# Points the Deployment at `image` and waits for the rollout.
use_image() {
    local image="$1"
    kubectl --context "${CTX}" -n kube-system set image \
        deployment/svcb-discovery-controller "controller=${image}" >/dev/null
    kubectl --context "${CTX}" -n kube-system rollout status \
        deployment/svcb-discovery-controller --timeout=240s >/dev/null
    # Counters are cumulative since pod start, so a fresh rollout is also what
    # gives each run a clean baseline.
    sleep 5
}

: > "${OUT}.parts"

for pair in ${IMAGES}; do
    label="${pair%%=*}"
    image="${pair#*=}"

    log "switching to ${label} (${image})"
    use_image "${image}"

    for size in ${SIZES}; do
        log "${label}: ${size} Services x ${REPLICAS} replicas for ${DURATION}s"
        part="$(mktemp)"

        # `env` rather than an assignment prefix: SERVICES and friends are
        # readonly in this script, and bash rejects `VAR=x cmd` for a readonly
        # VAR even though the assignment is only meant for the child.
        env CSV="${part}" LABEL="${label}" SERVICES="${size}" \
            REPLICAS="${REPLICAS}" DURATION="${DURATION}" SAMPLE_EVERY=15 \
            "${ROOT}/scripts/load-test.sh" >/dev/null 2>&1 || \
            log "${label}/${size}: run reported failures; samples kept"

        if [ -s "${part}" ]; then
            cat "${part}" >> "${OUT}.parts"
        else
            log "${label}/${size}: no samples captured"
        fi
        rm -f "${part}"

        # Let the API server and the fleet settle before the next size.
        sleep 20
    done
done

# One header, then every data row.
{
    grep -m1 '^label,' "${OUT}.parts" || true
    grep -v '^label,' "${OUT}.parts" || true
} > "${OUT}"
rm -f "${OUT}.parts"

log "wrote $(($(wc -l < "${OUT}") - 1)) samples to ${OUT}"

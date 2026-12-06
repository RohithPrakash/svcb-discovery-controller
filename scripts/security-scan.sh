#!/usr/bin/env bash
#
# Dependency and container security scanning.
#
# Trivy runs from its own container image so nothing needs installing on the
# host; cargo-deny and cargo-audit are cargo subcommands.
#
#   scripts/security-scan.sh          # everything
#   scripts/security-scan.sh deps     # cargo-deny + cargo-audit only
#   scripts/security-scan.sh image    # container scan + SBOM only
set -euo pipefail

readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly IMAGE="${IMAGE:-ghcr.io/rohithprakash/svcb-discovery-controller:0.2.0}"
readonly TRIVY_IMAGE="${TRIVY_IMAGE:-docker.io/aquasec/trivy:latest}"
readonly SEVERITY="${SEVERITY:-HIGH,CRITICAL}"
readonly MODE="${1:-all}"

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }

trivy() {
    docker run --rm \
        --volume /var/run/docker.sock:/var/run/docker.sock \
        --volume "${HOME}/.cache/trivy:/root/.cache/trivy" \
        --volume "${ROOT}:/workspace" \
        --workdir /workspace \
        "${TRIVY_IMAGE}" "$@"
}

scan_deps() {
    log "cargo-deny: advisories, licences, bans and sources"
    cargo deny check

    log "cargo-audit: RustSec advisory database"
    cargo audit --deny warnings

    # Trivy reads Cargo.lock directly, which catches advisories from its own
    # feeds (GitHub Security Advisories, OSV) that RustSec has not imported.
    log "trivy fs: Cargo.lock"
    trivy fs --scanners vuln,secret,misconfig \
        --severity "${SEVERITY}" \
        --exit-code 1 \
        .
}

scan_image() {
    log "building ${IMAGE}"
    docker build --tag "${IMAGE}" "${ROOT}"

    log "trivy image: OS packages and Rust dependencies"
    trivy image --severity "${SEVERITY}" --exit-code 1 --ignore-unfixed "${IMAGE}"

    log "generating a CycloneDX SBOM"
    trivy image --format cyclonedx --output /workspace/sbom.cdx.json "${IMAGE}"
    log "wrote sbom.cdx.json"
}

case "${MODE}" in
    deps)  scan_deps ;;
    image) scan_image ;;
    all)   scan_deps; scan_image ;;
    *)     echo "usage: $0 [deps|image|all]" >&2; exit 2 ;;
esac

log "all scans clean"

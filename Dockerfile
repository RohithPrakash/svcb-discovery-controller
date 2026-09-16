# Static musl build shipped on distroless/static.
#
# rustls with the `ring` provider means no OpenSSL, so the binary links nothing
# from the host and the runtime image needs no libc, no shell and no package
# manager — the smallest attack surface a Rust service can be given.

# --- Builder ---------------------------------------------------------------
FROM docker.io/library/rust:1.98-bookworm AS builder

# protoc compiles proto/dns.proto; musl-tools provides the musl linker.
RUN apt-get update \
    && apt-get install --no-install-recommends --yes \
        protobuf-compiler \
        musl-tools \
    && rm -rf /var/lib/apt/lists/*

RUN rustup target add x86_64-unknown-linux-musl

WORKDIR /build

# Dependency layer: copying only the manifests first means a source-only change
# does not re-download and rebuild the whole dependency graph.
#
# The stub sources carry doc comments because `missing_docs` is denied
# workspace-wide — a bare `fn main() {}` does not compile under our own lints.
COPY Cargo.toml Cargo.lock rust-toolchain.toml clippy.toml ./
COPY crates/h3-discovery-controller/Cargo.toml crates/h3-discovery-controller/
COPY proto proto
COPY crates/h3-discovery-controller/build.rs crates/h3-discovery-controller/
RUN mkdir -p crates/h3-discovery-controller/src \
    && printf '//! placeholder\nfn main() {}\n' > crates/h3-discovery-controller/src/main.rs \
    && printf '//! placeholder\n' > crates/h3-discovery-controller/src/lib.rs \
    && cargo build --release --locked --target x86_64-unknown-linux-musl \
    && rm -rf crates/h3-discovery-controller/src

COPY crates crates

# `--locked` is what makes the image reproducible: the build fails rather than
# silently resolving a different dependency tree than the one CI audited.
#
# `touch` defeats the cached stub's timestamp so cargo rebuilds our crate while
# still reusing every dependency artefact from the layer above.
RUN touch crates/h3-discovery-controller/src/main.rs \
        crates/h3-discovery-controller/src/lib.rs \
    && cargo build --release --locked --target x86_64-unknown-linux-musl \
    && cp target/x86_64-unknown-linux-musl/release/h3-discovery-controller /h3-discovery-controller

# --- Runtime ---------------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="h3-discovery-controller" \
      org.opencontainers.image.description="Kubernetes controller generating DNS HTTPS (RFC 9460) records for HTTP/3 Services" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/RohithPrakash/h3-discovery-controller"

COPY --from=builder /h3-discovery-controller /usr/local/bin/h3-discovery-controller

# 65532 is distroless's `nonroot`. Matched by runAsUser in the Deployment.
USER 65532:65532

EXPOSE 8053 8080

ENTRYPOINT ["/usr/local/bin/h3-discovery-controller"]

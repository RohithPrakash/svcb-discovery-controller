//! Compiles the CoreDNS `DnsService` gRPC contract into Rust.
//!
//! Both halves are generated: the server is what CoreDNS talks to, and the
//! client is used by the integration tests to exercise that server over a real
//! transport rather than by calling the handler directly.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=../../proto/dns.proto");

    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        // The generated module is `include!`d into a private module, so its
        // items would otherwise trip the crate-wide `missing_docs` lint.
        .server_mod_attribute("coredns.dns", "#[allow(missing_docs)]")
        .client_mod_attribute("coredns.dns", "#[allow(missing_docs)]")
        .compile_protos(&["../../proto/dns.proto"], &["../../proto"])?;

    Ok(())
}

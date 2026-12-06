//! The DNS data plane: wire-format handling and the CoreDNS gRPC server.

pub mod codec;
pub mod grpc;

pub use codec::{DnsError, Outcome, Responder};
pub use grpc::{DnsPacket, DnsServiceClient, DnsServiceHandler, service};

//! Direct gRPC load generator for the controller's data plane.
//!
//! Queries through CoreDNS cannot measure the data plane at rate: the `view`
//! block caches answers, so a repeated name is served without the controller
//! ever seeing it. That is correct behaviour and the reason the cache is there,
//! but it means an end-to-end query loop measures CoreDNS, not us. This speaks
//! the `DnsService` contract directly, exactly as the `grpc` plugin does.
//!
//! ```text
//! cargo run --release --example dns_load -- <addr> <seconds> <concurrency> < names.txt
//! ```
//!
//! Names are read from stdin, one per line. Latency reported here is
//! round-trip and includes the transport; the controller's own
//! `svcb_dns_query_duration_seconds` histogram measures just its internal work,
//! and the gap between the two is the transport cost.

use std::io::BufRead as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use svcb_discovery_controller::dns::codec::encode_query;
use svcb_discovery_controller::dns::{DnsPacket, DnsServiceClient};

/// Counters shared by every worker.
#[derive(Debug, Default)]
struct Totals {
    /// Responses carrying an answer.
    answered: AtomicU64,
    /// Well-formed responses with no answer.
    empty: AtomicU64,
    /// Transport or decode failures.
    failed: AtomicU64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let addr = args.next().unwrap_or_else(|| "127.0.0.1:18053".to_owned());
    let seconds: u64 = args.next().unwrap_or_else(|| "30".to_owned()).parse()?;
    let concurrency: usize = args.next().unwrap_or_else(|| "16".to_owned()).parse()?;

    let names: Vec<String> = std::io::stdin()
        .lock()
        .lines()
        .map_while(Result::ok)
        .map(|line| line.trim().to_owned())
        .filter(|line| !line.is_empty())
        .collect();

    if names.is_empty() {
        return Err("no names on stdin".into());
    }

    let endpoint = format!("http://{addr}");
    let totals = Arc::new(Totals::default());
    let deadline = Instant::now() + Duration::from_secs(seconds);

    // Latencies are collected per worker and merged at the end, so the hot loop
    // never contends on a shared buffer.
    let mut workers = Vec::with_capacity(concurrency);
    for worker in 0..concurrency {
        let endpoint = endpoint.clone();
        let names = names.clone();
        let totals = Arc::clone(&totals);

        workers.push(tokio::spawn(async move {
            let mut client = match DnsServiceClient::connect(endpoint).await {
                Ok(client) => client,
                Err(error) => {
                    eprintln!("worker {worker}: connect failed: {error}");
                    return Vec::new();
                }
            };

            let mut latencies: Vec<Duration> = Vec::with_capacity(4096);
            let mut cursor = worker;

            while Instant::now() < deadline {
                // Each worker starts at a different offset and strides by one,
                // so they do not all hammer the same key at the same moment.
                cursor = (cursor + 1) % names.len();
                let Some(name) = names.get(cursor) else {
                    continue;
                };
                let Ok(msg) = encode_query(0, name, RecordType::HTTPS) else {
                    totals.failed.fetch_add(1, Ordering::Relaxed);
                    continue;
                };

                let started = Instant::now();
                let response = client.query(tonic::Request::new(DnsPacket { msg })).await;
                let elapsed = started.elapsed();

                match response {
                    Ok(response) => {
                        latencies.push(elapsed);
                        let decoded = Message::from_vec(&response.into_inner().msg);
                        let counter = match decoded {
                            Ok(message) if !message.answers.is_empty() => &totals.answered,
                            Ok(_) => &totals.empty,
                            Err(_) => &totals.failed,
                        };
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        totals.failed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }

            latencies
        }));
    }

    let started = Instant::now();
    let mut latencies: Vec<Duration> = Vec::new();
    for worker in workers {
        latencies.extend(worker.await?);
    }
    let elapsed = started.elapsed().as_secs_f64();

    latencies.sort_unstable();
    let answered = totals.answered.load(Ordering::Relaxed);
    let empty = totals.empty.load(Ordering::Relaxed);
    let failed = totals.failed.load(Ordering::Relaxed);
    let total = answered + empty + failed;

    println!("names       {}", names.len());
    println!("concurrency {concurrency}");
    println!("duration    {elapsed:.1}s");
    println!("queries     {total}");
    #[expect(
        clippy::cast_precision_loss,
        reason = "a query count that overflowed f64's mantissa would take centuries at any real rate"
    )]
    let throughput = if elapsed > 0.0 {
        total as f64 / elapsed
    } else {
        0.0
    };
    println!("throughput  {throughput:.0} qps");
    println!("answered    {answered}");
    println!("nodata      {empty}");
    println!("failed      {failed}");

    for (label, quantile) in [("p50", 0.50), ("p95", 0.95), ("p99", 0.99), ("max", 1.0)] {
        if let Some(value) = quantile_of(&latencies, quantile) {
            println!("{label}         {:.3}ms", value.as_secs_f64() * 1e3);
        }
    }

    if failed > 0 {
        return Err(format!("{failed} queries failed").into());
    }

    Ok(())
}

/// Returns the value at `quantile` of a sorted slice.
fn quantile_of(sorted: &[Duration], quantile: f64) -> Option<Duration> {
    if sorted.is_empty() {
        return None;
    }

    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "an index into a latency sample; precision beyond a whole element is meaningless"
    )]
    let index = (((sorted.len() - 1) as f64) * quantile).round() as usize;
    sorted.get(index).copied()
}

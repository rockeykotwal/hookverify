//! Raw Rust speed, with no Node boundary. Run: cargo bench

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use hmac::{Hmac, KeyInit, Mac};
use hookverify::{Headers, Provider, VerifyOptions, verify};
use sha2::Sha256;

const SECRET: &str = "bench_secret";
const SIZES: [(usize, &str); 4] = [
    (1024, "1KB"),
    (10 * 1024, "10KB"),
    (100 * 1024, "100KB"),
    (1024 * 1024, "1MB"),
];

fn github_signature(body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn bench_github(c: &mut Criterion) {
    let mut group = c.benchmark_group("github");
    let options = VerifyOptions::default();

    for (size, label) in SIZES {
        let body = vec![b'a'; size];
        let headers = Headers::from_iter([("x-hub-signature-256", github_signature(&body))]);

        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(label), &body, |b, body| {
            b.iter(|| {
                verify(
                    black_box(&Provider::GitHub),
                    black_box(body),
                    black_box(&headers),
                    black_box(SECRET),
                    &options,
                )
            })
        });
    }
    group.finish();
}

criterion_group!(benches, bench_github);
criterion_main!(benches);

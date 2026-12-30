use std::time::{Duration, Instant};

use criptykey_core::unlock_session;

fn main() {
    const ITERATIONS: usize = 5;
    let passphrase = b"synthetic-benchmark-passphrase-not-real";

    let mut samples: Vec<Duration> = Vec::with_capacity(ITERATIONS);
    for i in 0..ITERATIONS {
        let start = Instant::now();
        let session = unlock_session(passphrase).expect("unlock_session should succeed");
        let elapsed = start.elapsed();
        session.lock();
        println!(
            "iteration {}: {:.2} ms",
            i + 1,
            elapsed.as_secs_f64() * 1000.0
        );
        samples.push(elapsed);
    }

    samples.sort();
    let min_ms = samples[0].as_secs_f64() * 1000.0;
    let median_ms = samples[ITERATIONS / 2].as_secs_f64() * 1000.0;
    let max_ms = samples[ITERATIONS - 1].as_secs_f64() * 1000.0;
    println!(
        "summary (Argon2id v1.3, m=65536 KiB, t=3, p=1, release): min={min_ms:.2} ms median={median_ms:.2} ms max={max_ms:.2} ms"
    );
}

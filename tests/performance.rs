//! Performance regression tests.
//!
//! These tests ensure that critical hot paths in pgcat do not degrade in performance.
//!
//! Specifically, accessing the global configuration (`get_config()`) must be O(1) and
//! extremely fast because it happens during every client connection handshake.
//! Previously, this was an O(N) operation (N = number of pools) which caused massive
//! latency spikes when scaling to 10k+ tenants.

use pgcat::config::{get_config, parse};
use std::fs::File;
use std::io::Write;
use std::time::Instant;

#[tokio::test]
async fn bench_get_config_clone() {
    // 1. Generate a massive config file
    let file_path = "pgcat_bench.toml";
    let mut file = File::create(file_path).unwrap();

    writeln!(file, "[general]").unwrap();
    writeln!(file, "host = \"0.0.0.0\"").unwrap();
    writeln!(file, "port = 6432").unwrap();
    writeln!(file, "admin_username = \"admin\"").unwrap();
    writeln!(file, "admin_password = \"admin\"").unwrap();
    // Disable expensive pool validation for the benchmark since we aren't connecting to real DBs
    writeln!(file, "validate_config = false").unwrap();

    // Add 10,000 pools to make the Config struct huge
    for i in 0..10000 {
        writeln!(file, "\n[pools.tenant_{}]", i).unwrap();
        writeln!(file, "pool_mode = \"transaction\"").unwrap();
        writeln!(file, "[pools.tenant_{}.users.0]", i).unwrap();
        writeln!(file, "username = \"user_{}\"", i).unwrap();
        writeln!(file, "password = \"pass_{}\"", i).unwrap();
        writeln!(file, "pool_size = 1").unwrap();
        // Explicitly set auth type to match password
        writeln!(file, "auth_type = \"md5\"").unwrap();
        writeln!(file, "[pools.tenant_{}.shards.0]", i).unwrap();
        writeln!(file, "servers = [[\"127.0.0.1\", 5432, \"primary\"]]").unwrap();
        writeln!(file, "database = \"db_{}\"", i).unwrap();
    }

    // 2. Load it (this puts it into the global static CONFIG)
    parse(file_path).await.unwrap();

    // 3. Benchmark get_config()
    let start = Instant::now();
    let iterations = 1000;

    for _ in 0..iterations {
        let _c = get_config();
        // In the current implementation, this clones the whole 10k-entry map
    }

    let duration = start.elapsed();
    let avg_duration = duration / iterations as u32;
    println!(
        "Time for {} calls to get_config() with 10k pools: {:?}",
        iterations, duration
    );
    println!("Average time per call: {:?}", avg_duration);

    // Regression test:
    // Before optimization: ~14,000 ns (14ms) per call
    // After optimization: ~150 ns per call
    // Threshold: 5,000 ns (5000ns is 33x slower than 150ns, but still 2800x faster than 14ms)
    // This wide margin accounts for slow CI environments while still catching the O(N) regression.
    assert!(
        avg_duration.as_nanos() < 5000,
        "get_config() is too slow! It might be cloning the config. Avg time: {:?}",
        avg_duration
    );

    // Cleanup
    std::fs::remove_file(file_path).unwrap();
}

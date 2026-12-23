# Getting Started

## Prerequisites

- Linux on x86_64 or ARM64
- Rust stable with Cargo
- Optional: Docker Compose for the self-hosted ntfy deployment
- Optional: a local MaxMind GeoLite2 database for GeoIP lookups

Clone the repository, then build and test the workspace:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
cargo build --workspace
```

When `cargo-llvm-cov` is installed, measure coverage with:

```sh
cargo llvm-cov --workspace --all-features --summary-only
```

The project targets complete coverage for deterministic library logic. The
privileged capture lifecycle and signal-driven binary entry point are tested
separately as integration support becomes available.

## Validate configuration

Copy the example configuration and validate it:

```sh
cp config.example.toml config.toml
cargo run -- validate-config --config config.toml
```

## Dry-run quarantine

The quarantine command only prints a deterministic nftables rule plan by
default. It does not modify system state:

```sh
cargo run -- quarantine --target 192.0.2.10
```

The `--apply` flag is intentionally rejected until privileged application is
explicitly enabled in a future milestone. Never apply generated rules without
reviewing them for the target environment.

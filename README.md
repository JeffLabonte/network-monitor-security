# Network Monitor Security

GPL-3.0-or-later defensive network monitoring for Linux, written in Rust.

The project is intentionally passive: it observes traffic and wireless frames,
raises alerts, and can generate (but does not yet apply) nftables quarantine
rules. It does not inject packets, transmit deauthentication frames, jam,
exploit systems, or perform WiFi disruption.

**Alpha disclaimer:** This is an alpha of an alpha. Use the software at your
own risk. The responsibility is not mine if anything goes wrong; review the
configuration, generated rules, permissions, and alert behaviour before using
it on a live network.

## Quickstart

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
cp config.example.toml config.toml
cargo run -- validate-config --config config.toml
```

Capture backends and privileged operations will be added behind explicit,
testable interfaces as the milestones in [`docs/PLAN.md`](docs/PLAN.md) land.

## Documentation

The user and architecture guide is built with mdBook, while Rust API
documentation is generated with rustdoc. GitHub Actions publishes both
together to GitHub Pages. After enabling **Settings > Pages > Source: GitHub
Actions**, use the workflow-generated Pages URL.

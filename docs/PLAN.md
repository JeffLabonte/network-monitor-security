# Implementation milestones

- [x] Establish the GPLv3 workspace, crate boundaries, CLI shell, configuration example, and safety baseline.
- [x] Implement passive capture, flow tracking, and bounded rolling windows.
- [x] Add local MaxMind GeoIP lookups, optional managed updates, and passive device inventory.
- [x] Add country, behavioural anomaly, and passive disruption detection with JSON/CLI output.
- [x] Add asynchronous email, SMS, ntfy, and Pushover notification delivery with retries and dead-letter handling.
- [x] Add dry-run-first nftables quarantine and complete integrated CLI wiring.
- [x] Publish user, architecture, and Rust API documentation through GitHub Pages.

All milestones must preserve the passive-only boundary and pass:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
```

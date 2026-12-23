# Implementation milestones

- [x] Establish the GPLv3 workspace, crate boundaries, CLI shell, configuration example, and safety baseline.
- [x] Implement passive capture, flow tracking, and bounded rolling windows.
- [ ] Add local MaxMind GeoIP lookups, optional managed updates, and passive device inventory.
- [ ] Add country, behavioural anomaly, and passive disruption detection with JSON/CLI output.
- [ ] Add asynchronous email, SMS, ntfy, and Pushover notification delivery with dead-letter handling.
- [ ] Add dry-run-first nftables quarantine and complete integrated CLI wiring.
- [x] Publish user, architecture, and Rust API documentation through GitHub Pages.

All milestones must preserve the passive-only boundary and pass:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
```

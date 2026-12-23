# Architecture

The workspace keeps each concern in a small crate with typed boundaries:

- `capture` contains passive packet observations, flow keys, aggregation, and
  bounded rolling windows.
- `geoip` validates and reads the local MaxMind database and provides country
  lookup boundaries.
- `inventory` derives passive device fingerprints from DHCP, mDNS, TTL, and
  TCP observations.
- `alert` evaluates country, behavioural, and wireless-disruption rules and
  produces structured alerts.
- `notify` owns asynchronous delivery, retries, and dead-letter handling for
  email, SMS, ntfy, and Pushover.
- `quarantine` validates targets and renders deterministic nftables rules.

The root binary wires configuration, lifecycle, logging, and graceful shutdown.
External integrations remain behind replaceable interfaces so unit tests do not
need privileged interfaces, live networks, credentials, or proprietary data.

## Why quarantine requires `--apply`

Quarantine is the only feature that can intentionally change network state.
The default command is dry-run-only and prints the exact proposed rule. An
explicit `--apply` confirmation is required before any future privileged
application path can be enabled. This boundary reduces accidental isolation
and keeps observation separate from action.

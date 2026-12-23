# Architecture

The workspace keeps each concern in a small crate with typed boundaries:

- `capture` contains a libpcap-backed passive Linux adapter, deterministic
  Ethernet/IP/TCP/UDP parsing, constrained BPF filtering, capture health
  counters, flow observations, aggregation, and bounded rolling windows.
- `geoip` validates and reads the local MaxMind database, provides country
  lookups, and exposes an opt-in managed replacement download.
- `inventory` merges passive device observations and derives fingerprints from
  DHCP, mDNS, TTL, and TCP metadata.
- `alert` evaluates country, behavioural, and wireless-disruption rules and
  produces structured alerts.
- `notify` owns asynchronous delivery, retries, and dead-letter handling for
  email, SMS, ntfy, and Pushover.
- `quarantine` validates IP targets, renders deterministic nftables rules, and
  applies them only through an explicit executor boundary.

The root binary wires configuration, lifecycle, logging, and graceful shutdown.
`PassiveRuntime` is the integration boundary: passive capture adapters submit
typed flow, device, and disruption observations; it updates flow and inventory
state, evaluates configured alerts, and queues them for notification delivery.
Its transport is injected, so tests use fixtures and fakes rather than
privileged interfaces, live networks, credentials, or proprietary data.
The adapter never injects or transmits packets. Wireless frames, active scans,
and protocols other than Ethernet IPv4/IPv6 TCP/UDP are outside its scope.
Capture restarts are bounded and deterministic; shutdown always signals the
worker and waits for it, while periodic summaries contain metadata only.

## Dashboard security boundary

The dashboard is intentionally a local operator surface. It binds only to
`127.0.0.1`, rejects non-loopback peers, serves metadata rather than packet
payloads, and accepts only a structured alert index for the **Send** action.
The selected alert is sent back to the main runtime through a typed channel;
the HTTP worker never owns notification credentials or transport objects.

```mermaid
flowchart LR
    Browser["Local browser<br/>127.0.0.1"] -->|GET status / POST alert index| Dashboard["Dashboard HTTP worker"]
    Dashboard -->|loopback check| Boundary{"Peer is 127.0.0.1?"}
    Boundary -->|no| Reject["Reject request"]
    Boundary -->|yes| Snapshot["Read metadata snapshot"]
    Boundary -->|yes, send| Command["Typed SendAlert command"]
    Command --> Runtime["PassiveRuntime"]
    Runtime --> Notify["Configured notification pipeline"]
```

Adversarial tests cover malformed JSON, wrong JSON types, negative and
overflowing indices, ignored extra fields, non-loopback bind addresses, and
browser-side escaping of hostile alert values. These tests are deliberately
deterministic and do not send traffic or contact real notification services.

```mermaid
sequenceDiagram
    participant B as Browser
    participant H as Dashboard
    participant R as Runtime
    participant N as Notifier
    B->>H: POST /api/alerts/send {"index": n}
    H->>H: Validate loopback peer and JSON index
    H->>R: SendAlert(index)
    R->>R: Select existing structured alert
    R->>N: Deliver through configured providers
    N-->>R: Delivery result / dead letter
    H-->>B: 202 Accepted
```

## Why quarantine requires `--apply`

Quarantine is the only feature that can intentionally change network state.
The default command is dry-run-only and prints the exact proposed rule. An
explicit `--apply` confirmation is required for the root CLI to invoke
`nft`. The quarantine crate passes structured arguments to an injectable
executor, so application never interpolates a shell command; tests use a fake
executor and never invoke real nftables. This boundary reduces accidental
isolation and keeps observation separate from action.

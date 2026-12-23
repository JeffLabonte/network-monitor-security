# Configuration

The application reads TOML from `config.toml`, or from the path passed with
`--config` or `NETWORK_MONITOR_CONFIG`.

```toml
interface = "auto"
blocked_countries = ["CN", "RU"]

[notify]
enabled = true
max_attempts = 3
retry_delay_ms = 1000
dead_letter_path = "/var/lib/network-monitor/notification-dead-letters.jsonl"

[notify.ntfy]
endpoint = "https://ntfy.example.com"
topic = "network-monitor"
token_env = "NETWORK_MONITOR_NTFY_TOKEN"
priority = "high"
tags = ["network", "security"]
title = "Network Monitor"
```

`interface` names a libpcap interface. `auto` asks libpcap for its default
device; use an explicit name such as `eth0` when the host has multiple
interfaces. The `run` command requires libpcap and capture privileges. It
passively records Ethernet IPv4/IPv6 TCP/UDP flow endpoints, ports, protocol,
captured packet length, and packet count only. It does not transmit packets,
perform active scans, or inject wireless frames.

Capture behavior is configured explicitly and remains bounded:

```toml
[capture]
filter = "tcp or udp"
stats_interval_secs = 30
summary_interval_secs = 30
max_restarts = 3
```

`filter` is compiled as a libpcap BPF expression (maximum 4096 bytes); invalid
filters fail configuration at startup. Health counters (received and kernel or
interface drops) and periodic bounded flow summaries are emitted at verbose
log level. A failed capture is retried a bounded number of times, and shutdown
sets the stop flag before joining the capture worker. Live-interface tests are
not run automatically.

## Local dashboard

The optional dashboard is read-only and serves the current in-memory monitor
state without retaining packet payloads:

```toml
[dashboard]
enabled = true
bind = "127.0.0.1:8080"
```

Open `http://127.0.0.1:8080` while `run` is active. The page refreshes
automatically and shows capture health, bounded flow summaries, passive device
fingerprints, recent alerts, and pending notifications. Keep the bind address
on `127.0.0.1`: both configuration validation and request handling reject
non-loopback access. The dashboard has no authentication layer because it is
intentionally restricted to the local machine.

Wireless observation is independently opt-in and Linux-only:

```toml
[wireless]
enabled = true
interface = "wlan0mon"

[detection]
disruption_threshold = 10
disruption_window_secs = 10
```

The named interface must already be in monitor mode and expose radiotap
headers; the service does not create monitor interfaces or change link state.
Only deauthentication and disassociation management-frame counts are retained.
No raw payloads are stored, and the adapter never transmits, injects, jams, or
actively scans. Fixture parser/detector tests run by default; live wireless
tests are intentionally not part of the automated suite.

## GeoIP and passive inventory

GeoIP uses a local MaxMind GeoIP2/GeoLite2 country database:

```toml
[geoip]
database_path = "/var/lib/network-monitor/GeoIP2-Country.mmdb"
# Optional URL for an operator-managed replacement download. It is used only
# by the explicit `update-geo-ip` command, never automatically by `run`.
# update_url = "https://updates.example/GeoIP2-Country.mmdb"
```

The database is intentionally not bundled. Obtain it from MaxMind or another
licensed source. Updates are opt-in and must be performed with
`cargo run -- update-geo-ip --config config.toml`; the updater validates the
download before atomically replacing the existing file.

Passive inventory can be enabled with:

```toml
[inventory]
enabled = true
eol_labels = ["Windows 7"]
```

Inventory accepts observations from passive capture integrations (DHCP, mDNS,
TTL, and TCP metadata). The live adapter currently supplies flow metadata;
unsupported and malformed packets are ignored.

## Quarantine

Quarantine is intentionally not configurable. The command always defaults to
dry-run output, and applying a validated IP target requires the explicit
`--apply` flag:

```sh
cargo run -- quarantine --target 192.0.2.10
cargo run -- quarantine --target 192.0.2.10 --apply
```

This keeps a configuration file from silently enabling a privileged network
state change.

## Passive detection

Detection is enabled by default and evaluates observations supplied by passive
capture integrations:

```toml
[detection]
enabled = true
anomaly_minimum_bytes = 100000
anomaly_multiplier = 4
disruption_threshold = 10
```

The in-memory rolling flow window is bounded by `retention.flow_window_capacity`
(default `64`, valid range `2..=100000`). Existing configurations that omit
`[retention]` retain the default.

The `detect` command provides a deterministic CLI boundary for these rules
while live capture decoding is being integrated. It accepts observed country,
flow byte, and wireless frame counts and can emit a JSON array:

```sh
cargo run -- detect --country CN --baseline-bytes 100000 \
  --observed-bytes 500000 --deauthentication-frames 10 --json
```

The command only evaluates supplied observations. It does not send packets,
probe hosts, or alter wireless state.

The long-running `run` command uses the same rules through the
`PassiveRuntime` boundary and delivers notifications asynchronously.

Configuration is validated before every command starts. Invalid interfaces,
country codes, thresholds, notification endpoints, retry limits, and GeoIP
URLs fail with an actionable error instead of partially starting the runtime.

## Notification backends

The notification pipeline is designed around independent notifier
implementations:

- `EmailNotifier` delivers email through an authenticated SMTP provider.
- `SmsNotifier` delegates SMS delivery to an explicitly configured provider.
- `NtfyNotifier` publishes to an authenticated ntfy topic.
- `PushoverNotifier` sends alerts through the Pushover API.

Set `notify.enabled = true` to opt in. Email and SMS use explicitly configured
HTTP gateway endpoints; ntfy and Pushover use their HTTP APIs. Bearer tokens
are read from environment variables and are never included in logs. Delivery
is asynchronous, retries transient failures up to `max_attempts`, and appends
exhausted deliveries as JSON Lines to `dead_letter_path`. Tests inject a mock
transport and never need live credentials or network access.

## Self-hosted ntfy

The example deployment is in `deploy/ntfy/`. Copy the server configuration,
set a real HTTPS base URL, configure authentication, and start it:

```sh
cp deploy/ntfy/server.yml.example deploy/ntfy/server.yml
docker compose -f deploy/ntfy/docker-compose.yml up -d
curl -fsS http://127.0.0.1:8080/v1/health
```

Create users and access tokens using the ntfy administration commands. Back up
the authentication database and persistent volumes, and never commit
`server.yml` or tokens.

The application accepts an endpoint, topic, priority, tags, and optional
title. Set `token_env` to the name of an environment variable rather than
putting a token in `config.toml`. The endpoint may be a public HTTPS ntfy
service, a private LAN service, or a Tailscale Serve hostname.

### Tailscale-only deployment

The Compose file includes an optional `tailscale` profile. Set `TS_AUTHKEY`
and `TS_HOSTNAME` in an untracked `.env`, then run:

```sh
docker compose --profile tailscale up -d
```

The sidecar shares ntfy's network namespace and publishes it through
Tailscale Serve, while the default host binding remains loopback-only. Use
Tailscale ACLs and short-lived, least-privilege auth keys.
## Local persistence

Persistence is optional and disabled by default. When enabled, the monitor
writes alert events, passive device metadata, aggregated flow summaries, and
notification/dead-letter state to a versioned SQLite database on a dedicated
worker thread. Raw packet payloads are not stored. Retention is configured in
days:

```toml
[persistence]
enabled = true
path = "/var/lib/network-monitor/network-monitor.sqlite"

[persistence.retention]
alert_days = 30
device_days = 90
flow_days = 7
notification_days = 30
flow_summary_capacity = 10000
```

Export records as JSON or JSONL with `store alerts`, `store devices`,
`store flows`, `store notifications`, or `store dead-letters`; add `--jsonl`
for one record per line.

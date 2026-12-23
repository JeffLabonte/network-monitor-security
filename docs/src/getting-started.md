# Getting Started

## Prerequisites

- Linux on x86_64 or ARM64
- Rust stable with Cargo
- libpcap development headers and library (`libpcap-dev` on Debian/Ubuntu)
- Permission to capture from the selected interface (for example, narrowly
  scoped `CAP_NET_RAW`; use `CAP_NET_ADMIN` only where required by the host)
- Optional: Docker Compose for the self-hosted ntfy deployment
- Optional: a local MaxMind GeoLite2 database for GeoIP lookups

Clone the repository, then build and test the workspace:

```sh
make setup
```

`make setup` creates `config.toml` from `config.example.toml` if it does not
already exist, builds the workspace, and validates the configuration. Review
and edit `config.toml`, then start the passive runtime with:

```sh
make capture-capability
make run
```

`make capture-capability` grants only `CAP_NET_RAW` to the built binary,
allowing libpcap to open the selected interface without running the whole
application as root. It may prompt for `sudo`; alternatively, run the
monitor from a privileged shell.

Press `Ctrl-C` to stop it. The capture is passive and only decodes Ethernet
IPv4/IPv6 TCP/UDP metadata and captured packet lengths. Unsupported and
malformed packets are ignored; packet injection and wireless scanning are not
implemented.

The example configuration enables a local read-only dashboard at
<http://127.0.0.1:8080>. Open that address while `make run` is active to see
capture counters, tracked flows, observed devices, recent alerts, and pending
notifications. It serves only metadata and binds to localhost by default; set
`[dashboard].enabled = false` to disable it.

Each displayed alert also has a **Send** action. This replays that alert through
the notification providers configured in `[notify]`; it does not accept
operator-entered message text or expose provider credentials.

Run the workspace checks independently with:

```sh
make test
make lint
make fmt
```

## systemd deployment

The versioned unit in `deploy/systemd/network-monitor.service` runs as the
dedicated `network-monitor` user with only `CAP_NET_RAW` for passive capture.
It does not grant `CAP_NET_ADMIN`, cannot gain new privileges, restarts after
failure, and restricts filesystem writes to `/var/lib/network-monitor`.

Install the release binary, configuration, and unit with:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin network-monitor
make install
sudo install -o root -g network-monitor -m 0600 /dev/null \
  /etc/network-monitor/network-monitor.env
sudo systemctl enable --now network-monitor
make status
make journal
```

Put only notification environment variables (for example
`NETWORK_MONITOR_NTFY_TOKEN=...`) in the mode-0600 environment file. Review
`/etc/network-monitor/config.toml`, ensure any GeoIP database is readable by
`network-monitor`, and run `make validate CONFIG=/etc/network-monitor/config.toml`
before enabling the service. The unit assumes a systemd host and an installed
libpcap runtime; package installation and interface access remain operator
prerequisites.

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

Review the output, then use the explicit `--apply` flag to invoke `nft` with
structured arguments (never through a shell):

```sh
cargo run -- quarantine --target 192.0.2.10 --apply
```

Applying requires the privileges and pre-existing `inet network_monitor`
table/`quarantine` chain expected by the rule. Errors are returned to the
operator; they are never ignored. Never apply generated rules without
reviewing them for the target environment.

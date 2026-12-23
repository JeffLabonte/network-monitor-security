# Network Monitor Security

GPL-3.0-or-later defensive network monitoring for Linux, written in Rust.

The project is intentionally passive: it observes traffic and wireless frames,
raises alerts, and can generate or explicitly apply nftables quarantine rules.
It does not inject packets, transmit deauthentication frames, jam, exploit
systems, or perform WiFi disruption. Quarantine is dry-run by default and
requires the explicit `--apply` flag.

**Alpha disclaimer:** This is an alpha of an alpha. Use the software at your
own risk. The responsibility is not mine if anything goes wrong; review the
configuration, generated rules, permissions, and alert behaviour before using
it on a live network.

## Quickstart

```sh
make setup
make run
```

`make setup` checks that Cargo is available, creates `config.toml` from
`config.example.toml` when needed, builds the workspace, and validates the
configuration. Review and edit `config.toml` before starting the monitor.
Press `Ctrl-C` to stop `make run`.

Live packet capture requires Linux packet-capture privileges. Prefer granting
the built binary only `CAP_NET_RAW`:

```sh
make capture-capability
make run
```

Alternatively, run the monitor from a privileged shell. The application uses
libpcap in non-promiscuous mode and only reads packets; it does not transmit
or inject traffic.

Useful checks:

```sh
make test
make lint
make fmt
```

Privileged operations are behind explicit, testable interfaces as the milestones
in [`docs/PLAN.md`](docs/PLAN.md) land.

`run` opens the configured Linux interface (`auto` selects libpcap's default
device) and passively decodes Ethernet IPv4/IPv6 TCP and UDP packets. It
records the source/destination addresses and ports, protocol, captured packet
length, and packet count; unsupported or malformed frames are ignored. No
packets are injected or transmitted. The runtime updates flow state, evaluates
the configured rules, and delivers notifications asynchronously.

When a stable source Ethernet MAC is available, bounded DHCP vendor-class,
mDNS name, IPv4 TTL, and TCP header signals are also merged into passive
inventory. Only decoded metadata is persisted: raw packet payloads are never
stored. VLAN parsing is limited to two tags, IPv6 currently contributes flow
metadata only, and unsupported mDNS compression or malformed records are
ignored rather than guessed.

Live capture requires libpcap (including development headers) and permission
to open the interface. Prefer the least-privilege systemd unit in
`deploy/systemd/network-monitor.service`, which grants only `CAP_NET_RAW`;
do not grant `CAP_NET_ADMIN` to the monitor. On Debian-like systems install
`libpcap-dev`, then build with Cargo.

## Documentation

The user and architecture guide is built with mdBook, while Rust API
documentation is generated with rustdoc. GitHub Actions publishes both
together to GitHub Pages. After enabling **Settings > Pages > Source: GitHub
Actions**, use the workflow-generated Pages URL.

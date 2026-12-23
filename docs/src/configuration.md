# Configuration

The application reads TOML from `config.toml`, or from the path passed with
`--config` or `NETWORK_MONITOR_CONFIG`.

```toml
interface = "auto"
blocked_countries = ["CN", "RU"]

[notify]
endpoint = "https://ntfy.example.com"
topic = "network-monitor"
token_env = "NETWORK_MONITOR_NTFY_TOKEN"
priority = "high"
tags = ["network", "security"]
title = "Network Monitor"
```

The database path, notification settings, rolling-window limits, and capture
options will be added as their milestones land. Secrets must never be
committed, placed in example files, or emitted in logs.

## Notification backends

The notification pipeline is designed around independent notifier
implementations:

- `EmailNotifier` delivers email through an authenticated SMTP provider.
- `SmsNotifier` delegates SMS delivery to an explicitly configured provider.
- `NtfyNotifier` publishes to an authenticated ntfy topic.
- `PushoverNotifier` sends alerts through the Pushover API.

Each backend should be bounded, retryable, observable, and testable through a
mock transport. Failed deliveries go to a dead-letter path instead of being
silently discarded.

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

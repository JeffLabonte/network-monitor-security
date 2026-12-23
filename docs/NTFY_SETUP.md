# Self-hosted ntfy

1. Copy `server.yml.example` to `server.yml` and set a real HTTPS `base-url`.
2. Create users and access tokens using the ntfy administration commands.
3. Start the local-only service with `docker compose up -d` and verify:

   ```sh
   curl -fsS http://127.0.0.1:8080/v1/health
   ```

4. Configure the monitor without storing a token in TOML:

   ```toml
   [notify]
   endpoint = "https://ntfy.example.com"
   topic = "network-monitor"
   token_env = "NETWORK_MONITOR_NTFY_TOKEN"
   priority = "high"
   tags = ["network", "security"]
   title = "Network Monitor"
   ```

   ```sh
   export NETWORK_MONITOR_NTFY_TOKEN='tk_...'
   ```

## Optional Tailscale access

The default Compose file binds ntfy to `127.0.0.1` and does not expose it to
the LAN. To make it available only on your tailnet:

1. Create a Tailscale auth key scoped to the intended tailnet and store it in
   an untracked `.env` file:

   ```sh
   printf 'TS_AUTHKEY=tskey-auth-REDACTED\nTS_HOSTNAME=network-monitor-ntfy\n' > .env
   ```

2. Start both services with the optional profile:

   ```sh
   docker compose --profile tailscale up -d
   docker compose logs -f tailscale
   ```

3. Confirm the device appears in the tailnet, then use its MagicDNS name as
   the monitor endpoint, for example
   `https://network-monitor-ntfy.<tailnet>.ts.net`.

Tailscale Serve provides HTTPS on the tailnet while ntfy remains unexposed to
the public internet. Rotate auth keys, restrict ACLs to the required users,
and do not publish the Tailscale hostname or token in source control.

Back up the `ntfy-cache`, `ntfy-lib`, and `tailscale-state` volumes, especially
the ntfy auth database and Tailscale node state.

Do not commit `server.yml`, credentials, tokens, or backup archives.

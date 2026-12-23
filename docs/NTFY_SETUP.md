# Self-hosted ntfy

1. Copy `server.yml.example` to `server.yml` and set a real HTTPS `base-url`.
2. Create users and access tokens using the ntfy administration commands.
3. Start the service with `docker compose up -d` and verify:

   ```sh
   curl -fsS http://127.0.0.1:8080/v1/health
   ```

4. Back up the `ntfy-cache` and `ntfy-lib` volumes, especially the auth database.

Do not commit `server.yml`, credentials, tokens, or backup archives.

# Gatus

Health checks and status page on `zfix` (Komodo stack `gatus`, LXC 103 `komodo`). The page is
https://status.zfix.org behind oauth2-proxy; internally `http://komodo.zfix:8085`.

- Every endpoint is checked once a minute. After 30 failures in a row (30 minutes) Gatus posts to Mattermost, and
  once more when the endpoint recovers; shorter outages only show on the status page. The `update-dns` heartbeat
  alerts after 3 missed 10 minute windows.
- Groups follow dash.zfix.org: Media, Services, Mail server, Administration, Administration at Home, and Arrrr!.
- Public sites are checked over HTTPS through Caddy (status below 500, certificate valid for 14 more days); Matrix
  through `zfix.org/_matrix` (client API and federation report Synapse); mail and Forgejo SSH as TCP ports; AdGuard by
  resolving `homer.internal`.
- Alerts: public sites, hosts, mail ports, DNS, Matrix, and heartbeats. Home backends checked by internal name
  (`*.internal`) only show on the page. A service with a public check has no extra internal check.
- Heartbeats: a job posts `POST /api/v1/endpoints/heartbeats_<name>/external?success=true` with
  `Authorization: Bearer $HEARTBEAT_TOKEN`; no post within the window alerts. `update-dns` and `dyndns` do this after each run. Each Proxmox node's backup job does it through
  PVE notification webhooks (`backup-<node>`, with `success=false` on a failed run).
- `MATTERMOST_WEBHOOK_URL` and `HEARTBEAT_TOKEN` live in the Komodo stack environment (`config.example.env`).
- History is kept in SQLite in the `data` volume.
- To add a check, edit `config/config.yaml`; Gatus reloads it after a Komodo deploy or pull of the stack (the directory is mounted, so a replaced file is seen).

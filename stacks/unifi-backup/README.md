# unifi-backup

Backs up the UniFi Network app on the UDR Ultra (10.31.1.1) every 3 hours, for two purposes:

- **Disaster recovery:** settings-only `.unf` backups in the volume `unifi-backup_data` on LXC 131, which vzdump
  backs up to PBS every 2 h. A `.unf` restores the whole Network app onto the same or a newer Network version.
- **Rollback and history:** the config as JSON in the private repository `git.zfix.org/mrksr/unifi-config`, one
  commit per change, so that a single change can be found and clicked back without restoring everything.

## What a run does

1. Reads the config through the Network API (`EXPORTS` in `unifi_backup.py`: networks, firewall zones and policies,
   traffic routes, port forwards, settings, devices, hand-set clients, and more) and writes one JSON file per type.
   - Dropped as runtime state: firewall hit counters, device statistics (devices keep an allowlist of config
     fields), DHCP leases of devices, and every stored client field that is not set by hand. Clients without a
     name, fixed IP, note, block, or override are left out.
   - Secrets (`x_*` fields and names like `password`, `secret`, `psk`, `private_key`) become `<masked 1a2b...>`, an
     HMAC with a key kept in the volume (`mask.key`), so a changed Wi-Fi password still shows as a diff.
2. Commits when anything changed and pushes (pending commits are pushed on every run).
3. Takes a `.unf` (`cmd/backup`, `days: 0`, no statistics) when the config changed, when none exists, or when the
   newest is older than `BACKUP_MAX_AGE_DAYS` (7), because the JSON does not cover everything. The file is decrypted
   and its config database (`db-config.jsonl.gz` on Network 11, `db.gz` before) read before it is kept: `2026-12-31T030000Z_network-11.2.51.unf`.
4. Rotates: every `.unf` of the last 24 h, plus the newest of each of the last 5 days, 2 ISO weeks, and 2 months that
   have one (`KEEP_*`, restic's semantics). Git history is never rotated.
5. Posts a heartbeat to Gatus (`unifi-backup`): success after a full run, failure with the error otherwise.

Runs are aligned to the clock (00:00, 03:00, ... UTC) plus one at container start.

## Setup

1. **UniFi user:** UniFi OS, Admins & Users, add a local admin `unifi-backup` (no cloud account, no remote
   access), with Network "Site Admin" and no other apps. Read-only is not enough: `cmd/backup` answers 403.
2. **Repository:** on git.zfix.org, create the private repository `mrksr/unifi-config` (empty). Create a Forgejo
   user `unifi-backup`, add it as a collaborator with write access, and give it an access token with
   `write:repository` (the token then reaches only that repository).
3. **Komodo:** on `komodo-marwang`, a stack `unifi-backup` like `update-dns`: repo `mrksr/homelab`, branch `main`,
   run directory `stacks/unifi-backup`, "Run build" with extra arg `--pull`, auto update on, the variables from
   `config.example.env` in its environment.
4. **Gatus:** the endpoint is in `stacks/gatus/config/config.yaml`; the heartbeat token is the shared
   `HEARTBEAT_TOKEN`.

## Run locally

```sh
uv run pytest -q
set -a; . ./.env; set +a
uv run unifi_backup.py --dry-run          # exports and lists the files, writes nothing (a read-only user is enough)
uv run unifi_backup.py --decrypt x.unf x.zip   # look inside a backup: version, db-config.jsonl.gz, system.properties
```

## Restore

- **Whole network** (console replaced, or a bad state): copy the `.unf` out of the volume (`docker cp`, or from a
  PBS file restore of LXC 131 under `/var/lib/docker/volumes/unifi-backup_data/_data/backups/`). In the Network
  app, the Backups page under Settings (menu path not checked on 11.2), "Restore", or upload it during the setup of a
  new console. Use a Network version at least the one in the file name. Devices should re-adopt because the backup
  holds their SSH credentials (not tested).
- **One change:** `git log -p -- firewall-policies.json` in `unifi-config` shows the old values; set them back in
  the UI.
- A `.unf` holds every secret in effect in plaintext (its key is the same on every controller): treat the volume
  and the PBS store as secret.

Not covered: UniFi OS itself (console admins, other apps), which only the console's own `.unifi` backup and the
ui.com cloud backup hold.

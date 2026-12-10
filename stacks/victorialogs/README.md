# VictoriaLogs

Central log store on `zfix` (Komodo stack `victorialogs`, LXC 103 `komodo`), fed by `systemd-journal-upload` on the
LXCs and Proxmox nodes (Ansible role `journal-upload`) and by Docker's `journald` log driver.

- Ingest: `http://komodo.internal:9428/insert/journald`. Query: `/select/logsql/query?query=...`; web UI at `/select/vmui`.
- Keeps 30 days, at most 5 GiB; the oldest days are dropped first.
- Log streams are split by host, systemd unit, and container name.
- No authentication: port 9428 is reachable only from the internal networks.
- The image tag is pinned; upgrade by changing it here.

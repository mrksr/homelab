# VictoriaLogs

Central log store on `zfix` (Komodo stack `victorialogs`, LXC 103 `komodo`), fed by `systemd-journal-upload` on the
LXCs and Proxmox nodes (Ansible role `journal-upload`) and by Docker's `journald` log driver.

- Syslog over TCP on port 514 (OpenWrt).
- Ingest: `http://komodo.zfix:9428/insert/journald`. Query: `/select/logsql/query?query=...`; web UI at `/select/vmui`.
- Keeps 60 days, at most 10 GiB; the oldest days are dropped first.
- Log streams are split by host, systemd unit, and container name.
- No authentication: port 9428 must stay unreachable from the internet (checked over the public IPv6 address after deploy).
- The image follows `latest`; Komodo auto update pulls new releases.

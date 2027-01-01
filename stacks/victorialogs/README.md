# VictoriaLogs

Central log store on `zfix` (Komodo stack `victorialogs`, LXC 103 `komodo`), fed by `systemd-journal-upload` on the
LXCs and Proxmox nodes (Ansible role `journal-upload`) and by Docker's `journald` log driver.

- Syslog on port 514: TCP (OpenWrt) and UDP (the UniFi router at home, through the tunnel from 10.31.250.31).
  The router sends CEF: `hostname:Marwang app_name:CEF`, content in `cef.*` fields, no `_msg`; UDP entries take the
  receive time, because the router's timestamps are local time without a zone.
- Ingest: `http://komodo.zfix:9428/insert/journald`. Query: `/select/logsql/query?query=...`; web UI at `/select/vmui`.
- Keeps 60 days, at most 10 GiB; the oldest days are dropped first.
- Log streams are split by host, systemd unit, and container name.
- No authentication: port 9428 must stay unreachable from the internet (checked over the public IPv6 address after deploy).
- The image follows `latest`; Komodo auto update pulls new releases.

# vector-docker

Ships the Docker logs of a host without systemd to VictoriaLogs (`stacks/victorialogs`), with the same field names
as the journald path (`_HOSTNAME`, `CONTAINER_NAME`). Used on the mailcow LXC (Alpine), whose own compose file stays
untouched. Deployed by the Ansible role `vector-docker`, since the LXC has no Komodo Periphery.

A disk buffer of 256 MiB holds logs while VictoriaLogs is unreachable.

The image follows `latest-alpine`; a daily cron job from the Ansible role pulls and recreates it.

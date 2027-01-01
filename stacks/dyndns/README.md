# dyndns

Keeps `home.zfix.org` at OVH pointing home, for IPv4 and IPv6. `*.h.zfix.org` are CNAMEs to it. Replaces the
DynHost update on the NAS, which only sets the A record.

- **A:** the router's public IPv4, as an echo service (`IPV4_URL`) sees it. The container (komodo-marwang) has no
  IPv6, so the echo sees the router's NAT address.
- **AAAA:** home Caddy's public IPv6 on its `edge` leg, read from the Proxmox API. IPv6 is not translated, so the
  record names Caddy itself, not the router. Caddy's addresses end in `::20` (an IPv6 token on every leg), so
  the record only changes when the provider changes the prefix. Without the token it takes the address made from
  the MAC (EUI-64). ULAs, link-local, and temporary addresses are never used.

Every 5 minutes it reads both records from OVH, writes only what differs (target or TTL 60), and refreshes the zone
when it wrote something. More than one record of a type for the name stops the run. The AAAA is left alone when
Caddy has no public IPv6; when one source fails, the other record is still updated and no heartbeat is sent. The
AAAA only helps once UniFi lets IPv6 80 and 443 in to Caddy: a policy from External to zone Edge on interface identifier `::20` (to be created in the UniFi UI, then declared in `network/unifi.yaml`).

## Run

```sh
uv run pytest -q                              # tests
set -a; . ./.env; set +a
uv run dyndns.py --dry-run                    # shows what it would set, writes nothing
uv run dyndns.py --once                       # one pass, then exit
```

The Komodo stack: `compose.yaml` builds the image from this folder. Set the variables from `config.example.env` in
the stack's environment. For the heartbeat, Gatus needs an external endpoint `dyndns` in group `heartbeats`
(`stacks/gatus/config/config.yaml`, like `update-dns`).

## OVH key

Create it at <https://eu.api.ovh.com/createToken/> with these rights only:

| Method | Path |
|---|---|
| GET | `/domain/zone/zfix.org/record` |
| GET | `/domain/zone/zfix.org/record/*` |
| POST | `/domain/zone/zfix.org/record` |
| PUT | `/domain/zone/zfix.org/record/*` |
| POST | `/domain/zone/zfix.org/refresh` |

`GET /auth/time` needs no right: OVH's API schema marks it `noAuthentication`, and python-ovh calls it unsigned.
Rights cannot be narrowed to one subdomain, so the key can create and change any record in `zfix.org`, but delete
none. Set the validity to unlimited. It returns the application key, application secret, and consumer key.

## Moving from the NAS's DynHost

OVH's DynHost guide says any A or AAAA record with TTL 60 counts as DynHost, and that a DynHost record must not
already exist as an A or AAAA record. So the DynHost record for `home` is probably the same A record that
`/domain/zone/zfix.org/record` lists [check]; the stack's AAAA (TTL 60) will show in the DynHost tab too.

1. Run `--dry-run` with the new key. If it lists the A record as "no change" (or only a TTL change), the DynHost
   record is visible to the record API, and steps 3 and 4 can wait.
2. Switch off the DynHost update on the NAS.
3. In the OVH Manager, zfix.org, DynHost: delete the DynHost login the NAS used ("Manage access"), so nothing else
   can write `home`.
4. If step 1 did not show the A record: delete the DynHost record for `home` there as well; the stack creates a
   plain A record on its next run, with a few minutes without an A record.
5. Deploy the stack and check its log for `set home.zfix.org AAAA` and `zone zfix.org refreshed`.

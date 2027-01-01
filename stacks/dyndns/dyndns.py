"""Keep home.zfix.org's A and AAAA records at OVH in step with the home network.

- A: the router's public IPv4, as seen from the internet (IPV4_URL, an echo service; the container has no IPv6,
  so the echo sees the router's NAT address).
- AAAA: home Caddy's public IPv6 on its edge leg, read from the Proxmox API. With IPv6 nothing is translated, so the
  record has to name Caddy itself. Of the global addresses on that NIC, the one with host part HOST (`::20`, set by
  an IPv6 token on Caddy's edge leg) is taken, else the one from the MAC (EUI-64), so the record only changes when
  the provider changes the prefix. ULAs, link-local, and temporary addresses are never used.

Each run reads the records from OVH, writes only what differs, and refreshes the zone if it wrote anything.
Configuration via environment (see config.example.env).
"""

import argparse
import hashlib
import ipaddress
import json
import logging
import os
import signal
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, fields

log = logging.getLogger("dyndns")


@dataclass(frozen=True)
class Config:
    ovh_app_key: str
    ovh_app_secret: str
    ovh_consumer_key: str
    pve_url: str
    pve_token_id: str
    pve_token_secret: str
    zone: str = "zfix.org"
    subdomain: str = "home"
    ttl: int = 60
    ovh_endpoint: str = "https://eu.api.ovh.com/1.0"
    ipv4_url: str = "https://api.ipify.org"
    pve_verify_tls: bool = False
    guest: str = "caddy"
    bridge: str = "edge"
    host: str = "::20"
    interval: int = 300
    heartbeat_url: str = ""
    heartbeat_token: str = ""

    @classmethod
    def from_env(cls, env: dict[str, str]) -> "Config":
        # Komodo/compose pass-through can deliver set-but-empty variables: treat those as unset.
        env = {k: v.strip() for k, v in env.items() if v.strip()}
        need = ("OVH_APP_KEY", "OVH_APP_SECRET", "OVH_CONSUMER_KEY", "PVE_URL", "PVE_TOKEN_ID", "PVE_TOKEN_SECRET")
        missing = [k for k in need if k not in env]
        if missing:
            raise SystemExit(f"Missing settings: {', '.join(missing)} (see config.example.env)")
        d = {f.name: f.default for f in fields(cls)}
        return cls(
            ovh_app_key=env["OVH_APP_KEY"],
            ovh_app_secret=env["OVH_APP_SECRET"],
            ovh_consumer_key=env["OVH_CONSUMER_KEY"],
            pve_url=env["PVE_URL"].rstrip("/"),
            pve_token_id=env["PVE_TOKEN_ID"],
            pve_token_secret=env["PVE_TOKEN_SECRET"],
            zone=env.get("ZONE", d["zone"]),
            subdomain=env.get("SUBDOMAIN", d["subdomain"]),
            ttl=int(env.get("TTL", d["ttl"])),
            ovh_endpoint=env.get("OVH_ENDPOINT", d["ovh_endpoint"]).rstrip("/"),
            ipv4_url=env.get("IPV4_URL", d["ipv4_url"]),
            pve_verify_tls=env.get("PVE_VERIFY_TLS", "false").lower() in ("1", "true", "yes", "on"),
            guest=env.get("GUEST", d["guest"]),
            bridge=env.get("BRIDGE", d["bridge"]),
            host=env.get("HOST", d["host"]),
            interval=int(env.get("INTERVAL", d["interval"])),
            heartbeat_url=env.get("HEARTBEAT_URL", ""),
            heartbeat_token=env.get("HEARTBEAT_TOKEN", ""),
        )


def http(method, url, body=None, headers=None, verify=True, timeout=20):
    """JSON request; an HTTP error is raised with the response body, which is where OVH puts its message."""
    data = None if body is None else body.encode()
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    ctx = None if verify else ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            raw = r.read().decode()
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {url}: HTTP {e.code} {e.read().decode(errors='replace')[:300]}") from None
    return json.loads(raw) if raw.strip() else None


# ---------------------------------------------------------------------------------------------- OVH


def ovh_signature(app_secret, consumer_key, method, url, body, timestamp):
    """As python-ovh's Client.raw_call: "$1$" + sha1 of secret+consumer+METHOD+full URL+body+timestamp."""
    s = "+".join([app_secret, consumer_key, method.upper(), url, body, str(timestamp)])
    return "$1$" + hashlib.sha1(s.encode()).hexdigest()


class Ovh:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        # /auth/time needs no authentication; the offset keeps signatures valid with a skewed clock.
        self.delta = int(http("GET", cfg.ovh_endpoint + "/auth/time")) - int(time.time())

    def call(self, method, path, payload=None):
        url = self.cfg.ovh_endpoint + path
        body = "" if payload is None else json.dumps(payload, separators=(",", ":"))
        ts = int(time.time()) + self.delta
        headers = {
            "X-Ovh-Application": self.cfg.ovh_app_key,
            "X-Ovh-Consumer": self.cfg.ovh_consumer_key,
            "X-Ovh-Timestamp": str(ts),
            "X-Ovh-Signature": ovh_signature(self.cfg.ovh_app_secret, self.cfg.ovh_consumer_key, method, url, body, ts),
        }
        if payload is not None:
            headers["Content-Type"] = "application/json"
        return http(method, url, body if payload is not None else None, headers)

    def records(self, field_type):
        z, sub = self.cfg.zone, self.cfg.subdomain
        ids = self.call("GET", f"/domain/zone/{z}/record?fieldType={field_type}&subDomain={sub}")
        return [self.call("GET", f"/domain/zone/{z}/record/{i}") for i in ids or []]


# ---------------------------------------------------------------------------------------------- addresses


def eui64_host(mac):
    b = bytearray(int(x, 16) for x in mac.split(":"))
    b[0] ^= 0x02
    return bytes(b[:3]) + b"\xff\xfe" + bytes(b[3:])


def pick_ipv6(addrs, mac, host="::20"):
    """The global address with host part `host`, else the one from the MAC (EUI-64), else None."""
    glob = []
    for a in addrs:
        ip = ipaddress.ip_interface(a).ip
        if ip.version == 6 and ip.is_global and ip not in ipaddress.ip_network("fd00::/8"):
            glob.append(ip)
    for want in (ipaddress.IPv6Address(host).packed[8:], eui64_host(mac)):
        for ip in glob:
            if ip.packed[8:] == want:
                return str(ip)
    return None


def iface_ipv6(iface):
    """IPv6 addresses of one entry of Proxmox's /lxc/<vmid>/interfaces, in either of the shapes it has used:
    `ip-addresses` (a list, as update-dns reads it) or `inet6` (a string or list)."""
    out = [f"{a['ip-address']}/{a.get('prefix', 128)}" for a in iface.get("ip-addresses") or []
           if ":" in a.get("ip-address", "")]
    inet6 = iface.get("inet6") or []
    out += inet6 if isinstance(inet6, list) else inet6.split()
    return out


def caddy_ipv6(cfg: Config):
    h = {"Authorization": f"PVEAPIToken={cfg.pve_token_id}={cfg.pve_token_secret}"}

    def get(p):
        return (http("GET", cfg.pve_url + "/api2/json" + p, headers=h, verify=cfg.pve_verify_tls) or {})["data"]

    for g in get("/cluster/resources?type=vm"):
        if g.get("type") == "lxc" and g.get("name") == cfg.guest and g.get("status") == "running":
            base = f"/nodes/{g['node']}/lxc/{g['vmid']}"
            nets = [dict(kv.split("=", 1) for kv in v.split(",") if "=" in kv)
                    for k, v in get(base + "/config").items() if k.startswith("net")]
            mac = next((n["hwaddr"].lower() for n in nets if n.get("bridge") == cfg.bridge and "hwaddr" in n), None)
            if not mac:
                raise RuntimeError(f"{cfg.guest} has no NIC on bridge {cfg.bridge}")
            for i in get(base + "/interfaces") or []:
                if (i.get("hwaddr") or i.get("hardware-address") or "").lower() == mac:
                    return pick_ipv6(iface_ipv6(i), mac, cfg.host)
            return None
    raise RuntimeError(f"no running LXC named {cfg.guest}")


def public_ipv4(cfg: Config):
    with urllib.request.urlopen(cfg.ipv4_url, timeout=20) as r:
        ip = ipaddress.ip_address(r.read().decode().strip())
    if ip.version != 4 or not ip.is_global:
        raise RuntimeError(f"{cfg.ipv4_url} returned {ip}")
    return str(ip)


# ---------------------------------------------------------------------------------------------- run


def plan(existing, want, ttl):
    """existing: the OVH records of one type for the name; want: address or None.
    Returns None (nothing to do), ("POST", None), or ("PUT", record)."""
    if len(existing) > 1:
        raise RuntimeError(f"{len(existing)} {existing[0].get('fieldType')} records for the name, fix by hand")
    if want is None:
        return None
    if not existing:
        return ("POST", None)
    rec = existing[0]
    if ipaddress.ip_address(rec["target"]) != ipaddress.ip_address(want) or rec.get("ttl") != ttl:
        return ("PUT", rec)
    return None


def run_once(cfg: Config, dry_run: bool) -> bool:
    """One pass. Returns False if an address could not be read; the other record is still updated."""
    ok = True
    want = {}
    for ft, source in (("A", public_ipv4), ("AAAA", caddy_ipv6)):
        try:
            want[ft] = source(cfg)
        except Exception as e:
            log.error("%s: could not read the address, record left as is: %s", ft, e)
            want[ft], ok = None, False
    if want["AAAA"] is None and ok:
        log.warning("no public IPv6 on %s's %s leg, AAAA left as is", cfg.guest, cfg.bridge)

    ovh = Ovh(cfg)
    z, sub = cfg.zone, cfg.subdomain
    todo = [(ft, addr, plan(ovh.records(ft), addr, cfg.ttl)) for ft, addr in want.items()]
    todo = [(ft, addr, p) for ft, addr, p in todo if p]
    if not todo:
        log.info("%s.%s A %s AAAA %s, no change", sub, z, want["A"], want["AAAA"])
        return ok
    for ft, addr, (method, rec) in todo:
        log.info("%s %s.%s %s %s -> %s (ttl %s)", "would set" if dry_run else "set", sub, z, ft,
                 f"{rec['target']} (ttl {rec.get('ttl')})" if rec else "(none)", addr, cfg.ttl)
        if dry_run:
            continue
        if method == "POST":
            ovh.call("POST", f"/domain/zone/{z}/record", {"fieldType": ft, "subDomain": sub, "target": addr, "ttl": cfg.ttl})
        else:
            ovh.call("PUT", f"/domain/zone/{z}/record/{rec['id']}", {"target": addr, "ttl": cfg.ttl})
    if not dry_run:
        ovh.call("POST", f"/domain/zone/{z}/refresh")
        log.info("zone %s refreshed", z)
    return ok


def heartbeat(cfg: Config) -> None:
    """Tell Gatus that a run succeeded; Gatus alerts when these stop arriving."""
    if not cfg.heartbeat_url:
        return
    try:
        http("POST", cfg.heartbeat_url + "?success=true", "", {"Authorization": f"Bearer {cfg.heartbeat_token}"})
    except Exception as e:  # a failed heartbeat is only logged
        log.warning("Heartbeat failed: %s", e)


def main() -> int:
    ap = argparse.ArgumentParser(description="Keep home.zfix.org's A and AAAA records at OVH up to date.")
    ap.add_argument("--once", action="store_true", help="run one pass and exit")
    ap.add_argument("--dry-run", action="store_true", help="show changes, write nothing (implies --once)")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # As PID 1 in the container, Python ignores SIGTERM, so `docker stop` would wait 10 s for the kill.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    cfg = Config.from_env(dict(os.environ))
    once = args.once or args.dry_run
    while True:
        try:
            ok = run_once(cfg, args.dry_run)
        except Exception as e:
            log.error("run failed: %s", e)
            ok = False
        if ok and not args.dry_run:
            heartbeat(cfg)
        if once:
            return 0 if ok else 1
        time.sleep(cfg.interval)


if __name__ == "__main__":
    sys.exit(main())

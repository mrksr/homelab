"""UniFi Network API client for the marwang router, and a check of its live state against unifi.yaml.

Run from the repo root: `uv run network/unifi.py check` (read only) or `uv run network/unifi.py dump <what>`.
The login comes from ansible/inventory/group_vars/all/unifi.yml, decrypted with ansible/.vault_secret.
"""

import json
import re
import ssl
import sys
import urllib.request
import http.cookiejar
from pathlib import Path

import yaml
from ansible.parsing.vault import VaultLib, VaultSecret

ROOT = Path(__file__).resolve().parent.parent
SECRET = re.compile(r"key|pass|secret|token|psk|x_", re.I)


def vault_vars() -> dict:
    vault = VaultLib([("default", VaultSecret((ROOT / "ansible/.vault_secret").read_bytes().strip()))])

    class Loader(yaml.SafeLoader):
        pass

    Loader.add_constructor("!vault", lambda loader, node: vault.decrypt(loader.construct_scalar(node)).decode())
    return yaml.load((ROOT / "ansible/inventory/group_vars/all/unifi.yml").read_text(), Loader=Loader)


def mask(o):
    if isinstance(o, dict):
        return {k: ("***" if SECRET.search(k) else mask(v)) for k, v in o.items()}
    if isinstance(o, list):
        return [mask(v) for v in o]
    return o


class UniFi:
    def __init__(self) -> None:
        v = vault_vars()
        self.base = v["unifi_url"]
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # the router's own self-signed certificate
        self.op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                              urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.headers = {"Content-Type": "application/json"}
        self.req("POST", "/api/auth/login", {"username": v["unifi_user"], "password": v["unifi_pass"]})

    def req(self, method: str, path: str, data=None):
        r = urllib.request.Request(self.base + path, method=method, headers=self.headers,
                                   data=json.dumps(data).encode() if data is not None else None)
        with self.op.open(r, timeout=15) as resp:
            if "x-csrf-token" in resp.headers:
                self.headers["X-CSRF-Token"] = resp.headers["x-csrf-token"]
            body = resp.read()
            return json.loads(body) if body else None

    def get(self, path: str):
        out = self.req("GET", path)
        return out["data"] if isinstance(out, dict) and "data" in out and path.startswith(V1) else out


V1 = "/proxy/network/api/s/default/"
V2 = "/proxy/network/v2/api/site/default/"
PATHS = {"networks": V1 + "rest/networkconf", "routes": V2 + "trafficroutes", "zones": V2 + "firewall/zone",
         "policies": V2 + "firewall-policies", "settings": V1 + "rest/setting", "wlans": V1 + "rest/wlanconf",
         "devices": V1 + "stat/device", "clients": V1 + "stat/sta", "users": V1 + "rest/user", "portconf": V1 + "rest/portconf", "staticroutes": V1 + "rest/routing", "portforwards": V1 + "rest/portforward"}


KINDS = {  # unifi.yaml section: (list path, path for one object by id, name field); in order: zones name networks,
    "networks": (PATHS["networks"], PATHS["networks"] + "/{id}", "name"),  # policies name zones
    "zones": (PATHS["zones"], PATHS["zones"] + "/{id}", "name"),
    "routes": (PATHS["routes"], PATHS["routes"] + "/{id}", "description"),
    "staticroutes": (PATHS["staticroutes"], PATHS["staticroutes"] + "/{id}", "name"),
    "portforwards": (PATHS["portforwards"], PATHS["portforwards"] + "/{id}", "name"),
    "policies": (PATHS["policies"], PATHS["policies"] + "/{id}", "name"),
    "clients": (PATHS["users"], PATHS["users"] + "/{id}", "mac"),
    "settings": (PATHS["settings"], PATHS["settings"] + "/{name}/{id}", "key"),  # existing groups only, never created
}


def resolve(o, ids: dict):
    """Turn "net:<name>" and "zone:<name>" into the ids UniFi uses."""
    if isinstance(o, dict):
        return {k: resolve(v, ids) for k, v in o.items()}
    if isinstance(o, list):
        return [resolve(v, ids) for v in o]
    if isinstance(o, str) and o.split(":", 1)[0] in ("net", "zone") and ":" in o:
        return ids.get(o, o)  # unknown until an earlier kind of the same apply creates it
    return o


def merge(live: dict, want: dict) -> dict:
    out = dict(live)
    for k, v in want.items():
        out[k] = merge(live.get(k) or {}, v) if isinstance(v, dict) else v
    return out


def plan(u: UniFi):
    """Yield (kind, name, live object or None, merged object, list of differing keys) for unifi.yaml."""
    want = yaml.safe_load((ROOT / "network/unifi.yaml").read_text())
    for kind, (list_path, _, key) in KINDS.items():  # ids are read again per kind, after the kinds before it
        nets = u.get(PATHS["networks"])
        ids = {f"net:{n['name']}": n["_id"] for n in nets}
        ids |= {f"zone:{z['name']}": z["_id"] for z in u.get(PATHS["zones"])}
        for name, w in (want.get("networks") or {}).items():  # new names resolve before the rename is applied
            if w.get("former_name") and f"net:{w['former_name']}" in ids:
                ids.setdefault(f"net:{name}", ids[f"net:{w['former_name']}"])
        live = {o[key]: o for o in (nets if kind == "networks" else u.get(list_path))}
        for name, w in (want.get(kind) or {}).items():
            w = resolve(dict(w), ids)
            former = w.pop("former_name", None)  # a rename: find the object by its old name
            cur = live.get(name) or live.get(former)
            if cur is not None and cur.get(key) != name:
                w[key] = name
            new = merge(cur or {key: name}, w)
            same = lambda k: (sorted(cur.get(k) or []) == sorted(new.get(k) or [])) if k.endswith("network_ids") else cur.get(k) == new.get(k)
            diff = [k for k in w if cur is None or not same(k)]
            yield kind, name, cur, new, diff


def check(u: UniFi) -> int:
    diffs = [f"{kind} {name}: " + ("missing" if cur is None else ", ".join(diff))
             for kind, name, cur, _, diff in plan(u) if diff]
    for d in diffs[:4]:
        print(d)
    if len(diffs) > 4:
        print(f"... and {len(diffs) - 4} more")
    print("CLEAN" if not diffs else f"DRIFT {len(diffs)}")
    return 1 if diffs else 0


def apply(u: UniFi) -> int:
    done = 0
    for kind, name, cur, new, diff in plan(u):
        if not diff:
            continue
        list_path, one_path, _ = KINDS[kind]
        if kind == "zones":  # the zone API refuses the read-only fields it returns
            new = {k: v for k, v in new.items() if k not in ("attr_no_edit", "cloud_template", "zone_key", "external_id", "default_zone")}
        if cur is None:
            u.req("POST", list_path, new)
        else:
            u.req("PUT", one_path.format(id=cur["_id"], name=name), new)
        print(f"{'created' if cur is None else 'updated'} {kind} {name}" + ("" if cur is None else f": {', '.join(diff)}"))
        done += 1
    print(f"APPLIED {done}" if done else "CLEAN")
    return 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    u = UniFi()
    if cmd == "dump":
        print(json.dumps(mask(u.get(PATHS[sys.argv[2]])), indent=1))
    elif cmd == "apply":
        sys.exit(apply(u))
    else:
        sys.exit(check(u))

#!/usr/bin/env python3
# Sets Proxmox tags net-<network> (from each guest's bridges) and role-<tier> (from policy.yaml, passed as JSON in
# argv[1]) on every guest of the cluster, keeping its other tags; prints one line per change and a count.
import json, re, subprocess, sys

BRIDGES = {"vmbr0": "default", "mgmt": "management", "services": "services", "mullvad": "services-mullvad",
           "edge": "edge", "hetzner": "edge-hetzner", "htznr0": "zfix-uplink"}
tier_of = {g: t for t, guests in json.loads(sys.argv[1]).items() for g in guests}

def pvesh(*a):
    return subprocess.run(["pvesh", *a, "--output-format", "json"], check=True, capture_output=True, text=True).stdout

changed = failed = 0
for g in json.loads(pvesh("get", "/cluster/resources", "--type", "vm")):
    if g.get("template"):
        continue
    path = f"/nodes/{g['node']}/{g['type']}/{g['vmid']}/config"
    cfg = json.loads(pvesh("get", path))
    nets = {BRIDGES.get(m.group(1), m.group(1)) for k, v in cfg.items() if re.fullmatch(r"net\d+", k)
            for m in [re.search(r"bridge=([^,]+)", v)] if m}
    old = [t for t in re.split(r"[;, ]+", cfg.get("tags", "")) if t]
    want = sorted({t for t in old if not t.startswith(("net-", "role-"))} | {f"net-{n}" for n in nets}
                  | ({f"role-{tier_of[g['name']]}"} if g["name"] in tier_of else set()))
    if sorted(old) != want:
        r = subprocess.run(["pvesh", "set", path, "--tags", ";".join(want)], capture_output=True, text=True)
        if r.returncode:  # e.g. a config lock held by another writer; the next run retries
            print(f"{g['vmid']} {g['name']}: FAILED {r.stderr.strip()[:120]}")
            failed += 1
            continue
        print(f"{g['vmid']} {g['name']}: {';'.join(want)}")
        changed += 1
print(f"CHANGED {changed}")
sys.exit(1 if failed else 0)

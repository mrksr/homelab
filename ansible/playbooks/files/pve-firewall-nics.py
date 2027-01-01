#!/usr/bin/env python3
# Sets firewall=1 on every NIC of every guest in the cluster that lacks it, except the router (tag openwrt); prints one
# line per change and a count.
import json, re, subprocess

def pvesh(*a):
    return subprocess.run(["pvesh", *a, "--output-format", "json"], check=True, capture_output=True, text=True).stdout

changed = 0
for g in json.loads(pvesh("get", "/cluster/resources", "--type", "vm")):
    if g.get("template") or "openwrt" in (g.get("tags") or "").split(";"):
        continue
    path = f"/nodes/{g['node']}/{g['type']}/{g['vmid']}/config"
    for key, val in json.loads(pvesh("get", path)).items():
        if not re.fullmatch(r"net\d+", key) or "firewall=1" in val.split(","):
            continue
        new = ",".join([p for p in val.split(",") if not p.startswith("firewall=")] + ["firewall=1"])
        subprocess.run(["pvesh", "set", path, f"--{key}", new], check=True, capture_output=True)
        print(f"{g['vmid']} {key} firewall=1")
        changed += 1
print(f"CHANGED {changed}")

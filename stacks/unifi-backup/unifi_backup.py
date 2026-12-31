"""Back up the UniFi Network app: .unf backups kept with rotation, its config as JSON in git.

Each run:
  1. Reads the config through the Network API, drops counters and runtime state, masks secrets, and writes one
     JSON file per object type into a git clone. A change is committed and pushed (pending commits are pushed on
     every run, so a failed push catches up later).
  2. Takes a settings-only .unf backup when the config changed, when there is none yet, or when the newest is older
     than BACKUP_MAX_AGE_DAYS (the export does not cover everything a .unf holds). Each .unf is decrypted and
     checked before it is kept.
  3. Rotates the .unf files: everything of the last KEEP_WITHIN_HOURS, plus the newest of each of the last
     KEEP_DAILY days, KEEP_WEEKLY ISO weeks, and KEEP_MONTHLY months that have a backup.
  4. Posts a heartbeat to Gatus: success after a full run, failure with the error otherwise.

A .unf is AES-128-CBC with a key that is the same on every UniFi controller, so it is as good as plaintext:
it holds every secret of the network. It stays in the volume (backed up to PBS) and never goes to git.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import gzip
import hashlib
import hmac
import io
import json
import logging
import os
import re
import secrets
import subprocess
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path

import requests
import urllib3
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

log = logging.getLogger("unifi-backup")

UNF_KEY = b"bcyangkmluohmars"
UNF_IV = b"ubntenterpriseap"

LEGACY = "/proxy/network/api/s/{site}/"
V2 = "/proxy/network/v2/api/site/{site}/"

# file name -> API path. Empty lists are exported too, so that adding the first object shows up as a diff.
EXPORTS = {
    "networks": LEGACY + "rest/networkconf",
    "wlans": LEGACY + "rest/wlanconf",
    "wlan-groups": LEGACY + "rest/wlangroup",
    "port-profiles": LEGACY + "rest/portconf",
    "port-forwards": LEGACY + "rest/portforward",
    "static-routes": LEGACY + "rest/routing",
    "firewall-groups": LEGACY + "rest/firewallgroup",
    "firewall-rules-legacy": LEGACY + "rest/firewallrule",
    "dynamic-dns": LEGACY + "rest/dynamicdns",
    "settings": LEGACY + "rest/setting",
    "user-groups": LEGACY + "rest/usergroup",
    "radius-profiles": LEGACY + "rest/radiusprofile",
    "radius-accounts": LEGACY + "rest/account",
    "dhcp-options": LEGACY + "rest/dhcpoption",
    "scheduled-tasks": LEGACY + "rest/scheduletask",
    "clients": LEGACY + "rest/user",
    "devices": LEGACY + "stat/device",
    "firewall-policies": V2 + "firewall-policies",
    "firewall-zones": V2 + "firewall/zone",
    "traffic-routes": V2 + "trafficroutes",
    "traffic-rules": V2 + "trafficrules",
    "static-dns": V2 + "static-dns",
    "network-groups": V2 + "network-members-groups",
    "qos-rules": V2 + "qos-rules",
    "acl-rules": V2 + "acl-rules",
    "content-filtering": V2 + "content-filtering",
    "nat-rules": V2 + "nat",
    "ap-groups": V2 + "apgroups",
    "wireguard-users": V2 + "wireguard/users",
}

# Fields that change without anyone touching the config (seen within 90 s, 31 Dec 2026).
DROP = {
    "firewall-policies": {"hits", "last_hit"},
}

# Stored clients: only the fields someone sets by hand; clients without any of them are left out.
CLIENT_FIELDS = {
    "_id", "mac", "name", "note", "noted", "use_fixedip", "fixed_ip", "network_id", "usergroup_id", "blocked",
    "local_dns_record", "local_dns_record_enabled", "fixed_ap_enabled", "fixed_ap_mac",
    "virtual_network_override_enabled", "virtual_network_override_id", "dev_id_override", "fingerprint_override",
}
CLIENT_SET_BY_HAND = ("name", "noted", "use_fixedip", "blocked", "local_dns_record_enabled",
                      "virtual_network_override_enabled", "fixed_ap_enabled", "fingerprint_override")

# Devices: configuration only; stat/device is mostly counters. Any field ending in _override(s) is kept too.
DEVICE_FIELDS = {
    "_id", "mac", "model", "type", "name", "serial", "version", "release_channel", "config_network",
    "config_network_lan", "mgmt_network_id", "port_overrides", "ethernet_overrides", "jumboframe_enabled",
    "flowctrl_enabled", "dot1x_portctrl_enabled", "stp_priority", "stp_version", "switch_vlan_enabled",
    "snmp_contact", "snmp_location", "ether_lighting", "lcm_brightness", "lcm_night_mode_begins",
    "lcm_night_mode_ends", "hardware_offload", "power_source_ctrl_enabled", "radio_table", "link_aggregation_groups",
}

# UniFi names its secret fields x_* (x_passphrase, x_wireguard_private_key, x_mgmt_key); the rest catches others.
SECRET_NAME = re.compile(r"^x_|pass(word|phrase)?$|secret|psk|private_?key|preshared_key$|token$", re.I)
NOT_SECRET = re.compile(r"_enabled$|^key$|public_?key", re.I)


@dataclass
class Config:
    unifi_url: str
    unifi_user: str
    unifi_pass: str
    git_url: str
    git_user: str = "unifi-backup"
    git_token: str = ""
    git_branch: str = "main"
    unifi_site: str = "default"
    data_dir: Path = Path("/data")
    interval: int = 3 * 3600
    backup_max_age_days: float = 7
    keep_within_hours: float = 24
    keep_daily: int = 5
    keep_weekly: int = 2
    keep_monthly: int = 2
    heartbeat_url: str = ""
    heartbeat_token: str = ""

    @classmethod
    def from_env(cls, env: dict[str, str]) -> Config:
        missing = [k for k in ("UNIFI_URL", "UNIFI_USER", "UNIFI_PASS", "GIT_URL") if not env.get(k)]
        if missing:
            raise SystemExit(f"Missing environment variables: {', '.join(missing)}")
        d = cls.__dataclass_fields__
        return cls(
            unifi_url=env["UNIFI_URL"].rstrip("/"),
            unifi_user=env["UNIFI_USER"],
            unifi_pass=env["UNIFI_PASS"],
            git_url=env["GIT_URL"],
            git_user=env.get("GIT_USER") or d["git_user"].default,
            git_token=env.get("GIT_TOKEN", ""),
            git_branch=env.get("GIT_BRANCH") or d["git_branch"].default,
            unifi_site=env.get("UNIFI_SITE") or d["unifi_site"].default,
            data_dir=Path(env.get("DATA_DIR") or d["data_dir"].default),
            interval=int(env.get("INTERVAL") or d["interval"].default),
            backup_max_age_days=float(env.get("BACKUP_MAX_AGE_DAYS") or d["backup_max_age_days"].default),
            keep_within_hours=float(env.get("KEEP_WITHIN_HOURS") or d["keep_within_hours"].default),
            keep_daily=int(env.get("KEEP_DAILY") or d["keep_daily"].default),
            keep_weekly=int(env.get("KEEP_WEEKLY") or d["keep_weekly"].default),
            keep_monthly=int(env.get("KEEP_MONTHLY") or d["keep_monthly"].default),
            heartbeat_url=env.get("HEARTBEAT_URL", ""),
            heartbeat_token=env.get("HEARTBEAT_TOKEN", ""),
        )

    @property
    def backup_dir(self) -> Path:
        return self.data_dir / "backups"

    @property
    def git_dir(self) -> Path:
        return self.data_dir / "config"


# --- export ---------------------------------------------------------------------------------------------------


class Masker:
    """Replaces secret values with a keyed fingerprint: a changed password shows up in the diff, its value not."""

    def __init__(self, key: bytes):
        self.key = key

    def fingerprint(self, value: object) -> str:
        digest = hmac.new(self.key, json.dumps(value, sort_keys=True).encode(), hashlib.sha256).hexdigest()
        return f"<masked {digest[:12]}>"

    def __call__(self, obj: object) -> object:
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if SECRET_NAME.search(k) and not NOT_SECRET.search(k) and v not in ("", None, [], {}):
                    out[k] = self.fingerprint(v)
                else:
                    out[k] = self(v)
            return out
        if isinstance(obj, list):
            return [self(v) for v in obj]
        return obj


def sort_key(o: object) -> str:
    if isinstance(o, dict):
        for k in ("key", "_id", "mac", "name"):
            if k in o:
                return f"{k}:{o[k]}"
    return json.dumps(o, sort_keys=True)


def normalise(name: str, data: list | dict) -> list | dict:
    """Keep configuration only, in a stable order."""
    if isinstance(data, dict):
        return data
    items = [o for o in data if isinstance(o, dict)]
    if name == "clients":
        items = [{k: v for k, v in o.items() if k in CLIENT_FIELDS}
                 for o in items if any(o.get(f) for f in CLIENT_SET_BY_HAND)]
    elif name == "devices":
        items = [{k: v for k, v in o.items() if k in DEVICE_FIELDS or k.endswith(("_override", "_overrides"))}
                 for o in items]
        for o in items:
            # With DHCP the address is a lease (the gateway's WAN IP), not configuration.
            for k in ("config_network", "config_network_lan"):
                if isinstance(o.get(k), dict) and o[k].get("type") == "dhcp":
                    o[k] = {kk: vv for kk, vv in o[k].items() if kk != "ip"}
    elif name == "settings":
        items = [{k: v for k, v in o.items() if k != "last_alert_id"} for o in items]
    drop = DROP.get(name, set())
    if drop:
        items = [{k: v for k, v in o.items() if k not in drop} for o in items]
    return sorted(items, key=sort_key)


def to_json(obj: object) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


class Unifi:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.s = requests.Session()
        self.s.verify = False  # the console's own self-signed certificate
        r = self.s.post(cfg.unifi_url + "/api/auth/login",
                        json={"username": cfg.unifi_user, "password": cfg.unifi_pass}, timeout=30)
        r.raise_for_status()
        csrf = r.headers.get("x-csrf-token")
        if csrf:
            self.s.headers["x-csrf-token"] = csrf

    def url(self, path: str) -> str:
        return self.cfg.unifi_url + path.format(site=self.cfg.unifi_site)

    def get(self, path: str) -> list | dict:
        r = self.s.get(self.url(path), timeout=60)
        r.raise_for_status()
        j = r.json()
        return j["data"] if isinstance(j, dict) and "data" in j else j

    def version(self) -> str:
        return self.get(LEGACY + "stat/sysinfo")[0]["version"]

    def export(self) -> tuple[dict[str, list | dict], list[str]]:
        """All exports that answer; a missing endpoint (404, 400 on older or newer versions) is skipped."""
        out, skipped = {}, []
        for name, path in EXPORTS.items():
            try:
                out[name] = self.get(path)
            except requests.HTTPError as e:
                if e.response is not None and e.response.status_code in (400, 404):
                    skipped.append(name)
                    continue
                raise
        return out, skipped

    def backup(self) -> bytes:
        """A settings-only .unf (days=0: no statistics)."""
        r = self.s.post(self.url(LEGACY + "cmd/backup"), json={"cmd": "backup", "days": 0}, timeout=600)
        r.raise_for_status()
        dl = r.json()["data"][0]["url"]
        r = self.s.get(self.cfg.unifi_url + "/proxy/network" + dl, timeout=600)
        r.raise_for_status()
        return r.content


# --- .unf ------------------------------------------------------------------------------------------------------


def decrypt_unf(data: bytes) -> bytes:
    """Decrypt a .unf into its zip. The zip is zero-padded to the block size; cut it after the end record."""
    if len(data) % 16:
        raise ValueError(f"not a .unf: length {len(data)} is not a multiple of 16")
    d = Cipher(algorithms.AES(UNF_KEY), modes.CBC(UNF_IV)).decryptor()
    raw = d.update(data) + d.finalize()
    eocd = raw.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise ValueError("not a .unf: no zip end record after decryption")
    comment_len = int.from_bytes(raw[eocd + 20:eocd + 22], "little")
    return raw[:eocd + 22 + comment_len]


def encrypt_unf(zip_bytes: bytes) -> bytes:
    """The inverse of decrypt_unf (for tests)."""
    padded = zip_bytes + b"\0" * (-len(zip_bytes) % 16)
    e = Cipher(algorithms.AES(UNF_KEY), modes.CBC(UNF_IV)).encryptor()
    return e.update(padded) + e.finalize()


def check_unf(data: bytes) -> str:
    """Raise unless the .unf holds a readable config database; return the Network version it was made with.

    Up to Network 10 the database is a MongoDB dump (db.gz); Network 11 stores PostgreSQL tables as JSON lines
    (db-config.jsonl.gz, seen on 11.2.51)."""
    with zipfile.ZipFile(io.BytesIO(decrypt_unf(data))) as z:
        names = set(z.namelist())
        db_name = next((n for n in ("db-config.jsonl.gz", "db.gz") if n in names), None)
        if not db_name:
            raise ValueError(f"backup has no config database (files: {', '.join(sorted(names))[:300]})")
        db = gzip.decompress(z.read(db_name))
        if len(db) < 1000:
            raise ValueError(f"backup database {db_name} is only {len(db)} bytes")
        return z.read("version").decode().strip() if "version" in names else "unknown"


BACKUP_NAME = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{6}Z)_network-[\w.]+\.unf$")


def backup_time(p: Path) -> dt.datetime | None:
    m = BACKUP_NAME.match(p.name)
    if not m:
        return None
    return dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H%M%SZ").replace(tzinfo=dt.UTC)


def list_backups(d: Path) -> list[tuple[dt.datetime, Path]]:
    """Backups written by this script, newest first; other files are left alone."""
    out = [(t, p) for p in d.glob("*.unf") if (t := backup_time(p))]
    return sorted(out, reverse=True)


def to_keep(times: list[dt.datetime], now: dt.datetime, within_h: float, daily: int, weekly: int,
            monthly: int) -> set[dt.datetime]:
    """Everything newer than within_h, plus the newest of each of the last N days, ISO weeks, and months that have
    a backup (restic's keep-within, keep-daily, keep-weekly, keep-monthly). The newest backup is always kept."""
    times = sorted(times, reverse=True)
    keep = {t for t in times if now - t <= dt.timedelta(hours=within_h)}
    if times:
        keep.add(times[0])
    for n, bucket in ((daily, lambda t: t.date()), (weekly, lambda t: t.isocalendar()[:2]),
                      (monthly, lambda t: (t.year, t.month))):
        seen = []
        for t in times:
            b = bucket(t)
            if b in seen:
                continue
            if len(seen) >= n:
                break
            seen.append(b)
            keep.add(t)
    return keep


# --- git -------------------------------------------------------------------------------------------------------


class Repo:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.dir = cfg.git_dir

    def git(self, *args: str, remote: bool = False) -> str:
        cmd = ["git", "-C", str(self.dir)]
        if remote and self.cfg.git_token:
            # The token is passed per call, never stored in .git/config.
            basic = base64.b64encode(f"{self.cfg.git_user}:{self.cfg.git_token}".encode()).decode()
            cmd += ["-c", f"http.extraHeader=Authorization: Basic {basic}"]
        r = subprocess.run(cmd + list(args), capture_output=True, text=True, timeout=300)
        if r.returncode:
            raise RuntimeError(f"git {args[0]} failed: {(r.stderr or r.stdout).strip()}")
        return r.stdout

    def ensure(self) -> None:
        if (self.dir / ".git").exists():
            return
        self.dir.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q", "-b", self.cfg.git_branch)
        self.git("config", "user.name", "unifi-backup")
        self.git("config", "user.email", "unifi-backup@localhost")
        self.git("remote", "add", "origin", self.cfg.git_url)
        heads = self.git("ls-remote", "--heads", "origin", self.cfg.git_branch, remote=True)
        if heads.strip():
            self.git("fetch", "-q", "origin", self.cfg.git_branch, remote=True)
            self.git("reset", "-q", "--hard", f"origin/{self.cfg.git_branch}")
        log.info("Set up %s from %s (%s)", self.dir, self.cfg.git_url, "existing branch" if heads.strip() else "empty")

    def write(self, files: dict[str, str]) -> list[str]:
        """Replace the exported files and commit; return the changed paths."""
        for old in self.dir.glob("*.json"):
            if old.name not in files:
                old.unlink()
        for name, text in files.items():
            p = self.dir / name
            if not p.exists() or p.read_text() != text:
                p.write_text(text)
        self.git("add", "-A")
        changed = [line[3:] for line in self.git("status", "--porcelain").splitlines()]
        if changed:
            shown = ", ".join(Path(c).stem for c in changed[:8]) + (" and more" if len(changed) > 8 else "")
            self.git("commit", "-q", "-m", f"Change {shown}")
        return changed

    def push(self) -> None:
        self.git("push", "-q", "origin", f"HEAD:{self.cfg.git_branch}", remote=True)


# --- run -------------------------------------------------------------------------------------------------------


def mask_key(cfg: Config) -> bytes:
    p = cfg.data_dir / "mask.key"
    if not p.exists():
        p.write_text(secrets.token_hex(32))
        p.chmod(0o600)
    return bytes.fromhex(p.read_text().strip())


README = """# UniFi Network config

Written by the `unifi-backup` stack (homelab repo, `stacks/unifi-backup`) every few hours: one file per object
type, counters and runtime state dropped, secrets replaced by a keyed fingerprint. Restore from the `.unf`
backups in the stack's volume; this repository shows what changed and when.
"""


def run_once(cfg: Config, dry_run: bool = False) -> None:
    api = Unifi(cfg)
    version = api.version()
    raw, skipped = api.export()
    masker = Masker(mask_key(cfg)) if not dry_run else Masker(b"dry-run")
    files = {f"{name}.json": to_json(masker(normalise(name, data))) for name, data in raw.items()}
    files["network-version.json"] = to_json({"version": version})
    log.info("Exported %d object types from Network %s%s", len(raw), version,
             f"; not available: {', '.join(skipped)}" if skipped else "")

    if dry_run:
        for name, text in sorted(files.items()):
            log.info("  %-28s %6d bytes", name, len(text))
        return

    repo = Repo(cfg)
    repo.ensure()
    if not (cfg.git_dir / "README.md").exists():
        (cfg.git_dir / "README.md").write_text(README)
    files["README.md"] = (cfg.git_dir / "README.md").read_text()
    changed = repo.write(files)
    if changed:
        log.info("Config changed: %s", ", ".join(changed))
    repo.push()

    cfg.backup_dir.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.UTC)
    backups = list_backups(cfg.backup_dir)
    newest = backups[0][0] if backups else None
    reason = ("config changed" if changed else "no backup yet" if newest is None
              else "newest is older than BACKUP_MAX_AGE_DAYS"
              if now - newest > dt.timedelta(days=cfg.backup_max_age_days) else "")
    if reason:
        data = api.backup()
        unf_version = check_unf(data)
        p = cfg.backup_dir / f"{now:%Y-%m-%dT%H%M%SZ}_network-{unf_version}.unf"
        tmp = p.with_suffix(".tmp")
        tmp.write_bytes(data)
        tmp.rename(p)
        log.info("Saved %s (%d KiB, %s)", p.name, len(data) // 1024, reason)
        backups.insert(0, (now, p))

    keep = to_keep([t for t, _ in backups], now, cfg.keep_within_hours, cfg.keep_daily, cfg.keep_weekly,
                   cfg.keep_monthly)
    for t, p in backups:
        if t not in keep:
            p.unlink()
            log.info("Rotated out %s", p.name)


def heartbeat(cfg: Config, error: str | None = None) -> None:
    """Tell Gatus how the run went; Gatus also alerts when these stop arriving."""
    if not cfg.heartbeat_url:
        return
    params = {"success": "false", "error": error[:500]} if error else {"success": "true"}
    try:
        requests.post(cfg.heartbeat_url, params=params,
                      headers={"Authorization": f"Bearer {cfg.heartbeat_token}"}, timeout=10).raise_for_status()
    except requests.RequestException as e:
        log.warning("Heartbeat failed: %s", e)


def main() -> None:
    ap = argparse.ArgumentParser(description="Back up the UniFi Network app: .unf with rotation, config to git.")
    ap.add_argument("--once", action="store_true", help="run one pass and exit")
    ap.add_argument("--dry-run", action="store_true", help="export and list the files, write nothing")
    ap.add_argument("--decrypt", nargs=2, metavar=("UNF", "ZIP"), help="decrypt a .unf into a zip and exit")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    if args.decrypt:
        Path(args.decrypt[1]).write_bytes(decrypt_unf(Path(args.decrypt[0]).read_bytes()))
        return

    cfg = Config.from_env(dict(os.environ))
    while True:
        try:
            run_once(cfg, args.dry_run)
            if not args.dry_run:
                heartbeat(cfg)
        except Exception as e:
            log.exception("Run failed")
            if not args.dry_run:
                heartbeat(cfg, f"{type(e).__name__}: {e}")
        if args.once or args.dry_run:
            return
        # Runs at fixed times of day (00:00, 03:00, ... UTC for 3 h) whatever the start time.
        time.sleep(cfg.interval - time.time() % cfg.interval)


if __name__ == "__main__":
    main()

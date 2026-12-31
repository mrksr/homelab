import datetime as dt
import gzip
import io
import subprocess
import zipfile

import pytest

import unifi_backup as ub

UTC = dt.UTC


def t(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s).replace(tzinfo=UTC)


# --- rotation --------------------------------------------------------------------------------------------------


def test_keep_everything_of_the_last_day():
    now = t("2026-12-31T12:00")
    times = [now - dt.timedelta(hours=h) for h in range(0, 24, 3)]
    assert ub.to_keep(times, now, 24, 0, 0, 0) == set(times)


def test_daily_weekly_monthly_take_the_newest_per_period():
    now = t("2026-12-31T12:00")
    # One backup every 3 h for 90 days.
    times = [now - dt.timedelta(hours=3 * i) for i in range(8 * 90)]
    keep = ub.to_keep(times, now, 24, 5, 2, 2)
    within = {x for x in times if now - x <= dt.timedelta(hours=24)}
    rest = sorted(keep - within)
    # Days 27..31 Dec (newest per day; 31 Dec and 30 Dec newest are within 24 h already), week of 21 Dec
    # (newest is 27 Dec, kept), November's newest.
    assert t("2026-11-30T21:00") in keep
    assert t("2026-12-27T21:00") in keep
    assert t("2026-12-26T21:00") not in keep
    assert t("2026-10-31T21:00") not in keep
    assert len(within) == 9
    assert all(x.hour == 21 for x in rest)


def test_periods_count_only_days_that_have_a_backup():
    now = t("2026-12-31T12:00")
    times = [t("2026-12-01T10:00"), t("2026-11-15T10:00"), t("2026-10-01T10:00"), t("2026-09-01T10:00")]
    keep = ub.to_keep(times, now, 24, 2, 0, 0)
    assert keep == {t("2026-12-01T10:00"), t("2026-11-15T10:00")}


def test_newest_is_always_kept():
    now = t("2026-12-31T12:00")
    times = [t("2026-01-01T00:00")]
    assert ub.to_keep(times, now, 0, 0, 0, 0) == set(times)


def test_backup_names(tmp_path):
    (tmp_path / "2026-12-31T030000Z_network-11.2.51.unf").write_bytes(b"")
    (tmp_path / "2026-12-31T000000Z_network-11.2.51.unf").write_bytes(b"")
    (tmp_path / "autobackup_11.2.51.unf").write_bytes(b"")
    got = ub.list_backups(tmp_path)
    assert [p.name for _, p in got] == ["2026-12-31T030000Z_network-11.2.51.unf",
                                        "2026-12-31T000000Z_network-11.2.51.unf"]
    assert got[0][0] == t("2026-12-31T03:00")


# --- .unf ------------------------------------------------------------------------------------------------------


def make_zip(files: dict[str, bytes]) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    return b.getvalue()


def test_unf_round_trip_and_check():
    z = make_zip({"version": b"11.2.51\n", "db.gz": gzip.compress(b"x" * 5000), "format": b"bson"})
    unf = ub.encrypt_unf(z)
    assert len(unf) % 16 == 0
    assert ub.decrypt_unf(unf) == z
    assert ub.check_unf(unf) == "11.2.51"


def test_check_accepts_network_11_backup():
    z = make_zip({"version": b"11.2.51", "db-config.jsonl.gz": gzip.compress(b'{"a": 1}\n' * 500)})
    assert ub.check_unf(ub.encrypt_unf(z)) == "11.2.51"


def test_check_rejects_backup_without_database():
    with pytest.raises(ValueError, match="no config database"):
        ub.check_unf(ub.encrypt_unf(make_zip({"version": b"11.2.51"})))


def test_check_rejects_non_unf():
    with pytest.raises(ValueError):
        ub.check_unf(b"<html>login</html>")
    with pytest.raises(ValueError):
        ub.check_unf(b"\0" * 64)


# --- export ----------------------------------------------------------------------------------------------------


def test_masker_hides_secrets_but_shows_changes():
    m = ub.Masker(b"k")
    a = m({"x_passphrase": "hunter2", "name": "lan", "wireguard_public_key": "pub", "zone_key": "internal",
           "key": "mgmt", "x_wireguard_private_key": "priv", "wireguard_client_preshared_key_enabled": True,
           "auth_servers": [{"ip": "1.2.3.4", "x_secret": "s"}], "x_empty": ""})
    assert a["x_passphrase"].startswith("<masked ") and "hunter2" not in str(a)
    assert a["x_wireguard_private_key"].startswith("<masked ")
    assert a["auth_servers"][0]["x_secret"].startswith("<masked ")
    assert a["name"] == "lan" and a["wireguard_public_key"] == "pub" and a["zone_key"] == "internal"
    assert a["key"] == "mgmt" and a["wireguard_client_preshared_key_enabled"] is True and a["x_empty"] == ""
    assert m({"x_passphrase": "hunter2"}) == {"x_passphrase": a["x_passphrase"]}
    assert m({"x_passphrase": "hunter3"}) != {"x_passphrase": a["x_passphrase"]}
    assert ub.Masker(b"other")({"x_passphrase": "hunter2"}) != {"x_passphrase": a["x_passphrase"]}


def test_clients_keep_only_hand_set_fields_and_clients():
    data = [
        {"_id": "2", "mac": "aa", "name": "nas", "use_fixedip": True, "fixed_ip": "10.31.101.10",
         "last_seen": 1, "hostname": "zfix-nas", "first_seen": 0},
        {"_id": "1", "mac": "bb", "hostname": "phone", "last_seen": 2},
    ]
    assert ub.normalise("clients", data) == [
        {"_id": "2", "mac": "aa", "name": "nas", "use_fixedip": True, "fixed_ip": "10.31.101.10"}]


def test_devices_keep_config_only():
    data = [{"_id": "d", "mac": "m", "name": "sw", "port_overrides": [{"port_idx": 1}], "uptime": 5,
             "port_table": [{"rx_bytes": 1}], "lcm_brightness_override": True, "led_override": "on"}]
    assert ub.normalise("devices", data) == [{"_id": "d", "mac": "m", "name": "sw", "port_overrides": [{"port_idx": 1}],
                                              "lcm_brightness_override": True, "led_override": "on"}]


def test_devices_drop_dhcp_leases_but_keep_static_addresses():
    data = [{"_id": "gw", "config_network": {"type": "dhcp", "ip": "188.193.105.44"}},
            {"_id": "sw", "config_network": {"type": "static", "ip": "10.31.100.2"}}]
    assert ub.normalise("devices", data) == [{"_id": "gw", "config_network": {"type": "dhcp"}},
                                             {"_id": "sw", "config_network": {"type": "static", "ip": "10.31.100.2"}}]


def test_policies_drop_hit_counters_and_sort():
    data = [{"_id": "b", "hits": 9, "last_hit": 1}, {"_id": "a", "hits": 1}]
    assert ub.normalise("firewall-policies", data) == [{"_id": "a"}, {"_id": "b"}]


def test_settings_sort_by_key():
    data = [{"key": "mgmt", "_id": "1"}, {"key": "country", "_id": "2"}]
    assert [o["key"] for o in ub.normalise("settings", data)] == ["country", "mgmt"]


# --- git -------------------------------------------------------------------------------------------------------


def cfg(tmp_path, remote) -> ub.Config:
    return ub.Config(unifi_url="https://x", unifi_user="u", unifi_pass="p", git_url=str(remote),
                     data_dir=tmp_path / "data")


def test_repo_commits_only_changes_and_pushes(tmp_path):
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(remote)], check=True)
    c = cfg(tmp_path, remote)
    repo = ub.Repo(c)
    repo.ensure()
    assert repo.write({"networks.json": "[]\n", "settings.json": "[]\n"}) == ["networks.json", "settings.json"]
    repo.push()
    assert repo.write({"networks.json": "[]\n", "settings.json": "[]\n"}) == []
    assert repo.write({"networks.json": "[1]\n"}) == ["networks.json", "settings.json"]
    repo.push()
    log = subprocess.run(["git", "-C", str(remote), "log", "--format=%s", "main"], capture_output=True,
                         text=True, check=True).stdout.splitlines()
    assert log == ["Change networks, settings", "Change networks, settings"]

    # A fresh volume picks up the existing history.
    c2 = ub.Config(**{**c.__dict__, "data_dir": tmp_path / "data2"})
    r2 = ub.Repo(c2)
    r2.ensure()
    assert (c2.git_dir / "networks.json").read_text() == "[1]\n"
    assert r2.write({"networks.json": "[1]\n"}) == []


def test_from_env_defaults_and_overrides():
    env = {"UNIFI_URL": "https://10.31.1.1/", "UNIFI_USER": "u", "UNIFI_PASS": "p", "GIT_URL": "g",
           "KEEP_DAILY": "7", "INTERVAL": ""}
    c = ub.Config.from_env(env)
    assert c.unifi_url == "https://10.31.1.1" and c.keep_daily == 7 and c.interval == 10800 and c.keep_weekly == 2
    with pytest.raises(SystemExit):
        ub.Config.from_env({})

import pytest

import dyndns
from dyndns import Config, eui64_host, iface_ipv6, ovh_signature, pick_ipv6, plan

MAC = "bc:24:11:e7:18:83"
ENV = {k: "x" for k in ("OVH_APP_KEY", "OVH_APP_SECRET", "OVH_CONSUMER_KEY", "PVE_URL", "PVE_TOKEN_ID",
                        "PVE_TOKEN_SECRET")}


def test_eui64_host_matches_kernel():
    assert eui64_host(MAC).hex() == "be2411fffee71883"


def test_pick_prefers_token_then_eui64_and_skips_ula():
    token = "2a02:810d:1eac:ef03::20/64"
    eui = "2a02:810d:1eac:ef03:be24:11ff:fee7:1883/64"
    temp = "2a02:810d:1eac:ef03:1234:5678:9abc:def0/64"
    ula = "fd0d:2116:9c91:102::20/64"
    assert pick_ipv6([ula, eui, token, "fe80::8/64"], MAC) == "2a02:810d:1eac:ef03::20"
    assert pick_ipv6([ula, eui, temp], MAC) == "2a02:810d:1eac:ef03:be24:11ff:fee7:1883"
    assert pick_ipv6([ula, temp], MAC) is None  # a temporary address alone would change daily
    assert pick_ipv6([ula, "fe80::20/64"], MAC) is None


def test_iface_ipv6_reads_both_proxmox_shapes():
    new = {"hwaddr": MAC, "ip-addresses": [{"ip-address": "10.31.5.2", "ip-address-type": "inet", "prefix": 24},
                                           {"ip-address": "2a02:810d::20", "ip-address-type": "inet6", "prefix": 64}]}
    old = {"hwaddr": MAC, "inet": "10.31.5.2/24", "inet6": "2a02:810d::20/64 fe80::1/64"}
    assert iface_ipv6(new) == ["2a02:810d::20/64"]
    assert iface_ipv6(old) == ["2a02:810d::20/64", "fe80::1/64"]


def test_plan():
    rec = {"id": 1, "fieldType": "A", "target": "192.0.2.1", "ttl": 60}
    assert plan([rec], "192.0.2.1", 60) is None
    assert plan([rec], "192.0.2.2", 60) == ("PUT", rec)
    assert plan([rec], "192.0.2.1", 300) == ("PUT", rec)  # a hand edit with another TTL
    assert plan([], "192.0.2.2", 60) == ("POST", None)
    assert plan([rec], None, 60) is None
    six = {"id": 2, "fieldType": "AAAA", "target": "2a02:810D:0::20", "ttl": 60}
    assert plan([six], "2a02:810d::20", 60) is None  # compared as addresses, not strings
    with pytest.raises(RuntimeError):
        plan([rec, rec], "192.0.2.1", 60)
    with pytest.raises(RuntimeError):
        plan([rec, rec], None, 60)  # duplicates stop the run even without a wanted address


def test_signature_matches_python_ovh():
    # Constants and expected values from python-ovh tests/test_client.py, test_call_signature.
    secret, ck, ts = "9ufkBmLaTQ9nz5yMUlg79taH0GNnzDjk", "5mBuy6SUQcRw2ZUxg0cG68BoDKpED4KY", 1457018875
    url, body = "https://api.eu.ovhcloud.com/1.0/auth", '{"a":"b","c":"d"}'
    assert ovh_signature(secret, ck, "GET", url, "", ts) == "$1$52992e595b398f6aba591ee5925b379081614ced"
    assert ovh_signature(secret, ck, "POST", url, body, ts) == "$1$ea0e0d82447373a3ddf5947065f1d519ca0bcaf2"
    assert ovh_signature(secret, ck, "PUT", url, body, ts) == "$1$0fdc3ed192ffbf3d1be414dbb733bbb7729500ee"


def test_config_treats_empty_as_unset():
    cfg = Config.from_env({**ENV, "ZONE": "", "TTL": " ", "HOST": "::21"})
    assert (cfg.zone, cfg.ttl, cfg.host, cfg.interval) == ("zfix.org", 60, "::21", 300)
    with pytest.raises(SystemExit):
        Config.from_env({**ENV, "OVH_APP_KEY": ""})


class FakeOvh:
    def __init__(self, records):
        self.recs, self.calls = records, []

    def __call__(self, cfg):
        return self

    def records(self, ft):
        return [r for r in self.recs if r["fieldType"] == ft]

    def call(self, method, path, payload=None):
        self.calls.append((method, path, payload))


def run(monkeypatch, records, a="188.193.60.69", aaaa="2a02:810d:1eac:ef03::20", dry_run=False):
    fake = FakeOvh(records)
    monkeypatch.setattr(dyndns, "Ovh", fake)
    for name, value in (("public_ipv4", a), ("caddy_ipv6", aaaa)):
        if isinstance(value, Exception):
            def boom(cfg, e=value):
                raise e
            monkeypatch.setattr(dyndns, name, boom)
        else:
            monkeypatch.setattr(dyndns, name, lambda cfg, v=value: v)
    ok = dyndns.run_once(Config.from_env(ENV), dry_run)
    return ok, fake.calls


A = {"id": 1, "fieldType": "A", "subDomain": "home", "target": "188.193.60.69", "ttl": 60}
AAAA = {"id": 2, "fieldType": "AAAA", "subDomain": "home", "target": "2a02:810d:1eac:ef03::20", "ttl": 60}


def test_run_creates_missing_aaaa_and_refreshes(monkeypatch):
    ok, calls = run(monkeypatch, [A])
    assert ok
    assert calls == [("POST", "/domain/zone/zfix.org/record",
                      {"fieldType": "AAAA", "subDomain": "home", "target": "2a02:810d:1eac:ef03::20", "ttl": 60}),
                     ("POST", "/domain/zone/zfix.org/refresh", None)]


def test_run_no_change_no_refresh(monkeypatch):
    assert run(monkeypatch, [A, AAAA]) == (True, [])


def test_run_dry_run_writes_nothing(monkeypatch):
    assert run(monkeypatch, [], dry_run=True) == (True, [])


def test_run_keeps_aaaa_without_ipv6_and_updates_a(monkeypatch):
    ok, calls = run(monkeypatch, [{**A, "target": "192.0.2.9"}, AAAA], aaaa=None)
    assert ok
    assert calls == [("PUT", "/domain/zone/zfix.org/record/1", {"target": "188.193.60.69", "ttl": 60}),
                     ("POST", "/domain/zone/zfix.org/refresh", None)]


def test_run_failed_source_still_updates_the_other(monkeypatch):
    ok, calls = run(monkeypatch, [{**A, "target": "192.0.2.9"}], aaaa=RuntimeError("proxmox down"))
    assert not ok
    assert [c[0] for c in calls] == ["PUT", "POST"]

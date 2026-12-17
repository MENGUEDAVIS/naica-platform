"""FortiGate -> modèle normalisé : normaliseur, client en lecture seule, collecte et persistance."""
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from naica.collect.fortigate_api import FortiGateClient, FortiGateError
from naica.collect.fortigate_network import collect_fortigate_networks
from naica.database import db
from naica.netmodel.firewall import normalize_fortigate, mac_dotted, normalize_interfaces, normalize_sdwan

RAW = json.loads((Path(__file__).parent / "fixtures" / "network" / "fortigate_raw_fw01.json").read_text())
TS = "2026-10-13 09:00:00"


def facts():
    return normalize_fortigate(RAW, "FW01", "Bonaberi", TS)


def test_interfaces_merge_config_and_state_with_real_masks():
    ifs = {i["name"]: i for i in facts()["interfaces"]}
    assert ifs["port3"]["cidr"] == "10.68.0.0/24" and ifs["port3"]["link"] is True and ifs["port3"]["role"] == "lan"
    assert ifs["port3"]["mac"] == "0009.0f09.0003" and ifs["port3"]["alias"] == "LAN-CORE"
    assert ifs["port2"]["link"] is False                                       # lien physique rapporté down
    assert ifs["port1"]["alias"] == "WAN-ORANGE (ISP1)" and ifs["port1"]["cidr"] == "198.51.100.144/30"
    v = ifs["VLAN50"]
    assert v["type"] == "vlan" and v["vlan_id"] == "50" and v["parent"] == "port3" and v["cidr"] == "10.68.50.0/24"
    assert ifs["AGG1"]["type"] == "aggregate" and ifs["AGG1"]["members"] == ["port5", "port6"]
    assert ifs["port4"]["secondary"] == [{"ip": "172.16.11.1", "prefixlen": 24, "cidr": "172.16.11.0/24"}]
    assert ifs["port7"]["cidr"] is None and ifs["ssl.root"]["type"] == "tunnel"   # 0.0.0.0 = pas d'adresse
    assert all(i["evidence"]["state"] == "confirmed" and i["evidence"]["source"] == "fortigate_api" for i in ifs.values())


def test_interface_without_state_endpoint_has_unknown_link_not_down():
    cfg_only = normalize_interfaces(RAW["interfaces_config"], [], "FW01", TS)
    assert all(i["link"] is None for i in cfg_only)                           # non rapporté ≠ down


def test_no_mask_means_no_subnet():
    out = normalize_interfaces([], [{"name": "wan9", "ip": "10.1.1.1"}], "FW01", TS)
    assert out[0]["ip"] == "10.1.1.1" and out[0]["cidr"] is None


def test_routes_connected_static_default_dynamic_and_ecmp():
    f = facts()
    r = f["routes"]
    assert len(r) == 6                                                         # la route IPv6 est ignorée
    defaults = [x for x in r if x["kind"] == "default"]
    assert {x["next_hops"][0]["ip"] for x in defaults} == {"198.51.100.145", "203.0.113.101"}
    conn = next(x for x in r if x["prefix"] == "10.68.50.0/24")
    assert conn["kind"] == "connected" and conn["next_hops"][0] == {"ip": None, "interface": "VLAN50"}
    assert next(x for x in r if x["prefix"] == "10.200.0.0/16")["kind"] == "dynamic"
    assert next(x for x in r if x["prefix"] == "10.68.0.0/16")["kind"] == "static"


def test_sdwan_members_gateways_and_probe_targets_but_no_technology():
    s = facts()["sdwan"]
    assert [(m["interface"], m["gateway"]) for m in s["members"]] == [("port1", "198.51.100.145"), ("port2", "203.0.113.101")]
    assert s["health_checks"][0]["server"] == "8.8.8.8" and s["enabled"] is True
    assert all("technology" not in m for m in s["members"])
    none = normalize_sdwan(None, TS)
    assert none["enabled"] is None and none["evidence"]["state"] == "unknown"


def test_ha_and_arp():
    f = facts()
    assert f["ha"]["mode"] == "a-p" and {p["hostname"]: p["primary"] for p in f["ha"]["peers"]} == {"FW02": False, "FW01": True}
    assert len(f["arp"]) == 2 and f["arp"][0]["mac"] == "001a.2b3c.4d5e"       # MAC nulle écartée
    assert normalize_fortigate({"errors": []}, "X", "S", TS)["ha"]["evidence"]["state"] == "unknown"


def test_partial_snapshot_keeps_errors_and_availability():
    raw = {**RAW, "routes": None, "errors": ["routes: GET /api/v2/monitor/router/ipv4 échoué : 403"]}
    f = normalize_fortigate(raw, "FW01", "S", TS)
    assert f["routes"] == [] and f["available"]["routes"] is False and f["available"]["arp"] is True
    assert "routes" in f["errors"][0]


def test_mac_dotted():
    assert mac_dotted("00:1A:2B:3C:4D:5E") == "001a.2b3c.4d5e" and mac_dotted("0000.0000.0000") is None and mac_dotted(None) is None


# ---------------- Client : lecture seule ----------------

def _client_with_recorder(responses=None):
    c = FortiGateClient("10.0.0.1", {"token": "t", "port": 443, "scheme": "https", "username": "a", "password": "", "verify": False, "timeout": 5})
    calls = []

    def get(url, **kw):
        calls.append(("GET", url))
        r = MagicMock()
        key = next((k for k in (responses or {}) if k in url), None)
        r.json.return_value = {"results": (responses or {}).get(key, [])}
        r.raise_for_status.return_value = None
        return r

    c.s = MagicMock()
    c.s.get.side_effect = get
    c.s.post.side_effect = lambda *a, **k: calls.append(("POST", a[0])) or MagicMock()
    c.s.put = c.s.delete = c.s.patch = MagicMock(side_effect=AssertionError("écriture interdite"))
    return c, calls


def test_network_snapshot_only_issues_get_requests_on_read_endpoints():
    c, calls = _client_with_recorder({"system/status": {"model": "FGT"}})
    raw = c.fetch_network_snapshot()
    assert calls and all(m == "GET" for m, _ in calls)
    paths = " ".join(u for _, u in calls)
    for p in ("cmdb/system/interface", "monitor/system/interface", "monitor/router/ipv4", "cmdb/system/sdwan",
              "monitor/system/ha-peer", "cmdb/system/ha", "monitor/network/arp", "monitor/system/status"):
        assert p in paths
    assert "/cmdb/firewall" not in paths and raw["errors"] == []


def test_one_failing_endpoint_does_not_cancel_the_others():
    c, _ = _client_with_recorder()
    orig = c._get_json

    def flaky(path):
        if "router/ipv4" in path:
            raise FortiGateError("GET échoué : 403")
        return orig(path)
    c._get_json = flaky
    raw = c.fetch_network_snapshot()
    assert raw["routes"] is None and raw["interfaces_config"] == [] and len(raw["errors"]) == 1


# ---------------- Collecte + persistance ----------------

def _fw(host, site="TSI_FG"):
    return db.upsert_device({"hostname": host, "ip": "10.99.0.254", "site": site, "role": "firewall"})


def test_collection_persists_normalized_snapshot_per_firewall():
    _fw("TSI-FW-A")
    r = collect_fortigate_networks(site="TSI_FG", fetch=lambda ip: RAW)
    assert r["collected"] == ["TSI-FW-A"] and r["failed"] == {}
    snap = db.list_fortigate_snapshots("TSI_FG")[0]
    assert snap["ok"] and snap["data"]["interfaces"] and snap["data"]["device"] == "TSI-FW-A"
    assert "running" not in json.dumps(snap["data"]).lower()                   # jamais de config brute


def test_failed_collection_keeps_last_good_snapshot():
    _fw("TSI-FW-B", "TSI_FG2")
    collect_fortigate_networks(site="TSI_FG2", fetch=lambda ip: RAW)

    def boom(ip):
        raise FortiGateError("Connexion impossible")
    r = collect_fortigate_networks(site="TSI_FG2", fetch=boom)
    assert "TSI-FW-B" in r["failed"]
    snap = db.list_fortigate_snapshots("TSI_FG2")[0]
    assert snap["ok"] is False and snap["data"]["interfaces"] and "Connexion impossible" in snap["errors"][0]
    assert snap["collected_at"] is not None


def test_site_without_firewall_is_skipped():
    r = collect_fortigate_networks(site="SITE_SANS_FW", fetch=lambda ip: RAW)
    assert r["collected"] == [] and r["skipped"]

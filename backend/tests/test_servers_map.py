from datetime import datetime, timedelta

import pytest

from naica import servers_map as sm
from naica.database import db
from naica.inventory_drift import detect_servers

NOW = datetime(2026, 11, 17, 12, 0, 0)
T = lambda days: (NOW - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def dev(i, host, ip, online, role="server"):
    return {"id": i, "hostname": host, "ip": ip, "site": "S", "role": role, "is_online": online, "note": "n"}


def host(ip, mac="aaaa.bbbb.cccc", **kw):
    return {"ip": ip, "mac": mac, "vlan": "10", "device": "SW1", "port": "Gi0/1", "vendor_short": "V", "via": "SW1",
            "attachment_confidence": "HIGH", "type": "Serveur", "type_basis": "description", **kw}


def build(devices, hosts=(), journal=None, profiles=None, **kw):
    return sm.build_server_map(devices, list(hosts), journal or {}, profiles or {}, now=NOW, **kw)


def test_network_trace_comes_only_from_a_real_arp_mac_sighting():
    items = build([dev(1, "A", "10.0.0.1", 1), dev(2, "B", "10.0.0.2", 1)], [host("10.0.0.1"), {**host("10.0.0.2"), "mac": None}])
    assert items[0]["network"]["switch"] == "SW1" and items[0]["evidence"] == "arp_mac"
    assert items[1]["network"] is None and items[1]["evidence"] == "ping_only"          # entrée d'inventaire sans MAC ≠ vue réseau
    assert "rattachement réseau (switch/port)" in items[1]["gaps"]


def test_suspected_gone_needs_a_long_enough_continuous_offline_window():
    j_recent = {1: {"first": T(0.1), "last_up": None, "last_down": T(0.1)}}
    assert build([dev(1, "A", "10.0.0.1", 0)], journal=j_recent)[0]["suspected_gone"] is False       # 3 h hors ligne : pas disparu
    j_old = {1: {"first": T(20), "last_up": T(12), "last_down": T(11)}}
    assert build([dev(1, "A", "10.0.0.1", 0)], journal=j_old)[0]["suspected_gone"] is True
    j_back = {1: {"first": T(20), "last_up": T(1), "last_down": T(11)}}
    assert build([dev(1, "A", "10.0.0.1", 0)], journal=j_back)[0]["suspected_gone"] is False        # revenu récemment
    assert build([dev(1, "A", "10.0.0.1", 1)], journal=j_old)[0]["suspected_gone"] is False         # en ligne
    j_short_window = {1: {"first": T(3), "last_up": None, "last_down": T(3)}}
    assert build([dev(1, "A", "10.0.0.1", 0)], journal=j_short_window)[0]["suspected_gone"] is False  # journal trop court pour conclure


def test_decommissioned_server_is_never_flagged_again():
    j_old = {1: {"first": T(20), "last_up": T(12), "last_down": T(11)}}
    items = build([dev(1, "A", "10.0.0.1", 0)], journal=j_old, profiles={1: {"status": "DECOMMISSIONED", "decommissioned_by": "jerry"}})
    assert items[0]["suspected_gone"] is False and items[0]["lifecycle"]["decommissioned_by"] == "jerry"


def test_unregistered_servers_require_a_declarative_source():
    devices = [dev(1, "A", "10.0.0.1", 1)]
    seen = [host("10.0.0.9", type_basis="oui"), host("10.0.0.10", type_basis="lldp"), host("10.0.0.1")]
    assert [h["ip"] for h in sm.unregistered_servers(devices, seen)] == ["10.0.0.10"]


def test_drift_findings_are_proposals_never_automatic():
    j_old = {1: {"first": T(20), "last_up": T(12), "last_down": T(11)}}
    items = build([dev(1, "A", "10.0.0.1", 0)], journal=j_old)
    found = detect_servers(items, sm.unregistered_servers([], [host("10.0.0.10", type_basis="cdp")]))
    assert {f["kind"] for f in found} == {"SERVER_ABSENT", "UNREGISTERED_SERVER"} and not any(f["auto"] for f in found)


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "s.db")
    db.init_db()
    with db.get_conn() as c:
        yield c


def test_profile_save_and_decommission_requires_a_reason(conn):
    sm.save_profile(conn, 5, {"os": "Windows Server 2019", "kind": "vm"}, "jerry")
    assert sm.load_profiles(conn)[5]["os"] == "Windows Server 2019"
    with pytest.raises(ValueError, match="reason_required"):
        sm.save_profile(conn, 5, {}, "jerry", status="DECOMMISSIONED")
    with pytest.raises(ValueError, match="kind"):
        sm.save_profile(conn, 5, {"kind": "x"}, "jerry")
    sm.save_profile(conn, 5, {}, "jerry", status="DECOMMISSIONED", reason="serveur éteint le 10/11")
    p = sm.load_profiles(conn)[5]
    assert p["status"] == "DECOMMISSIONED" and p["decommissioned_by"] == "jerry" and p["os"] == "Windows Server 2019"

"""Agrégats Sites / drill-down : vérités d'inventaire, évidence, absence de fabrication."""
import json

from naica.database import db
from naica import site_intel
from naica.site_intel import build_sites_overview, build_site_topology, site_role, _posture

SITE = "TSI_BEACH"

CDP_CORE = (
    "Device ID: TSI-DS01.cfao.local\nIP address: 10.77.0.2\nPlatform: cisco C9300,  Capabilities: Switch\n"
    "Interface: GigabitEthernet1/0/1,  Port ID (outgoing port): GigabitEthernet1/0/24\n-------------------------\n"
)
RUNNING = """hostname TSI-CORE
interface Vlan9
 description MGMT
 ip address 10.77.9.2 255.255.255.0
 standby 9 ip 10.77.9.1
!
interface Vlan20
 ip address 10.77.20.2 255.255.254.0
!
"""
SHOW_VLAN = "9    MANAGEMENT   active   Gi0/1\n20   USERS   active   Gi0/2\n30   GUEST   active\n"
ROUTE = "Gateway of last resort is 10.77.0.254 to network 0.0.0.0\n"


def _seed():
    ids = {}
    for host, role, ip in [("TSI-FW", "firewall", "10.77.0.254"), ("TSI-CORE", "core", "10.77.0.1"),
                           ("TSI-DS01", "distribution", "10.77.0.2"), ("TSI-AC01", None, "10.77.0.3")]:
        ids[host] = db.upsert_device({"hostname": host, "ip": ip, "site": SITE, "role": role,
                                      "is_online": 1, "is_reachable": 1,
                                      "note": "Pare-feu siège (HQ)" if host == "TSI-FW" else None})
    db.insert_config(ids["TSI-CORE"], RUNNING, "Cisco IOS XE", "", SHOW_VLAN, "",
                     extra_shows={"show_cdp_neighbors": CDP_CORE, "show_ip_route": ROUTE})
    db.insert_config(ids["TSI-DS01"], "hostname TSI-DS01\n", "", "", "9 MGMT active\n", "", extra_shows={})
    for h in ids:
        db.insert_compliance_score(ids[h], SITE, 90 if h != "TSI-AC01" else 40)
    db.insert_alert(ids["TSI-CORE"], "device_down", "HAUTE", "TSI core down", "d")  # SUPERSEDED : non projetée
    db.insert_alert(ids["TSI-CORE"], "cve", "HAUTE", "TSI cve", "d")
    db.insert_alert(ids["TSI-AC01"], "config_drift", "MOYENNE", "TSI drift", "d")
    db.set_device_ping_result("TSI-AC01", False)
    db.mark_device_unreachable("TSI-AC01")
    return ids


def test_overview_and_drilldown_are_evidence_based():
    _seed()
    # RC2 Phase 1 : les cartes lisent le modèle canonique ; les alertes historiques y entrent par l'adaptateur.
    from naica.operational.legacy_adapter import ingest_legacy_alerts
    from naica.operational.runner import run_operational_cycle
    from naica.operational import queries
    ingest_legacy_alerts()
    run_operational_cycle("test", sites=[SITE])
    ov = {s["site"]: s for s in build_sites_overview()["sites"]}[SITE]
    assert ov["devices"] == 4 and ov["offline"] == 1
    assert ov["presence"] == {"firewall": True, "core": True, "distribution": True, "access": False, "unclassified": 1}
    assert ov["incidents"]["important"] == 1 and ov["incidents"]["medium"] == 1
    # la panne affichée est l'incident CANONIQUE du site (plus une définition « ping seul » propre à la carte)
    canon = queries.list_incidents(("OPEN",), site=SITE)
    assert (ov["outage"] is None) == (not canon)
    if canon:
        assert ov["outage"]["incident_id"] == canon[0]["id"]
    # aucune sonde WAN en base de test : l'état est inconnu, pas « ok », et la technologie n'est jamais inventée
    assert ov["wan"]["state"] == "unknown" and ov["wan"]["technology"] is None
    # rôle HQ déduit d'une note d'inventaire : jamais « confirmed »
    assert ov["role"]["value"] == "HQ" and ov["role"]["evidence"]["state"] == "inferred"
    assert ov["compliance"]["score"] is not None

    t = build_site_topology(SITE)
    assert t is not None
    kinds = {n["id"]: n["kind"] for n in t["nodes"]}
    assert kinds["TSI-AC01"] == "unknown"           # rôle absent => pas de repli sur « access »
    # seul lien : celui annoncé par CDP ; FW et AC01 restent non rattachés (pas de lien déduit des rôles)
    assert [(l["from"], l["to"]) for l in t["links"]] == [("TSI-CORE", "TSI-DS01")]
    assert t["links"][0]["evidence"]["state"] == "confirmed"
    assert set(t["summary"]["unlinked_devices"]) == {"TSI-FW", "TSI-AC01"}

    v = {x["id"]: x for x in t["vlans"]}
    assert v["9"]["subnets"] == ["10.77.9.0/24"]
    assert v["9"]["gateway"]["ip"] == "10.77.9.1" and v["9"]["gateway"]["type"] == "hsrp"
    assert v["20"]["subnets"] == ["10.77.20.0/23"]
    assert v["20"]["gateway"]["evidence"]["state"] == "inferred"   # SVI sans HSRP/VRRP
    assert v["30"]["subnets"] == [] and v["30"]["subnet_evidence"]["state"] == "unknown"  # pas de /24 supposé
    assert t["default_routes"][0]["next_hop"] == "10.77.0.254"
    assert any("Technologie du lien WAN" in g for g in t["evidence_gaps"])


def test_unknown_site_returns_none():
    assert build_site_topology("N'EXISTE_PAS") is None


def test_site_role_declared_beats_note_and_unknown_is_explicit():
    devs = [{"hostname": "x", "note": None}]
    assert site_role("A", devs, {})["value"] is None
    assert site_role("A", devs, {})["evidence"]["state"] == "unknown"
    r = site_role("a", [{"hostname": "x", "note": "siège"}], {"A": "Agence"})
    assert r["value"] == "Agence" and r["evidence"]["state"] == "declared"


def test_posture_thresholds():
    assert _posture(None, 0, 0) == "unknown"
    assert _posture(90, 0, 0) == "ok"
    assert _posture(90, 2, 0) == "watch"
    assert _posture(70, 0, 0) == "watch"
    assert _posture(40, 0, 0) == "critical" and _posture(95, 0, 1) == "critical"


def test_latest_configs_one_row_per_device_even_with_same_second_collections():
    did = db.upsert_device({"hostname": "TSI-DUP", "ip": "10.77.1.1", "site": "TSI_DUP", "role": "access"})
    for i in range(3):
        db.insert_config(did, f"hostname TSI-DUP\n! rev {i}\n", "", "", "", "", extra_shows={})
    rows = [c for c in db.list_latest_configs() if c["device_id"] == did]
    assert len(rows) == 1
    assert rows[0]["config_id"] == db.get_latest_config(did)["id"]


def test_batched_helpers_match_per_device_helpers():
    ids = _seed()
    scores = db.get_latest_scores_map()
    for did in ids.values():
        assert scores[did] == db.get_latest_score(did)["score"]
    sv = db.get_latest_show_versions(list(ids.values()))
    assert sv[ids["TSI-CORE"]] == "Cisco IOS XE"
    assert db.count_active_findings_by_severity() is not None
    assert db.get_latest_running_configs([ids["TSI-CORE"]])[ids["TSI-CORE"]]["running_config"].startswith("hostname")


def test_firewall_and_server_measurement_and_switch_compliance_coverage(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "site_scoring.db")
    db.init_db()
    now_ts = "2026-11-25 09:00:00"
    monkeypatch.setenv("NAICA_NOW", "2026-11-25 09:01:00")  # mesures fraîches (règle des 10 min)
    # Site 1: 2 switches (1 measured, 1 unmeasured), 1 measured firewall (snapshot), 1 pinged server
    sw1 = db.upsert_device({"hostname": "S1-SW1", "ip": "10.80.1.1", "site": "S1", "role": "access",
                            "is_online": 1, "is_reachable": 1, "last_ping": now_ts, "last_seen": now_ts})
    db.upsert_device({"hostname": "S1-SW2", "ip": "10.80.1.2", "site": "S1", "role": "core",
                      "is_online": 1, "is_reachable": 0, "last_ping": now_ts, "last_seen": now_ts})
    db.upsert_device({"hostname": "FGT-S1", "ip": "10.80.1.254", "site": "S1", "role": "firewall",
                      "is_online": 1, "is_reachable": 1, "last_ping": now_ts, "last_seen": None})
    db.upsert_device({"hostname": "SRV-S1", "ip": "10.80.1.10", "site": "S1", "role": "server",
                      "is_online": 1, "is_reachable": 1, "last_ping": now_ts, "last_seen": None})
    db.insert_compliance_score(sw1, "S1", 72)
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO fortigate_snapshots (site, hostname, collected_at, ok, data) VALUES (?, ?, ?, 1, ?)",
            ("S1", "FGT-S1", now_ts, json.dumps({"interfaces": [{"name": "wan1"}], "routes": []})),
        )
        conn.commit()

    # Site 2: firewall-only site with scan record -> measured (unknown=0), but 0 switches -> score=None
    db.upsert_device({"hostname": "FGT-S2", "ip": "10.80.2.254", "site": "S2", "role": "firewall",
                      "is_online": 1, "is_reachable": 1, "last_ping": now_ts, "last_seen": None})
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO fortigate_scans (scanned_at, site, source, policy_count, counts, findings) VALUES (?, ?, 'api', 5, '{}', '[]')",
            (now_ts, "S2"),
        )
        conn.commit()

    # Site 3: firewall with NO snapshot and NO scan -> remains unmeasured (unknown=1)
    db.upsert_device({"hostname": "FGT-S3", "ip": "10.80.3.254", "site": "S3", "role": "firewall",
                      "is_online": 1, "is_reachable": 1, "last_ping": now_ts, "last_seen": None})

    ov = {s["site"]: s for s in build_sites_overview()["sites"]}
    assert ov["S1"]["unknown"] == 0
    assert ov["S1"]["compliance"]["score"] == 72.0
    assert ov["S1"]["compliance"]["measured_switches"] == 1
    assert ov["S1"]["compliance"]["total_switches"] == 2

    assert ov["S2"]["unknown"] == 0
    assert ov["S2"]["status"] == "ok"
    assert ov["S2"]["compliance"]["score"] is None
    assert ov["S2"]["compliance"]["measured_switches"] == 0
    assert ov["S2"]["compliance"]["total_switches"] == 0

    assert ov["S3"]["unknown"] == 1
    assert ov["S3"]["status"] == "unknown"

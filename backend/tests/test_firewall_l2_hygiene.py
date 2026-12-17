"""Tests unitaires et d'intégration pour les Modules 5 & 7 : Hygiène FortiGate, L2 & Règles 0-Hit."""

from datetime import datetime, timedelta, timezone

from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.hygiene_routes import router as hygiene_router
from api.rest import require_viewer
from naica.analyze.firewall_l2_hygiene import (
    analyze_fortigate_hygiene,
    analyze_unused_policies,
    audit_l2_port_security,
    build_security_hygiene_overview,
    compute_fortigate_hygiene_score,
    evaluate_switch_l2_config,
)
from naica.collect.fortigate_api import FortiGateClient
from naica.database import db


# ---------------------------------------------------------------------------
# Partie A — Hygiène Pare-feu FortiGate
# ---------------------------------------------------------------------------

def test_compute_fortigate_hygiene_score_bounds_and_penalties():
    clean_score, clean_pen = compute_fortigate_hygiene_score({
        "all_to_all": 0,
        "service_any": 0,
        "temporary": 0,
        "disabled": 0,
        "no_log": 0,
        "no_inspection": 0,
    })
    assert clean_score == 100
    assert sum(clean_pen.values()) == 0

    risky_score, risky_pen = compute_fortigate_hygiene_score({
        "all_to_all": 2,      # -30
        "service_any": 3,     # -9
        "temporary": 2,       # -8
        "disabled": 4,        # -6
        "no_log": 2,          # -4
        "no_inspection": 3,   # -6
    })
    assert risky_pen == {
        "all_to_all": 30,
        "service_any": 9,
        "temporary": 8,
        "no_inspection": 6,
        "no_log": 4,
        "disabled": 6,
    }
    assert risky_score == 37

    # Plancher à 0 même en cas de cumul extrême
    worst_score, _ = compute_fortigate_hygiene_score({
        "all_to_all": 50,
        "service_any": 50,
        "temporary": 50,
        "disabled": 50,
        "no_log": 50,
        "no_inspection": 50,
    })
    assert worst_score == 0


def test_analyze_fortigate_hygiene_reads_latest_scan_and_prioritizes_tasks():
    # Ancien scan (doit être ignoré au profit du plus récent sur le même site)
    db.insert_fortigate_scan(
        site="HYG_SITE_A",
        source="export_old",
        report={
            "policy_count": 10,
            "counts": {"total": 10, "all_to_all": 9, "temporary": 0, "service_any": 0, "disabled": 0},
            "findings": [],
        },
    )
    # Dernier scan pour HYG_SITE_A (à nettoyer)
    db.insert_fortigate_scan(
        site="HYG_SITE_A",
        source="export_latest",
        report={
            "policy_count": 25,
            "counts": {
                "total": 25,
                "accept": 20,
                "deny": 5,
                "all_to_all": 1,
                "temporary": 1,
                "service_any": 4,
                "disabled": 3,
                "no_log": 1,
                "no_inspection": 2,
            },
            "findings": [
                {
                    "severity": "CRITIQUE",
                    "policy": "ALLOW_EVERYTHING",
                    "issue": "Politique all→all (source et destination « all » en accept)",
                    "remediation": "Restreindre aux sous-réseaux métier.",
                },
                {
                    "severity": "HAUTE",
                    "policy": "Temp_Migration_ERP",
                    "issue": "Règle temporaire active (préfixe T_/Temp)",
                    "remediation": "Supprimer après fin de migration.",
                },
                {
                    "severity": "MOYENNE",
                    "policy": "OLD_PRINTER_RULE",
                    "issue": "Règle désactivée laissée en configuration",
                    "remediation": "Purger.",
                },
            ],
        },
    )
    # Site propre
    db.insert_fortigate_scan(
        site="HYG_SITE_CLEAN",
        source="api",
        report={
            "policy_count": 15,
            "counts": {
                "total": 15,
                "accept": 14,
                "deny": 1,
                "all_to_all": 0,
                "temporary": 0,
                "service_any": 0,
                "disabled": 0,
                "no_log": 0,
                "no_inspection": 0,
            },
            "findings": [],
        },
    )

    res = analyze_fortigate_hygiene(site_filter="HYG_SITE_A")
    assert res["summary"]["sites_audited"] == 1
    assert res["summary"]["total_policies"] == 25
    assert res["summary"]["total_all_to_all"] == 1
    assert res["summary"]["p1_tasks"] == 1
    assert res["summary"]["p2_tasks"] == 1
    assert res["summary"]["p3_tasks"] == 1
    assert res["summary"]["p4_tasks"] == 1

    # Vérification de l'ordre strict P1 -> P2 -> P3 -> P4
    prios = [t["priority"] for t in res["cleanup_tasks"]]
    assert prios == ["P1", "P2", "P3", "P4"]
    assert res["cleanup_tasks"][0]["policy"] == "ALLOW_EVERYTHING"
    assert res["cleanup_tasks"][1]["policy"] == "Temp_Migration_ERP"
    assert res["cleanup_tasks"][2]["category"] == "service_any"
    assert res["cleanup_tasks"][3]["category"] == "disabled"

    # Site propre
    clean_res = analyze_fortigate_hygiene(site_filter="HYG_SITE_CLEAN")
    assert clean_res["sites"][0]["hygiene_score"] == 100
    assert clean_res["sites"][0]["status"] == "HEALTHY"
    assert clean_res["cleanup_tasks"] == []


# ---------------------------------------------------------------------------
# Partie B — Audit Sécurité L2 Cisco (Port-Security / NAC)
# ---------------------------------------------------------------------------

_HARDENED_IOS_CFG = """
hostname SW-HARDENED
ip dhcp snooping
ip dhcp snooping vlan 10,20
spanning-tree portfast bpduguard default
dot1x system-auth-control
!
interface GigabitEthernet1/0/1
 switchport access vlan 10
 switchport mode access
 switchport port-security
 switchport port-security maximum 2
 storm-control broadcast level 10.00
 authentication port-control auto
!
interface GigabitEthernet1/0/2
 switchport access vlan 20
 switchport mode access
 switchport port-security
 storm-control broadcast level 10.00
!
interface GigabitEthernet1/0/24
 switchport mode trunk
 ip dhcp snooping trust
!
"""

_EXPOSED_IOS_CFG = """
hostname SW-EXPOSED
spanning-tree mode rapid-pvst
!
interface GigabitEthernet1/0/1
 switchport access vlan 10
 switchport mode access
!
interface GigabitEthernet1/0/2
 switchport access vlan 20
 switchport mode access
!
interface GigabitEthernet1/0/3
 switchport access vlan 20
 switchport mode access
 shutdown
!
interface GigabitEthernet1/0/24
 switchport mode trunk
!
"""

_PARTIAL_IOS_CFG = """
hostname SW-PARTIAL
ip dhcp snooping
ip dhcp snooping vlan 10
spanning-tree portfast bpduguard default
!
interface GigabitEthernet1/0/1
 switchport access vlan 10
 switchport mode access
!
"""


def test_evaluate_switch_l2_config_hardened_vs_exposed_vs_partial():
    dev = {"id": 101, "hostname": "SW-HARDENED", "ip": "10.1.1.1", "site": "L2_UNIT", "role": "access"}
    hard = evaluate_switch_l2_config(dev, _HARDENED_IOS_CFG)
    assert hard["hardening_score"] == 100
    assert hard["status"] == "HARDENED"
    assert all(hard["controls"].values())
    assert hard["exposed_access_ports"] == 0
    assert hard["protected_access_ports"] == 2
    assert "Conforme" in hard["hardening_cli"]

    exp_dev = {"id": 102, "hostname": "SW-EXPOSED", "ip": "10.1.1.2", "site": "L2_UNIT", "role": "access"}
    exp = evaluate_switch_l2_config(exp_dev, _EXPOSED_IOS_CFG)
    assert exp["hardening_score"] == 0
    assert exp["status"] == "EXPOSED"
    assert not any(exp["controls"].values())
    assert exp["total_access_ports"] == 3
    assert exp["exposed_access_ports"] == 2  # Gi1/0/3 est shutdown
    assert exp["shutdown_access_ports"] == 1
    assert "spanning-tree portfast bpduguard default" in exp["hardening_cli"]
    assert "ip dhcp snooping vlan 10,20" in exp["hardening_cli"]
    assert "ip dhcp snooping trust" in exp["hardening_cli"]
    assert "switchport port-security" in exp["hardening_cli"]
    assert "storm-control broadcast" in exp["hardening_cli"]
    assert "dot1x system-auth-control" in exp["hardening_cli"]

    part_dev = {"id": 103, "hostname": "SW-PARTIAL", "ip": "10.1.1.3", "site": "L2_UNIT", "role": "access"}
    part = evaluate_switch_l2_config(part_dev, _PARTIAL_IOS_CFG)
    assert part["hardening_score"] == 40
    assert part["controls"]["dhcp_snooping"] is True
    assert part["controls"]["bpdu_guard"] is True
    assert part["controls"]["port_security"] is False
    # Ne doit pas régénérer les contrôles déjà présents
    assert "ip dhcp snooping" not in part["hardening_cli"]
    assert "spanning-tree portfast bpduguard default" not in part["hardening_cli"]
    assert "switchport port-security" in part["hardening_cli"]


def test_audit_l2_port_security_from_db_excludes_non_switches():
    site = "HYG_L2_SITE"
    sw_ok = db.upsert_device({"hostname": "HYG-SW-OK", "ip": "10.88.0.1", "site": site, "role": "access"})
    sw_bad = db.upsert_device({"hostname": "HYG-SW-BAD", "ip": "10.88.0.2", "site": site, "role": "poe"})
    sw_nocol = db.upsert_device({"hostname": "HYG-SW-NOCFG", "ip": "10.88.0.3", "site": site, "role": "access"})
    # Ces rôles doivent être exclus de l'audit L2 switches
    fw_id = db.upsert_device({"hostname": "HYG-FW-1", "ip": "10.88.0.254", "site": site, "role": "firewall"})
    db.upsert_device({"hostname": "HYG-RTR-1", "ip": "10.88.0.253", "site": site, "role": "router"})
    db.upsert_device({"hostname": "HYG-SRV-1", "ip": "10.88.0.252", "site": site, "role": "server"})

    db.insert_config(sw_ok, _HARDENED_IOS_CFG, "", "", "", "", extra_shows={})
    db.insert_config(sw_bad, _EXPOSED_IOS_CFG, "", "", "", "", extra_shows={})
    db.insert_config(fw_id, "config system global\nend\n", "", "", "", "", extra_shows={})

    res = audit_l2_port_security(site_filter=site)
    hostnames = [s["hostname"] for s in res["switches"]]
    assert set(hostnames) == {"HYG-SW-OK", "HYG-SW-BAD", "HYG-SW-NOCFG"}
    assert "HYG-FW-1" not in hostnames
    assert "HYG-RTR-1" not in hostnames
    assert "HYG-SRV-1" not in hostnames

    assert res["summary"]["switches_total"] == 3
    assert res["summary"]["switches_audited"] == 2
    assert res["summary"]["switches_uncollected"] == 1
    assert res["summary"]["avg_hardening_score"] == 50
    assert res["summary"]["exposed_access_ports"] == 2
    assert res["switches"][0]["hostname"] == "HYG-SW-BAD"  # le plus exposé en premier
    assert res["switches"][-1]["status"] == "UNCOLLECTED"
    assert res["switches"][-1]["hardening_score"] is None


# ---------------------------------------------------------------------------
# Partie C — Compteurs hit_count & Détection Règles Inutilisées (0-Hit)
# ---------------------------------------------------------------------------

def test_fortigate_client_get_policy_stats_and_snapshot(monkeypatch):
    client = FortiGateClient(
        host="10.99.0.1",
        creds={"token": "test-ro-token", "port": 11443, "scheme": "https", "verify": False, "timeout": 5},
    )

    def _fake_get_json(path: str):
        if path == "/api/v2/monitor/firewall/policy":
            return {
                "results": [
                    {"policyid": 10, "hit_count": 0, "bytes": 0, "packets": 0, "last_used": 0},
                    {"policyid": "22", "hit_count": 420, "bytes": 987654, "packets": 321, "last_used": 1700000000},
                    {"policy_id": 33, "hit_count": None, "bytes": "12", "packets": None, "last_used": None},
                ]
            }
        return {"results": []}

    monkeypatch.setattr(client, "_get_json", _fake_get_json)

    stats = client.get_policy_stats()
    assert len(stats) == 3
    assert stats[0] == {"policyid": 10, "hit_count": 0, "bytes": 0, "packets": 0, "last_used": None}
    assert stats[1] == {"policyid": 22, "hit_count": 420, "bytes": 987654, "packets": 321, "last_used": 1700000000}
    assert stats[2] == {"policyid": 33, "hit_count": 0, "bytes": 12, "packets": 0, "last_used": None}

    snap = client.fetch_network_snapshot()
    assert "policy_stats" in snap
    assert len(snap["policy_stats"]) == 3


def test_analyze_unused_policies_collected_with_zero_hit_stale_and_active():
    now = datetime.now(timezone.utc)
    recent_ts = int((now - timedelta(days=5)).timestamp())
    stale_ts = int((now - timedelta(days=120)).timestamp())

    db.save_fortigate_snapshot(
        hostname="FG-UNUSED-COL",
        site="HYG_UNUSED_COL",
        host_ip="10.90.1.1",
        collected_at=now.isoformat(),
        data={
            "interfaces": [{"name": "port1"}],
            "policy_stats": [
                {"policyid": 101, "name": "LEGACY_FTP", "hit_count": 0, "bytes": 0, "packets": 0, "last_used": None},
                {"policyid": 102, "name": "TEMP_VENDOR", "hit_count": 0, "bytes": 0, "packets": 0, "last_used": 0},
                {"policyid": 103, "name": "OLD_VPN", "hit_count": 15, "bytes": 4096, "packets": 30, "last_used": stale_ts},
                {"policyid": 104, "name": "PROD_HTTPS", "hit_count": 8500, "bytes": 9999999, "packets": 42000, "last_used": recent_ts},
            ],
        },
        errors=[],
    )

    res = analyze_unused_policies(site_filter="HYG_UNUSED_COL")
    assert res["summary"]["evidence_state"] == "COLLECTED"
    assert res["summary"]["status"] == "ANALYZED"
    assert res["summary"]["sites_collected"] == 1
    assert res["summary"]["sites_uncollected"] == 0
    assert res["summary"]["total_policies_analyzed"] == 4
    assert res["summary"]["zero_hit_policies"] == 2
    assert res["summary"]["stale_policies"] == 1
    assert res["summary"]["active_policies"] == 1
    assert res["summary"]["unused_pct"] == 50.0

    site_card = res["sites"][0]
    assert site_card["evidence_state"] == "COLLECTED"
    assert site_card["status"] == "NEEDS_CLEANUP"
    assert site_card["zero_hit_count"] == 2
    assert site_card["stale_count"] == 1
    assert site_card["unused_pct"] == 50.0
    assert "config firewall policy" in site_card["cleanup_cli"]
    assert "edit 101" in site_card["cleanup_cli"]
    assert "edit 102" in site_card["cleanup_cli"]
    assert "set status disable" in site_card["cleanup_cli"]
    assert "next" in site_card["cleanup_cli"]
    assert "end" in site_card["cleanup_cli"]
    assert [r["policyid"] for r in res["zero_hit_rules"]] == [101, 102]
    assert [r["policyid"] for r in res["stale_rules"]] == [103]


def test_analyze_unused_policies_uncollected_enforces_naica_truth():
    now = datetime.now(timezone.utc)
    # Snapshot sans `policy_stats` (anciennes collectes ou endpoint non disponible)
    db.save_fortigate_snapshot(
        hostname="FG-UNUSED-UNCOL",
        site="HYG_UNUSED_UNCOL",
        host_ip="10.90.2.1",
        collected_at=now.isoformat(),
        data={"interfaces": [{"name": "port1"}], "routes": []},
        errors=[],
    )
    db.insert_fortigate_scan(
        site="HYG_UNUSED_UNCOL",
        source="export_csv",
        report={"policy_count": 42, "counts": {"total": 42}, "findings": []},
    )

    res = analyze_unused_policies(site_filter="HYG_UNUSED_UNCOL")
    assert res["summary"]["evidence_state"] == "UNCOLLECTED"
    assert res["summary"]["status"] == "HIT_COUNTS_UNCOLLECTED"
    assert res["summary"]["sites_collected"] == 0
    assert res["summary"]["sites_uncollected"] == 1
    # NAICA Truth : ne jamais inventer de règles 0-hit
    assert res["summary"]["zero_hit_policies"] is None
    assert res["summary"]["stale_policies"] is None
    assert res["summary"]["unused_pct"] is None
    assert res["zero_hit_rules"] == []
    assert res["stale_rules"] == []
    assert res["verification_cli"] == "diagnose firewall iprope show 100004"
    assert res["verification_api"] == "/api/v2/monitor/firewall/policy"

    site_card = res["sites"][0]
    assert site_card["evidence_state"] == "UNCOLLECTED"
    assert site_card["status"] == "HIT_COUNTS_UNCOLLECTED"
    assert site_card["zero_hit_count"] is None
    assert site_card["unused_pct"] is None
    assert site_card["total_policies"] == 42
    assert site_card["verification_cli"] == "diagnose firewall iprope show 100004"
    assert site_card["verification_api"] == "/api/v2/monitor/firewall/policy"


# ---------------------------------------------------------------------------
# Vue consolidée & Routes FastAPI
# ---------------------------------------------------------------------------

def test_overview_and_api_routes():
    app = FastAPI()
    app.include_router(hygiene_router)
    app.dependency_overrides[require_viewer] = lambda: {"username": "tester", "role": "viewer"}

    client = TestClient(app)

    r_overview = client.get("/api/v1/security/hygiene/overview")
    assert r_overview.status_code == 200
    body = r_overview.json()
    assert "summary" in body
    assert "fortigate" in body
    assert "l2_port_security" in body
    assert "unused_policies" in body
    assert "evidence_state" in body["unused_policies"]
    assert "generated_at" in body

    r_fg = client.get("/api/v1/security/hygiene/fortigate-cleanup", params={"site": "HYG_SITE_A"})
    assert r_fg.status_code == 200
    assert r_fg.json()["summary"]["sites_audited"] == 1

    r_l2 = client.get("/api/v1/security/hygiene/l2-port-security", params={"site": "HYG_L2_SITE"})
    assert r_l2.status_code == 200
    assert r_l2.json()["summary"]["switches_total"] == 3

    r_unused_col = client.get("/api/v1/security/hygiene/unused-policies", params={"site": "HYG_UNUSED_COL"})
    assert r_unused_col.status_code == 200
    assert r_unused_col.json()["summary"]["evidence_state"] == "COLLECTED"
    assert r_unused_col.json()["summary"]["zero_hit_policies"] == 2

    r_unused_uncol = client.get("/api/v1/security/hygiene/unused-policies", params={"site": "HYG_UNUSED_UNCOL"})
    assert r_unused_uncol.status_code == 200
    assert r_unused_uncol.json()["summary"]["evidence_state"] == "UNCOLLECTED"
    assert r_unused_uncol.json()["summary"]["status"] == "HIT_COUNTS_UNCOLLECTED"

    # Vérifie que build_security_hygiene_overview fonctionne directement
    direct = build_security_hygiene_overview(site_filter="HYG_L2_SITE")
    assert direct["site_filter"] == "HYG_L2_SITE"
    assert direct["summary"]["l2_switches_audited"] == 2
    assert "unused_policies" in direct

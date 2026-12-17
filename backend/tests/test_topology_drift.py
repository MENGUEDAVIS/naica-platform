"""Tests unitaires du moteur de détection de dérive de topologie (Topology Drift & Diff).

Vérifie :
1. Cas où aucun changement n'a eu lieu (score 100%, drift vide, sévérité INFO).
2. Détection d'un lien physique déconnecté / disparu (removed_links).
3. Détection d'une liaison nouvellement apparue (added_links).
4. Détection d'un changement de configuration VLAN (modified_links).
5. Détection d'une dégradation de vitesse négociée (ex: 1G -> 100M).
6. Détection d'une usurpation de Root Bridge Spanning-Tree (stp_root_changes, sévérité CRITICAL).
7. Capture de snapshot en base et calcul du rapport de dérive (take_topology_snapshot, get_latest_drift_report).
8. Routes API FastAPI (/api/v1/topology/drift et /api/v1/topology/snapshot).
"""

import json
import sqlite3
import pytest
from fastapi.testclient import TestClient

from api.server import app
from naica.analyze.topology_drift import (
    canonical_link_id,
    canonical_link_key,
    compute_topology_drift,
    get_latest_drift_report,
    normalize_speed,
    speed_to_mbps,
    take_topology_snapshot,
)


# ---------------------------------------------------------------------------
# Fixtures & Données de test
# ---------------------------------------------------------------------------

@pytest.fixture
def baseline_snapshot():
    return {
        "timestamp": "2026-11-24T10:00:00Z",
        "links": [
            {
                "id": "CORE01:Gi1/0/1|ACC01:Gi0/1",
                "source_switch": "CORE01",
                "source_port": "Gi1/0/1",
                "target_switch": "ACC01",
                "target_port": "Gi0/1",
                "speed": "1G",
                "status": "connected",
                "vlan": "trunk",
            },
            {
                "id": "CORE01:Gi1/0/2|ACC02:Gi0/1",
                "source_switch": "CORE01",
                "source_port": "Gi1/0/2",
                "target_switch": "ACC02",
                "target_port": "Gi0/1",
                "speed": "1G",
                "status": "connected",
                "vlan": "10",
            },
        ],
        "vlans_by_interface": {
            "CORE01:Gi1/0/1": {"mode": "trunk", "native_vlan": 1, "allowed_vlans": "1-100"},
            "CORE01:Gi1/0/2": {"mode": "access", "vlan": 10},
            "ACC01:Gi0/1": {"mode": "trunk", "native_vlan": 1, "allowed_vlans": "1-100"},
            "ACC02:Gi0/1": {"mode": "access", "vlan": 10},
            "ACC02:Gi0/10": {"mode": "access", "vlan": 20},
        },
        "stp_roots": {
            "VLAN0001": {"root_bridge": "CORE01", "root_id": "32769.0008.32b7.6500", "cost": 0},
            "VLAN0010": {"root_bridge": "CORE01", "root_id": "32778.0008.32b7.6500", "cost": 0},
        },
    }


# ---------------------------------------------------------------------------
# 1. Aucun changement (stabilité 100%)
# ---------------------------------------------------------------------------

def test_no_changes_yields_100_percent_stability(baseline_snapshot):
    current = json.loads(json.dumps(baseline_snapshot))
    current["timestamp"] = "2026-11-24T11:00:00Z"

    report = compute_topology_drift(baseline_snapshot, current)

    assert report["drift_score"] == 100.0
    assert report["severity"] == "INFO"
    assert report["has_drift"] is False
    assert report["added_links"] == []
    assert report["removed_links"] == []
    assert report["modified_links"] == []
    assert report["stp_root_changes"] == []
    assert report["alerts"] == []


# ---------------------------------------------------------------------------
# 2. Détection d'un lien déconnecté (removed_link)
# ---------------------------------------------------------------------------

def test_detects_removed_link(baseline_snapshot):
    current = json.loads(json.dumps(baseline_snapshot))
    # Le lien vers ACC02 est débranché / absent
    current["links"] = [l for l in current["links"] if "ACC02" not in l["id"]]

    report = compute_topology_drift(baseline_snapshot, current)

    assert report["has_drift"] is True
    assert len(report["removed_links"]) == 1
    rem = report["removed_links"][0]
    assert "ACC02" in (rem["source_switch"], rem["target_switch"])
    assert report["drift_score"] <= 80.0
    assert report["severity"] in ("WARNING", "CRITICAL")
    assert any(a["type"] == "link_disconnected" for a in report["alerts"])


def test_detects_link_status_change_to_down(baseline_snapshot):
    current = json.loads(json.dumps(baseline_snapshot))
    # Le lien est toujours présent dans la liste mais son statut est passé à notconnect
    for lk in current["links"]:
        if "ACC02" in lk["id"]:
            lk["status"] = "notconnect"

    report = compute_topology_drift(baseline_snapshot, current)

    assert len(report["removed_links"]) == 1
    assert report["removed_links"][0]["current_status"] == "notconnect"
    assert report["has_drift"] is True


# ---------------------------------------------------------------------------
# 3. Détection d'un changement de VLAN (modified_link)
# ---------------------------------------------------------------------------

def test_detects_vlan_change_on_access_port(baseline_snapshot):
    current = json.loads(json.dumps(baseline_snapshot))
    # Modification du VLAN d'accès sur le lien CORE01 <-> ACC02 : passe de 10 à 99
    for lk in current["links"]:
        if "ACC02" in lk["id"]:
            lk["vlan"] = "99"

    report = compute_topology_drift(baseline_snapshot, current)

    assert report["has_drift"] is True
    assert len(report["modified_links"]) >= 1
    vlan_mods = [m for m in report["modified_links"] if m.get("change_type") == "vlan_change"]
    assert len(vlan_mods) >= 1
    assert vlan_mods[0]["previous_vlan"] == "10"
    assert vlan_mods[0]["current_vlan"] == "99"
    assert report["drift_score"] < 100.0


def test_detects_vlan_change_on_interface_config(baseline_snapshot):
    current = json.loads(json.dumps(baseline_snapshot))
    # Modification d'un port d'accès local sur ACC02:Gi0/10 (passe de vlan 20 à vlan 30)
    current["vlans_by_interface"]["ACC02:Gi0/10"]["vlan"] = 30

    report = compute_topology_drift(baseline_snapshot, current)

    assert report["has_drift"] is True
    vlan_mods = [m for m in report["modified_links"] if m.get("switch") == "ACC02" and m.get("port") == "Gi0/10"]
    assert len(vlan_mods) == 1
    assert vlan_mods[0]["previous_vlan"] == "20"
    assert vlan_mods[0]["current_vlan"] == "30"


# ---------------------------------------------------------------------------
# 4. Détection d'une dégradation de vitesse (ex. 1G -> 100M)
# ---------------------------------------------------------------------------

def test_detects_speed_degradation(baseline_snapshot):
    current = json.loads(json.dumps(baseline_snapshot))
    # La liaison CORE01 <-> ACC01 négocie à 100M au lieu de 1G (câble abîmé / pin défectueux)
    for lk in current["links"]:
        if "ACC01" in lk["id"]:
            lk["speed"] = "100M"

    report = compute_topology_drift(baseline_snapshot, current)

    assert report["has_drift"] is True
    deg = [m for m in report["modified_links"] if m.get("change_type") == "speed_degradation"]
    assert len(deg) == 1
    assert deg[0]["previous_speed"] == "1G"
    assert deg[0]["current_speed"] == "100M"
    assert deg[0]["is_degradation"] is True
    assert report["severity"] == "CRITICAL"
    assert report["drift_score"] <= 85.0


# ---------------------------------------------------------------------------
# 5. Détection d'un root STP usurpé (stp_root_changes)
# ---------------------------------------------------------------------------

def test_detects_stp_root_usurpation(baseline_snapshot):
    current = json.loads(json.dumps(baseline_snapshot))
    # Un switch d'accès (ACC02) usurpe le rôle de Root Bridge pour le VLAN0010
    current["stp_roots"]["VLAN0010"] = {
        "root_bridge": "ACC02",
        "root_id": "4096.0011.2233.4455",
        "cost": 0,
    }

    report = compute_topology_drift(baseline_snapshot, current)

    assert report["has_drift"] is True
    assert len(report["stp_root_changes"]) == 1
    stp_change = report["stp_root_changes"][0]
    assert stp_change["vlan"] == "VLAN0010"
    assert stp_change["previous_root"] == "CORE01"
    assert stp_change["current_root"] == "ACC02"
    assert stp_change["is_usurped"] is True

    # Sévérité critique impérative lors d'un déplacement de root STP
    assert report["severity"] == "CRITICAL"
    assert report["drift_score"] <= 65.0
    assert any(a["type"] == "stp_root_usurped" and a["severity"] == "CRITICAL" for a in report["alerts"])


# ---------------------------------------------------------------------------
# 6. Détection d'un lien nouvellement ajouté (added_links)
# ---------------------------------------------------------------------------

def test_detects_added_link(baseline_snapshot):
    current = json.loads(json.dumps(baseline_snapshot))
    # Un nouveau lien entre CORE01 et ACC03 est apparu
    current["links"].append({
        "id": "CORE01:Gi1/0/3|ACC03:Gi0/1",
        "source_switch": "CORE01",
        "source_port": "Gi1/0/3",
        "target_switch": "ACC03",
        "target_port": "Gi0/1",
        "speed": "1G",
        "status": "connected",
        "vlan": "trunk",
    })

    report = compute_topology_drift(baseline_snapshot, current)

    assert report["has_drift"] is True
    assert len(report["added_links"]) == 1
    assert "ACC03" in (report["added_links"][0]["source_switch"], report["added_links"][0]["target_switch"])
    assert any(a["type"] == "link_added" for a in report["alerts"])


# ---------------------------------------------------------------------------
# 7. Helper de normalisation des liaisons et vitesses
# ---------------------------------------------------------------------------

def test_canonical_link_key_is_order_independent():
    l1 = {"source_switch": "SW1", "source_port": "Gi0/1", "target_switch": "SW2", "target_port": "Gi0/2"}
    l2 = {"source_switch": "SW2", "source_port": "Gi0/2", "target_switch": "SW1", "target_port": "Gi0/1"}
    assert canonical_link_key(l1) == canonical_link_key(l2)
    assert canonical_link_id(l1) == canonical_link_id(l2)


def test_speed_normalization_and_mbps_conversion():
    assert normalize_speed("1000BaseTX") == "1G"
    assert normalize_speed("a-1000") == "1G"
    assert normalize_speed("100") == "100M"
    assert normalize_speed("10G") == "10G"
    assert speed_to_mbps("1G") == 1000
    assert speed_to_mbps("100M") == 100
    assert speed_to_mbps("10G") == 10000
    assert speed_to_mbps("100M") < speed_to_mbps("1G")


# ---------------------------------------------------------------------------
# 8. Test d'intégration SQLite (take_topology_snapshot, get_latest_drift_report)
# ---------------------------------------------------------------------------

def test_sqlite_snapshot_and_drift_report_cycle(tmp_path):
    test_db = str(tmp_path / "test_topo.db")

    # Initialisation de la base SQLite de test avec un inventaire minimal
    conn = sqlite3.connect(test_db)
    conn.executescript("""
        CREATE TABLE devices (
            id INTEGER PRIMARY KEY,
            hostname TEXT UNIQUE,
            ip TEXT,
            site TEXT,
            role TEXT
        );
        CREATE TABLE configs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER,
            collected_at TEXT,
            running_config TEXT,
            show_version TEXT,
            show_trunk TEXT,
            show_vlan TEXT,
            show_stp TEXT,
            extra_shows TEXT
        );
    """)

    # Insertion d'un switch CORE et d'un switch ACCESS
    conn.execute("INSERT INTO devices VALUES (1, 'CORE01', '10.0.0.1', 'SITE1', 'core')")
    conn.execute("INSERT INTO devices VALUES (2, 'ACC01', '10.0.0.2', 'SITE1', 'access')")

    cdp_core = (
        "Device ID: ACC01\n"
        "Interface: GigabitEthernet1/0/1,  Port ID (outgoing port): GigabitEthernet0/1\n"
        "-------------------------\n"
    )
    cdp_acc = (
        "Device ID: CORE01\n"
        "Interface: GigabitEthernet0/1,  Port ID (outgoing port): GigabitEthernet1/0/1\n"
        "-------------------------\n"
    )

    stp_root_core = "VLAN0001  32769 0008.32b7.6500   0   2  20  15\n"
    int_status_core = "Gi1/0/1  uplink  connected 1 a-full a-1000 10/100/1000BaseTX\n"

    conn.execute("""
        INSERT INTO configs (device_id, collected_at, extra_shows, show_trunk, show_vlan)
        VALUES (1, '2026-11-24 10:00:00', ?, '', '')
    """, (json.dumps({"show_cdp_neighbors": cdp_core, "show_stp_root": stp_root_core, "show_int_status": int_status_core}),))

    conn.execute("""
        INSERT INTO configs (device_id, collected_at, extra_shows, show_trunk, show_vlan)
        VALUES (2, '2026-11-24 10:00:00', ?, '', '')
    """, (json.dumps({"show_cdp_neighbors": cdp_acc}),))
    conn.commit()
    conn.close()

    # 1. Capture du snapshot de référence initial
    snap1 = take_topology_snapshot(db_path=test_db, is_reference=True)
    assert snap1["is_reference"] is True
    assert len(snap1["links"]) == 1
    assert snap1["links"][0]["speed"] == "1G"
    assert "VLAN0001" in snap1["stp_roots"]
    assert snap1["stp_roots"]["VLAN0001"]["root_bridge"] == "CORE01"

    # 2. Rapport immédiat : aucun changement
    rep1 = get_latest_drift_report(db_path=test_db)
    assert rep1["drift_score"] == 100.0
    assert rep1["severity"] == "INFO"
    assert rep1["has_drift"] is False

    # 3. Modification en base : dégradation de vitesse sur CORE01 (1000M -> 100M)
    conn2 = sqlite3.connect(test_db)
    int_status_core_degraded = "Gi1/0/1  uplink  connected 1 a-full a-100 100BaseTX\n"
    conn2.execute("""
        INSERT INTO configs (device_id, collected_at, extra_shows, show_trunk, show_vlan)
        VALUES (1, '2026-11-24 11:00:00', ?, '', '')
    """, (json.dumps({"show_cdp_neighbors": cdp_core, "show_stp_root": stp_root_core, "show_int_status": int_status_core_degraded}),))
    conn2.commit()
    conn2.close()

    # 4. Nouveau rapport de dérive : détection immédiate de la dégradation
    rep2 = get_latest_drift_report(db_path=test_db)
    assert rep2["has_drift"] is True
    assert len(rep2["modified_links"]) == 1
    assert rep2["modified_links"][0]["change_type"] == "speed_degradation"
    assert rep2["severity"] == "CRITICAL"


# ---------------------------------------------------------------------------
# 9. Test des routes API FastAPI (/api/v1/topology/drift & /snapshot)
# ---------------------------------------------------------------------------

def test_api_topology_drift_routes():
    from api.rest import require_viewer, require_operator, require_admin

    client = TestClient(app)
    app.dependency_overrides[require_viewer] = lambda: {"username": "admin", "role": "admin"}
    app.dependency_overrides[require_operator] = lambda: {"username": "admin", "role": "admin"}
    app.dependency_overrides[require_admin] = lambda: {"username": "admin", "role": "admin"}

    try:
        # Test POST /api/v1/topology/snapshot
        post_resp = client.post("/api/v1/topology/snapshot")
        assert post_resp.status_code == 200
        snap_data = post_resp.json()
        assert snap_data["status"] == "ok"
        assert "snapshot" in snap_data

        # Test GET /api/v1/topology/drift
        get_resp = client.get("/api/v1/topology/drift")
        assert get_resp.status_code == 200
        drift_data = get_resp.json()
        assert "drift_score" in drift_data
        assert "severity" in drift_data
        assert "added_links" in drift_data
        assert "removed_links" in drift_data
        assert "modified_links" in drift_data
        assert "stp_root_changes" in drift_data
        assert "alerts" in drift_data
    finally:
        app.dependency_overrides.clear()

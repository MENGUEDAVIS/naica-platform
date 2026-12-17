"""
Tests unitaires et API pour le Module 4 : Analyse d'Impact & Simulateur « What-If » (SPOF / Digital Twin léger).
"""

from typing import Any, Dict, List
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from naica.analyze import impact_simulator as sim
from api.impact_routes import router as simulator_router
from api.rest import require_viewer


# ---------------------------------------------------------------------------
# Jeux de données synthétiques réalistes (Douala = redondant partiel, Yaoundé = SPOF WAN)
# ---------------------------------------------------------------------------

def _mock_devices() -> List[Dict[str, Any]]:
    return [
        {"id": 1, "hostname": "FGT-DLA", "site": "Douala", "role": "firewall", "ip": "10.10.0.1"},
        {"id": 2, "hostname": "SW-CORE-DLA", "site": "Douala", "role": "core", "ip": "10.10.0.2"},
        {"id": 3, "hostname": "SW-DIST-1", "site": "Douala", "role": "distribution", "ip": "10.10.0.11"},
        {"id": 4, "hostname": "SW-DIST-2", "site": "Douala", "role": "distribution", "ip": "10.10.0.12"},
        {"id": 5, "hostname": "SW-ACC-SINGLE", "site": "Douala", "role": "access", "ip": "10.10.0.21"},
        {"id": 6, "hostname": "SW-ACC-DUAL", "site": "Douala", "role": "access", "ip": "10.10.0.22"},
        {"id": 7, "hostname": "SW-ACC-CRIT", "site": "Douala", "role": "access", "ip": "10.10.0.23"},
        {"id": 8, "hostname": "SW-ACC-LEAF", "site": "Douala", "role": "access", "ip": "10.10.0.24"},
        {"id": 9, "hostname": "SW-CORE-YDE", "site": "Yaoundé", "role": "core", "ip": "10.20.0.2"},
    ]


def _mock_graph() -> Dict[str, Any]:
    nodes = {
        "FGT-DLA": {"id": "FGT-DLA", "label": "FGT-DLA", "site": "Douala", "role": "firewall", "kind": "firewall", "tier": 0, "ip": "10.10.0.1", "known": True},
        "SW-CORE-DLA": {"id": "SW-CORE-DLA", "label": "SW-CORE-DLA", "site": "Douala", "role": "core", "kind": "core", "tier": 2, "ip": "10.10.0.2", "known": True},
        "SW-DIST-1": {"id": "SW-DIST-1", "label": "SW-DIST-1", "site": "Douala", "role": "distribution", "kind": "distribution", "tier": 3, "ip": "10.10.0.11", "known": True},
        "SW-DIST-2": {"id": "SW-DIST-2", "label": "SW-DIST-2", "site": "Douala", "role": "distribution", "kind": "distribution", "tier": 3, "ip": "10.10.0.12", "known": True},
        "SW-ACC-SINGLE": {"id": "SW-ACC-SINGLE", "label": "SW-ACC-SINGLE", "site": "Douala", "role": "access", "kind": "access", "tier": 4, "ip": "10.10.0.21", "known": True},
        "SW-ACC-DUAL": {"id": "SW-ACC-DUAL", "label": "SW-ACC-DUAL", "site": "Douala", "role": "access", "kind": "access", "tier": 4, "ip": "10.10.0.22", "known": True},
        "SW-ACC-CRIT": {"id": "SW-ACC-CRIT", "label": "SW-ACC-CRIT", "site": "Douala", "role": "access", "kind": "access", "tier": 4, "ip": "10.10.0.23", "known": True},
        "SW-ACC-LEAF": {"id": "SW-ACC-LEAF", "label": "SW-ACC-LEAF", "site": "Douala", "role": "access", "kind": "access", "tier": 4, "ip": "10.10.0.24", "known": True},
        "SW-CORE-YDE": {"id": "SW-CORE-YDE", "label": "SW-CORE-YDE", "site": "Yaoundé", "role": "core", "kind": "core", "tier": 2, "ip": "10.20.0.2", "known": True},
    }
    links = [
        {"from": "FGT-DLA", "to": "SW-CORE-DLA", "from_port": "port1", "to_port": "Gi1/0/1", "trunk": {"native_vlan": "1", "vlans": ["10", "20", "30"]}},
        {"from": "SW-CORE-DLA", "to": "SW-DIST-1", "from_port": "Gi1/0/2", "to_port": "Gi1/0/48", "trunk": {"native_vlan": "1", "vlans": ["10", "20"]}},
        {"from": "SW-CORE-DLA", "to": "SW-DIST-1", "from_port": "Gi1/0/3", "to_port": "Gi1/0/47", "trunk": {"native_vlan": "1", "vlans": ["10", "20"]}},
        {"from": "SW-CORE-DLA", "to": "SW-DIST-2", "from_port": "Gi1/0/4", "to_port": "Gi1/0/48", "trunk": {"native_vlan": "1", "vlans": ["10", "30"]}},
        {"from": "SW-CORE-DLA", "to": "SW-DIST-2", "from_port": "Gi1/0/5", "to_port": "Gi1/0/47", "trunk": {"native_vlan": "1", "vlans": ["10", "30"]}},
        # SW-ACC-SINGLE : 1 seul uplink vers SW-DIST-1
        {"from": "SW-DIST-1", "to": "SW-ACC-SINGLE", "from_port": "Gi1/0/10", "to_port": "Gi0/24", "trunk": {"native_vlan": "1", "vlans": ["10"]}},
        # SW-ACC-CRIT : 1 seul uplink vers SW-DIST-1 (porte un serveur + 3 APs)
        {"from": "SW-DIST-1", "to": "SW-ACC-CRIT", "from_port": "Gi1/0/11", "to_port": "Gi0/24", "trunk": {"native_vlan": "1", "vlans": ["20", "30"]}},
        # SW-ACC-DUAL : 2 uplinks (vers SW-DIST-1 et SW-DIST-2) -> redondant !
        {"from": "SW-DIST-1", "to": "SW-ACC-DUAL", "from_port": "Gi1/0/12", "to_port": "Gi0/23", "trunk": {"native_vlan": "1", "vlans": ["10"]}},
        {"from": "SW-DIST-2", "to": "SW-ACC-DUAL", "from_port": "Gi1/0/12", "to_port": "Gi0/24", "trunk": {"native_vlan": "1", "vlans": ["10"]}},
        # SW-ACC-LEAF : 2 uplinks vers SW-DIST-2 (peu d'hôtes, pas de serveur/AP)
        {"from": "SW-DIST-2", "to": "SW-ACC-LEAF", "from_port": "Gi1/0/13", "to_port": "Gi0/23", "trunk": {"native_vlan": "1", "vlans": ["10"]}},
        {"from": "SW-DIST-2", "to": "SW-ACC-LEAF", "from_port": "Gi1/0/14", "to_port": "Gi0/24", "trunk": {"native_vlan": "1", "vlans": ["10"]}},
    ]
    return {"nodes": nodes, "links": links, "phones": {"SW-ACC-SINGLE": 4}}


def _mock_ipam() -> Dict[str, Any]:
    return {
        "hosts": [
            # SW-ACC-SINGLE : 2 postes
            {"ip": "10.10.10.11", "mac": "aa:bb:cc:00:00:01", "name": "PC-01", "type": "Poste", "vlan": "10", "device": "SW-ACC-SINGLE", "port": "Gi0/1"},
            {"ip": "10.10.10.12", "mac": "aa:bb:cc:00:00:02", "name": "PC-02", "type": "Poste", "vlan": "10", "device": "SW-ACC-SINGLE", "port": "Gi0/2"},
            # SW-ACC-CRIT : 1 serveur + 3 APs
            {"ip": "10.10.20.5", "mac": "aa:bb:cc:00:01:01", "name": "SRV-ERP-01", "type": "Serveur", "vlan": "20", "device": "SW-ACC-CRIT", "port": "Gi0/1"},
            {"ip": "10.10.30.11", "mac": "aa:bb:cc:00:02:01", "name": "AP-DLA-01", "type": "Point d'accès", "vlan": "30", "device": "SW-ACC-CRIT", "port": "Gi0/2"},
            {"ip": "10.10.30.12", "mac": "aa:bb:cc:00:02:02", "name": "AP-DLA-02", "type": "Point d'accès", "vlan": "30", "device": "SW-ACC-CRIT", "port": "Gi0/3"},
            {"ip": "10.10.30.13", "mac": "aa:bb:cc:00:02:03", "name": "AP-DLA-03", "type": "Point d'accès", "vlan": "30", "device": "SW-ACC-CRIT", "port": "Gi0/4"},
            # SW-ACC-LEAF : 2 postes simples
            {"ip": "10.10.10.50", "mac": "aa:bb:cc:00:03:01", "name": "PC-LEAF-1", "type": "Poste", "vlan": "10", "device": "SW-ACC-LEAF", "port": "Gi0/5"},
            {"ip": "10.10.10.51", "mac": "aa:bb:cc:00:03:02", "name": "PC-LEAF-2", "type": "Poste", "vlan": "10", "device": "SW-ACC-LEAF", "port": "Gi0/6"},
        ]
    }


def _mock_wan_intel(site_filter=None) -> Dict[str, Any]:
    sites = [
        {
            "site": "Douala",
            "firewall": "FGT-DLA",
            "evidence_state": "AUTHORITATIVE",
            "underlays": [
                {"site": "Douala", "firewall": "FGT-DLA", "interface": "wan1", "operator": "Orange", "sdwan_zone": "ZONE_INET", "status": "UP", "latency_ms": 18, "loss_pct": 0},
                {"site": "Douala", "firewall": "FGT-DLA", "interface": "wan2", "operator": "MTN", "sdwan_zone": "ZONE_INET", "status": "UP", "latency_ms": 25, "loss_pct": 0},
            ],
            "tunnels": [
                {"site": "Douala", "firewall": "FGT-DLA", "name": "IPSEC_HQ1_ORANGE", "role": "Tunnel Inter-Sites HQ1 (Primaire)", "underlay_interface": "wan1", "sdwan_zone": "ZONE_OVERLAY", "operational_state": "UP", "bgp_routes": 42},
                {"site": "Douala", "firewall": "FGT-DLA", "name": "IPSEC_HQ2_MTN", "role": "Tunnel Inter-Sites HQ2 (Secours)", "underlay_interface": "wan2", "sdwan_zone": "ZONE_OVERLAY", "operational_state": "UP", "bgp_routes": 42},
            ],
            "steering": [
                {
                    "site": "Douala",
                    "zone": "ZONE_INET",
                    "layer": "UNDERLAY",
                    "preferred_path": "wan1",
                    "members": [
                        {"interface": "wan1", "operator_or_role": "Orange", "is_healthy": True},
                        {"interface": "wan2", "operator_or_role": "MTN", "is_healthy": True},
                    ],
                },
                {
                    "site": "Douala",
                    "zone": "ZONE_OVERLAY",
                    "layer": "OVERLAY",
                    "preferred_path": "IPSEC_HQ1_ORANGE",
                    "members": [
                        {"interface": "IPSEC_HQ1_ORANGE", "operator_or_role": "HQ1", "is_healthy": True},
                        {"interface": "IPSEC_HQ2_MTN", "operator_or_role": "HQ2", "is_healthy": True},
                    ],
                },
            ],
        },
        {
            "site": "Yaoundé",
            "firewall": "FGT-YDE",
            "evidence_state": "AUTHORITATIVE",
            "underlays": [
                {"site": "Yaoundé", "firewall": "FGT-YDE", "interface": "wan1", "operator": "Camtel", "sdwan_zone": "ZONE_INET", "status": "UP", "latency_ms": 22, "loss_pct": 0},
                {"site": "Yaoundé", "firewall": "FGT-YDE", "interface": "wan2", "operator": "MTN", "sdwan_zone": "ZONE_INET", "status": "DOWN", "latency_ms": None, "loss_pct": 100},
            ],
            "tunnels": [
                {"site": "Yaoundé", "firewall": "FGT-YDE", "name": "IPSEC_YDE_CAMTEL", "role": "Tunnel Inter-Sites HQ1 (Primaire)", "underlay_interface": "wan1", "sdwan_zone": "ZONE_OVERLAY", "operational_state": "UP", "bgp_routes": 15},
            ],
            "steering": [
                {
                    "site": "Yaoundé",
                    "zone": "ZONE_INET",
                    "layer": "UNDERLAY",
                    "preferred_path": "wan1",
                    "members": [
                        {"interface": "wan1", "operator_or_role": "Camtel", "is_healthy": True},
                        {"interface": "wan2", "operator_or_role": "MTN", "is_healthy": False},
                    ],
                },
                {
                    "site": "Yaoundé",
                    "zone": "ZONE_OVERLAY",
                    "layer": "OVERLAY",
                    "preferred_path": "IPSEC_YDE_CAMTEL",
                    "members": [
                        {"interface": "IPSEC_YDE_CAMTEL", "operator_or_role": "HQ1", "is_healthy": True},
                    ],
                },
            ],
        },
        {
            "site": "Bertoua",
            "firewall": "FGT-BTA",
            "evidence_state": "UNKNOWN",
            "underlays": [
                {"site": "Bertoua", "firewall": "FGT-BTA", "interface": "wan (déclaré)", "operator": "Orange", "sdwan_zone": "UNKNOWN", "status": "UP", "latency_ms": 40, "loss_pct": 0},
            ],
            "tunnels": [],
            "steering": [],
        },
    ]

    if site_filter:
        sites = [s for s in sites if s["site"].lower() == site_filter.lower()]

    return {
        "sites": sites,
        "underlays": [u for s in sites for u in s["underlays"]],
        "tunnels": [t for s in sites for t in s["tunnels"]],
        "steering": [st for s in sites for st in s["steering"]],
    }


@pytest.fixture
def patched_env(monkeypatch):
    monkeypatch.setattr(sim.db, "list_devices", _mock_devices)
    monkeypatch.setattr(sim.db, "list_latest_configs", lambda: [])
    monkeypatch.setattr(sim, "derive_graph", lambda devices, configs: _mock_graph())
    monkeypatch.setattr(sim, "build_ipam", _mock_ipam)
    monkeypatch.setattr(sim, "build_wan_sdwan_intel", _mock_wan_intel)


# ---------------------------------------------------------------------------
# 1. Tests de détection des SPOF
# ---------------------------------------------------------------------------

def test_detect_site_spofs_rules(patched_env):
    spofs = sim.detect_site_spofs()
    by_entity = {s["entity"]: s for s in spofs}

    # Règle 3 : SW-ACC-CRIT a 1 uplink + 1 serveur + 3 APs -> CRITICAL
    assert "SW-ACC-CRIT" in by_entity
    assert by_entity["SW-ACC-CRIT"]["severity"] == "CRITICAL"
    assert by_entity["SW-ACC-CRIT"]["spof_type"] == "CRITICAL_ENDPOINT_SINGLE_UPLINK"

    # Règle 1 : SW-ACC-SINGLE a 1 uplink sans serveur ni >=3 APs -> WARNING
    assert "SW-ACC-SINGLE" in by_entity
    assert by_entity["SW-ACC-SINGLE"]["severity"] == "WARNING"
    assert by_entity["SW-ACC-SINGLE"]["spof_type"] == "SINGLE_UPLINK_SWITCH"

    # SW-ACC-DUAL et SW-ACC-LEAF ont 2 uplinks -> PAS dans les SPOF
    assert "SW-ACC-DUAL" not in by_entity
    assert "SW-ACC-LEAF" not in by_entity

    # Règle 2 : Yaoundé n'a qu'un seul WAN actif (Camtel) -> CRITICAL
    yde_spofs = [s for s in spofs if s["site"] == "Yaoundé"]
    assert any(s["spof_type"] == "SINGLE_WAN_UNDERLAY" and s["severity"] == "CRITICAL" for s in yde_spofs)

    # Règle 2 : Bertoua est non collecté -> UNCOLLECTED_WAN_BACKUP
    bta_spofs = [s for s in spofs if s["site"] == "Bertoua"]
    assert any(s["spof_type"] == "UNCOLLECTED_WAN_BACKUP" for s in bta_spofs)

    # Douala a 2 WAN actifs -> pas de SPOF WAN sur Douala
    dla_wan_spofs = [s for s in spofs if s["site"] == "Douala" and "WAN" in s["spof_type"]]
    assert dla_wan_spofs == []


def test_detect_site_spofs_filter(patched_env):
    spofs = sim.detect_site_spofs(site_filter="Yaoundé")
    assert len(spofs) >= 1
    assert all(s["site"] == "Yaoundé" for s in spofs)


# ---------------------------------------------------------------------------
# 2. Tests de simulation de panne d'équipement (BFS)
# ---------------------------------------------------------------------------

def test_simulate_distribution_failure_isolates_single_homed_only(patched_env):
    res = sim.simulate_device_failure("SW-DIST-1")

    assert res["target"]["hostname"] == "SW-DIST-1"
    assert res["site_roots"] == ["FGT-DLA"]
    assert res["blast_radius_severity"] == "CRITICAL"

    isolated_names = {sw["hostname"] for sw in res["isolated_switches"]}
    # SW-ACC-SINGLE et SW-ACC-CRIT dépendent uniquement de SW-DIST-1 -> isolés
    # SW-ACC-DUAL reste joignable via SW-DIST-2 -> NON isolé
    assert isolated_names == {"SW-ACC-SINGLE", "SW-ACC-CRIT"}

    assert res["summary"]["impacted_servers_count"] == 1
    assert res["summary"]["impacted_aps_count"] == 3
    assert res["summary"]["impacted_phones_count"] == 4
    assert res["summary"]["total_impacted_hosts_count"] == 6
    assert set(res["impacted_vlans"]) >= {"10", "20", "30"}


def test_simulate_leaf_switch_failure_medium_severity(patched_env):
    res = sim.simulate_device_failure("SW-ACC-LEAF")

    assert res["blast_radius_severity"] == "MEDIUM"
    assert res["summary"]["isolated_switches_count"] == 0
    assert res["summary"]["directly_attached_hosts_count"] == 2
    assert res["summary"]["impacted_servers_count"] == 0
    assert res["summary"]["impacted_aps_count"] == 0


def test_simulate_unknown_device_raises(patched_env):
    with pytest.raises(ValueError):
        sim.simulate_device_failure("SW-DOES-NOT-EXIST")


# ---------------------------------------------------------------------------
# 3. Tests de simulation de coupure WAN / IPsec
# ---------------------------------------------------------------------------

def test_simulate_wan_underlay_automatic_failover(patched_env):
    res = sim.simulate_wan_link_failure("Douala", "Orange")

    assert res["failover_outcome"] == "AUTOMATIC_FAILOVER"
    assert res["target_layer"] == "UNDERLAY"
    assert res["impacted_bgp_prefixes"] == 42
    assert len(res["cascaded_tunnels"]) == 1
    assert res["cascaded_tunnels"][0]["name"] == "IPSEC_HQ1_ORANGE"

    # MTN (wan2) et IPSEC_HQ2_MTN prennent le relais
    remaining_ifaces = {p["interface"] for p in res["remaining_healthy_paths"]}
    assert "wan2" in remaining_ifaces
    assert "IPSEC_HQ2_MTN" in remaining_ifaces

    zones = {z["zone"]: z for z in res["impacted_sdwan_zones"]}
    assert zones["ZONE_INET"]["new_preferred"] == "wan2"
    assert zones["ZONE_INET"]["zone_status"] == "FAILOVER_OK"
    assert zones["ZONE_OVERLAY"]["new_preferred"] == "IPSEC_HQ2_MTN"
    assert zones["ZONE_OVERLAY"]["zone_status"] == "FAILOVER_OK"


def test_simulate_wan_underlay_site_isolated(patched_env):
    res = sim.simulate_wan_link_failure("Yaoundé", "wan1")

    assert res["failover_outcome"] == "SITE_ISOLATED"
    assert res["blast_radius_severity"] == "CRITICAL"
    assert res["remaining_healthy_paths"] == []
    assert res["impacted_bgp_prefixes"] == 15
    assert all(z["zone_status"] == "ISOLATED" for z in res["impacted_sdwan_zones"])


def test_simulate_ipsec_tunnel_cut(patched_env):
    res = sim.simulate_wan_link_failure("Douala", "IPSEC_HQ1_ORANGE")

    assert res["target_layer"] == "OVERLAY"
    assert res["failover_outcome"] == "AUTOMATIC_FAILOVER"
    assert res["impacted_bgp_prefixes"] == 42
    assert len(res["impacted_sdwan_zones"]) == 1
    assert res["impacted_sdwan_zones"][0]["new_preferred"] == "IPSEC_HQ2_MTN"


def test_simulate_wan_unknown_raises(patched_env):
    with pytest.raises(ValueError):
        sim.simulate_wan_link_failure("SiteInconnu", "wan1")
    with pytest.raises(ValueError):
        sim.simulate_wan_link_failure("Douala", "wan99")


# ---------------------------------------------------------------------------
# 4. Tests des routes FastAPI (/api/v1/simulator/*)
# ---------------------------------------------------------------------------

def _make_client() -> TestClient:
    app = FastAPI()
    app.include_router(simulator_router)
    app.dependency_overrides[require_viewer] = lambda: {"username": "tester", "role": "viewer"}
    return TestClient(app)


def test_simulator_api_endpoints(patched_env):
    client = _make_client()

    r_targets = client.get("/api/v1/simulator/targets")
    assert r_targets.status_code == 200
    body_t = r_targets.json()
    assert len(body_t["devices"]) == 9
    assert len(body_t["wan_links"]) >= 4

    r_spofs = client.get("/api/v1/simulator/spofs")
    assert r_spofs.status_code == 200
    body_s = r_spofs.json()
    assert body_s["summary"]["total"] == len(body_s["spofs"])
    assert body_s["summary"]["critical"] >= 2

    r_dev = client.post("/api/v1/simulator/what-if/device", json={"hostname": "SW-DIST-1"})
    assert r_dev.status_code == 200
    assert r_dev.json()["blast_radius_severity"] == "CRITICAL"

    r_dev_404 = client.post("/api/v1/simulator/what-if/device", json={"hostname": "UNKNOWN"})
    assert r_dev_404.status_code == 404

    r_wan = client.post("/api/v1/simulator/what-if/wan-link", json={"site": "Douala", "link": "Orange"})
    assert r_wan.status_code == 200
    assert r_wan.json()["failover_outcome"] == "AUTOMATIC_FAILOVER"

    r_wan_404 = client.post("/api/v1/simulator/what-if/wan-link", json={"site": "Douala", "link": "NOPE"})
    assert r_wan_404.status_code == 404

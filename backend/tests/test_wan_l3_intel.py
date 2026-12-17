"""
Unit tests for WAN/SD-WAN IPsec Telemetry & L3 Topology Intelligence engines.
"""

import json
import pytest
from fastapi.testclient import TestClient

from naica.database import db
from naica.analyze.wan_sdwan_intel import build_wan_sdwan_intel, _evaluate_crypto_proposal
from naica.analyze.l3_topology_intel import build_l3_topology_intel
from api.server import app
from api.rest import require_viewer


@pytest.fixture(autouse=True)
def setup_wan_l3_test_data():
    """Populates isolated test DB with FortiGate snapshots, WAN links, scans and Cisco VRF/BGP data."""
    fgt_bonaberi = {
        "device": "FGT-BONABERI",
        "site": "Bonaberi",
        "interfaces": [
            {"name": "wan1", "type": "physical", "ip": "198.51.100.146", "cidr": "198.51.100.146/29", "admin_status": "up", "vdom": "root"},
            {"name": "port12", "type": "physical", "ip": "203.0.113.102", "cidr": "203.0.113.102/29", "admin_status": "up", "vdom": "root"},
            {"name": "LAN", "type": "physical", "ip": "10.68.0.254", "cidr": "10.68.0.254/24", "admin_status": "up", "vdom": "root"},
            {"name": "WIFI_CFAO_GUEST", "type": "vlan", "vlan_id": 99, "ip": "192.168.253.254", "cidr": "192.168.253.254/24", "admin_status": "up", "vdom": "root"},
            {"name": "NTLC_IPSEC1", "type": "tunnel", "ip": "10.252.25.61", "cidr": "10.252.25.61/32", "admin_status": "up", "vdom": "root"},
            {"name": "NTLC_IPSEC2", "type": "tunnel", "ip": "10.252.25.62", "cidr": "10.252.25.62/32", "admin_status": "up", "vdom": "root"},
        ],
        "routes": [
            {"prefix": "0.0.0.0/0", "protocol": "static", "distance": 1, "next_hops": [{"ip": "198.51.100.145", "interface": "wan1"}]},
            {"prefix": "0.0.0.0/0", "protocol": "static", "distance": 1, "next_hops": [{"ip": "203.0.113.101", "interface": "port12"}]},
            {"prefix": "10.0.0.0/8", "protocol": "bgp", "distance": 200, "next_hops": [{"ip": "46.30.202.141", "interface": "NTLC_IPSEC1"}]},
            {"prefix": "10.68.22.0/24", "protocol": "bgp", "distance": 200, "next_hops": [{"ip": "46.30.202.141", "interface": "NTLC_IPSEC1"}]},
            {"prefix": "10.0.0.0/8", "protocol": "bgp", "distance": 200, "next_hops": [{"ip": "195.68.88.230", "interface": "NTLC_IPSEC2"}]},
        ],
        "sdwan": {
            "enabled": True,
            "members": [
                {"seq": 1, "interface": "wan1", "zone": "ZONE_SDWAN_INET", "gateway": "198.51.100.145", "cost": 0, "priority": 1, "status": "enable"},
                {"seq": 2, "interface": "port12", "zone": "ZONE_SDWAN_INET", "gateway": "203.0.113.101", "cost": 0, "priority": 1, "status": "enable"},
                {"seq": 3, "interface": "NTLC_IPSEC1", "zone": "ZONE_SDWAN_NTLC", "gateway": None, "cost": 0, "priority": 1, "status": "enable"},
                {"seq": 4, "interface": "NTLC_IPSEC2", "zone": "ZONE_SDWAN_NTLC", "gateway": None, "cost": 0, "priority": 2, "status": "enable"},
            ],
            "zones": ["ZONE_SDWAN_INET", "ZONE_SDWAN_NTLC"],
            "health_checks": [{"name": "DNS_GOOGLE", "server": "8.8.8.8", "protocol": "ping"}],
        },
        "ipsec_phase1": [
            {"name": "NTLC_IPSEC1", "proposal": "aes256-sha256", "dhgrp": "14", "ike-version": "2", "remote-gw": "46.30.202.141", "interface": "wan1"},
            {"name": "NTLC_IPSEC2", "proposal": "3des-md5", "dhgrp": "2", "ike-version": "1", "remote-gw": "195.68.88.230", "interface": "port12"},
        ],
        "ipsec_sa": [
            {"name": "NTLC_IPSEC1", "rgwy": "46.30.202.141", "interface": "wan1", "proxyid": [{"status": "up", "incoming_bytes": 10240, "outgoing_bytes": 20480}]},
        ],
    }
    db.save_fortigate_snapshot(
        hostname="FGT-BONABERI",
        site="Bonaberi",
        host_ip="10.68.0.254",
        collected_at="2026-11-25 07:00:00",
        data=fgt_bonaberi,
    )

    # Uncollected firewall (Bertoua) -> must be UNKNOWN, never green
    db.save_fortigate_snapshot(
        hostname="FGT-BERTOUA",
        site="Bertoua",
        host_ip="10.68.40.254",
        collected_at="2026-11-25 07:00:00",
        data={"device": "FGT-BERTOUA", "site": "Bertoua", "interfaces": [], "routes": [], "sdwan": {}},
    )

    # Policy scan for Bonaberi (with all_to_all risk)
    with db.get_conn() as conn:
        conn.execute(
            """
            INSERT INTO fortigate_scans (scanned_at, site, source, policy_count, counts, findings)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                "2026-11-25 07:00:00",
                "Bonaberi",
                "API 10.68.0.254",
                120,
                json.dumps({"total": 120, "accept": 115, "deny": 5, "all_to_all": 3, "service_any": 8, "temporary": 10}),
                json.dumps([]),
            ),
        )
        conn.commit()


def test_crypto_proposal_evaluation():
    strong = _evaluate_crypto_proposal("aes256-sha256", "14", "2")
    assert strong["grade"] == "STRONG"
    assert strong["issues"] == []

    weak = _evaluate_crypto_proposal("3des-md5", "2", "1")
    assert weak["grade"] == "WEAK"
    assert len(weak["issues"]) >= 3

    uncollected = _evaluate_crypto_proposal(None, None, None)
    assert uncollected["grade"] == "UNCOLLECTED"
    assert uncollected["evidence_state"] == "UNKNOWN"


def test_wan_sdwan_intel_engine():
    res = build_wan_sdwan_intel()
    s = res["summary"]
    assert s["sites_total"] >= 2
    assert s["sites_uncollected"] >= 1
    assert s["overlay_tunnels_total"] >= 2
    assert s["crypto_weak_count"] >= 1

    # Check Bonaberi tunnels
    t1 = next(t for t in res["tunnels"] if t["name"] == "NTLC_IPSEC1")
    assert t1["crypto"]["grade"] == "STRONG"
    assert t1["operational_state"] == "UP"
    assert t1["bytes_in"] == 10240

    t2 = next(t for t in res["tunnels"] if t["name"] == "NTLC_IPSEC2")
    assert t2["crypto"]["grade"] == "WEAK"
    assert t2["operational_state"] == "ACTIVE_IN_RIB"

    # Check Bertoua is UNKNOWN
    bertoua = next(x for x in res["sites"] if x["site"] == "Bertoua")
    assert bertoua["evidence_state"] == "UNKNOWN"
    assert bertoua["posture"] == "UNKNOWN"

    # Check SD-WAN steering redundancy
    ntlc_zone = next(z for z in res["steering"] if z["zone"] == "ZONE_SDWAN_NTLC")
    assert ntlc_zone["failover_status"] == "REDUNDANT_READY"
    assert ntlc_zone["preferred_path"] == "NTLC_IPSEC1"


def test_l3_topology_intel_engine():
    res = build_l3_topology_intel()
    s = res["summary"]
    assert s["bgp_peers_count"] >= 2
    assert s["total_bgp_prefixes_learned"] >= 3
    assert s["vrf_vdom_domains_count"] >= 1
    assert s["intervlan_permissive_sites"] >= 1

    # Check BGP peer inferred from RIB
    peer1 = next(p for p in res["routing_peers"] if p["peer_ip"] == "46.30.202.141")
    assert peer1["protocol"] == "BGP"
    assert peer1["prefixes_received"] == 2
    assert peer1["evidence_state"] == "INFERRED_FROM_RIB"

    # Check Inter-VLAN matrix posture
    bonaberi_matrix = next(m for m in res["intervlan_matrices"] if m["site"] == "Bonaberi")
    assert bonaberi_matrix["segmentation_posture"] == "PERMISSIVE_RISK"
    assert bonaberi_matrix["policy_summary"]["all_to_all"] == 3


def test_wan_and_l3_rest_endpoints():
    app.dependency_overrides[require_viewer] = lambda: {"username": "test_admin", "role": "admin"}
    try:
        client = TestClient(app)

        r_wan = client.get("/api/v1/wan/sdwan-intel")
        assert r_wan.status_code == 200
        d_wan = r_wan.json()
        assert "summary" in d_wan
        assert "tunnels" in d_wan
        assert "steering" in d_wan

        r_l3 = client.get("/api/v1/topology/l3-intel")
        assert r_l3.status_code == 200
        d_l3 = r_l3.json()
        assert "summary" in d_l3
        assert "routing_peers" in d_l3
        assert "intervlan_matrices" in d_l3
        assert "nexthop_resolutions" in d_l3
    finally:
        app.dependency_overrides.pop(require_viewer, None)

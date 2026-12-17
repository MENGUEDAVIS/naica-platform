"""
Unit tests for DHCP Lease Tracker, IP Conflicts & Rogue DHCP Engine.
"""

import json
import pytest
from fastapi.testclient import TestClient

from naica.database import db
from naica.analyze.dhcp_ip_tracker import (
    extract_dhcp_scopes,
    track_dhcp_leases,
    audit_dhcp_snooping_and_rogues,
    detect_ip_conflicts,
    get_dhcp_full_status,
    ensure_dhcp_tables,
)
from api.server import app
from api.rest import require_viewer


@pytest.fixture(autouse=True)
def setup_dhcp_test_data():
    """Populates test data in the isolated test DB."""
    ensure_dhcp_tables()

    # 1. FortiGate Snapshot with DHCP scopes
    fgt_data = {
        "device": "FGT-TEST",
        "site": "Bonaberi",
        "hostname": "FGT-TEST",
        "interfaces": [{"name": "LAN", "cidr": "10.68.0.254/24"}],
        "dhcp": [
            {
                "interface": "LAN",
                "default_router": "10.68.0.254",
                "netmask": "255.255.255.0",
                "dns": ["10.68.5.129", "10.68.0.254"],
                "lease_range": ["10.68.0.100-10.68.0.150"],
                "observed_at": "2026-11-24 10:00:00",
            }
        ]
    }
    db.save_fortigate_snapshot(
        hostname="FGT-TEST",
        site="Bonaberi",
        host_ip="10.68.0.254",
        collected_at="2026-11-24 10:00:00",
        data=fgt_data,
    )

    # 2. Cisco Switch without DHCP snooping
    dev_id = db.upsert_device({
        "hostname": "SW-TEST-ACC01",
        "ip": "10.68.0.10",
        "site": "Bonaberi",
        "role": "access",
        "model": "WS-C2960X-24PS-L",
    })
    cisco_cfg = """
version 15.0
hostname SW-TEST-ACC01
!
vlan 10
 name DATA
!
interface GigabitEthernet0/1
 switchport mode trunk
!
interface GigabitEthernet0/2
 switchport mode access
 switchport access vlan 10
!
"""
    # Extra show with ARP and MAC table
    extra = {
        "show_ip_arp": "Internet  10.68.0.101          0   0015.5d01.0203  ARPA   Vlan10\nInternet  10.68.0.254          0   0009.0f09.0001  ARPA   Vlan10\n",
        "show_mac_table": "  10    0015.5d01.0203    DYNAMIC     Gi0/2\n  10    0009.0f09.0001    DYNAMIC     Gi0/1\n",
    }
    db.insert_config(
        device_id=dev_id,
        running_config=cisco_cfg,
        extra_shows=extra,
    )


def test_extract_dhcp_scopes():
    scopes = extract_dhcp_scopes()
    assert isinstance(scopes, list)
    assert len(scopes) >= 1
    sc = scopes[0]
    assert sc["server_hostname"] == "FGT-TEST"
    assert sc["default_router"] == "10.68.0.254"
    assert sc["interface"] == "LAN"
    assert sc["total_dynamic_capacity"] == 51  # 150 - 100 + 1


def test_track_dhcp_leases():
    res = track_dhcp_leases()
    assert "scopes" in res
    assert "leases" in res
    assert res["total_leases"] >= 1
    # Check that 10.68.0.101 was classified as DYNAMIC (in range 100-150)
    matched = [l for l in res["leases"] if l["ip"] == "10.68.0.101"]
    assert len(matched) == 1
    assert matched[0]["lease_type"] == "DYNAMIC"
    assert matched[0]["status"] == "ACTIVE"


def test_audit_dhcp_snooping_and_rogues():
    audit = audit_dhcp_snooping_and_rogues()
    assert audit["total_switches_audited"] >= 1
    assert audit["unprotected_switches"] >= 1
    assert audit["compliance_score_pct"] == 0.0

    # Remediation CLI
    rems = audit["remediation_scripts"]
    assert len(rems) >= 1
    cli = rems[0]["cli"]
    assert "ip dhcp snooping" in cli
    assert "ip dhcp snooping vlan" in cli
    assert "ip dhcp snooping trust" in cli


def test_detect_ip_conflicts():
    conflicts = detect_ip_conflicts()
    assert "duplicate_ips_count" in conflicts
    assert "high_churn_count" in conflicts


def test_get_dhcp_full_status():
    status = get_dhcp_full_status()
    assert "summary" in status
    assert status["summary"]["total_scopes"] >= 1
    assert status["summary"]["unprotected_switches"] >= 1


def test_api_dhcp_endpoints():
    app.dependency_overrides[require_viewer] = lambda: {"username": "test_operator", "role": "admin"}
    try:
        client = TestClient(app)
        
        # 1. Main DHCP status
        res = client.get("/api/v1/ipam/dhcp")
        assert res.status_code == 200
        data = res.json()
        assert "summary" in data
        assert "scopes" in data
        assert "leases" in data

        # 2. Scopes
        res_scopes = client.get("/api/v1/ipam/dhcp/scopes")
        assert res_scopes.status_code == 200
        assert "scopes" in res_scopes.json()

        # 3. Conflicts
        res_conflicts = client.get("/api/v1/ipam/dhcp/conflicts")
        assert res_conflicts.status_code == 200
        assert "duplicate_ips" in res_conflicts.json()

        # 4. Security
        res_sec = client.get("/api/v1/ipam/dhcp/security")
        assert res_sec.status_code == 200
        assert "switch_audits" in res_sec.json()

        # 5. Rescan
        res_rescan = client.post("/api/v1/ipam/dhcp/rescan")
        assert res_rescan.status_code == 200
        assert res_rescan.json()["status"] == "success"
    finally:
        app.dependency_overrides.pop(require_viewer, None)

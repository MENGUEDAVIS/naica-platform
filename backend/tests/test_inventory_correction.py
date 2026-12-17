"""
Tests unitaires et d'intégration pour Chantier A :
Correction d'Inventaire & Détection Serveurs Multi-NIC.
"""

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from api.inventory_correction_routes import router as inv_corr_router
from api.rest import require_operator, require_viewer
from naica.analyze.inventory_correction import (
    build_inventory_correction_overview,
    confirm_multi_nic_binding,
    detect_multi_nic_servers,
    ensure_inventory_correction_tables,
    promote_host_to_server,
    retire_device,
)
from naica.database import db


def _reset_tables() -> None:
    """Nettoie les tables utilisées par les tests pour une isolation complète."""
    with db.get_conn() as conn:
        for tbl in ("server_nic_bindings", "configs", "devices", "fortigate_snapshots"):
            try:
                conn.execute(f"DELETE FROM {tbl}")
            except Exception:
                pass
        conn.commit()


@pytest.fixture(autouse=True)
def _clean_db():
    ensure_inventory_correction_tables()
    _reset_tables()
    yield
    _reset_tables()


def _seed_bonaberi_switches():
    """Crée deux switches Bonaberi (SW-BNA-SRV1 et SW-BNA-SRV2) avec ARP & tables MAC réalistes."""
    sw1 = db.upsert_device({
        "hostname": "SW-BNA-SRV1",
        "ip": "10.68.0.251",
        "site": "Bonaberi",
        "role": "core",
        "is_online": 1,
    })
    sw2 = db.upsert_device({
        "hostname": "SW-BNA-SRV2",
        "ip": "10.68.0.252",
        "site": "Bonaberi",
        "role": "access",
        "is_online": 1,
    })

    # ARP sur SW1 (L3) + MACs réparties sur SW1 et SW2 pour tester la redondance multi-switch
    db.insert_config(
        device_id=sw1,
        running_config="hostname SW-BNA-SRV1\n!\n",
        extra_shows={
            "show_ip_arp": (
                "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n"
                "Internet  10.68.0.7               0   6cfe.549e.d545  ARPA   Vlan10\n"
                "Internet  10.68.0.15              0   6cfe.549e.d546  ARPA   Vlan10\n"
                "Internet  10.68.0.12              0   e41f.1345.0c8a  ARPA   Vlan10\n"
                "Internet  10.68.0.12              1   e41f.1345.0c88  ARPA   Vlan10\n"
                "Internet  10.68.0.20              0   0050.56aa.1122  ARPA   Vlan10\n"
                "Internet  10.68.10.55             0   aabb.ccdd.eeff  ARPA   Vlan20\n"
            ),
            "show_mac_table": (
                "Vlan    Mac Address       Type        Ports\n"
                "  10    6cfe.549e.d545    DYNAMIC     Gi1/0/7\n"
                "  10    e41f.1345.0c8a    DYNAMIC     Gi1/0/12\n"
                "  10    0050.56aa.1122    DYNAMIC     Gi1/0/20\n"
                "  20    aabb.ccdd.eeff    DYNAMIC     Gi1/0/30\n"
            ),
        },
    )
    db.insert_config(
        device_id=sw2,
        running_config="hostname SW-BNA-SRV2\n!\n",
        extra_shows={
            "show_mac_table": (
                "Vlan    Mac Address       Type        Ports\n"
                "  10    6cfe.549e.d546    DYNAMIC     Gi1/0/15\n"
                "  10    e41f.1345.0c88    DYNAMIC     Gi1/0/12\n"
            ),
        },
    )
    return sw1, sw2


# ---------------------------------------------------------------------------
# 1. Détection MACs consécutives (6cfe.549e.d545 + 6cfe.549e.d546)
# ---------------------------------------------------------------------------

def test_consecutive_mac_detection():
    _seed_bonaberi_switches()
    # 10.68.0.7 est un serveur connu, 10.68.0.15 n'est pas encore inventorié
    db.upsert_device({
        "hostname": "CMACADLA-DATA1",
        "ip": "10.68.0.7",
        "site": "Bonaberi",
        "role": "server",
        "is_online": 1,
    })

    clusters = detect_multi_nic_servers()
    consec = [c for c in clusters if c["detection_reason"] == "CONSECUTIVE_MAC_DUAL_PORT"]
    assert len(consec) == 1

    c = consec[0]
    assert c["primary_hostname"] == "CMACADLA-DATA1"
    assert c["primary_ip"] == "10.68.0.7"
    assert c["site"] == "Bonaberi"
    assert c["redundant_switches"] is True
    assert c["confirmed"] is False

    nic_ips = {n["ip"] for n in c["nics"]}
    nic_macs = {n["mac"] for n in c["nics"]}
    assert nic_ips == {"10.68.0.7", "10.68.0.15"}
    assert nic_macs == {"6cfe.549e.d545", "6cfe.549e.d546"}

    nic_7 = next(n for n in c["nics"] if n["ip"] == "10.68.0.7")
    nic_15 = next(n for n in c["nics"] if n["ip"] == "10.68.0.15")
    assert nic_7["in_inventory"] is True
    assert nic_7["role"] == "server"
    assert nic_7["switch"] == "SW-BNA-SRV1"
    assert nic_15["in_inventory"] is False
    assert nic_15["switch"] == "SW-BNA-SRV2"


# ---------------------------------------------------------------------------
# 2. Détection même IP sur 2 MACs (NIC teaming / redondance)
# ---------------------------------------------------------------------------

def test_same_ip_dual_mac_teaming_detection():
    _seed_bonaberi_switches()
    db.upsert_device({
        "hostname": "CMACADLAAPP1",
        "ip": "10.68.0.12",
        "site": "Bonaberi",
        "role": "server",
        "is_online": 1,
    })

    clusters = detect_multi_nic_servers()
    teaming = [c for c in clusters if c["detection_reason"] == "SAME_IP_MULTI_MAC_TEAMING"]
    assert len(teaming) == 1

    c = teaming[0]
    assert c["primary_hostname"] == "CMACADLAAPP1"
    assert c["primary_ip"] == "10.68.0.12"
    assert c["redundant_switches"] is True
    assert len(c["nics"]) == 2
    assert {n["mac"] for n in c["nics"]} == {"e41f.1345.0c8a", "e41f.1345.0c88"}
    assert {n["switch"] for n in c["nics"]} == {"SW-BNA-SRV1", "SW-BNA-SRV2"}


# ---------------------------------------------------------------------------
# 3. Vue d'ensemble : serveurs inactifs, actifs et candidats hors inventaire
# ---------------------------------------------------------------------------

def test_overview_stale_active_and_unregistered_candidates():
    _seed_bonaberi_switches()
    # Serveurs actifs
    db.upsert_device({
        "hostname": "CMACADLA-DATA1",
        "ip": "10.68.0.7",
        "site": "Bonaberi",
        "role": "server",
        "is_online": 1,
    })
    db.upsert_device({
        "hostname": "CMACADLAAPP1",
        "ip": "10.68.0.12",
        "site": "Bonaberi",
        "role": "server",
        "is_online": 1,
    })
    # Serveurs fantômes / hors ligne sans trace ARP/MAC
    db.upsert_device({
        "hostname": "MSG2",
        "ip": "10.68.0.4",
        "site": "Bonaberi",
        "role": "server",
        "is_online": 0,
    })
    db.upsert_device({
        "hostname": "GLPI-CMA",
        "ip": "10.68.0.13",
        "site": "Bonaberi",
        "role": "server",
        "is_online": 0,
    })

    overview = build_inventory_correction_overview()

    # Serveurs inactifs
    stale_hosts = {s["hostname"] for s in overview["stale_or_offline_servers"]}
    assert stale_hosts == {"MSG2", "GLPI-CMA"}
    for s in overview["stale_or_offline_servers"]:
        assert s["arp_seen"] is False
        assert s["recommendation"]

    # Serveurs actifs
    active_hosts = {s["hostname"] for s in overview["active_servers"]}
    assert active_hosts == {"CMACADLA-DATA1", "CMACADLAAPP1"}

    # Candidats hors inventaire : 10.68.0.15 (MAC consécutive + plage Bonaberi) et 10.68.0.20 (plage Bonaberi)
    # 10.68.10.55 (PC hors plage) ne doit PAS apparaître
    cand_ips = {c["ip"] for c in overview["unregistered_server_candidates"]}
    assert "10.68.0.15" in cand_ips
    assert "10.68.0.20" in cand_ips
    assert "10.68.10.55" not in cand_ips

    cand_15 = next(c for c in overview["unregistered_server_candidates"] if c["ip"] == "10.68.0.15")
    assert cand_15["related_server"] == "CMACADLA-DATA1"

    # Compteurs summary
    summary = overview["summary"]
    assert summary["active_servers"] == 2
    assert summary["stale_servers"] == 2
    assert summary["multi_nic_clusters"] == 2
    assert summary["unregistered_candidates"] == 2


# ---------------------------------------------------------------------------
# 4. Actions d'écriture : promote_host_to_server, confirm_multi_nic_binding, retire_device
# ---------------------------------------------------------------------------

def test_promote_host_to_server():
    dev = promote_host_to_server(
        ip="10.68.0.15",
        hostname="CMACADLA-DATA1-NIC2",
        site="Bonaberi",
        snmp_enabled=True,
        snmp_community="public-srv",
        note="Promu depuis IPAM",
    )
    assert dev["hostname"] == "CMACADLA-DATA1-NIC2"
    assert dev["ip"] == "10.68.0.15"
    assert dev["site"] == "Bonaberi"
    assert dev["role"] == "server"
    assert dev["snmp_enabled"] in (1, True)
    assert dev["snmp_community"] == "public-srv"
    assert dev["note"] == "Promu depuis IPAM"


def test_confirm_multi_nic_binding_and_manual_binding():
    _seed_bonaberi_switches()
    db.upsert_device({
        "hostname": "CMACADLA-DATA1",
        "ip": "10.68.0.7",
        "site": "Bonaberi",
        "role": "server",
        "is_online": 1,
    })

    res = confirm_multi_nic_binding(
        server_hostname="CMACADLA-DATA1",
        primary_ip="10.68.0.7",
        nics=[
            {
                "ip": "10.68.0.7",
                "mac": "6cfe.549e.d545",
                "switch": "SW-BNA-SRV1",
                "port": "Gi1/0/7",
                "vlan": "10",
                "detected_via": "CONSECUTIVE_MAC_DUAL_PORT",
            },
            {
                "ip": "10.68.0.15",
                "mac": "6cfe.549e.d546",
                "switch": "SW-BNA-SRV2",
                "port": "Gi1/0/15",
                "vlan": "10",
                "detected_via": "CONSECUTIVE_MAC_DUAL_PORT",
            },
        ],
    )
    assert res["ok"] is True
    assert res["nics_saved"] == 2

    # Liaison manuelle pour un serveur non observé dans IPAM
    confirm_multi_nic_binding(
        server_hostname="SRV-BACKUP-MANUEL",
        primary_ip="10.68.0.30",
        nics=[
            {"ip": "10.68.0.30", "mac": "aa11.bb22.cc33", "switch": "SW-BNA-SRV1", "port": "Gi1/0/1"},
            {"ip": "10.68.0.31", "mac": "aa11.bb22.cc34", "switch": "SW-BNA-SRV2", "port": "Gi1/0/1"},
        ],
    )

    clusters = detect_multi_nic_servers()
    by_host = {c["primary_hostname"]: c for c in clusters}
    assert by_host["CMACADLA-DATA1"]["confirmed"] is True
    assert by_host["SRV-BACKUP-MANUEL"]["detection_reason"] == "MANUAL_BINDING"
    assert by_host["SRV-BACKUP-MANUEL"]["confirmed"] is True
    assert by_host["SRV-BACKUP-MANUEL"]["redundant_switches"] is True


def test_retire_device():
    dev_id = db.upsert_device({
        "hostname": "MSG2",
        "ip": "10.68.0.4",
        "site": "Bonaberi",
        "role": "server",
        "is_online": 0,
        "note": "Ancien serveur de messagerie",
    })

    retired = retire_device(dev_id, reason="Serveur décommissionné")
    assert retired["role"] == "retired"
    assert "Ancien serveur de messagerie" in retired["note"]
    assert "Serveur décommissionné" in retired["note"]

    # Ne doit plus apparaître dans stale_or_offline_servers ni active_servers
    overview = build_inventory_correction_overview()
    assert all(s["hostname"] != "MSG2" for s in overview["stale_or_offline_servers"])
    assert all(s["hostname"] != "MSG2" for s in overview["active_servers"])

    with pytest.raises(ValueError):
        retire_device(999999)


# ---------------------------------------------------------------------------
# 5. Routes REST (/api/v1/inventory-correction/*)
# ---------------------------------------------------------------------------

def _make_client() -> TestClient:
    app = FastAPI()
    app.include_router(inv_corr_router)
    app.dependency_overrides[require_viewer] = lambda: {"username": "viewer", "role": "viewer"}
    app.dependency_overrides[require_operator] = lambda: {"username": "ops", "role": "operator"}
    return TestClient(app)


def test_rest_routes_end_to_end():
    _seed_bonaberi_switches()
    db.upsert_device({
        "hostname": "CMACADLA-DATA1",
        "ip": "10.68.0.7",
        "site": "Bonaberi",
        "role": "server",
        "is_online": 1,
    })
    msg2_id = db.upsert_device({
        "hostname": "MSG2",
        "ip": "10.68.0.4",
        "site": "Bonaberi",
        "role": "server",
        "is_online": 0,
    })

    client = _make_client()

    # GET /overview
    r_ov = client.get("/api/v1/inventory-correction/overview")
    assert r_ov.status_code == 200
    ov = r_ov.json()
    assert ov["summary"]["stale_servers"] == 1
    assert ov["summary"]["multi_nic_clusters"] >= 1

    # GET /multi-nic
    r_mn = client.get("/api/v1/inventory-correction/multi-nic")
    assert r_mn.status_code == 200
    mn = r_mn.json()
    assert mn["count"] == len(mn["clusters"])
    assert any(c["primary_hostname"] == "CMACADLA-DATA1" for c in mn["clusters"])

    # POST /promote-server
    r_prom = client.post(
        "/api/v1/inventory-correction/promote-server",
        json={
            "ip": "10.68.0.15",
            "hostname": "CMACADLA-DATA1-NIC2",
            "site": "Bonaberi",
            "snmp_enabled": True,
            "snmp_community": "naica-ro",
        },
    )
    assert r_prom.status_code == 200
    assert r_prom.json()["ok"] is True
    assert r_prom.json()["device"]["role"] == "server"

    # POST /link-nics
    r_link = client.post(
        "/api/v1/inventory-correction/link-nics",
        json={
            "server_hostname": "CMACADLA-DATA1",
            "primary_ip": "10.68.0.7",
            "nics": [
                {"ip": "10.68.0.7", "mac": "6cfe.549e.d545", "switch": "SW-BNA-SRV1", "port": "Gi1/0/7"},
                {"ip": "10.68.0.15", "mac": "6cfe.549e.d546", "switch": "SW-BNA-SRV2", "port": "Gi1/0/15"},
            ],
        },
    )
    assert r_link.status_code == 200
    assert r_link.json()["confirmed"] is True
    assert r_link.json()["nics_saved"] == 2

    # POST /retire-device
    r_ret = client.post(
        "/api/v1/inventory-correction/retire-device",
        json={"device_id": msg2_id, "reason": "Hors service vérifié"},
    )
    assert r_ret.status_code == 200
    assert r_ret.json()["device"]["role"] == "retired"

    # POST /retire-device inexistant -> 404
    r_404 = client.post(
        "/api/v1/inventory-correction/retire-device",
        json={"device_id": 999999, "reason": "Test"},
    )
    assert r_404.status_code == 404

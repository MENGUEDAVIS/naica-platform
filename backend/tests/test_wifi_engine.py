"""
Suite de tests unitaires pour l'infrastructure Wi-Fi & Bornes d'Accès (APs) NAICA.

Couvre :
  - Détection des APs sur switchs PoE (Cisco Aironet / Catalyst AP, FortiAP, CDP, LLDP, MAC/ARP).
  - Validation de chaque champ obligatoire spécifié dans la charte technique.
  - Calcul et agrégation des métriques de synthèse Wi-Fi.
  - Robustesse sur base vide et sites sans borne mesurée (statut UNKNOWN propre, zéro crash).
  - Détection déterministe de la saturation de puissance PoE.
  - Fonctionnement des routes API (/api/v1/wifi/infrastructure et /api/v1/wifi/summary) avec RBAC.
"""

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient

from api.server import app
from naica import auth as naica_auth
from naica.analyze.wifi_engine import (
    discover_wifi_infrastructure,
    get_wifi_summary_metrics,
    _parse_cdp_neighbors,
    _parse_lldp_neighbors,
    _is_poe_switch,
    _get_poe_budget,
)
from naica.database import db

PROD_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "naica.db"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def auth_headers():
    """Crée un utilisateur viewer/admin et génère un jeton valide pour les tests d'API."""
    db.init_db()
    naica_auth.ensure_default_admin()
    token = naica_auth.open_session("admin", "admin")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def mock_wifi_db(tmp_path):
    """Crée une base de données de test isolée avec un parc réseau multi-site complet."""
    db_file = tmp_path / "mock_wifi_naica.db"
    conn = sqlite3.connect(db_file)
    conn.execute("""
        CREATE TABLE devices (
            id INTEGER PRIMARY KEY,
            hostname TEXT UNIQUE,
            ip TEXT,
            site TEXT,
            role TEXT,
            model TEXT,
            is_online BOOLEAN
        )
    """)
    conn.execute("""
        CREATE TABLE configs (
            id INTEGER PRIMARY KEY,
            device_id INTEGER,
            running_config TEXT,
            show_version TEXT,
            show_trunk TEXT,
            show_vlan TEXT,
            show_stp TEXT,
            checksum TEXT,
            extra_shows TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE fortigate_snapshots (
            id INTEGER PRIMARY KEY,
            hostname TEXT,
            site TEXT,
            host_ip TEXT,
            data TEXT
        )
    """)

    # 1. Switch PoE à Bonabéri
    conn.execute(
        "INSERT INTO devices (id, hostname, ip, site, role, model, is_online) "
        "VALUES (1, 'CM0401PoE01', '10.68.0.241', 'Bonaberi', 'poe', 'WS-C2960X-24PS-L', 1)"
    )
    # 2. Switch PoE à Beach
    conn.execute(
        "INSERT INTO devices (id, hostname, ip, site, role, model, is_online) "
        "VALUES (2, 'CMO401PoEBCH1', '10.68.30.247', 'Beach', 'poe', 'WS-C2960X-24PS-L', 1)"
    )
    # 3. Switch d'accès standard sans AP à Bertoua
    conn.execute(
        "INSERT INTO devices (id, hostname, ip, site, role, model, is_online) "
        "VALUES (3, 'CMACABTANET1', '10.68.40.252', 'Bertoua', 'access', 'C1000-24P-4X-L', 1)"
    )

    # Tables MAC sur CM0401PoE01 : 2 FortiAPs connectés sur Gi1/0/1 et Gi1/0/2
    mac_tbl_bna = """
VLAN   Mac Address       Type       Ports
----   -----------       --------   -----
   9   7818.ecae.13b8    DYNAMIC    Gi1/0/1
   9   7818.ecae.9ef8    DYNAMIC    Gi1/0/2
   1   0000.0c07.ac00    DYNAMIC    Gi1/0/24
"""
    # CDP sur CMO401PoEBCH1 : 1 Cisco Aironet connecté sur Gi1/0/5
    cdp_bch = """
-------------------------
Device ID: AP-BCH-01.cisco.corp
Entry address(es): 
  IP address: 10.68.32.10
Platform: cisco AIR-AP2802I-E-K9,  Capabilities: Trans-Bridge Host
Interface: GigabitEthernet1/0/5,  Port ID (outgoing port): GigabitEthernet0
Holdtime : 140 sec
-------------------------
"""
    vlan_show = """
1    default                          active    Gi1/0/24
9    HARDWARE-MGMT                    active    Gi1/0/1, Gi1/0/2
"""

    extra_bna = json.dumps({"show_mac_table": mac_tbl_bna})
    conn.execute(
        "INSERT INTO configs (device_id, running_config, show_vlan, extra_shows) "
        "VALUES (1, 'hostname CM0401PoE01', ?, ?)",
        (vlan_show, extra_bna)
    )

    extra_bch = json.dumps({"show_cdp_neighbors": cdp_bch})
    conn.execute(
        "INSERT INTO configs (device_id, running_config, show_vlan, extra_shows) "
        "VALUES (2, 'hostname CMO401PoEBCH1', ?, ?)",
        (vlan_show, extra_bch)
    )

    # FortiGate snapshots avec SSIDs et ARP
    fgt_bna_data = json.dumps({
        "interfaces": [
            {"name": "WIFI_CFAO", "ip": "10.68.8.254", "cidr": "10.68.8.0/24", "vlan_id": 8},
            {"name": "WIFI_CFAO_GUEST", "ip": "192.168.253.254", "cidr": "192.168.253.0/24", "vlan_id": 253},
        ],
        "arp": [
            {"ip": "10.68.3.135", "mac": "7818.ecae.13b8", "interface": "port5"},
            {"ip": "10.68.3.142", "mac": "7818.ecae.9ef8", "interface": "port5"},
        ]
    })
    conn.execute(
        "INSERT INTO fortigate_snapshots (hostname, site, host_ip, data) VALUES ('FGT-BONABERI', 'Bonaberi', '10.68.0.254', ?)",
        (fgt_bna_data,)
    )

    fgt_bch_data = json.dumps({
        "interfaces": [
            {"name": "WIFI_CFAO", "ip": "10.68.32.254", "cidr": "10.68.32.0/24", "vlan_id": 32},
            {"name": "WIFI_CFAO_GUEST", "ip": "192.168.253.254", "cidr": "192.168.253.0/24", "vlan_id": 253},
        ],
        "arp": []
    })
    conn.execute(
        "INSERT INTO fortigate_snapshots (hostname, site, host_ip, data) VALUES ('FGT-BEACH', 'Beach', '10.68.30.254', ?)",
        (fgt_bch_data,)
    )

    conn.commit()
    conn.close()
    return str(db_file)


# ---------------------------------------------------------------------------
# 1. Tests Détection APs sur Switchs PoE & Conformité Spécifications
# ---------------------------------------------------------------------------

def test_discover_wifi_infrastructure_mocked(mock_wifi_db):
    """Vérifie la détection et les champs obligatoires sur le jeu de test mocké."""
    infra = discover_wifi_infrastructure(db_path=mock_wifi_db)
    assert isinstance(infra, dict)
    aps = infra["access_points"]
    assert len(aps) == 3  # 2 FortiAPs à Bonaberi + 1 Cisco AP à Beach

    # Vérification des bornes de Bonabéri (FortiAPs sur CM0401PoE01)
    bna_aps = [a for a in aps if a["site"] == "Bonaberi"]
    assert len(bna_aps) == 2
    for ap in bna_aps:
        assert ap["connected_switch"] == "CM0401PoE01"
        assert ap["connected_port"] in ("Gi1/0/1", "Gi1/0/2")
        assert ap["poe_status"] == "DELIVERING"
        assert ap["power_watts"] == 15.4
        assert ap["model"] == "FortiAP 231F"
        assert ap["status"] == "ONLINE"
        assert "WIFI_CFAO" in ap["ssids_broadcast"]
        assert "WIFI_CFAO_GUEST" in ap["ssids_broadcast"]

    # Vérification de la borne Cisco Aironet de Beach
    bch_aps = [a for a in aps if a["site"] == "Beach"]
    assert len(bch_aps) == 1
    cisco_ap = bch_aps[0]
    assert cisco_ap["ap_name"] == "AP-BCH-01"
    assert cisco_ap["connected_switch"] == "CMO401PoEBCH1"
    assert cisco_ap["connected_port"] == "Gi1/0/5"
    assert cisco_ap["ip_address"] == "10.68.32.10"
    assert "2802" in cisco_ap["model"]
    assert cisco_ap["poe_status"] == "DELIVERING"
    assert cisco_ap["status"] == "ONLINE"


def test_discover_wifi_infrastructure_prod_db():
    """Vérifie la découverte sur la base de données réelle data/naica.db si présente."""
    if not PROD_DB_PATH.exists():
        pytest.skip("Base de production data/naica.db non trouvée")

    infra = discover_wifi_infrastructure(db_path=str(PROD_DB_PATH))
    assert infra["total_aps"] >= 30
    assert infra["total_poe_switches"] >= 10
    assert infra["online_aps"] >= 30

    poe_switches = {sw["hostname"] for sw in infra["poe_switches"]}
    for expected_poe in ("CM0401PoE01", "CM0401PoE02", "CMO401PoEBCH1", "CMO401PoEBCH2"):
        assert expected_poe in poe_switches


# ---------------------------------------------------------------------------
# 2. Tests Calcul des Métriques de Synthèse Wi-Fi
# ---------------------------------------------------------------------------

def test_get_wifi_summary_metrics(mock_wifi_db):
    """Vérifie le calcul exhaustif des métriques de synthèse."""
    metrics = get_wifi_summary_metrics(db_path=mock_wifi_db)

    assert metrics["total_aps"] == 3
    assert metrics["online_aps"] == 3
    assert metrics["offline_aps"] == 0
    assert metrics["degraded_aps"] == 0
    assert metrics["total_poe_switches"] == 3
    assert metrics["saturated_poe_switches"] == 0
    assert metrics["total_power_watts"] == round(3 * 15.4, 1)

    assert "Bonaberi" in metrics["by_site"]
    assert metrics["by_site"]["Bonaberi"]["total_aps"] == 2
    assert metrics["by_site"]["Bonaberi"]["status"] == "ONLINE"

    assert "Beach" in metrics["by_site"]
    assert metrics["by_site"]["Beach"]["total_aps"] == 1
    assert metrics["by_site"]["Beach"]["status"] == "ONLINE"

    # Vérification du site sans borne : statut UNKNOWN
    assert "Bertoua" in metrics["by_site"]
    assert metrics["by_site"]["Bertoua"]["total_aps"] == 0
    assert metrics["by_site"]["Bertoua"]["status"] == "UNKNOWN"


# ---------------------------------------------------------------------------
# 3. Robustesse & Respect de la Charte NAICA (Statut UNKNOWN, pas de crash)
# ---------------------------------------------------------------------------

def test_robustness_empty_database(tmp_path):
    """Vérifie le comportement sans crash sur une base SQLite complètement vide."""
    empty_db = tmp_path / "empty_test.db"
    conn = sqlite3.connect(empty_db)
    conn.execute("CREATE TABLE devices (id INTEGER PRIMARY KEY, hostname TEXT, ip TEXT, site TEXT, role TEXT, model TEXT, is_online BOOLEAN)")
    conn.execute("CREATE TABLE configs (id INTEGER PRIMARY KEY, device_id INTEGER, running_config TEXT, show_version TEXT, show_trunk TEXT, show_vlan TEXT, show_stp TEXT, checksum TEXT, extra_shows TEXT)")
    conn.commit()
    conn.close()

    infra = discover_wifi_infrastructure(db_path=str(empty_db))
    assert infra["total_aps"] == 0
    assert infra["online_aps"] == 0
    assert infra["offline_aps"] == 0
    assert infra["total_poe_switches"] == 0
    assert infra["access_points"] == []

    metrics = get_wifi_summary_metrics(db_path=str(empty_db))
    assert metrics["total_aps"] == 0
    assert metrics["saturated_poe_switches"] == 0
    assert metrics["total_power_watts"] == 0.0


def test_robustness_site_without_any_measured_ap(tmp_path):
    """Vérifie qu'un site sans AP mesuré reporte un statut UNKNOWN propre, conformément à la charte."""
    custom_db = tmp_path / "unmeasured_site.db"
    conn = sqlite3.connect(custom_db)
    conn.execute("CREATE TABLE devices (id INTEGER PRIMARY KEY, hostname TEXT, ip TEXT, site TEXT, role TEXT, model TEXT, is_online BOOLEAN)")
    conn.execute("CREATE TABLE configs (id INTEGER PRIMARY KEY, device_id INTEGER, running_config TEXT, show_version TEXT, show_trunk TEXT, show_vlan TEXT, show_stp TEXT, checksum TEXT, extra_shows TEXT)")
    conn.execute("INSERT INTO devices VALUES (1, 'SW-ISOLATED', '10.10.10.1', 'Ngaoundere', 'access', 'WS-C2960-24TC-L', 1)")
    conn.commit()
    conn.close()

    infra = discover_wifi_infrastructure(db_path=str(custom_db))
    summary = infra["site_summary"]
    assert "Ngaoundere" in summary
    assert summary["Ngaoundere"]["total_aps"] == 0
    assert summary["Ngaoundere"]["status"] == "UNKNOWN"

    metrics = get_wifi_summary_metrics(db_path=str(custom_db))
    assert metrics["by_site"]["Ngaoundere"]["status"] == "UNKNOWN"


# ---------------------------------------------------------------------------
# 4. Tests Parsers CDP / LLDP Unitaire
# ---------------------------------------------------------------------------

def test_parse_cdp_neighbors_unit():
    """Vérifie le parsing unitaire CDP d'un AP Cisco avec Capabilities Trans-Bridge/Host."""
    cdp_text = """
-------------------------
Device ID: AIR-AP2802I-LAB
Entry address(es): 
  IP address: 10.68.8.88
Platform: cisco AIR-AP2802I-E-K9,  Capabilities: Trans-Bridge Host
Interface: GigabitEthernet1/0/3,  Port ID (outgoing port): GigabitEthernet0
Holdtime : 120 sec
-------------------------
"""
    aps = _parse_cdp_neighbors(cdp_text, "CM0401PoE01", "Bonaberi")
    assert len(aps) == 1
    ap = aps[0]
    assert ap["ap_name"] == "AIR-AP2802I-LAB"
    assert ap["ip_address"] == "10.68.8.88"
    assert ap["connected_port"] == "Gi1/0/3"
    assert ap["model"] == "AIR-AP2802I-E-K9"
    assert ap["poe_status"] == "DELIVERING"


def test_parse_lldp_neighbors_unit():
    """Vérifie le parsing unitaire LLDP d'un FortiAP."""
    lldp_text = """
------------------------------------------------
Local Intf: Gi1/0/4
Chassis id: 8080.2c72.1ab0
Port id: port1
Port Description: FortiAP 231F Port 1
System Name: FAP231F-BFX-01
System Description: FortiAP-231F v7.4

Time remaining: 95 seconds
System Capabilities: B,W
Enabled Capabilities: W
Management Addresses:
    IP: 10.68.15.3
------------------------------------------------
"""
    aps = _parse_lldp_neighbors(lldp_text, "CMACABFXNET1", "Bafoussam")
    assert len(aps) == 1
    ap = aps[0]
    assert ap["ap_name"] == "FAP231F-BFX-01"
    assert ap["mac_address"] == "8080.2c72.1ab0"
    assert ap["connected_port"] == "Gi1/0/4"
    assert ap["model"] == "FortiAP 231F"


# ---------------------------------------------------------------------------
# 5. Tests Détection de Saturation de Puissance PoE
# ---------------------------------------------------------------------------

def test_poe_switch_saturation_detection(tmp_path):
    """Vérifie la détection de saturation quand la puissance allouée dépasse le budget."""
    db_file = tmp_path / "poe_sat.db"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE devices (id INTEGER PRIMARY KEY, hostname TEXT, ip TEXT, site TEXT, role TEXT, model TEXT, is_online BOOLEAN)")
    conn.execute("CREATE TABLE configs (id INTEGER PRIMARY KEY, device_id INTEGER, running_config TEXT, show_version TEXT, show_trunk TEXT, show_vlan TEXT, show_stp TEXT, checksum TEXT, extra_shows TEXT)")
    conn.execute("CREATE TABLE fortigate_snapshots (id INTEGER PRIMARY KEY, hostname TEXT, site TEXT, host_ip TEXT, data TEXT)")

    # Switch C1000 avec budget de 195W
    conn.execute("INSERT INTO devices VALUES (1, 'SW-SAT-01', '10.1.1.1', 'SiteA', 'poe', 'C1000-24P-4X-L', 1)")

    # 14 bornes consommant 15.4W chacune = 215.6W > 195W budget
    entries = []
    for i in range(1, 15):
        entries.append(f"""
-------------------------
Device ID: AP-SAT-{i:02d}
Platform: cisco AIR-AP2802I-E-K9,  Capabilities: Trans-Bridge Host
Interface: GigabitEthernet1/0/{i},  Port ID: GigabitEthernet0
IP address: 10.1.2.{i}
-------------------------
""")

    conn.execute(
        "INSERT INTO configs (device_id, extra_shows) VALUES (1, ?)",
        (json.dumps({"show_cdp_neighbors": "\n".join(entries)}),)
    )
    conn.commit()
    conn.close()

    infra = discover_wifi_infrastructure(db_path=str(db_file))
    poe_sw = next(sw for sw in infra["poe_switches"] if sw["hostname"] == "SW-SAT-01")
    assert poe_sw["is_saturated"] is True
    assert poe_sw["allocated_watts"] > poe_sw["budget_watts"]

    metrics = get_wifi_summary_metrics(db_path=str(db_file))
    assert metrics["saturated_poe_switches"] == 1
    assert "SW-SAT-01" in metrics["saturated_poe_switch_names"]


# ---------------------------------------------------------------------------
# 6. Tests Endpoints API (/api/v1/wifi/infrastructure & /summary)
# ---------------------------------------------------------------------------

def test_api_wifi_endpoints_unauthorized():
    """Vérifie que l'accès sans jeton d'authentification est rejeté (HTTP 401)."""
    client = TestClient(app)
    r1 = client.get("/api/v1/wifi/infrastructure")
    assert r1.status_code == 401
    r2 = client.get("/api/v1/wifi/summary")
    assert r2.status_code == 401


def test_api_wifi_infrastructure_endpoint(auth_headers):
    """Vérifie la route GET /api/v1/wifi/infrastructure avec jeton authentifié."""
    client = TestClient(app)
    response = client.get("/api/v1/wifi/infrastructure", headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    assert "access_points" in body
    assert "poe_switches" in body
    assert "wifi_vlans" in body
    assert "site_summary" in body
    assert isinstance(body["total_aps"], int)


def test_api_wifi_infrastructure_site_filter(auth_headers):
    """Vérifie le filtre ?site=Bonaberi sur GET /api/v1/wifi/infrastructure."""
    client = TestClient(app)
    response = client.get("/api/v1/wifi/infrastructure?site=Bonaberi", headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    assert isinstance(body["access_points"], list)
    for ap in body["access_points"]:
        assert ap["site"].lower() == "bonaberi"


def test_api_wifi_summary_endpoint(auth_headers):
    """Vérifie la route GET /api/v1/wifi/summary avec jeton authentifié."""
    client = TestClient(app)
    response = client.get("/api/v1/wifi/summary", headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    assert "total_aps" in body
    assert "online_aps" in body
    assert "offline_aps" in body
    assert "by_site" in body
    assert "total_poe_switches" in body
    assert "total_power_watts" in body

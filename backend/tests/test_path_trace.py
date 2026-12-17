"""
Tests unitaires pour le moteur de Path Trace dynamique (Hop-by-Hop L2/L3/SD-WAN).

Vérifie :
1. Trajet intra-site (deux hôtes sur le même site ou même switch).
2. Trajet inter-site (Bonabéri -> Beach via FortiGate et IPsec SD-WAN).
3. Gestion des erreurs et adresses inconnues (validation gracieuse, aucune exception).
4. Exposition API REST (/api/v1/topology/path-trace).
5. Respect strict de la règle d'or NAICA (statut UP/INFERRED/UNKNOWN et niveaux de confiance).
"""

import json
import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient

from naica.analyze.path_trace import trace_path
from api.path_trace_routes import build_router


def _create_synthetic_test_db(db_path: Path):
    """Initialise une base SQLite de test avec un environnement complet multi-sites."""
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA foreign_keys = OFF")

    # Schéma minimal
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hostname TEXT NOT NULL UNIQUE,
            ip TEXT NOT NULL,
            site TEXT NOT NULL,
            role TEXT,
            model TEXT,
            ios_version TEXT,
            serial TEXT,
            protocol TEXT DEFAULT 'ssh',
            is_reachable BOOLEAN DEFAULT 1,
            is_online BOOLEAN DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS configs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER NOT NULL,
            collected_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            observed_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            running_config TEXT,
            show_version TEXT,
            show_trunk TEXT,
            show_vlan TEXT,
            show_stp TEXT,
            extra_shows TEXT
        );

        CREATE TABLE IF NOT EXISTS fortigate_snapshots (
            hostname TEXT PRIMARY KEY,
            site TEXT,
            host_ip TEXT,
            collected_at DATETIME,
            ok INTEGER DEFAULT 1,
            errors TEXT,
            data TEXT
        );
    """)

    # 1. Équipements de Bonabéri
    conn.executemany("""
        INSERT INTO devices (id, hostname, ip, site, role, is_reachable, is_online)
        VALUES (?, ?, ?, ?, ?, 1, 1)
    """, [
        (1, "BONA-ACC01", "10.68.0.11", "Bonaberi", "access"),
        (2, "BONA-ACC02", "10.68.0.12", "Bonaberi", "access"),
        (3, "BONA-CORE01", "10.68.0.1", "Bonaberi", "core"),
        (4, "FGT-BONABERI", "10.68.0.254", "Bonaberi", "firewall"),
        # Équipements de Beach
        (5, "BEACH-CORE01", "10.68.30.1", "Beach", "core"),
        (6, "BEACH-ACC01", "10.68.30.11", "Beach", "access"),
        (7, "FGT-BEACH", "10.68.30.254", "Beach", "firewall"),
    ])

    # 2. Configs avec CDP, Trunks, EtherChannel, ARP et MAC
    # CDP helpers
    def _cdp(rem, rip, loc_p, rem_p):
        return (f"Device ID: {rem}.cfao.local\nIP address: {rip}\nPlatform: cisco WS-C2960\n"
                f"Interface: {loc_p},  Port ID (outgoing port): {rem_p}\n-------------------------\n")

    # BONA-ACC01
    extra_bona_acc01 = {
        "show_cdp_neighbors": _cdp("BONA-CORE01", "10.68.0.1", "GigabitEthernet0/24", "GigabitEthernet1/0/1"),
        "show_mac_table": "  10    aabb.cc00.0011   DYNAMIC     Gi0/1\n",
        "show_ip_arp": "",
        "show_etherchannel": "",
    }
    trunk_bona_acc01 = "Port Mode Encapsulation Status Native vlan\nGi0/24 on 802.1q trunking 1\n"

    # BONA-ACC02 (deuxième switch sur Bonabéri pour test intra-site multi-switch)
    extra_bona_acc02 = {
        "show_cdp_neighbors": _cdp("BONA-CORE01", "10.68.0.1", "GigabitEthernet0/24", "GigabitEthernet1/0/2"),
        "show_mac_table": "  10    aabb.cc00.0012   DYNAMIC     Gi0/2\n",
        "show_ip_arp": "",
        "show_etherchannel": "",
    }
    trunk_bona_acc02 = "Port Mode Encapsulation Status Native vlan\nGi0/24 on 802.1q trunking 1\n"

    # BONA-CORE01 (Port-Channel Po1 LACP vers FortiGate ou interco)
    extra_bona_core01 = {
        "show_cdp_neighbors": (
            _cdp("BONA-ACC01", "10.68.0.11", "GigabitEthernet1/0/1", "GigabitEthernet0/24") +
            _cdp("BONA-ACC02", "10.68.0.12", "GigabitEthernet1/0/2", "GigabitEthernet0/24")
        ),
        "show_mac_table": (
            "  10    aabb.cc00.0011   DYNAMIC     Gi1/0/1\n"
            "  10    aabb.cc00.0012   DYNAMIC     Gi1/0/2\n"
            "  10    0009.0f09.0001   DYNAMIC     Po1\n"
        ),
        "show_ip_arp": (
            "Internet  10.68.0.101      1   aabb.cc00.0011  ARPA   Vlan10\n"
            "Internet  10.68.0.102      2   aabb.cc00.0012  ARPA   Vlan10\n"
        ),
        "show_etherchannel": (
            "Group  Port-channel  Protocol    Ports\n------+-------------+-----------+------\n"
            "1      Po1(SU)         LACP      Gi1/0/47(P)  Gi1/0/48(P)\n"
        ),
    }
    trunk_bona_core01 = (
        "Port Mode Encapsulation Status Native vlan\n"
        "Gi1/0/1 on 802.1q trunking 1\n"
        "Gi1/0/2 on 802.1q trunking 1\n"
        "Po1 on 802.1q trunking 1\n"
    )

    # BEACH-CORE01
    extra_beach_core01 = {
        "show_cdp_neighbors": _cdp("BEACH-ACC01", "10.68.30.11", "GigabitEthernet1/0/1", "GigabitEthernet0/24"),
        "show_mac_table": (
            "  20    aabb.cc00.0031   DYNAMIC     Gi1/0/1\n"
            "  20    0009.0f09.0002   DYNAMIC     Gi1/0/48\n"
        ),
        "show_ip_arp": (
            "Internet  10.68.30.101     1   aabb.cc00.0031  ARPA   Vlan20\n"
        ),
        "show_etherchannel": "",
    }
    trunk_beach_core01 = "Port Mode Encapsulation Status Native vlan\nGi1/0/1 on 802.1q trunking 1\n"

    # BEACH-ACC01
    extra_beach_acc01 = {
        "show_cdp_neighbors": _cdp("BEACH-CORE01", "10.68.30.1", "GigabitEthernet0/24", "GigabitEthernet1/0/1"),
        "show_mac_table": "  20    aabb.cc00.0031   DYNAMIC     Fa0/15\n",
        "show_ip_arp": "",
        "show_etherchannel": "",
    }
    trunk_beach_acc01 = "Port Mode Encapsulation Status Native vlan\nGi0/24 on 802.1q trunking 1\n"

    configs_data = [
        (1, 1, trunk_bona_acc01, json.dumps(extra_bona_acc01)),
        (2, 2, trunk_bona_acc02, json.dumps(extra_bona_acc02)),
        (3, 3, trunk_bona_core01, json.dumps(extra_bona_core01)),
        (4, 5, trunk_beach_core01, json.dumps(extra_beach_core01)),
        (5, 6, trunk_beach_acc01, json.dumps(extra_beach_acc01)),
    ]

    conn.executemany("""
        INSERT INTO configs (id, device_id, show_trunk, extra_shows)
        VALUES (?, ?, ?, ?)
    """, configs_data)

    # 3. FortiGate Snapshots avec tunnels IPsec et SD-WAN
    fgt_bona_data = {
        "device": "FGT-BONABERI",
        "site": "Bonaberi",
        "model": "FGT100F",
        "version": "v7.4.13",
        "interfaces": [
            {"name": "LAN", "ip": "10.68.0.254", "cidr": "10.68.0.0/24"},
            {"name": "wan1", "ip": "198.51.100.145", "cidr": "198.51.100.144/30"},
            {"name": "HQ1_BRANCH1", "type": "tunnel"},
        ],
        "routes": [
            {
                "prefix": "10.68.30.0/24",
                "next_hops": [{"ip": "10.252.25.1", "interface": "HQ1_BRANCH1"}],
                "protocol": "bgp",
            },
            {
                "prefix": "0.0.0.0/0",
                "next_hops": [{"ip": "198.51.100.146", "interface": "wan1"}],
                "protocol": "static",
            },
        ],
        "sdwan": {
            "enabled": True,
            "members": [{"interface": "HQ1_BRANCH1", "zone": "ZONE_SDWAN_HQ", "status": "enable"}],
        },
        "arp": [
            {"ip": "10.68.0.101", "mac": "aabb.cc00.0011", "interface": "LAN"},
            {"ip": "10.68.0.102", "mac": "aabb.cc00.0012", "interface": "LAN"},
        ],
    }

    fgt_beach_data = {
        "device": "FGT-BEACH",
        "site": "Beach",
        "model": "FGT101F",
        "version": "v7.4.13",
        "interfaces": [
            {"name": "LAN", "ip": "10.68.30.254", "cidr": "10.68.30.0/24"},
            {"name": "wan1", "ip": "197.231.134.118", "cidr": "197.231.134.116/30"},
            {"name": "HQ1_BRANCH1", "type": "tunnel"},
        ],
        "routes": [
            {
                "prefix": "10.68.0.0/24",
                "next_hops": [{"ip": "10.252.25.2", "interface": "HQ1_BRANCH1"}],
                "protocol": "bgp",
            },
            {
                "prefix": "0.0.0.0/0",
                "next_hops": [{"ip": "197.231.134.117", "interface": "wan1"}],
                "protocol": "static",
            },
        ],
        "sdwan": {
            "enabled": True,
            "members": [{"interface": "HQ1_BRANCH1", "zone": "ZONE_SDWAN_HQ", "status": "enable"}],
        },
        "arp": [
            {"ip": "10.68.30.101", "mac": "aabb.cc00.0031", "interface": "LAN"},
        ],
    }

    conn.executemany("""
        INSERT INTO fortigate_snapshots (hostname, site, host_ip, ok, data)
        VALUES (?, ?, ?, 1, ?)
    """, [
        ("FGT-BONABERI", "Bonaberi", "10.68.0.254", json.dumps(fgt_bona_data)),
        ("FGT-BEACH", "Beach", "10.68.30.254", json.dumps(fgt_beach_data)),
    ])

    conn.commit()
    conn.close()


@pytest.fixture
def synthetic_db(tmp_path: Path):
    """Fixture créant une base SQLite synthétique dédiée et nettoyée après test."""
    db_file = tmp_path / "test_synth_path_trace.db"
    _create_synthetic_test_db(db_file)
    return str(db_file)


# =============================================================================
# 1. TESTS INTRA-SITE
# =============================================================================

def test_intra_site_single_switch(synthetic_db: str):
    """Vérifie le tracé sur un seul switch lorsque l'IP source est le switch lui-même."""
    res = trace_path("10.68.0.11", "10.68.0.101", db_path=synthetic_db)
    assert res["status"] in ("SUCCESS", "PARTIAL")
    assert res["path_type"] == "intra-site"
    assert res["src_site"] == "Bonaberi"
    assert res["dst_site"] == "Bonaberi"
    assert res["total_hops"] == 1

    hop = res["hops"][0]
    assert hop["hop_number"] == 1
    assert hop["device_name"] == "BONA-ACC01"
    assert hop["status"] in ("UP", "INFERRED")
    assert hop["confidence"] >= 0.8
    assert "802.1Q" in hop["encapsulation"] or "Access" in hop["encapsulation"]


def test_intra_site_multi_switch_hop_by_hop(synthetic_db: str):
    """Vérifie le tracé entre deux hôtes sur deux switchs d'accès distincts du même site."""
    # 10.68.0.101 est sur BONA-ACC01 (Gi0/1)
    # 10.68.0.102 est sur BONA-ACC02 (Gi0/2)
    res = trace_path("10.68.0.101", "10.68.0.102", db_path=synthetic_db)
    assert res["status"] in ("SUCCESS", "PARTIAL")
    assert res["path_type"] == "intra-site"
    assert res["src_site"] == "Bonaberi"
    assert res["dst_site"] == "Bonaberi"
    assert res["total_hops"] == 3

    # Hop 1 : BONA-ACC01 (accès source)
    h1 = res["hops"][0]
    assert h1["hop_number"] == 1
    assert h1["device_name"] == "BONA-ACC01"
    assert h1["device_role"] == "access"
    assert h1["ingress_interface"] == "Gi0/1"
    assert "Gi0/24" in h1["egress_interface"]

    # Hop 2 : BONA-CORE01 (cœur / distribution transit)
    h2 = res["hops"][1]
    assert h2["hop_number"] == 2
    assert h2["device_name"] == "BONA-CORE01"
    assert h2["device_role"] == "core"

    # Hop 3 : BONA-ACC02 (accès destination)
    h3 = res["hops"][2]
    assert h3["hop_number"] == 3
    assert h3["device_name"] == "BONA-ACC02"
    assert h3["device_role"] == "access"
    assert h3["egress_interface"] == "Gi0/2"


# =============================================================================
# 2. TESTS INTER-SITES (Bonabéri -> Beach via FortiGate & IPsec)
# =============================================================================

def test_inter_site_bonaberi_to_beach(synthetic_db: str):
    """Vérifie le tracé complet de bout en bout entre Bonabéri et Beach."""
    # Source : 10.68.0.101 sur BONA-ACC01 (Bonaberi)
    # Destination : 10.68.30.101 sur BEACH-ACC01 (Beach)
    res = trace_path("10.68.0.101", "10.68.30.101", db_path=synthetic_db)

    assert res["status"] in ("SUCCESS", "PARTIAL")
    assert res["path_type"] == "inter-site"
    assert res["src_site"] == "Bonaberi"
    assert res["dst_site"] == "Beach"
    assert res["total_hops"] >= 5

    device_names = [h["device_name"] for h in res["hops"]]
    assert "BONA-ACC01" in device_names
    assert "FGT-BONABERI" in device_names
    assert "FGT-BEACH" in device_names
    assert "BEACH-ACC01" in device_names

    # Vérification du FortiGate source (tunnel IPsec sortant)
    fg_src_hop = next(h for h in res["hops"] if h["device_name"] == "FGT-BONABERI")
    assert fg_src_hop["device_role"] == "firewall"
    assert fg_src_hop["egress_interface"] == "HQ1_BRANCH1"
    assert "IPsec Tunnel (HQ1_BRANCH1)" in fg_src_hop["encapsulation"]
    assert fg_src_hop["status"] == "UP"
    assert fg_src_hop["confidence"] >= 0.9

    # Vérification du transit SD-WAN Backbone
    sdwan_hop = next(h for h in res["hops"] if h["device_role"] == "sdwan_underlay")
    assert "HQ1_BRANCH1" in sdwan_hop["ingress_interface"]
    assert "IPsec Encapsulation" in sdwan_hop["encapsulation"]

    # Vérification du FortiGate destination (décapsulation IPsec)
    fg_dst_hop = next(h for h in res["hops"] if h["device_name"] == "FGT-BEACH")
    assert fg_dst_hop["device_role"] == "firewall"
    assert fg_dst_hop["ingress_interface"] == "HQ1_BRANCH1"
    assert "IPsec Decapsulation" in fg_dst_hop["encapsulation"]
    assert fg_dst_hop["status"] == "UP"

    # Vérification de l'accès terminal à destination
    acc_dst_hop = next(h for h in res["hops"] if h["device_name"] == "BEACH-ACC01")
    assert acc_dst_hop["egress_interface"] == "Fa0/15"


# =============================================================================
# 3. TESTS GESTION DES ERREURS ET ADRESSES INCONNUES
# =============================================================================

def test_invalid_ip_addresses():
    """Vérifie le rejet gracieux sans aucune exception non rattrapée."""
    cases = [
        ("pas-une-ip", "10.68.0.1"),
        ("10.68.0.1", "999.999.999.999"),
        ("", "10.68.0.1"),
        ("10.68.0.1", ""),
        ("fe80::1", "10.68.0.1"),
    ]
    for src, dst in cases:
        res = trace_path(src, dst)
        assert res["status"] == "FAILED"
        assert res["path_type"] == "unknown"
        assert res["hops"] == []
        assert res["total_hops"] == 0
        assert res["error"] is not None
        assert isinstance(res["error"], str)
        assert len(res["warnings"]) > 0


def test_unknown_ip_address_not_in_network(synthetic_db: str):
    """Vérifie la gestion d'une adresse IP valide mais absente de la topologie."""
    res = trace_path("192.0.2.55", "10.68.0.101", db_path=synthetic_db)
    assert res["status"] == "FAILED"
    assert res["path_type"] == "unknown"
    assert res["hops"] == []
    assert "introuvable" in res["error"].lower()
    assert len(res["warnings"]) > 0


def test_unknown_destination_ip(synthetic_db: str):
    """Vérifie la gestion d'une destination inconnue."""
    res = trace_path("10.68.0.101", "198.51.100.99", db_path=synthetic_db)
    assert res["status"] == "FAILED"
    assert res["path_type"] == "unknown"
    assert res["hops"] == []
    assert "introuvable" in res["error"].lower()


# =============================================================================
# 4. TESTS RÈGLE D'OR NAICA & ATTRIBUTS DE CHAQUE SAUT
# =============================================================================

def test_golden_rule_hop_attributes(synthetic_db: str):
    """Chaque saut doit respecter scrupuleusement la structure canonique NAICA."""
    res = trace_path("10.68.0.101", "10.68.30.101", db_path=synthetic_db)
    assert res["status"] in ("SUCCESS", "PARTIAL")

    required_keys = {
        "hop_number",
        "device_name",
        "device_role",
        "ingress_interface",
        "egress_interface",
        "encapsulation",
        "status",
        "confidence",
        "evidence",
    }

    for i, hop in enumerate(res["hops"], 1):
        assert required_keys.issubset(hop.keys())
        assert hop["hop_number"] == i
        assert hop["status"] in ("UP", "DOWN", "INFERRED", "UNKNOWN")
        assert 0.0 <= hop["confidence"] <= 1.0
        assert isinstance(hop["evidence"], dict)
        assert hop["evidence"].get("state") in ("confirmed", "inferred", "declared", "unknown")


# =============================================================================
# 5. TESTS API FASTAPI ROUTE (/api/v1/topology/path-trace)
# =============================================================================

def test_api_route_path_trace(synthetic_db: str, monkeypatch):
    """Vérifie que la route API GET /api/v1/topology/path-trace fonctionne correctement."""
    from fastapi import FastAPI
    from naica.database import db

    # Monkeypatch db.DB_PATH pour pointer vers notre base synthétique
    monkeypatch.setattr(db, "DB_PATH", Path(synthetic_db))

    app = FastAPI()
    app.include_router(build_router(), prefix="/api/v1")
    client = TestClient(app)

    # Requête valide
    resp = client.get("/api/v1/topology/path-trace?src=10.68.0.101&dst=10.68.30.101")
    assert resp.status_code == 200
    data = resp.json()
    assert data["path_type"] == "inter-site"
    assert data["src_site"] == "Bonaberi"
    assert data["dst_site"] == "Beach"
    assert len(data["hops"]) >= 5

    # Requête avec IP inconnue -> 200 avec status="FAILED" (contrat gracieux)
    resp_unk = client.get("/api/v1/topology/path-trace?src=192.0.2.1&dst=10.68.30.101")
    assert resp_unk.status_code == 200
    assert resp_unk.json()["status"] == "FAILED"

    # Paramètres manquants -> 422 Unprocessable Entity
    resp_missing = client.get("/api/v1/topology/path-trace?src=10.68.0.101")
    assert resp_missing.status_code == 422


def test_rest_router_exposes_path_trace():
    """Vérifie que le routeur rest principal de NAICA expose bien /api/v1/topology/path-trace."""
    from api.rest import router as rest_router
    routes = [route.path for route in rest_router.routes]
    assert "/api/v1/topology/path-trace" in routes or "/topology/path-trace" in routes


def test_reference_database_if_present():
    """Si la base de référence data/naica.db est présente et initialisée, vérifie un tracé réel."""
    ref_db = Path("data/naica.db")
    if not ref_db.exists():
        pytest.skip("Base data/naica.db absente")

    try:
        conn = sqlite3.connect(str(ref_db))
        table_exists = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='devices'").fetchone()
        if not table_exists:
            conn.close()
            pytest.skip("Base data/naica.db sans table devices")
        cnt = conn.execute("SELECT count(*) FROM devices").fetchone()[0]
        conn.close()
        if cnt == 0:
            pytest.skip("Base data/naica.db vide")
    except Exception:
        pytest.skip("Base data/naica.db non initialisée")

    res = trace_path("10.68.0.7", "10.68.30.6", db_path=str(ref_db))
    assert res["status"] in ("SUCCESS", "PARTIAL")
    assert res["path_type"] == "inter-site"
    assert res["src_site"] == "Bonaberi"
    assert res["dst_site"] == "Beach"
    assert res["total_hops"] >= 5

    names = [h["device_name"] for h in res["hops"]]
    assert "FGT-BONABERI" in names
    assert "FGT-BEACH" in names

"""
Tests unitaires et API du Collecteur Temps Réel Syslog & SNMP Traps (Module 2).

Vérifie :
1. Création idempotente de la table `realtime_network_events`.
2. Parsing Syslog RFC3164 & RFC5424 (priorité, facilité, sévérité, mnemonic).
3. Classification par règles Cisco IOS & FortiGate :
   - LINK_FLAP (%LINK-3-UPDOWN, %LINEPROTO-5-UPDOWN)
   - STP_LOOP (%SPANTREE-2-BLOCK_BPDUGUARD, %SPANTREE-2-ROOTGUARD_BLOCK -> CRITICAL)
   - DHCP_ROGUE (%DHCP_SNOOPING-5-DHCP_SNOOPING_MATCH_MAC_FAIL, rogue dhcp -> CRITICAL)
   - AUTH_ATTACK (%SEC_LOGIN-4-LOGIN_FAILED, failed login -> HIGH)
   - ROUTING_BGP_HSRP (%BGP-5-ADJCHANGE, %HSRP-5-STATECHANGE, %OSPF-5-ADJCHG -> HIGH)
   - IPSEC_VPN (ipsec, phase1, tunnel down, sd-wan -> HIGH)
   - SYSTEM (fallback)
4. Enrichissement `device_hostname` et `site` depuis la table `devices`.
5. Parsing SNMP Traps (linkDown, linkUp, coldStart, bgpBackwardTransition, entConfigChange + OIDs numériques).
6. Persistance `ingest_event`, filtrage `get_realtime_events` et synthèse `get_realtime_summary`.
7. Écouteur UDP Syslog non-bloquant (réception + repli gracieux si port occupé).
8. Endpoints FastAPI `/api/v1/events/realtime*` et contrôle RBAC viewer/operator.
"""

from __future__ import annotations

import socket
import time
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.realtime_events_routes import router as events_router
from api.rest import require_operator, require_viewer
from naica.collect.event_receiver import (
    REALTIME_RULES,
    ensure_realtime_events_table,
    get_listener_status,
    get_realtime_events,
    get_realtime_summary,
    ingest_event,
    parse_snmp_trap,
    parse_syslog_message,
    start_udp_syslog_listener,
    stop_udp_syslog_listener,
)
from naica.database import db


@pytest.fixture(autouse=True)
def _clean_events_and_seed_device():
    ensure_realtime_events_table()
    with db.get_conn() as conn:
        conn.execute("DELETE FROM realtime_network_events")
        conn.execute(
            """
            INSERT OR REPLACE INTO devices (hostname, ip, site, role, model)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("SW-CORE-DLA-01", "10.20.1.10", "DOUALA", "core", "C9300-48P"),
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO devices (hostname, ip, site, role, model)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("FGT-WAN-YAO-01", "10.30.1.1", "YAOUNDE", "firewall", "FortiGate-200F"),
        )
    yield
    stop_udp_syslog_listener()


# ---------------------------------------------------------------------------
# 1. Parsing Syslog RFC3164 / RFC5424 & Règles Cisco / FortiGate
# ---------------------------------------------------------------------------

def test_parse_syslog_rfc3164_bpduguard_critical_and_enrichment():
    # PRI 186 = local7 (23)*8 + critical (2)
    raw = (
        "<186>Nov 25 08:15:10 SW-CORE-DLA-01 "
        "%SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on port Gi1/0/24 with BPDU Guard enabled. Disabling port."
    )
    ev = parse_syslog_message(raw, "10.20.1.10")

    assert ev["protocol"] == "SYSLOG"
    assert ev["facility"] == "local7"
    assert ev["severity"] == "CRITICAL"
    assert ev["category"] == "STP_LOOP"
    assert ev["mnemonic"] == "%SPANTREE-2-BLOCK_BPDUGUARD"
    assert ev["device_hostname"] == "SW-CORE-DLA-01"
    assert ev["site"] == "DOUALA"
    assert ev["correlated_incident_hint"]


def test_parse_syslog_rfc5424_link_flap():
    # PRI 187 = local7 (23)*8 + error (3) -> HIGH
    raw = (
        "<187>1 2026-11-25T08:20:00Z SW-CORE-DLA-01 ios - - - "
        "%LINK-3-UPDOWN: Interface GigabitEthernet1/0/12, changed state to down"
    )
    ev = parse_syslog_message(raw, "10.20.1.10")

    assert ev["category"] == "LINK_FLAP"
    assert ev["mnemonic"] == "%LINK-3-UPDOWN"
    assert ev["severity"] == "HIGH"
    assert ev["device_hostname"] == "SW-CORE-DLA-01"
    assert ev["site"] == "DOUALA"


@pytest.mark.parametrize(
    "raw_text,expected_cat,expected_sev",
    [
        ("%LINEPROTO-5-UPDOWN: Line protocol on Interface Gi0/5, changed state to down", "LINK_FLAP", "WARNING"),
        ("%SPANTREE-2-ROOTGUARD_BLOCK: Root guard blocking port Gi0/1 on VLAN0010", "STP_LOOP", "CRITICAL"),
        ("%DHCP_SNOOPING-5-DHCP_SNOOPING_MATCH_MAC_FAIL: DHCP_SNOOPING drop message", "DHCP_ROGUE", "CRITICAL"),
        ("Alert: rogue dhcp server detected on VLAN 20", "DHCP_ROGUE", "CRITICAL"),
        ("%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 192.168.1.99]", "AUTH_ATTACK", "HIGH"),
        ("FortiGate: failed login attempt for user root from 10.99.0.5", "AUTH_ATTACK", "HIGH"),
        ("%BGP-5-ADJCHANGE: neighbor 10.0.0.1 Down Peer closed the session", "ROUTING_BGP_HSRP", "HIGH"),
        ("%HSRP-5-STATECHANGE: Vlan10 Grp 10 state Active -> Standby", "ROUTING_BGP_HSRP", "HIGH"),
        ("%OSPF-5-ADJCHG: Process 1, Nbr 10.1.1.1 on Gi0/0 from FULL to DOWN", "ROUTING_BGP_HSRP", "HIGH"),
        ('date=2026-11-25 logid="0101037128" subtype="vpn" action="tunnel-down" msg="IPsec phase1 tunnel down"', "IPSEC_VPN", "HIGH"),
        ('subtype="sdwan" msg="SD-WAN member wan1 SLA degraded"', "IPSEC_VPN", "HIGH"),
        ("<190>Nov 25 08:00:00 host-x %SYS-6-LOGGINGHOST_STARTSTOP: Logging started", "SYSTEM", "INFO"),
    ],
)
def test_classification_rules_matrix(raw_text, expected_cat, expected_sev):
    ev = parse_syslog_message(raw_text, "10.30.1.1")
    assert ev["category"] == expected_cat
    assert ev["severity"] == expected_sev
    assert ev["device_hostname"] == "FGT-WAN-YAO-01"
    assert ev["site"] == "YAOUNDE"


# ---------------------------------------------------------------------------
# 2. Parsing SNMP Traps
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "oid,expected_cat,expected_sev,expected_mnemonic",
    [
        ("linkDown", "LINK_FLAP", "HIGH", "SNMP_LINK_DOWN"),
        ("1.3.6.1.6.3.1.1.5.3", "LINK_FLAP", "HIGH", "SNMP_LINK_DOWN"),
        ("linkUp", "LINK_FLAP", "INFO", "SNMP_LINK_UP"),
        ("coldStart", "SYSTEM", "HIGH", "SNMP_COLD_START"),
        ("bgpBackwardTransition", "ROUTING_BGP_HSRP", "HIGH", "SNMP_BGP_BACKWARD_TRANSITION"),
        ("entConfigChange", "SYSTEM", "WARNING", "SNMP_ENT_CONFIG_CHANGE"),
    ],
)
def test_parse_snmp_trap_standards(oid, expected_cat, expected_sev, expected_mnemonic):
    ev = parse_snmp_trap(oid, {"ifIndex": 24, "ifDescr": "Gi1/0/24"}, "10.20.1.10")
    assert ev["protocol"] == "SNMP_TRAP"
    assert ev["category"] == expected_cat
    assert ev["severity"] == expected_sev
    assert ev["mnemonic"] == expected_mnemonic
    assert ev["device_hostname"] == "SW-CORE-DLA-01"
    assert ev["site"] == "DOUALA"
    assert "Gi1/0/24" in ev["message"]


# ---------------------------------------------------------------------------
# 3. Persistance, filtres & synthèse
# ---------------------------------------------------------------------------

def test_ingest_query_filters_and_summary():
    e1 = ingest_event(
        "SYSLOG",
        "<186>Nov 25 08:10:00 SW-CORE-DLA-01 %SPANTREE-2-BLOCK_BPDUGUARD: Port Gi1/0/10 disabled",
        "10.20.1.10",
    )
    e2 = ingest_event(
        "SYSLOG",
        'logid="0101037128" subtype="vpn" msg="IPsec phase1 tunnel down to HQ"',
        "10.30.1.1",
    )
    e3 = ingest_event(
        "SNMP_TRAP",
        "ifDescr=Gi1/0/2",
        "10.20.1.10",
        oid="linkDown",
    )

    assert e1["id"] and e2["id"] and e3["id"]

    all_events = get_realtime_events(limit=50)
    assert len(all_events) == 3

    crit_only = get_realtime_events(severity="CRITICAL")
    assert len(crit_only) == 1
    assert crit_only[0]["category"] == "STP_LOOP"

    vpn_only = get_realtime_events(category="IPSEC_VPN")
    assert len(vpn_only) == 1
    assert vpn_only[0]["site"] == "YAOUNDE"

    douala_only = get_realtime_events(site="DOUALA")
    assert len(douala_only) == 2

    summary = get_realtime_summary()
    assert summary["total_events"] == 3
    assert summary["last_24h_count"] == 3
    assert summary["by_severity"]["CRITICAL"] == 1
    assert summary["by_severity"]["HIGH"] == 2
    assert summary["by_category"]["STP_LOOP"] == 1
    assert summary["by_category"]["IPSEC_VPN"] == 1
    assert summary["by_category"]["LINK_FLAP"] == 1
    assert summary["by_protocol"]["SYSLOG"] == 2
    assert summary["by_protocol"]["SNMP_TRAP"] == 1
    assert summary["listener"]["ports"] == "UDP 514 / UDP 162"
    assert summary["rules_count"] == len(REALTIME_RULES)


# ---------------------------------------------------------------------------
# 4. Écouteur UDP Syslog non-bloquant & repli gracieux
# ---------------------------------------------------------------------------

def test_udp_syslog_listener_receives_packet_and_graceful_fallback():
    # Port 0 -> l'OS attribue un port libre éphémère
    res = start_udp_syslog_listener(host="127.0.0.1", port=0)
    assert res["started"] is True
    bound_port = res["port"]

    try:
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            payload = b"<188>Nov 25 08:30:00 SW01 %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: hacker]"
            sender.sendto(payload, ("127.0.0.1", bound_port))
        finally:
            sender.close()

        # Attente courte que le thread daemon ingère le paquet
        deadline = time.time() + 2.0
        events = []
        while time.time() < deadline:
            events = get_realtime_events(category="AUTH_ATTACK")
            if events:
                break
            time.sleep(0.05)

        assert len(events) >= 1
        assert events[0]["category"] == "AUTH_ATTACK"
    finally:
        stop_udp_syslog_listener()

    # Test repli gracieux quand le port est déjà occupé (sans SO_REUSEADDR côté bloqueur)
    blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        blocker.bind(("127.0.0.1", 0))
        busy_port = blocker.getsockname()[1]
        # Sur Windows, SO_EXCLUSIVEADDRUSE garantit l'erreur de bind sur le port occupé
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            blocker.close()
            blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            blocker.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            blocker.bind(("127.0.0.1", 0))
            busy_port = blocker.getsockname()[1]
        fallback = start_udp_syslog_listener(host="127.0.0.1", port=busy_port)
        assert fallback["started"] is False
        assert fallback.get("error")
    finally:
        stop_udp_syslog_listener()
        blocker.close()


# ---------------------------------------------------------------------------
# 5. Routes API FastAPI (/api/v1/events/*)
# ---------------------------------------------------------------------------

def _build_test_app(role: str = "operator") -> FastAPI:
    app = FastAPI()
    app.include_router(events_router)

    def _viewer():
        return {"username": "tester", "role": role}

    def _operator():
        if role not in ("operator", "admin"):
            from fastapi import HTTPException
            raise HTTPException(403, "Rôle operator requis")
        return {"username": "tester", "role": role}

    app.dependency_overrides[require_viewer] = _viewer
    app.dependency_overrides[require_operator] = _operator
    return app


def test_api_routes_ingest_list_summary_rules():
    client = TestClient(_build_test_app(role="operator"))

    # Rules
    r_rules = client.get("/api/v1/events/realtime/rules")
    assert r_rules.status_code == 200
    assert r_rules.json()["count"] == len(REALTIME_RULES)

    # Ingest Syslog
    r_ing = client.post(
        "/api/v1/events/realtime/ingest",
        json={
            "protocol": "SYSLOG",
            "source_ip": "10.20.1.10",
            "raw_message": "<186>Nov 25 08:40:00 SW-CORE-DLA-01 %DHCP_SNOOPING-5-DHCP_SNOOPING_MATCH_MAC_FAIL: drop",
        },
    )
    assert r_ing.status_code == 200
    body = r_ing.json()
    assert body["status"] == "ingested"
    assert body["event"]["category"] == "DHCP_ROGUE"
    assert body["event"]["severity"] == "CRITICAL"
    assert body["event"]["device_hostname"] == "SW-CORE-DLA-01"

    # Ingest SNMP Trap
    r_trap = client.post(
        "/api/v1/events/realtime/ingest",
        json={
            "protocol": "SNMP_TRAP",
            "source_ip": "10.30.1.1",
            "oid": "bgpBackwardTransition",
            "raw_message": "bgpPeerRemoteAddr=198.51.100.1",
        },
    )
    assert r_trap.status_code == 200
    assert r_trap.json()["event"]["category"] == "ROUTING_BGP_HSRP"

    # List with filter
    r_list = client.get("/api/v1/events/realtime?severity=CRITICAL")
    assert r_list.status_code == 200
    assert r_list.json()["count"] == 1

    # Summary
    r_sum = client.get("/api/v1/events/realtime/summary")
    assert r_sum.status_code == 200
    s_data = r_sum.json()
    assert s_data["total_events"] == 2
    assert s_data["by_severity"]["CRITICAL"] == 1
    assert s_data["by_severity"]["HIGH"] == 1


def test_api_ingest_requires_operator_role():
    client = TestClient(_build_test_app(role="viewer"))
    r = client.post(
        "/api/v1/events/realtime/ingest",
        json={
            "protocol": "SYSLOG",
            "source_ip": "10.20.1.10",
            "raw_message": "%LINK-3-UPDOWN: Interface Gi0/1 down",
        },
    )
    assert r.status_code == 403


# ---------------------------------------------------------------------------
# 6. Auto-escalade des événements CRITICAL & Contrôles écouteur UDP
# ---------------------------------------------------------------------------

def test_critical_stp_loop_and_dhcp_rogue_auto_escalate_to_alerts():
    with patch("naica.collect.event_receiver.db.insert_alert", side_effect=[401, 402]) as mock_alert:
        ev_stp = ingest_event(
            "SYSLOG",
            "<186>Nov 25 09:00:00 SW-CORE-DLA-01 %SPANTREE-2-BLOCK_BPDUGUARD: BPDU received on Gi1/0/24",
            "10.20.1.10",
        )
        ev_dhcp = ingest_event(
            "SYSLOG",
            "<186>Nov 25 09:01:00 SW-CORE-DLA-01 %DHCP_SNOOPING-5-DHCP_SNOOPING_MATCH_MAC_FAIL: Rogue DHCP drop",
            "10.20.1.10",
        )
        # Non-CRITICAL event should NOT trigger insert_alert
        ev_info = ingest_event(
            "SYSLOG",
            "<190>Nov 25 09:02:00 SW-CORE-DLA-01 %SYS-6-LOGGINGHOST_STARTSTOP: Logging started",
            "10.20.1.10",
        )

    assert mock_alert.call_count == 2

    first_kwargs = mock_alert.call_args_list[0].kwargs
    assert first_kwargs["alert_type"] == "realtime_syslog"
    assert first_kwargs["severity"] == "CRITICAL"
    assert "[STP_LOOP]" in first_kwargs["title"]
    assert "%SPANTREE-2-BLOCK_BPDUGUARD" in first_kwargs["title"]
    assert "SW-CORE-DLA-01" in first_kwargs["title"]

    second_kwargs = mock_alert.call_args_list[1].kwargs
    assert second_kwargs["alert_type"] == "realtime_syslog"
    assert second_kwargs["severity"] == "CRITICAL"
    assert "[DHCP_ROGUE]" in second_kwargs["title"]

    assert ev_stp["escalated_alert_id"] == 401
    assert "Alerte #401" in (ev_stp["correlated_incident_hint"] or "")
    assert ev_dhcp["escalated_alert_id"] == 402
    assert "Alerte #402" in (ev_dhcp["correlated_incident_hint"] or "")
    assert ev_info["escalated_alert_id"] is None


def test_critical_auto_escalation_failure_is_graceful():
    with patch("naica.collect.event_receiver.db.insert_alert", side_effect=RuntimeError("db locked")):
        ev = ingest_event(
            "SYSLOG",
            "<186>Nov 25 09:05:00 SW-CORE-DLA-01 %SPANTREE-2-BLOCK_BPDUGUARD: Port disabled",
            "10.20.1.10",
        )
    assert ev["id"] is not None
    assert ev["severity"] == "CRITICAL"
    assert ev["escalated_alert_id"] is None


def test_api_listener_start_stop_and_summary_listener_status():
    op_client = TestClient(_build_test_app(role="operator"))
    viewer_client = TestClient(_build_test_app(role="viewer"))

    # Viewer forbidden on start/stop
    assert viewer_client.post("/api/v1/events/realtime/listener/start").status_code == 403
    assert viewer_client.post("/api/v1/events/realtime/listener/stop").status_code == 403

    # Initially stopped
    init_status = get_listener_status()
    assert init_status["syslog_running"] is False
    assert init_status["trap_port"] == 162

    # Start on ephemeral port 0
    r_start = op_client.post(
        "/api/v1/events/realtime/listener/start",
        json={"host": "127.0.0.1", "port": 0},
    )
    assert r_start.status_code == 200
    st = r_start.json()
    assert st["syslog_running"] is True
    assert st["syslog_host"] == "127.0.0.1"
    assert st["syslog_port"] > 0
    assert st["trap_port"] == 162
    assert st["last_error"] is None

    # Idempotent second start keeps same running port
    r_start2 = op_client.post(
        "/api/v1/events/realtime/listener/start",
        json={"host": "127.0.0.1", "port": 0},
    )
    assert r_start2.status_code == 200
    assert r_start2.json()["syslog_running"] is True
    assert r_start2.json()["syslog_port"] == st["syslog_port"]

    # Summary includes listener_status
    r_sum = op_client.get("/api/v1/events/realtime/summary")
    assert r_sum.status_code == 200
    summary = r_sum.json()
    assert "listener_status" in summary
    assert summary["listener_status"]["syslog_running"] is True
    assert summary["listener_status"]["syslog_port"] == st["syslog_port"]
    assert summary["listener_status"]["trap_port"] == 162

    # Stop listener (and idempotent second stop)
    r_stop = op_client.post("/api/v1/events/realtime/listener/stop")
    assert r_stop.status_code == 200
    assert r_stop.json()["syslog_running"] is False

    r_stop2 = op_client.post("/api/v1/events/realtime/listener/stop")
    assert r_stop2.status_code == 200
    assert r_stop2.json()["syslog_running"] is False

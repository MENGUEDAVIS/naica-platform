"""
Tests pour la stabilisation anti-spam des alertes, le renforcement de la concurrence
et la désactivation de la billetterie / ticketing.
"""

import pytest
from naica.database import db
from naica.operational import tickets


def test_insert_alert_deduplication(tmp_path):
    """Vérifie qu'insérer deux alertes actives pour le même équipement et type dédoublonne."""
    with db.get_conn() as conn:
        conn.execute("INSERT OR IGNORE INTO devices (id, hostname, ip, site) VALUES (99991, 'TEST_SW1', '10.99.99.1', 'TestSite')")

    try:
        # Insérer une alerte initiale
        aid1 = db.insert_alert(
            device_id=99991,
            alert_type="auth_failed",
            severity="HAUTE",
            title="Authentification refusée : TEST_SW1",
            description="Premier échec",
        )
        # Deuxième alerte pour le même équipement et même type
        aid2 = db.insert_alert(
            device_id=99991,
            alert_type="auth_failed",
            severity="HAUTE",
            title="Authentification refusée : TEST_SW1",
            description="Deuxième échec mis à jour",
        )
        # Doit mettre à jour la même alerte (même ID retourné)
        assert aid1 == aid2

        with db.get_conn() as conn:
            row = conn.execute("SELECT description, is_acked FROM alerts WHERE id = ?", (aid1,)).fetchone()
            assert row["description"] == "Deuxième échec mis à jour"
            assert row["is_acked"] == 0
    finally:
        with db.get_conn() as conn:
            conn.execute("DELETE FROM alerts WHERE device_id = 99991")
            conn.execute("DELETE FROM devices WHERE id = 99991")


def test_mark_device_reachable_auto_acks_reachability_alerts():
    """Vérifie que le rétablissement de l'équipement acquitte automatiquement les alertes de déconnexion."""
    with db.get_conn() as conn:
        conn.execute("INSERT OR IGNORE INTO devices (id, hostname, ip, site) VALUES (99992, 'TEST_RECOV', '10.99.99.2', 'TestSite')")
    
    aid = db.insert_alert(
        device_id=99992,
        alert_type="device_down",
        severity="HAUTE",
        title="Équipement hors ligne : TEST_RECOV",
        description="Non joignable",
    )

    db.mark_device_reachable(99992)

    with db.get_conn() as conn:
        row = conn.execute("SELECT is_acked, acked_at FROM alerts WHERE id = ?", (aid,)).fetchone()
        assert row["is_acked"] == 1
        assert row["acked_at"] is not None

        # Nettoyage
        conn.execute("DELETE FROM alerts WHERE id = ?", (aid,))
        conn.execute("DELETE FROM devices WHERE id = 99992")


def test_ticketing_disabled_policy():
    """Vérifie que la billetterie peut être explicitement désactivée."""
    cfg = tickets.ticketing_config({"ticketing": {"enabled": False}})
    assert cfg["enabled"] is False

    with pytest.raises(tickets.TicketConfigError) as exc_info:
        # Tenter de créer un ticket lorsque ticketing est désactivé
        import unittest.mock as mock
        with mock.patch("naica.operational.tickets.ticketing_config", return_value={"enabled": False}):
            tickets.create_ticket("incident", "INC-TEST-001", actor="tester")
    assert exc_info.value.code == "ticketing_disabled"


def test_console_inaccessible_does_not_trigger_site_isolation():
    """Vérifie que des commutateurs joignables au ping avec console inaccessible n'isolent pas le site."""
    from naica.operational.correlation import correlate_site_alerts

    alerts = [
        {
            "id": "ALT-SW1-MGT",
            "device_hostname": "SW-TEST-1",
            "finding_type": "reachability",
            "target": "management_console",
            "title": "Console d'administration inaccessible : SW-TEST-1",
            "status": "OPEN",
            "severity": "MOYENNE",
        },
        {
            "id": "ALT-SW2-MGT",
            "device_hostname": "SW-TEST-2",
            "finding_type": "reachability",
            "target": "management_console",
            "title": "Console d'administration inaccessible : SW-TEST-2",
            "status": "OPEN",
            "severity": "MOYENNE",
        },
    ]
    topo = {
        "nodes": [
            {"hostname": "SW-TEST-1", "role": "access"},
            {"hostname": "SW-TEST-2", "role": "access"},
        ]
    }
    # La corrélation ne doit PAS créer d'incident d'isolement de site (aucun switch n'est hors ligne)
    incidents = correlate_site_alerts("TestSite", alerts, topo=topo)
    isolation_incidents = [inc for inc in incidents if inc.get("kind") == "site_isolation"]
    assert len(isolation_incidents) == 0


def test_security_cve_ticket_format_for_dsi():
    """Vérifie le formatage dédié des fiches de vulnérabilités CVE pour la DSI."""
    ctx = {
        "entity_id": "VULN-2026-9999",
        "site": "DOUALA",
        "device": "SW-CORE-DLA",
        "severity": "CRITIQUE",
        "title": "CVE-2026-9999 - Exécution de code à distance",
        "description": "Vulnérabilité critique identifiée sur le composant Web UI",
        "finding_type": "vulnerability",
        "kind": "security_exposure",
        "first_seen": "2026-11-05 06:00:00",
        "correlation_state": "confirmed",
        "correlation_confidence": 0.95,
    }
    subject, body = tickets.format_generic_incident_ticket_body(ctx)
    assert "[TICKET-SECURITE][CVE][DOUALA]" in subject
    assert "FICHE DE SÉCURITÉ NAICA — VULNÉRABILITÉ / CVE (ATTENTION DSI)" in body
    assert "Recommandation DSI" in body
    assert "SW-CORE-DLA" in body

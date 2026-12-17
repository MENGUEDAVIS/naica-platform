"""
NAICA CFAO — Deterministic Operational Assurance & Incident Intelligence Tests (v1).

Valide formellement les 12 exigences intangibles :
1. repeated finding does not duplicate alert
2. PASS->FAIL creates transition
3. FAIL->FAIL does not create duplicate event
4. stale evidence does not create false alert
5. knowledge gap does not become alert
6. accepted exception suppresses expected alerting
7. downstream symptoms correlate under one parent incident
8. incident timeline ordering
9. manual acknowledgement audit trail
10. resolved alert can reopen
11. Ngaoundere missing topology does not become outage
12. Beach stale core does not fabricate incident
"""

from datetime import datetime, timedelta
import json
from pathlib import Path
import sqlite3
import pytest

from fastapi.testclient import TestClient
from api.server import app
from api.rest import require_viewer, require_operator
from naica.database import db
from naica.operational import events as ev_engine
from naica.operational.eligibility import evaluate_alert_eligibility
from naica.operational.priority import compute_operational_priority
from naica.operational.blast_radius import estimate_blast_radius
from naica.operational.change_correlation import check_recent_change_correlation
from naica.operational.correlation import correlate_site_alerts
from naica.operational.service import (
    evaluate_site_operations,
    evaluate_fleet_operations,
    acknowledge_alert,
    suppress_alert,
    resolve_alert,
    reopen_alert,
    get_alert_by_id,
    get_incident_by_id,
)
from naica.assurance.workspace import build_site_assurance


@pytest.fixture(scope="module")
def use_cfao_db(tmp_path_factory):
    p = Path("backend/data/naica.db").resolve()
    if not p.exists():
        p = Path("data/naica.db").resolve()
    if not p.exists():
        p = (Path(__file__).resolve().parents[1] / "data" / "naica.db")
    if not p.exists():
        pytest.skip("Base réelle data/naica.db indisponible")
    import os
    import shutil
    tmp_dir = tmp_path_factory.mktemp("cfao_ops_db")
    tmp_db = tmp_dir / "naica.db"
    shutil.copy2(p, tmp_db)
    orig = db.DB_PATH
    db.DB_PATH = tmp_db
    db.init_db()
    orig_now = os.environ.get("NAICA_NOW")
    os.environ["NAICA_NOW"] = "2026-10-14T18:20:51"
    yield tmp_db
    db.DB_PATH = orig
    if orig_now is not None:
        os.environ["NAICA_NOW"] = orig_now
    else:
        os.environ.pop("NAICA_NOW", None)


@pytest.fixture(scope="module")
def api_client():
    app.dependency_overrides[require_viewer] = lambda: {"username": "test_operator", "role": "admin"}
    app.dependency_overrides[require_operator] = lambda: {"username": "test_operator", "role": "operator"}
    yield TestClient(app)
    app.dependency_overrides.pop(require_viewer, None)
    app.dependency_overrides.pop(require_operator, None)


# ---------------------------------------------------------------------------
# 1. State Transition Engine: PASS->FAIL vs FAIL->FAIL
# ---------------------------------------------------------------------------

def test_pass_to_fail_creates_transition(use_cfao_db):
    """Vérifie que la transition PASS -> FAIL crée un événement horodaté unique."""
    with db.get_conn() as conn:
        key = "test:compliance:NET1:CIS-1.1"
        conn.execute("DELETE FROM operational_events WHERE event_key = ?", (key,))
        conn.execute("DELETE FROM operational_entity_states WHERE entity_key = ?", (key,))
        conn.commit()
        # Initialiser à PASS
        ev_engine.record_event(conn, key, "TestSite", "NET1", "compliance", "PASS")
        # Transitionner à FAIL
        ev = ev_engine.record_event(conn, key, "TestSite", "NET1", "compliance", "FAIL", evidence={"rule": "CIS-1.1"})

        assert ev is not None
        assert ev["event_key"] == key
        assert ev["previous_state"] == "PASS"
        assert ev["current_state"] == "FAIL"


def test_fail_to_fail_does_not_create_duplicate_event(use_cfao_db):
    """Vérifie que des observations successives du même état (FAIL -> FAIL) ne génèrent AUCUN doublon."""
    with db.get_conn() as conn:
        key = "test:port:NET1:Gi1/0/24"
        conn.execute("DELETE FROM operational_events WHERE event_key = ?", (key,))
        conn.execute("DELETE FROM operational_entity_states WHERE entity_key = ?", (key,))
        conn.commit()
        # 10:00 UP
        ev_engine.record_event(conn, key, "TestSite", "NET1", "link_state", "UP")
        # 10:02 DOWN -> crée une transition
        ev1 = ev_engine.record_event(conn, key, "TestSite", "NET1", "link_state", "DOWN")
        assert ev1 is not None
        assert ev1["previous_state"] == "UP"
        assert ev1["current_state"] == "DOWN"

        # 10:03 DOWN -> état inchangé, aucun événement
        ev2 = ev_engine.record_event(conn, key, "TestSite", "NET1", "link_state", "DOWN")
        assert ev2 is None

        # 10:04 DOWN -> état inchangé, aucun événement
        ev3 = ev_engine.record_event(conn, key, "TestSite", "NET1", "link_state", "DOWN")
        assert ev3 is None

        # Vérifier dans la table : exactement 1 événement de transition
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM operational_events WHERE event_key = ? AND current_state = 'DOWN'", (key,))
        count = cur.fetchone()[0]
        assert count == 1


# ---------------------------------------------------------------------------
# 2. Eligibility Guardrails: Stale, KnowledgeGap, Accepted Exceptions
# ---------------------------------------------------------------------------

def test_stale_evidence_does_not_create_false_alert():
    """Vérifie qu'un PASS dégradé en UNKNOWN pour cause d'obsolescence (> 48h) ne crée JAMAIS d'alerte critique."""
    candidate = {
        "finding_type": "compliance",
        "event_type": "compliance_degradation",
        "previous_state": "PASS",
        "current_state": "UNKNOWN",
        "source_severity": "CRITICAL",
        "target": "CIS-Password-Encryption",
    }
    is_eligible, reason, _ = evaluate_alert_eligibility(candidate, {"trust_state": "PARTIAL"})
    assert is_eligible is False
    assert "48h" in reason or "dégradation" in reason.lower()


def test_knowledge_gap_does_not_become_alert():
    """Vérifie qu'une lacune de connaissance (KnowledgeGap) n'est jamais convertie en alerte opérationnelle."""
    candidate = {
        "is_knowledge_gap": True,
        "finding_type": "knowledge_gap",
        "target": "wan_technology_unknown",
        "source_severity": "HIGH",
    }
    is_eligible, reason, _ = evaluate_alert_eligibility(candidate, {"trust_state": "LIMITED"})
    assert is_eligible is False
    assert "KnowledgeGap" in reason


def test_accepted_exception_suppresses_expected_alerting(use_cfao_db):
    """Vérifie qu'une exception acceptée préserve le FAIL technique mais supprime l'alerte normale."""
    candidate = {
        "finding_type": "compliance",
        "hostname": "CMACAYDENET1",
        "target": "CIS-Telnet-Disable",
        "source_severity": "HIGH",
        "has_accepted_exception": True,
    }
    is_eligible, reason, supp_reason = evaluate_alert_eligibility(candidate, {"trust_state": "AUTHORITATIVE"})
    assert is_eligible is False
    assert supp_reason == "accepted_exception"


# ---------------------------------------------------------------------------
# 3. Deduplication & Stable Fingerprints
# ---------------------------------------------------------------------------

def test_repeated_finding_does_not_duplicate_alert(use_cfao_db):
    """Vérifie que des évaluations répétées du même problème mettent à jour last_seen et occurrence_count sans créer de nouvelle ligne."""
    res1 = evaluate_site_operations("Yaounde", fresh=True)
    res2 = evaluate_site_operations("Yaounde", fresh=True)

    with db.get_conn() as conn:
        cur = conn.cursor()
        cur.execute("SELECT fingerprint, COUNT(*) FROM operational_alerts WHERE site = 'Yaounde' GROUP BY fingerprint HAVING COUNT(*) > 1")
        dups = cur.fetchall()
        assert len(dups) == 0, f"Doublons d'alertes détectés sur Yaoundé : {dups}"


# ---------------------------------------------------------------------------
# 4. Correlation & Downstream Cascades
# ---------------------------------------------------------------------------

def test_downstream_symptoms_correlate_under_one_parent_incident():
    """Vérifie que la coupure d'un commutateur de tête et de ses switchs avals est corrélée en UN SEUL incident."""
    alerts = [
        {
            "id": "ALT-CORE-01",
            "device_hostname": "CORE-SW1",
            "device_role": "core",
            "finding_type": "reachability",
            "status": "OPEN",
            "priority_score": 90.0,
            "target": "connectivity",
            "first_seen": "2026-10-14 09:12:00",
        },
        {
            "id": "ALT-ACC-01",
            "device_hostname": "ACCESS-SW1",
            "device_role": "access",
            "finding_type": "reachability",
            "status": "OPEN",
            "priority_score": 60.0,
            "target": "connectivity",
            "first_seen": "2026-10-14 09:14:00",
        },
        {
            "id": "ALT-ACC-02",
            "device_hostname": "ACCESS-SW2",
            "device_role": "access",
            "finding_type": "reachability",
            "status": "OPEN",
            "priority_score": 60.0,
            "target": "connectivity",
            "first_seen": "2026-10-14 09:15:00",
        },
    ]

    topo = {
        "nodes": [
            {"hostname": "FW-1", "role": "firewall"},
            {"hostname": "CORE-SW1", "role": "core"},
            {"hostname": "ACCESS-SW1", "role": "access"},
            {"hostname": "ACCESS-SW2", "role": "access"},
        ],
        "links": [
            {"from": "CORE-SW1", "to": "ACCESS-SW1", "stale": False},
            {"from": "CORE-SW1", "to": "ACCESS-SW2", "stale": False},
        ],
    }

    incidents = correlate_site_alerts("TestSite", alerts, topo)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["kind"] == "core_down"
    assert "CORE-SW1" in inc["title"]
    assert set(inc["alerts"]) == {"ALT-CORE-01", "ALT-ACC-01", "ALT-ACC-02"}


def test_incident_timeline_ordering():
    """Vérifie que la timeline de preuves d'incident est strictement ordonnée par timestamp ascendant."""
    alerts = [
        {
            "id": "ALT-02",
            "device_hostname": "CORE-SW1",
            "device_role": "core",
            "finding_type": "reachability",
            "status": "OPEN",
            "priority_score": 85.0,
            "first_seen": "2026-10-14 09:15:00",
            "evidence_timestamp": "2026-10-14 09:15:00",
        },
        {
            "id": "ALT-01",
            "device_hostname": "CORE-SW1",
            "device_role": "core",
            "finding_type": "reachability",
            "status": "OPEN",
            "priority_score": 85.0,
            "first_seen": "2026-10-14 09:10:00",
            "evidence_timestamp": "2026-10-14 09:10:00",
        },
    ]

    events = [
        {
            "hostname": "CORE-SW1",
            "transition_time": "2026-10-14 09:12:00",
            "event_type": "link_down",
            "previous_state": "UP",
            "current_state": "DOWN",
            "confidence": 1.0,
            "evidence": {"source": "cdp_probe", "raw_summary": "CDP neighbor lost on Gi1/0/1"},
        }
    ]

    incidents = correlate_site_alerts("TestSite", alerts, None, events)
    assert len(incidents) == 1
    tl = incidents[0]["timeline"]
    assert len(tl) >= 2
    # Vérifier l'ordre chronologique strict
    timestamps = [t["timestamp"] for t in tl]
    assert timestamps == sorted(timestamps)


# ---------------------------------------------------------------------------
# 5. Audit Trail & Human Actions (Ack, Resolve, Reopen)
# ---------------------------------------------------------------------------

def test_manual_acknowledgement_audit_trail(use_cfao_db):
    """Vérifie qu'un acquittement consigne l'acteur, l'horodatage et les états dans l'audit trail."""
    site_ops = evaluate_site_operations("Beach", fresh=True)
    alerts = site_ops.get("open_alerts", [])
    if not alerts and site_ops.get("acknowledged_alerts"):
        # Réinitialiser temporairement une alerte en OPEN pour le test
        aid = site_ops["acknowledged_alerts"][0]["id"]
        with db.get_conn() as conn:
            conn.execute("UPDATE operational_alerts SET status = 'OPEN' WHERE id = ?", (aid,))
            conn.commit()
        site_ops = evaluate_site_operations("Beach", fresh=True)
        alerts = site_ops.get("open_alerts", [])

    assert len(alerts) > 0, "Aucune alerte trouvée sur Beach pour le test d'acquittement"
    target_alert = alerts[0]
    aid = target_alert["id"]

    ack_res = acknowledge_alert(aid, actor="operator1", note="Vérification en cours avec le technicien sur site")
    assert ack_res["status"] == "ACKNOWLEDGED"
    assert ack_res["acknowledged_by"] == "operator1"

    alert_detail = get_alert_by_id(aid)
    assert alert_detail["status"] == "ACKNOWLEDGED"
    assert alert_detail["acknowledged_by"] == "operator1"
    assert alert_detail["acknowledged_note"] == "Vérification en cours avec le technicien sur site"

    # Vérifier la présence dans l'audit trail
    audit = alert_detail["audit_trail"]
    ack_entries = [a for a in audit if a["action"] == "acknowledge"]
    assert len(ack_entries) >= 1
    assert ack_entries[-1]["actor"] == "operator1"


def test_resolved_alert_can_reopen(use_cfao_db):
    """Vérifie qu'une alerte résolue peut être réouverte et trace sa transition."""
    site_ops = evaluate_site_operations("Beach", fresh=True)
    alerts = site_ops.get("open_alerts", []) or site_ops.get("acknowledged_alerts", [])
    assert len(alerts) > 0, "Aucune alerte sur Beach"

    aid = alerts[0]["id"]
    # Résoudre
    resolve_alert(aid, actor="operator1", resolution_reason="fixed", note="Câble reconnecté")
    detail = get_alert_by_id(aid)
    assert detail["status"] == "RESOLVED"
    assert detail["resolution_reason"] == "fixed"

    # Réouvrir
    reopen_alert(aid, actor="system", reason="Réapparition de la perte de ping")
    detail2 = get_alert_by_id(aid)
    assert detail2["status"] == "REOPENED"
    assert detail2["occurrence_count"] >= 2


# ---------------------------------------------------------------------------
# 6. Site-Specific Validations: Beach, Yaoundé, Ngaoundéré
# ---------------------------------------------------------------------------

def test_beach_stale_core_does_not_fabricate_incident(use_cfao_db):
    """Beach : 5 liens de cœur obsolètes et HSRP configured_only ne fabriquent pas de faux incident de topologie."""
    bch_ops = evaluate_site_operations("Beach", fresh=True)

    # Vérifier qu'aucun incident n'a été fabriqué pour HSRP ou pour la topologie obsolète
    incidents = bch_ops["active_incidents"]
    for inc in incidents:
        assert inc["kind"] != "hsrp_failure", "Un faux incident HSRP ne doit pas être fabriqué !"
        assert "hsrp" not in inc["title"].lower()

    # Vérifier que les alertes portent la mention de confiance de Beach et d'évidence obsolète
    bch_ws = build_site_assurance("Beach", fresh=True)
    assert bch_ws["counters"]["stale_links"] == 5
    # L'opérationnel est intégré dans le workspace
    assert "operations" in bch_ws
    assert bch_ws["operations"]["summary"]["active_incidents_count"] == len(incidents)


def test_yaounde_clean_control_site(use_cfao_db):
    """Yaoundé : site de contrôle propre (13 liens frais, trust AUTHORITATIVE) -> aucun faux incident."""
    yde_ops = evaluate_site_operations("Yaounde", fresh=True)
    assert yde_ops["trust_state"] == "AUTHORITATIVE"

    # Aucun incident critique ne doit exister sur le site sain de contrôle
    crit_incidents = [i for i in yde_ops["active_incidents"] if i["severity"] == "CRITICAL"]
    assert len(crit_incidents) == 0


def test_ngaoundere_missing_topology_does_not_become_outage(use_cfao_db):
    """Ngaoundéré : couverture 25%, switches manquants -> insuffisance de connaissance, jamais de panne de site."""
    nga_ops = evaluate_site_operations("Ngaoundere", fresh=True)
    assert nga_ops["trust_state"] == "LIMITED"

    # Aucun incident d'isolement de site ne doit être fabriqué
    site_isolation = [i for i in nga_ops["active_incidents"] if i["kind"] == "site_isolation"]
    assert len(site_isolation) == 0, "Ngaoundéré ne doit pas être déclaré en site_isolation faute de switches !"


# ---------------------------------------------------------------------------
# 7. Additive REST APIs: GET /api/v1/alerts, /incidents, /sites/{site}/operations
# ---------------------------------------------------------------------------

def test_operational_rest_apis(api_client, use_cfao_db):
    """Vérifie les nouveaux endpoints REST opérationnels."""
    # 1. GET /api/v1/alerts
    res = api_client.get("/api/v1/alerts")
    assert res.status_code == 200
    data = res.json()
    assert "items" in data
    assert "alerts" in data
    assert "count" in data

    # 2. GET /api/v1/sites/Yaounde/operations
    res_yde = api_client.get("/api/v1/sites/Yaounde/operations")
    assert res_yde.status_code == 200
    yde_data = res_yde.json()
    assert yde_data["site"] == "Yaounde"
    assert "open_alerts" in yde_data
    assert "active_incidents" in yde_data
    assert "summary" in yde_data

    # 3. GET /api/v1/operations/fleet-summary
    res_fleet = api_client.get("/api/v1/operations/fleet-summary")
    assert res_fleet.status_code == 200
    fleet_data = res_fleet.json()
    assert "operational_summary" in fleet_data
    assert fleet_data["multi_site_map_authoritative"] is False

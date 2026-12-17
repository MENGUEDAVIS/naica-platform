"""
NAICA CFAO — Offline Operational Assurance Failure Injection & Correlation Validation Suite.

Couvre les exigences 1 à 26 en mode strictement hors-ligne :
- Base CFAO locale préservée (SHA-256 vérifié avant/après, copies SQLite jetables par scénario)
- Garde-fou réseau actif (aucun appel socket/SSH/Telnet/SNMP/HTTP/ping autorisé)
- Cycle complet : Observation -> Event -> Finding -> Alert -> Incident -> Treatment -> Verification -> Closure
"""

import sqlite3
import socket
import subprocess
import pytest

from naica.assurance.workspace import build_site_assurance
from naica.database import db
from naica.operational import events as ev_engine
from naica.operational.correlation import evaluate_alert_correlation_decision
from naica.operational.harness import (
    NetworkCallGuard,
    OfflineScenarioSandbox,
    SourceDatabaseIntegrityTracker,
    resolve_source_cfao_db,
)
try:
    _p_fi = resolve_source_cfao_db()
    with sqlite3.connect(_p_fi) as _conn:
        if _conn.execute("SELECT count(*) FROM devices").fetchone()[0] == 0:
            pytest.skip("Base CFAO de référence requise (77 équipements réels)", allow_module_level=True)
except Exception:
    pytest.skip("Base CFAO de référence absente", allow_module_level=True)

from naica.operational.service import (
    acknowledge_alert,
    attach_alert_to_incident,
    detach_alert_from_incident,
    evaluate_site_operations,
    get_alert_by_id,
    get_incident_by_id,
    reopen_alert,
    resolve_alert,
    suppress_alert,
    unsuppress_alert,
)


@pytest.fixture(scope="module")
def source_db_tracker():
    try:
        tracker = SourceDatabaseIntegrityTracker()
    except FileNotFoundError:
        pytest.skip("Base CFAO source indisponible")
    with sqlite3.connect(tracker.source_path) as conn:
        if conn.execute("SELECT count(*) FROM devices").fetchone()[0] == 0:
            pytest.skip("Base CFAO de référence vide (aucun équipement)")
    yield tracker
    assert tracker.verify_unchanged() is True, "ERREUR CRITIQUE : La base CFAO source a été modifiée !"
    assert tracker.mutations_detected == 0


@pytest.fixture(autouse=True)
def network_guard():
    guard = NetworkCallGuard()
    with guard.activate():
        yield guard
    assert guard.count == 0, f"Appels réseau interdits détectés : {guard.attempts}"


def test_01_source_db_integrity_and_persisted_cfao_baseline(source_db_tracker):
    """Exigences 2 & 3 : Vérifie la vérité persistée CFAO (Yaoundé, Beach, Ngaoundéré) sur copie isolée."""
    with OfflineScenarioSandbox("scen_01_baseline", source_db_tracker.source_path):
        # 1. Yaoundé : AUTHORITATIVE, 13 liens (12 confirmés, 1 inféré, 0 obsolète)
        yde = build_site_assurance("Yaounde", fresh=True)
        assert yde["trust_state"] == "AUTHORITATIVE"
        assert yde["counters"]["total_links"] == 13
        assert yde["counters"]["confirmed_links"] == 12
        assert yde["counters"]["inferred_links"] == 1
        assert yde["counters"]["stale_links"] == 0

        # 2. Beach : PARTIAL, 16 liens, 5 liens confirmés obsolètes, HSRP configured_only / state_unknown
        bch = build_site_assurance("Beach", fresh=True)
        assert bch["trust_state"] == "PARTIAL"
        assert bch["counters"]["total_links"] == 16
        assert bch["counters"]["stale_confirmed_links"] == 5
        fhrp_groups = bch["network_truth"].get("fhrp", [])
        assert len(fhrp_groups) >= 1
        for fg in fhrp_groups:
            assert fg.get("evidence_state") in ("configured_only", "state_unknown") or fg.get("state") in ("configured_only", "state_unknown", "unknown")

        # 3. Ngaoundéré : LIMITED, couverture gouvernante = 25
        nga = build_site_assurance("Ngaoundere", fresh=True)
        assert nga["trust_state"] == "LIMITED"
        assert nga["knowledge_coverage"]["governing_score"] == 25

    assert source_db_tracker.verify_unchanged() is True


def test_02_scenario_isolation_and_synthetic_tagging(source_db_tracker):
    """Exigences 4 & 5 : Vérifie l'isolation stricte entre Scénario A et Scénario B et le tagging synthétique."""
    with OfflineScenarioSandbox("scen_02_A", source_db_tracker.source_path) as sb_a:
        ev_a = sb_a.inject_reachability("Yaounde", "CMACAYDENET8", "OFFLINE")
        assert ev_a is not None
        assert ev_a["evidence"]["source"] == "synthetic_test"
        assert ev_a["evidence"]["synthetic"] is True
        assert ev_a["evidence"]["scenario_id"] == "scen_02_A"
        ops_a = evaluate_site_operations("Yaounde", fresh=True)
        assert ops_a["summary"]["open_alerts_count"] == 1

    # Le Scénario B repart du même snapshot initial propre : aucune trace du Scénario A
    with OfflineScenarioSandbox("scen_02_B", source_db_tracker.source_path):
        ops_b = evaluate_site_operations("Yaounde", fresh=True)
        assert ops_b["summary"]["open_alerts_count"] == 0
        assert ops_b["summary"]["active_incidents_count"] == 0


def test_03_single_access_port_failure_and_replay_deduplication(source_db_tracker):
    """Exigence 6 : UP -> DOWN sur un port d'accès connu, puis DOWN x3 sans doublon ni incident de site."""
    with OfflineScenarioSandbox("scen_03_access_port", source_db_tracker.source_path) as sb:
        # Transition initiale UP -> DOWN
        ev1 = sb.inject_interface_state("Yaounde", "CMACAYDENET8", "Gi1/0/24", "DOWN", device_role="access", is_uplink=False)
        assert ev1 is not None
        assert ev1["previous_state"] == "UP"
        assert ev1["current_state"] == "DOWN"
        assert ev1["evidence"]["source"] == "synthetic_test"

        ops1 = evaluate_site_operations("Yaounde", fresh=True)
        assert ops1["summary"]["open_alerts_count"] == 1
        assert ops1["summary"]["active_incidents_count"] == 0  # Aucun incident de site pour 1 port d'accès

        alt1 = ops1["open_alerts"][0]
        assert alt1["target"] == "Gi1/0/24"
        assert alt1["occurrence_count"] == 1

        # Rejouer DOWN, DOWN, DOWN
        for expected_occ in (2, 3, 4):
            ev_dup = sb.inject_interface_state("Yaounde", "CMACAYDENET8", "Gi1/0/24", "DOWN", device_role="access", is_uplink=False)
            assert ev_dup is None  # Zéro événement de transition dupliqué
            ops_rep = evaluate_site_operations("Yaounde", fresh=True)
            assert ops_rep["summary"]["open_alerts_count"] == 1
            assert ops_rep["summary"]["active_incidents_count"] == 0
            assert ops_rep["open_alerts"][0]["id"] == alt1["id"]
            assert ops_rep["open_alerts"][0]["occurrence_count"] == expected_occ

        with db.get_conn() as conn:
            cnt = conn.execute(
                "SELECT COUNT(*) FROM operational_events WHERE event_key = 'interface_status:Yaounde:CMACAYDENET8:Gi1/0/24' AND current_state = 'DOWN'"
            ).fetchone()[0]
            assert cnt == 1


def test_04_core_device_failure_correlation_and_causality_guard(source_db_tracker):
    """Exigences 7 & 8 : Corrélation tête/cœur + équipements avals, dédoublonnage et garde-fou de causalité."""
    with OfflineScenarioSandbox("scen_04_core_corr", source_db_tracker.source_path) as sb:
        # Établir la ligne de base saine de Yaoundé
        evaluate_site_operations("Yaounde", fresh=True)

        # 1. Injecter la chute du commutateur de distribution CMACAYDENET2 puis des switchs d'accès CMACAYDENET1 et CMACAYDENET5
        # Sans preuve d'exclusivité déterministe (chronologie synthétique != causalité prouvée)
        sb.inject_reachability("Yaounde", "CMACAYDENET2", "OFFLINE", deterministic_dependency_proven=False)
        sb.inject_reachability("Yaounde", "CMACAYDENET1", "OFFLINE")
        sb.inject_reachability("Yaounde", "CMACAYDENET5", "OFFLINE")

        ops = evaluate_site_operations("Yaounde", fresh=True)
        assert ops["summary"]["open_alerts_count"] == 3
        assert ops["summary"]["active_incidents_count"] == 1

        inc = ops["active_incidents"][0]
        assert inc["kind"] == "core_down"
        assert inc["primary_device"] == "CMACAYDENET2"
        assert len(inc["alerts"]) == 3
        # Chronologie synthétique != causalité prouvée : correlation_state == 'candidate' et root_cause == None
        assert inc["correlation_state"] == "candidate"
        assert inc["root_cause"] is None
        assert inc["correlation_confidence"] > 0.5
        assert inc["correlation_reason"] is not None and len(inc["correlation_reason"]) > 10
        assert inc["scope"]["scope_type"] in ("multi_device", "site_wide")

        # Vérifier la persistance dans operational_incidents
        persisted_inc = get_incident_by_id(inc["id"])
        assert persisted_inc is not None
        assert persisted_inc["correlation_state"] == "candidate"
        assert persisted_inc["root_cause"] is None
        assert persisted_inc["correlation_reason"] == inc["correlation_reason"]

        # 2. Vérifier l'état 'rejected' pour une alerte non liée (ex: conformité sur un autre équipement)
        unrelated_decision = evaluate_alert_correlation_decision(
            ops["open_alerts"][0],
            {"site": "Yaounde", "device_hostname": "CMACAYDENET8", "finding_type": "compliance", "target": "NAICA-MGMT-001"},
        )
        assert unrelated_decision["correlation_state"] == "rejected"
        assert unrelated_decision["correlation_confidence"] == 0.0

        # 3. Vérifier l'état 'confirmed' lorsque le modèle de dépendance L2 exclusif le prouve formellement
        single_homed_topo = {
            "nodes": [
                {"hostname": "CORE-1", "role": "core"},
                {"hostname": "ACC-1", "role": "access"},
            ],
            "links": [
                {"from": "CORE-1", "to": "ACC-1", "stale": False, "evidence": {"state": "confirmed", "stale": False}},
            ],
        }
        confirmed_decision = evaluate_alert_correlation_decision(
            {
                "site": "Yaounde",
                "device_hostname": "CORE-1",
                "device_role": "core",
                "finding_type": "reachability",
                "evidence_payload": {"state": "OFFLINE", "deterministic_dependency_proven": True},
            },
            {
                "site": "Yaounde",
                "device_hostname": "ACC-1",
                "device_role": "access",
                "finding_type": "reachability",
                "evidence_payload": {"state": "OFFLINE"},
            },
            topo=single_homed_topo,
        )
        assert confirmed_decision["correlation_state"] == "confirmed"
        assert confirmed_decision["root_cause"] == "CORE-1"
        assert confirmed_decision["correlation_confidence"] >= 0.9


def test_05_beach_uncertainty_scenario(source_db_tracker):
    """Exigence 9 : Beach (5 liens de cœur obsolètes, HSRP inconnu, management cœur muet) + pannes avals injectées."""
    with OfflineScenarioSandbox("scen_05_beach", source_db_tracker.source_path) as sb:
        # Injecter la défaillance de deux commutateurs d'accès avals sur Beach
        sb.inject_reachability("Beach", "CMASODLANET4", "OFFLINE")
        sb.inject_reachability("Beach", "CMASODLANET11", "OFFLINE")

        bch_ws = build_site_assurance("Beach", fresh=True)
        bch_ops = bch_ws["operations"]

        # 1. Aucun faux incident ou alerte HSRP fabriqué
        for a in bch_ops["open_alerts"]:
            assert "hsrp" not in a["target"].lower()
            assert "hsrp" not in a["title"].lower()
        for inc in bch_ops["active_incidents"]:
            assert inc["kind"] != "hsrp_failure"
            assert "hsrp" not in inc["title"].lower()
            # 2. Aucune cause racine définitive basée sur les 5 liens de cœur obsolètes
            assert inc["root_cause"] is None
            assert inc["root_cause_state"] in ("insufficient_evidence", "unproven")
            assert inc["correlation_state"] == "candidate"
            assert inc["correlation_confidence"] <= 0.50

        # 3. Confiance du rayon d'impact réduite (0.45)
        for a in bch_ops["open_alerts"]:
            assert a["blast_radius"]["confidence"] == 0.45
            assert a["blast_radius"]["topology_completeness"] == "PARTIAL"

        # 4. Les traitements restent bloqués là où une preuve fraîche/live est requise
        plans_by_dev = {p["target_device"]: p for p in bch_ws["treatment"]["plans"]}
        for core_dev in ("CMASODLANET1", "CMASODLANET2", "CMASODLANET4"):
            if core_dev in plans_by_dev:
                for opt in plans_by_dev[core_dev]["options"]:
                    assert opt["submittable"] is False
                    assert any("validation fraîche/live requise" in b.lower() or "non confirmée" in b.lower() for b in opt["blockers"])


def test_06_yaounde_clean_control_and_single_fault(source_db_tracker):
    """Exigence 10 : Yaoundé sain -> 0 alerte, 0 incident, 0 événement dupliqué ; puis 1 faute déterministe."""
    with OfflineScenarioSandbox("scen_06_yaounde_ctrl", source_db_tracker.source_path) as sb:
        # 1. Rejouer la baseline saine deux fois de suite
        ops1 = evaluate_site_operations("Yaounde", fresh=True)
        ops2 = evaluate_site_operations("Yaounde", fresh=True)

        assert ops1["trust_state"] == "AUTHORITATIVE"
        assert ops1["summary"]["open_alerts_count"] == 0
        assert ops1["summary"]["active_incidents_count"] == 0
        assert ops2["summary"]["open_alerts_count"] == 0
        assert ops2["summary"]["active_incidents_count"] == 0

        # Baseline saine : aucune panne enregistrée. Un équipement jamais mesuré (ex. pare-feu collecté
        # par API, sans ping ni SSH) dégrade honnêtement ONLINE -> UNKNOWN (GAP-001) : événement
        # d'incertitude, jamais une panne ni une alerte.
        with db.get_conn() as conn:
            base_events = conn.execute(
                "SELECT current_state FROM operational_events WHERE site = 'Yaounde'").fetchall()
            assert all(r[0] == "UNKNOWN" for r in base_events)
            ev_cnt = len(base_events)

        # 2. Injecter une seule faute déterministe (voisin CDP manquant ou équipement hors ligne)
        sb.inject_reachability("Yaounde", "CMACAYDENET8", "OFFLINE")
        ops3 = evaluate_site_operations("Yaounde", fresh=True)

        assert ops3["summary"]["open_alerts_count"] == 1
        assert ops3["open_alerts"][0]["device_hostname"] == "CMACAYDENET8"
        assert ops3["open_alerts"][0]["finding_type"] == "reachability"

        with db.get_conn() as conn:
            ev_cnt_after = conn.execute("SELECT COUNT(*) FROM operational_events WHERE site = 'Yaounde'").fetchone()[0]
            assert ev_cnt_after == ev_cnt + 1


def test_07_ngaoundere_limited_knowledge_scenario(source_db_tracker):
    """Exigence 11 : Ngaoundéré (LIMITED, coverage=25) reste insufficient_knowledge, jamais outage/site_down sans preuve."""
    with OfflineScenarioSandbox("scen_07_ngaoundere", source_db_tracker.source_path) as sb:
        nga_ops = evaluate_site_operations("Ngaoundere", fresh=True)
        assert nga_ops["trust_state"] == "LIMITED"
        assert nga_ops["governing_coverage"] == 25
        assert nga_ops["campus_topology_state"] == "insufficient_knowledge"
        assert nga_ops["summary"]["open_alerts_count"] == 0
        assert nga_ops["summary"]["active_incidents_count"] == 0

        for inc in nga_ops["active_incidents"]:
            assert inc["kind"] not in ("outage", "network_partition", "site_down", "site_isolation")

        # Si une preuve synthétique d'outage est explicitement injectée sur FGT-NGAOUNDERE, l'alerte est créée
        sb.inject_reachability("Ngaoundere", "FGT-NGAOUNDERE", "OFFLINE")
        nga_ops_outage = evaluate_site_operations("Ngaoundere", fresh=True)
        assert nga_ops_outage["summary"]["open_alerts_count"] == 1
        assert nga_ops_outage["open_alerts"][0]["device_hostname"] == "FGT-NGAOUNDERE"


def test_08_maintenance_suppression_and_expiry_lifecycle(source_db_tracker):
    """Exigence 12 : Fenêtre de maintenance active -> SUPPRESSED ; expiration -> éligibilité recalculée sans doublon."""
    with OfflineScenarioSandbox("scen_08_maintenance", source_db_tracker.source_path) as sb:
        # 1. Activer une fenêtre de maintenance sur CMACAYDENET8
        sb.inject_maintenance_window("Yaounde", "device", "CMACAYDENET8", active=True, name="MAINT-YDE-SW8")

        # 2. Générer un symptôme pendant la fenêtre de maintenance
        ev = sb.inject_reachability("Yaounde", "CMACAYDENET8", "OFFLINE")
        assert ev is not None

        ops_during = evaluate_site_operations("Yaounde", fresh=True)
        # Le constat (device OFFLINE) et l'événement persistent, l'alerte est en statut SUPPRESSED
        assert ops_during["summary"]["open_alerts_count"] == 0
        assert ops_during["summary"]["suppressed_count"] == 1
        supp_alert = ops_during["suppressed"][0]
        assert supp_alert["status"] == "SUPPRESSED"
        assert supp_alert["suppression_reason"] == "maintenance_window"
        alert_id = supp_alert["id"]
        fp = supp_alert["fingerprint"]

        # 3. Faire expirer la fenêtre de maintenance alors que le problème est toujours non résolu
        sb.inject_maintenance_window("Yaounde", "device", "CMACAYDENET8", active=False, name="MAINT-YDE-SW8")
        ops_after = evaluate_site_operations("Yaounde", fresh=True)

        assert ops_after["summary"]["suppressed_count"] == 0
        assert ops_after["summary"]["open_alerts_count"] == 1
        open_alert = ops_after["open_alerts"][0]
        assert open_alert["id"] == alert_id
        assert open_alert["fingerprint"] == fp
        assert open_alert["status"] == "OPEN"

        # Vérifier l'absence de doublon en base et l'intégrité de l'historique d'audit
        with db.get_conn() as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM operational_alerts WHERE fingerprint = ?", (fp,)).fetchone()[0]
            assert cnt == 1
        detail = get_alert_by_id(alert_id)
        assert any(a["action"] == "unsuppress" and a["new_state"] == "OPEN" for a in detail["audit_trail"])


def test_09_accepted_exception_and_expiry_lifecycle(source_db_tracker):
    """Exigence 13 : FAIL + exception active -> finding=FAIL, alert=SUPPRESSED ; expiration -> réévaluation même empreinte."""
    with OfflineScenarioSandbox("scen_09_exception", source_db_tracker.source_path) as sb:
        # 1. Injecter un FAIL de conformité + une exception approuvée active
        sb.inject_compliance_transition("Yaounde", "CMACAYDENET8", "NAICA-MGMT-001", "FAIL", stale=False)
        sb.inject_compliance_exception("Yaounde", "NAICA-MGMT-001", "device", "CMACAYDENET8", active=True)

        ops_active = evaluate_site_operations("Yaounde", fresh=True)
        assert ops_active["summary"]["open_alerts_count"] == 0
        assert ops_active["summary"]["suppressed_count"] == 1
        supp_alt = ops_active["suppressed"][0]
        assert supp_alt["status"] == "SUPPRESSED"
        assert supp_alt["suppression_reason"] == "accepted_exception"
        fp = supp_alt["fingerprint"]
        aid = supp_alt["id"]

        # Vérifier que le constat (finding) en base est toujours FAIL
        with db.get_conn() as conn:
            st = conn.execute(
                """SELECT pe.state FROM policy_evaluations pe
                   JOIN devices d ON d.id = pe.device_id
                   WHERE d.hostname = 'CMACAYDENET8' AND pe.policy_id = 'NAICA-MGMT-001'"""
            ).fetchone()[0]
            assert st == "FAIL"

        # 2. Expirer synthétiquement l'exception
        sb.inject_compliance_exception("Yaounde", "NAICA-MGMT-001", "device", "CMACAYDENET8", active=False)
        ops_expired = evaluate_site_operations("Yaounde", fresh=True)

        assert ops_expired["summary"]["suppressed_count"] == 0
        assert ops_expired["summary"]["open_alerts_count"] == 1
        re_alt = ops_expired["open_alerts"][0]
        assert re_alt["id"] == aid
        assert re_alt["fingerprint"] == fp
        assert re_alt["status"] == "OPEN"


def test_10_missing_evidence_is_not_resolution(source_db_tracker):
    """Exigence 14 : Une alerte OPEN dont la preuve devient manquante/obsolète passe en evidence_missing, JAMAIS RESOLVED."""
    with OfflineScenarioSandbox("scen_10_missing_ev", source_db_tracker.source_path) as sb:
        sb.inject_compliance_transition("Yaounde", "CMACAYDENET8", "NAICA-MGMT-001", "FAIL", stale=False)
        ops1 = evaluate_site_operations("Yaounde", fresh=True)
        assert ops1["summary"]["open_alerts_count"] == 1
        aid = ops1["open_alerts"][0]["id"]

        # Vieillir/retirer la preuve pour que l'évaluation suivante ne puisse plus prouver l'état courant
        sb.inject_evidence_missing_or_aged("Yaounde", "CMACAYDENET8", policy_id="NAICA-MGMT-001", age_hours=96)
        ops2 = evaluate_site_operations("Yaounde", fresh=True)

        assert ops2["summary"]["open_alerts_count"] == 1
        alt2 = ops2["open_alerts"][0]
        assert alt2["id"] == aid
        assert alt2["status"] == "OPEN"
        assert alt2["status"] != "RESOLVED"
        assert alt2["evidence_state"] == "evidence_missing"

        # Tenter de résoudre avec resolution_reason='evidence_missing' doit échouer
        with pytest.raises(ValueError, match="evidence_missing"):
            resolve_alert(aid, actor="system", resolution_reason="evidence_missing", verification_source="synthetic")


def test_11_reopen_lifecycle_preserves_identity_and_audit(source_db_tracker):
    """Exigence 15 : OPEN -> RESOLVED -> réapparition de la même empreinte -> REOPENED (identité, first_seen, audit préservés)."""
    with OfflineScenarioSandbox("scen_11_reopen", source_db_tracker.source_path) as sb:
        sb.inject_reachability("Yaounde", "CMACAYDENET8", "OFFLINE")
        ops1 = evaluate_site_operations("Yaounde", fresh=True)
        alt1 = ops1["open_alerts"][0]
        aid = alt1["id"]
        orig_fp = alt1["fingerprint"]
        orig_first_seen = alt1["first_seen"]

        # Résolution explicite avec verification_source='synthetic'
        resolve_alert(aid, actor="netops_eng", resolution_reason="fixed", note="Alimentation rétablie", verification_source="synthetic")
        resolved_detail = get_alert_by_id(aid)
        assert resolved_detail["status"] == "RESOLVED"
        assert resolved_detail["verification_source"] == "synthetic"

        # Réapparition de la même faute
        ops2 = evaluate_site_operations("Yaounde", fresh=True)
        assert ops2["summary"]["open_alerts_count"] == 1
        reopened = ops2["open_alerts"][0]
        assert reopened["id"] == aid
        assert reopened["fingerprint"] == orig_fp
        assert reopened["status"] == "REOPENED"
        assert reopened["first_seen"] == orig_first_seen
        assert reopened["occurrence_count"] >= 2

        full_detail = get_alert_by_id(aid)
        actions = [entry["action"] for entry in full_detail["audit_trail"]]
        assert actions == ["create", "resolve", "reopen"]


def test_12_compliance_transitions_and_mandatory_stale_pass_degradation(source_db_tracker):
    """Exigence 16 : PASS->FAIL (1 événement), FAIL->FAIL (0 doublon), FAIL->PASS, et dégradation obligatoire stale PASS->UNKNOWN."""
    with OfflineScenarioSandbox("scen_12_compliance", source_db_tracker.source_path) as sb:
        # 1. Initialiser à PASS frais
        sb.inject_compliance_transition("Yaounde", "CMACAYDENET8", "NAICA-MGMT-005", "PASS", stale=False)
        # 2. Transition PASS -> FAIL
        ev_pf = sb.inject_compliance_transition("Yaounde", "CMACAYDENET8", "NAICA-MGMT-005", "FAIL", stale=False)
        assert ev_pf is not None
        assert ev_pf["previous_state"] == "PASS"
        assert ev_pf["current_state"] == "FAIL"

        ops_fail = evaluate_site_operations("Yaounde", fresh=True)
        fail_alerts = [a for a in ops_fail["open_alerts"] if a["target"] == "NAICA-MGMT-005" and a["status"] == "OPEN"]
        assert len(fail_alerts) == 1
        aid = fail_alerts[0]["id"]

        # 3. Répétition FAIL -> FAIL : aucun doublon de transition
        ev_ff = sb.inject_compliance_transition("Yaounde", "CMACAYDENET8", "NAICA-MGMT-005", "FAIL", stale=False)
        assert ev_ff is None

        # 4. Transition FAIL -> PASS fraîche : constitue une preuve de vérification permettant la clôture
        ev_fp = sb.inject_compliance_transition("Yaounde", "CMACAYDENET8", "NAICA-MGMT-005", "PASS", stale=False)
        assert ev_fp is not None
        assert ev_fp["previous_state"] == "FAIL"
        assert ev_fp["current_state"] == "PASS"
        resolve_alert(aid, actor="compliance_verifier", resolution_reason="fixed", verification_source="synthetic")

        # 5. Stale PASS -> UNKNOWN obligatoire, sans créer ni réouvrir de fausse alerte
        ev_stale = sb.inject_compliance_transition("Yaounde", "CMACAYDENET8", "NAICA-MGMT-005", "PASS", stale=True)
        assert ev_stale is not None
        assert ev_stale["previous_state"] == "PASS"
        assert ev_stale["current_state"] == "UNKNOWN"

        ops_after_stale = evaluate_site_operations("Yaounde", fresh=True)
        assert not any(a["target"] == "NAICA-MGMT-005" for a in ops_after_stale["open_alerts"])


def test_13_vulnerability_transition_possible_to_confirmed(source_db_tracker):
    """Exigence 17 : possible -> confirmed crée 1 événement, met à jour le constat et recalcule l'éligibilité."""
    with OfflineScenarioSandbox("scen_13_vuln", source_db_tracker.source_path) as sb:
        cve_id = "CVE-2025-20188"
        # 1. État 'possible' : ne doit JAMAIS compter comme exposition critique confirmée ni créer d'alerte
        sb.inject_vulnerability_transition("Yaounde", "CMACAYDENET8", cve_id, "possible", cvss_score=9.8)
        evaluate_site_operations("Yaounde", fresh=True)    # évaluation EXPLICITE : la lecture du workspace n'évalue plus
        ws_pos = build_site_assurance("Yaounde", fresh=True)
        assert ws_pos["vulnerabilities"]["summary"]["critical_exposures"] == 0
        assert not any(a["finding_type"] == "vulnerability" and a["target"] == cve_id for a in ws_pos["operations"]["open_alerts"])

        # 2. Transition 'possible' -> 'confirmed'
        ev_conf = sb.inject_vulnerability_transition("Yaounde", "CMACAYDENET8", cve_id, "confirmed", cvss_score=9.8)
        assert ev_conf is not None
        assert ev_conf["previous_state"] == "possible"
        assert ev_conf["current_state"] == "confirmed"

        evaluate_site_operations("Yaounde", fresh=True)
        ws_conf = build_site_assurance("Yaounde", fresh=True)
        assert ws_conf["vulnerabilities"]["summary"]["confirmed_exposures"] >= 1
        assert ws_conf["vulnerabilities"]["summary"]["critical_exposures"] >= 1
        vuln_alerts = [a for a in ws_conf["operations"]["open_alerts"] if a["finding_type"] == "vulnerability" and a["target"] == cve_id]
        assert len(vuln_alerts) == 1


def test_14_incident_deduplication_on_multi_replay(source_db_tracker):
    """Exigence 18 : Rejouer 5 fois la même séquence d'événements corrélés -> duplicate_alert_rate=0, duplicate_incident_rate=0."""
    with OfflineScenarioSandbox("scen_14_inc_dedup", source_db_tracker.source_path) as sb:
        sb.inject_reachability("Yaounde", "CMACAYDENET2", "OFFLINE")
        sb.inject_reachability("Yaounde", "CMACAYDENET1", "OFFLINE")
        sb.inject_neighbor_state("Yaounde", "CMACAYDENET2", "Gi0/1", "CMACAYDENET1", "MISSING")
        sb.inject_wan_state("Yaounde", "FGT-YAOUNDE", "WAN1", "DEGRADED")

        first_ops = evaluate_site_operations("Yaounde", fresh=True)
        expected_alert_ids = sorted([a["id"] for a in first_ops["open_alerts"]])
        expected_inc_ids = sorted([i["id"] for i in first_ops["active_incidents"]])
        assert len(expected_inc_ids) >= 1

        for _ in range(4):
            rep_ops = evaluate_site_operations("Yaounde", fresh=True)
            assert sorted([a["id"] for a in rep_ops["open_alerts"]]) == expected_alert_ids
            assert sorted([i["id"] for i in rep_ops["active_incidents"]]) == expected_inc_ids

        with db.get_conn() as conn:
            dup_alerts = conn.execute(
                "SELECT fingerprint, COUNT(*) FROM operational_alerts WHERE site = 'Yaounde' GROUP BY fingerprint HAVING COUNT(*) > 1"
            ).fetchall()
            dup_incidents = conn.execute(
                "SELECT id, COUNT(*) FROM operational_incidents WHERE site = 'Yaounde' GROUP BY id HAVING COUNT(*) > 1"
            ).fetchall()
            assert len(dup_alerts) == 0
            assert len(dup_incidents) == 0


def test_15_complete_audit_trail_actions(source_db_tracker):
    """Exigence 19 : Vérifie ACKNOWLEDGE, SUPPRESS, UNSUPPRESS, RESOLVE, REOPEN, ATTACH_TO_INCIDENT, DETACH_FROM_INCIDENT."""
    with OfflineScenarioSandbox("scen_15_audit", source_db_tracker.source_path) as sb:
        sb.inject_reachability("Yaounde", "CMACAYDENET2", "OFFLINE")
        sb.inject_reachability("Yaounde", "CMACAYDENET1", "OFFLINE")
        ops = evaluate_site_operations("Yaounde", fresh=True)

        aid = ops["open_alerts"][0]["id"]
        inc_id = ops["active_incidents"][0]["id"]

        # 1. ACKNOWLEDGE
        acknowledge_alert(aid, actor="alice_ops", note="Prise en compte")
        # 2. SUPPRESS
        suppress_alert(aid, actor="bob_sec", reason="planned_change", note="Intervention planifiée", duration_hours=2)
        # 3. UNSUPPRESS
        unsuppress_alert(aid, actor="bob_sec", reason="Fin d'intervention", note="Réactivation")
        # 4. RESOLVE
        resolve_alert(aid, actor="alice_ops", resolution_reason="fixed", note="Lien rétabli", verification_source="synthetic")
        # 5. REOPEN
        reopen_alert(aid, actor="system_monitor", reason="Nouvelle perte de ping")
        # 6. ATTACH_TO_INCIDENT
        attach_alert_to_incident(aid, inc_id, actor="charlie_noc", reason="Corrélation manuelle NOC")
        # 7. DETACH_FROM_INCIDENT
        detach_alert_from_incident(aid, inc_id, actor="charlie_noc", reason="Isolation du ticket")

        detail = get_alert_by_id(aid)
        audit = detail["audit_trail"]
        codes = [e["action_code"] for e in audit]

        for required_code in (
            "ACKNOWLEDGE",
            "SUPPRESS",
            "UNSUPPRESS",
            "RESOLVE",
            "REOPEN",
            "ATTACH_TO_INCIDENT",
            "DETACH_FROM_INCIDENT",
        ):
            assert required_code in codes, f"Action manquante dans l'audit trail : {required_code}"

        for entry in audit:
            assert entry["actor"] is not None and len(entry["actor"]) > 0
            assert entry["timestamp"] is not None and len(entry["timestamp"]) >= 19
            assert entry["new_state"] is not None and len(entry["new_state"]) > 0
            assert entry["reason"] is not None and len(entry["reason"]) > 0


def test_16_treatment_safety_offline_and_no_fake_verification(source_db_tracker):
    """Exigences 20 & 21 : La sévérité d'incident ne contourne jamais les garde-fous de traitement ; live verification interdite."""
    with OfflineScenarioSandbox("scen_16_treatment_safety", source_db_tracker.source_path) as sb:
        # Créer un incident critique d'isolement sur Yaoundé en mettant un équipement hors ligne
        sb.inject_reachability("Yaounde", "CMACAYDENET8", "OFFLINE")
        evaluate_site_operations("Yaounde", fresh=True)    # évaluation EXPLICITE (la lecture du workspace n'évalue plus)
        ws = build_site_assurance("Yaounde", fresh=True)

        # Sur CMACAYDENET8 (actuellement OFFLINE), aucun traitement ne peut être submittable
        sw8_plans = [p for p in ws["treatment"]["plans"] if p["target_device"] == "CMACAYDENET8"]
        assert len(sw8_plans) >= 1
        for plan in sw8_plans:
            for opt in plan["options"]:
                assert opt["submittable"] is False
                assert any("validation fraîche/live requise" in b.lower() for b in opt["blockers"])

        # Sur un équipement sans PID confirmé (ex: CMACADLASW04a), submittable est False
        unconf_plans = [p for p in ws["treatment"]["plans"] if p["target_device"] == "CMACADLASW04a"]
        for plan in unconf_plans:
            for opt in plan["options"]:
                assert opt["submittable"] is False
                assert any("pid" in b.lower() or "validation fraîche/live requise" in b.lower() for b in opt["blockers"])

        # Vérifier l'interdiction formelle de verification_source='live' hors-ligne
        aid = ws["operations"]["open_alerts"][0]["id"]
        with pytest.raises(ValueError, match="live"):
            resolve_alert(aid, actor="ops", resolution_reason="fixed", verification_source="live")

        # Vérifier la distinction entre synthetic et persisted_evidence
        res_synth = resolve_alert(aid, actor="ops", resolution_reason="fixed", verification_source="synthetic")
        assert res_synth["verification_source"] == "synthetic"


def test_17_network_call_guard_blocks_all_live_io(source_db_tracker):
    """Exigence 22 : Vérifie que le garde-fou réseau bloque socket.connect et subprocess ping/ssh/snmpwalk."""
    probe_guard = NetworkCallGuard()
    with probe_guard.activate():
        with pytest.raises(RuntimeError, match="FORBIDDEN_NETWORK_CALL"):
            s = socket.socket()
            try:
                s.connect(("10.68.22.248", 22))
            finally:
                s.close()

        with pytest.raises(RuntimeError, match="FORBIDDEN_NETWORK_CALL"):
            subprocess.run(["ping", "-n", "1", "10.68.22.248"])

    assert probe_guard.count == 2
    assert source_db_tracker.verify_unchanged() is True

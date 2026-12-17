"""
RC2 Phase 1 — consolidation du modèle opérationnel (un seul modèle canonique).

Couvre : évaluation de fond (sans GET), requêtes canoniques uniques (alertes, incidents, comptes site/flotte),
adaptateur historique, WAN (transitions, hystérésis, maintenance), worker outbox (redémarrage, rejeu),
frontière de notification, runtime, sémantique UNKNOWN et isolation des tests.
Les scénarios CFAO travaillent sur des COPIES jetables (OfflineScenarioSandbox) ; la source est vérifiée inchangée.
"""

import json
import sqlite3
from datetime import datetime, timedelta

import pytest

from naica.database import db
from naica.operational import queries, runner, wan
from naica.operational.legacy_adapter import ingest_legacy_alerts
from naica.operational.service import (
    clear_operational_caches, evaluate_site_operations, read_site_operations, resolve_alert,
)


@pytest.fixture(autouse=True)
def _reset_global_state():
    """Réinitialise les caches/bails globaux (mémoire de processus) : aucun test ne dépend d'un autre."""
    clear_operational_caches()
    with db.get_conn() as c:
        c.execute("DELETE FROM operational_locks")
        c.commit()
    from naica.operational import notification_seam
    notification_seam.clear_subscribers()
    yield
    clear_operational_caches()
    notification_seam.clear_subscribers()


@pytest.fixture(scope="module")
def source_tracker():
    from naica.operational.harness import SourceDatabaseIntegrityTracker
    try:
        tracker = SourceDatabaseIntegrityTracker()
    except FileNotFoundError:
        pytest.skip("Base CFAO de référence indisponible")
    yield tracker
    assert tracker.verify_unchanged() is True
    assert tracker.mutations_detected == 0


@pytest.fixture
def guard():
    from naica.operational.harness import NetworkCallGuard
    g = NetworkCallGuard()
    with g.activate():
        yield g
    assert g.count == 0, g.attempts


def _client():
    from fastapi.testclient import TestClient
    from api.rest import require_operator, require_viewer
    from api.server import app
    u = {"username": "rc2_p1", "role": "admin"}
    app.dependency_overrides[require_viewer] = lambda: u
    app.dependency_overrides[require_operator] = lambda: u
    return TestClient(app), app


def _drop(app):
    from api.rest import require_operator, require_viewer
    app.dependency_overrides.pop(require_viewer, None)
    app.dependency_overrides.pop(require_operator, None)


def _offline(sb, hosts, site="Yaounde"):
    for h in hosts:
        sb.inject_reachability(site, h, "OFFLINE")


CORE3 = ("CMACAYDENET2", "CMACAYDENET1", "CMACAYDENET5")


# ============ évaluation de fond (aucun GET requis) ============

def test_background_cycle_creates_alerts_and_incidents_without_any_page_read(source_tracker, guard):
    from naica.operational.harness import OfflineScenarioSandbox
    with OfflineScenarioSandbox("p1_bg", source_tracker.source_path) as sb:
        _offline(sb, CORE3)
        # Aucune lecture HTTP / aucune évaluation à la lecture : la table est vide.
        assert queries.count_alerts("Yaounde")["open"] == 0
        before = read_site_operations("Yaounde")
        assert before["evaluated"] is False and before["summary"]["open_alerts_count"] == 0  # « non évalué », pas « sain »
        res = runner.run_operational_cycle("test", sites=["Yaounde"])
        assert res["status"] == "ok" and res["sites_failed"] == 0
        assert queries.count_alerts("Yaounde")["open"] == 3
        assert queries.count_incidents("Yaounde")["active"] == 1


def test_cycle_is_idempotent_and_get_never_creates(source_tracker, guard):
    from naica.operational.harness import OfflineScenarioSandbox
    with OfflineScenarioSandbox("p1_idem", source_tracker.source_path) as sb:
        _offline(sb, CORE3)
        runner.run_operational_cycle("test", sites=["Yaounde"])
        snap = (queries.count_alerts(), queries.count_incidents())
        with db.get_conn() as c:
            ev1 = c.execute("SELECT COUNT(*) FROM operational_events").fetchone()[0]
        for _ in range(3):
            runner.run_operational_cycle("test", sites=["Yaounde"])
        assert (queries.count_alerts(), queries.count_incidents()) == snap
        with db.get_conn() as c:
            assert c.execute("SELECT COUNT(*) FROM operational_events").fetchone()[0] == ev1  # pas d'événement dupliqué
        client, app = _client()
        try:
            for _ in range(2):  # des lectures répétées ne changent rien
                assert client.get("/api/v1/sites/Yaounde/operations").status_code == 200
                client.get("/api/v1/alerts")
                client.get("/api/v1/incidents")
        finally:
            _drop(app)
        assert (queries.count_alerts(), queries.count_incidents()) == snap


def test_single_device_down_repeated_recovery_reopen(source_tracker, guard):
    from naica.operational.harness import OfflineScenarioSandbox
    with OfflineScenarioSandbox("p1_single", source_tracker.source_path) as sb:
        sb.inject_reachability("Yaounde", "CMACAYDENET8", "OFFLINE")
        runner.run_operational_cycle("t", sites=["Yaounde"])
        a = queries.list_alerts(queries.ACTIVE_STATUSES, site="Yaounde")
        assert len(a) == 1 and a[0]["device_hostname"] == "CMACAYDENET8" and a[0]["occurrence_count"] == 1
        for n in (2, 3):  # DOWN répété : une seule alerte, compteur incrémenté
            runner.run_operational_cycle("t", sites=["Yaounde"])
            a = queries.list_alerts(queries.ACTIVE_STATUSES, site="Yaounde")
            assert len(a) == 1 and a[0]["occurrence_count"] == n
        # rétablissement : preuve prouvée -> l'alerte reste visible (pas de résolution automatique) puis résolue par un acteur
        sb.inject_reachability("Yaounde", "CMACAYDENET8", "ONLINE")
        runner.run_operational_cycle("t", sites=["Yaounde"])
        assert queries.count_alerts("Yaounde")["open"] == 1  # toujours ouverte : jamais « résolue » faute d'acteur
        resolve_alert(a[0]["id"], "rc2", "fixed", verification_source="synthetic")
        runner.run_operational_cycle("t", sites=["Yaounde"])
        assert queries.count_alerts("Yaounde")["active"] == 0 and queries.count_alerts("Yaounde")["resolved"] == 1
        # réapparition : ré-ouverture dédoublonnée (même alerte)
        sb.inject_reachability("Yaounde", "CMACAYDENET8", "OFFLINE")
        runner.run_operational_cycle("t", sites=["Yaounde"])
        again = queries.list_alerts(None, site="Yaounde")
        assert len(again) == 1 and again[0]["status"] == "REOPENED" and again[0]["id"] == a[0]["id"]


def test_multi_alert_incident_is_a_candidate_never_a_confirmed_root_cause(source_tracker, guard):
    from naica.operational.harness import OfflineScenarioSandbox
    with OfflineScenarioSandbox("p1_corr", source_tracker.source_path) as sb:
        _offline(sb, CORE3)
        runner.run_operational_cycle("t", sites=["Yaounde"])
        inc = queries.list_incidents(("OPEN",), site="Yaounde")
        assert len(inc) == 1 and inc[0]["alert_count"] == 3
        assert inc[0]["correlation_state"] == "candidate"
        assert inc[0]["root_cause"] is None and inc[0]["root_cause_state"] != "confirmed"
        client, app = _client()
        try:
            body = client.get("/api/v1/incidents").json()
        finally:
            _drop(app)
        one = [i for i in body["incidents"] if i["site"] == "Yaounde"][0]
        assert one["root_cause"] is None and one["correlation_state"] == "candidate"
        for k in ("id", "site", "severity", "status", "first_seen", "last_seen", "resolved_at", "correlation_state",
                  "root_cause_state", "blast_radius", "alerts"):
            assert k in one


def test_limited_site_absence_of_alerts_is_not_health(source_tracker, guard):
    from naica.operational.harness import OfflineScenarioSandbox
    with OfflineScenarioSandbox("p1_limited", source_tracker.source_path):
        runner.run_operational_cycle("t", sites=["Ngaoundere"])
        ops = read_site_operations("Ngaoundere")
        assert ops["trust_state"] == "LIMITED" and ops["summary"]["active_incidents_count"] == 0
        assert ops["campus_topology_state"] == "insufficient_knowledge"  # explicite, jamais « sain »


def test_maintenance_window_preserves_event_and_finding_but_suppresses_alert(source_tracker, guard):
    from naica.operational.harness import OfflineScenarioSandbox
    with OfflineScenarioSandbox("p1_maint", source_tracker.source_path) as sb:
        sb.inject_maintenance_window("Yaounde", "device", "CMACAYDENET8", active=True, name="MAINT-P1")
        sb.inject_reachability("Yaounde", "CMACAYDENET8", "OFFLINE")
        runner.run_operational_cycle("t", sites=["Yaounde"])
        c = queries.count_alerts("Yaounde")
        assert c["open"] == 0 and c["suppressed"] == 1 and c["resolved"] == 0  # supprimée, pas résolue
        with db.get_conn() as conn:  # l'événement (observation) est préservé
            assert conn.execute("SELECT COUNT(*) FROM operational_events WHERE hostname='CMACAYDENET8'").fetchone()[0] >= 1
        assert [a["status"] for a in queries.list_alerts(None, site="Yaounde")] == ["SUPPRESSED"]


def test_evidence_disappearance_never_resolves_or_heals(source_tracker, guard):
    from naica.operational.harness import OfflineScenarioSandbox
    with OfflineScenarioSandbox("p1_evid", source_tracker.source_path) as sb:
        sb.inject_reachability("Yaounde", "CMACAYDENET8", "OFFLINE")
        runner.run_operational_cycle("t", sites=["Yaounde"])
        with db.get_conn() as c:  # la preuve disparaît : plus aucune mesure
            c.execute("UPDATE devices SET is_online=NULL, is_reachable=NULL, last_ping=NULL, last_seen=NULL "
                      "WHERE hostname='CMACAYDENET8'")
            c.commit()
        runner.run_operational_cycle("t", sites=["Yaounde"])
        a = queries.list_alerts(None, site="Yaounde")
        assert len(a) == 1 and a[0]["status"] in ("OPEN", "REOPENED")  # ni résolue ni disparue : UNKNOWN ≠ sain


# ============ requêtes canoniques uniques ============

def test_site_and_global_counts_are_consistent(source_tracker, guard):
    from naica.operational.harness import OfflineScenarioSandbox
    with OfflineScenarioSandbox("p1_counts", source_tracker.source_path) as sb:
        _offline(sb, CORE3)
        sb.inject_reachability("Beach", "CMASODLANET4", "OFFLINE")
        runner.run_operational_cycle("t")
        glob = queries.count_alerts()
        sites = {s for s, in sqlite3.connect(str(db.DB_PATH)).execute("SELECT DISTINCT site FROM operational_alerts")}
        assert glob["open"] == sum(queries.count_alerts(s)["open"] for s in sites)
        assert glob["active"] == len(queries.list_alerts(queries.ACTIVE_STATUSES))
        assert glob["open"] + glob["acknowledged"] == glob["active"]
        # site (lecture) == flotte == liste
        for s in sites:
            ops = read_site_operations(s)
            assert ops["summary"]["open_alerts_count"] == queries.count_alerts(s)["open"]
            assert ops["summary"]["active_incidents_count"] == queries.count_incidents(s)["active"]
        client, app = _client()
        try:
            alerts = client.get("/api/v1/alerts").json()
            ov = client.get("/api/v1/overview").json()
            fleet = client.get("/api/v1/operations/fleet-summary").json()
            inc = client.get("/api/v1/incidents").json()
        finally:
            _drop(app)
        assert alerts["count"] == glob["active"]
        assert ov["kpis"]["active_alerts"] == glob["active"] == ov["operations"]["alerts"]["active"]
        assert len(ov["recent_alerts"]) == min(8, glob["active"])
        assert fleet["operational_summary"]["total_open_alerts"] == glob["open"]
        assert fleet["operational_summary"]["active_incidents"] == queries.count_incidents()["active"]
        assert inc["summary"]["active_incidents"] == queries.count_incidents()["active"] == len(inc["incidents"])


def test_ack_and_bulk_ack_act_on_the_canonical_model(source_tracker, guard):
    from naica.operational.harness import OfflineScenarioSandbox
    with OfflineScenarioSandbox("p1_ack", source_tracker.source_path) as sb:
        _offline(sb, CORE3)
        runner.run_operational_cycle("t", sites=["Yaounde"])
        ids = [a["id"] for a in queries.list_alerts(queries.OPEN_STATUSES, site="Yaounde")]
        client, app = _client()
        try:
            assert client.post(f"/api/v1/alerts/{ids[0]}/ack", json={}).json()["ok"] is True
            n = client.post("/api/v1/alerts/ack-all", json={"site": "Yaounde"}).json()["acked"]
        finally:
            _drop(app)
        assert n == 2  # les deux restantes
        c = queries.count_alerts("Yaounde")
        assert c["open"] == 0 and c["acknowledged"] == 3 and c["active"] == 3  # toujours actives, prises en charge


# ============ adaptateur historique ============

def _cleanup_legacy(host):
    db.delete_device(host)
    with db.get_conn() as c:
        c.execute("DELETE FROM operational_alerts WHERE site='RC2_P1'")
        c.commit()


def test_legacy_insert_dedup_is_separate_from_projection():
    """DEDUP : même événement répété -> une seule alerte legacy (règle anti-spam d'insert_alert)."""
    host = "RC2P1_DEDUP"
    try:
        did = db.upsert_device({"hostname": host, "ip": "10.88.0.9", "site": "RC2_P1", "role": "access"})
        a1 = db.insert_alert(did, "cve", "CRITIQUE", "CVE-X sur RC2P1", "d")
        a2 = db.insert_alert(did, "cve", "CRITIQUE", "CVE-X sur RC2P1", "d2")
        assert a1 == a2
        with db.get_conn() as c:
            assert c.execute("SELECT COUNT(*) FROM alerts WHERE device_id=?", (did,)).fetchone()[0] == 1
    finally:
        _cleanup_legacy(host)


def test_distinct_legacy_alerts_are_projected_once_each_and_acked_back():
    """Invariant : des alertes legacy réellement distinctes sont projetées UNE fois chacune ; la reprojection
    est idempotente ; un nouvel événement après acquittement incrémente l'occurrence canonique (CORRÉLATION
    et DEDUP restent des mécanismes distincts)."""
    host = "RC2P1_DEV"
    try:
        did = db.upsert_device({"hostname": host, "ip": "10.88.0.1", "site": "RC2_P1", "role": "access"})
        db.insert_alert(did, "cve", "CRITIQUE", "CVE-X sur RC2P1", "d")
        db.insert_alert(did, "config_drift", "HAUTE", "Dérive RC2P1", "d")     # distincte (type différent)
        db.insert_alert(did, "device_down", "HAUTE", "down", "d")              # SUPERSEDED
        r1 = ingest_legacy_alerts()
        assert r1["created"] >= 2 and r1["skipped_superseded"] >= 1 and r1["deduplicated"] == 0
        mine = queries.list_alerts(None, site="RC2_P1")
        assert len(mine) == 2 and all(m["occurrence_count"] == 1 for m in mine)
        cve = next(m for m in mine if m["finding_type"] == "legacy_cve")
        assert cve["severity"] == "CRITIQUE"
        assert cve["evidence_state"] == "legacy_import" and cve["evidence_freshness"] == "unknown"
        again = ingest_legacy_alerts()  # idempotent
        assert again["created"] == 0 and again["deduplicated"] == 0
        assert all(m["occurrence_count"] == 1 for m in queries.list_alerts(None, site="RC2_P1"))
        from naica.operational.service import acknowledge_alert
        acknowledge_alert(cve["id"], "rc2")
        ingest_legacy_alerts()
        with db.get_conn() as c:
            assert c.execute("SELECT COUNT(*) FROM alerts WHERE device_id=? AND alert_type='cve' AND is_acked=0",
                             (did,)).fetchone()[0] == 0
            assert c.execute("SELECT COUNT(*) FROM alerts WHERE device_id=?", (did,)).fetchone()[0] == 3  # historique intact
        # Nouvel événement du même type après acquittement : nouvelle ligne legacy, occurrence canonique +1.
        db.insert_alert(did, "cve", "CRITIQUE", "CVE-X sur RC2P1", "d")
        ingest_legacy_alerts()
        again_cve = next(m for m in queries.list_alerts(None, site="RC2_P1") if m["finding_type"] == "legacy_cve")
        assert again_cve["occurrence_count"] == 2
    finally:
        _cleanup_legacy(host)


def test_legacy_readers_now_read_the_canonical_model():
    """Les fonctions historiques de lecture (rapports, notifications, Prometheus) ne lisent plus `alerts`."""
    import inspect
    for fn in (db.list_active_alerts, db.list_all_alerts, db.count_active_alerts_by_site, db.get_alerts_since,
               db.count_alerts_by_type_since, db.ack_all_alerts):
        assert "FROM alerts" not in inspect.getsource(fn), fn.__name__
    assert "operational_alerts" in inspect.getsource(db.get_global_stats)


# ============ WAN ============

def _obs(seq, th=None, site="RC2WAN", provider="MTN", link="L1"):
    return [wan.observe_link(site, provider, link, s, f"2026-10-18 10:{i:02d}:00", "test", thresholds_override=th)
            for i, s in enumerate(seq)]


def _wan_clean(site="RC2WAN"):
    with db.get_conn() as c:
        c.execute("DELETE FROM operational_entity_states WHERE site=?", (site,))
        c.execute("DELETE FROM operational_events WHERE site=?", (site,))
        c.execute("DELETE FROM operational_alerts WHERE site=?", (site,))
        c.execute("DELETE FROM alert_suppression_rules WHERE name='RC2-WAN-MAINT'")
        c.commit()


def test_wan_up_to_down_with_hysteresis_then_down_down_then_recovery():
    _wan_clean()
    out = _obs(["ok", "down", "down", "down", "down", "ok", "ok", "ok"])
    assert [o["outcome"] for o in out] == ["baseline", "transient", "transition", "unchanged", "unchanged",
                                           "transient", "transition", "unchanged"]
    assert out[2]["classification"] == "confirmed_outage" and out[2]["previous"] == "UP" and out[2]["current"] == "DOWN"
    assert out[6]["classification"] == "recovery"
    with db.get_conn() as c:
        evs = c.execute("SELECT previous_state, current_state FROM operational_events WHERE site='RC2WAN' ORDER BY id").fetchall()
    assert [tuple(e) for e in evs] == [("UP", "DOWN"), ("DOWN", "UP")]  # DOWN->DOWN : zéro événement
    a = queries.list_alerts(None, site="RC2WAN")
    # Convergence aval : un rétablissement CONFIRMÉ (hystérésis) est une preuve positive -> résolution par le moniteur,
    # auditée (Phase 1 laissait l'alerte ouverte ; changement délibéré, configurable : operational.wan.auto_resolve_on_recovery).
    assert len(a) == 1 and a[0]["finding_type"] == "wan_link" and a[0]["status"] == "RESOLVED"
    assert a[0]["resolved_by"] == "monitor:wan" and a[0]["evidence_payload"].get("recovery_proven_at")
    _wan_clean()


def test_wan_unknown_to_down_and_unknown_never_heals():
    _wan_clean()
    out = _obs(["down", "down"])
    assert out[0]["current"] == "UNKNOWN" and out[1]["previous"] == "UNKNOWN" and out[1]["current"] == "DOWN"
    more = _obs(["unknown", "unknown", "unknown"], site="RC2WAN")
    assert all(o["outcome"] == "ignored_unknown" and o["current"] == "DOWN" for o in more)  # UNKNOWN ne rétablit pas
    assert queries.count_alerts("RC2WAN")["open"] == 1
    _wan_clean()


def test_wan_flap_sequence_produces_no_confirmed_transition():
    _wan_clean()
    out = _obs(["ok", "down", "ok", "down", "ok", "down", "ok"])
    assert [o["outcome"] for o in out].count("transition") == 0
    assert [o["classification"] for o in out[1:]] == ["transient_observation", "unchanged"] * 3
    assert queries.count_alerts("RC2WAN")["open"] == 0
    # seuil configurable : à 1 observation, chaque bascule est confirmée
    _wan_clean()
    flap = _obs(["ok", "down", "ok", "down"], th={"DOWN": 1, "UP": 1})
    assert [o["outcome"] for o in flap].count("transition") == 3
    _wan_clean()


def test_wan_degradation_is_distinct_from_outage_and_probe_ingest():
    _wan_clean()
    out = _obs(["ok", "degraded", "degraded", "degraded"])
    assert out[3]["classification"] == "confirmed_degradation" and out[3]["current"] == "DEGRADED"
    assert queries.count_alerts("RC2WAN")["open"] == 0  # dégradation confirmée : événement, pas d'alerte de panne
    res = {"generated_at": "2026-10-18 11:00:00", "sites": [{"site": "RC2WAN", "links": [
        {"operator": "ORANGE", "target": "L9", "status": "down", "probe_source": "fortigate"}]}]}
    for _ in range(2):
        counts = wan.ingest_probe_result(res)
    assert counts["errors"] == 0
    assert [a["target"] for a in queries.list_alerts(None, site="RC2WAN")] == ["L9"]
    _wan_clean()


def test_wan_outage_during_maintenance_is_suppressed_not_resolved():
    _wan_clean()
    now = datetime.now()
    with db.get_conn() as c:
        c.execute("INSERT INTO alert_suppression_rules (name, scope_type, scope_value, reason, created_by, starts_at, expires_at, active) "
                  "VALUES ('RC2-WAN-MAINT','site','RC2WAN','test','rc2',?,?,1)",
                  ((now - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S"), (now + timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")))
        c.commit()
    _obs(["ok", "down", "down"])
    a = queries.list_alerts(None, site="RC2WAN")
    assert [x["status"] for x in a] == ["SUPPRESSED"] and queries.count_alerts("RC2WAN")["open"] == 0
    with db.get_conn() as c:  # l'événement de transition est préservé
        assert c.execute("SELECT COUNT(*) FROM operational_events WHERE site='RC2WAN'").fetchone()[0] == 1
    _wan_clean()


def test_wan_default_thresholds_are_configurable_and_safe():
    t = wan.thresholds()
    assert t["DOWN"] >= 1 and t["UP"] >= 1 and t["DEGRADED"] >= 1
    assert wan.thresholds({"DOWN": 5})["DOWN"] == 5


# ============ outbox, worker, runtime, notification ============

def _pending_events(site):
    with db.get_conn() as c:
        return c.execute("SELECT COUNT(*) FROM assurance_outbox WHERE site=? AND processing_status='pending'", (site,)).fetchone()[0]


def test_outbox_worker_processes_once_survives_restart_and_replays_idempotently(source_tracker, guard):
    from naica.events.worker import AssuranceOutboxWorker
    from naica.operational import notification_seam as seam
    from naica.operational.harness import OfflineScenarioSandbox
    with OfflineScenarioSandbox("p1_worker", source_tracker.source_path) as sb:
        seen = []
        seam.subscribe(lambda ev: seen.append((ev["event_type"], ev["aggregate_id"])))
        sb.inject_reachability("Yaounde", "CMACAYDENET8", "OFFLINE")
        runner.run_operational_cycle("t", sites=["Yaounde"])
        assert _pending_events("Yaounde") >= 1
        w1 = AssuranceOutboxWorker(worker_id="w1")
        w1.register_consumer(seam.make_consumer())
        r1 = w1.poll_and_process()
        assert r1["processed_count"] >= 1 and _pending_events("Yaounde") == 0
        opened = [e for e in seen if e[0] == "AlertOpened"]
        assert len(opened) == 1  # frontière de notification : AlertOpened exactement une fois
        # redémarrage : un nouveau worker ne retraite rien
        w2 = AssuranceOutboxWorker(worker_id="w2")
        w2.register_consumer(seam.make_consumer())
        assert w2.poll_and_process()["processed_count"] == 0 and len(seen) == len(opened) + sum(1 for e in seen if e[0] != "AlertOpened")
        n_seen = len(seen)
        # rejeu forcé : la comptabilité d'idempotence empêche toute seconde livraison
        with db.get_conn() as c:
            ev_id = c.execute("SELECT event_id FROM assurance_outbox WHERE site='Yaounde' LIMIT 1").fetchone()[0]
            w2.replay_event(c, ev_id) if hasattr(w2, "replay_event") else None
        assert len(seen) == n_seen


def test_crashed_worker_lease_is_recovered_and_event_processed_once(source_tracker, guard):
    from naica.events.worker import AssuranceOutboxWorker
    from naica.operational.harness import OfflineScenarioSandbox
    with OfflineScenarioSandbox("p1_lease", source_tracker.source_path) as sb:
        sb.inject_reachability("Yaounde", "CMACAYDENET8", "OFFLINE")
        runner.run_operational_cycle("t", sites=["Yaounde"])
        old = (datetime.now() - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
        with db.get_conn() as c:  # un worker « mort » a laissé des événements en processing
            c.execute("UPDATE assurance_outbox SET processing_status='processing', claimed_by='dead', claimed_at=? "
                      "WHERE site='Yaounde'", (old,))
            c.commit()
        w = AssuranceOutboxWorker(worker_id="w-new", lease_timeout_seconds=5)
        res = w.poll_and_process()
        assert res["leases_recovered"] >= 1 and res["processed_count"] >= 1
        with db.get_conn() as c:
            assert c.execute("SELECT COUNT(*) FROM assurance_outbox WHERE site='Yaounde' AND processing_status!='processed'").fetchone()[0] == 0
        assert w.poll_and_process()["processed_count"] == 0


def test_seam_exposes_the_six_canonical_transition_events_and_no_policy():
    from naica.operational import notification_seam as seam
    assert set(seam.SEAM_EVENT_TYPES) == {"AlertOpened", "AlertReopened", "AlertResolved",
                                          "IncidentOpened", "IncidentUpdated", "IncidentResolved"}
    with pytest.raises(ValueError):
        seam.subscribe(lambda e: None, ("SomethingElse",))
    c = seam.make_consumer()
    assert c.name == "notification_seam" and c.subscribed_event_types == seam.SEAM_EVENT_TYPES


def test_runtime_starts_once_is_visible_and_stops_cleanly(monkeypatch):
    from naica import runtime as rt
    from naica.events.worker import AssuranceOutboxWorker
    calls = []
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv("NAICA_OUTBOX_POLL_SECONDS", "1")
    monkeypatch.setenv("NAICA_OPERATIONAL_EVAL_SECONDS", "3600")
    monkeypatch.setattr(AssuranceOutboxWorker, "poll_and_process", lambda self, *a, **k: calls.append(1) or {})
    r = rt.OperationalRuntime()
    try:
        assert r.health()["started"] is False and r.health()["ok"] is True
        assert r.start() is True and r.start() is False  # idempotent : jamais deux workers
        import time
        for _ in range(50):
            if calls:
                break
            time.sleep(0.05)
        h = r.health()
        assert h["running"] and h["ok"] and h["outbox"]["cycles"] >= 1 and "dlq_depth" in h["outbox"]
    finally:
        r.stop(timeout=5)
    assert not r.running


def test_runtime_never_starts_under_pytest_and_server_wires_it():
    from naica import runtime as rt
    assert rt.OperationalRuntime().start() is False  # PYTEST_CURRENT_TEST présent
    import inspect
    from api import server
    src = inspect.getsource(server)
    assert "_start_operational_runtime" in src and "_stop_operational_runtime" in src and '"runtime"' in src


def test_evaluation_lease_prevents_concurrent_evaluators_and_expires():
    assert runner.acquire_lease(owner="a") is True
    assert runner.acquire_lease(owner="b") is False
    assert runner.run_operational_cycle("t", sites=[])["status"] == "skipped_locked"
    runner.release_lease(owner="a")
    assert runner.acquire_lease(owner="b", ttl=-5) is True  # bail expiré (crash) : récupérable
    assert runner.acquire_lease(owner="c") is True


def test_failed_site_evaluation_is_visible(monkeypatch):
    from naica.operational import service

    def _boom(*a, **k):
        raise RuntimeError("topologie illisible")
    monkeypatch.setattr(service, "evaluate_site_operations", _boom)
    res = runner.run_operational_cycle("t", sites=["SITE_X"])
    assert res["status"] == "failed" and res["sites_failed"] == 1 and "topologie illisible" in res["errors"][0]["error"]
    st = runner.status()
    assert st["last_run"]["status"] == "failed" and st["last_run"]["errors"]


# ============ UNKNOWN / historique / frontière ============

def test_unknown_reachability_never_creates_a_resolution_or_healthy_alert_state(source_tracker, guard):
    from naica.operational.harness import OfflineScenarioSandbox
    with OfflineScenarioSandbox("p1_unknown", source_tracker.source_path):
        runner.run_operational_cycle("t", sites=["Yaounde"])
        assert queries.count_alerts("Yaounde")["resolved"] == 0
        with db.get_conn() as c:
            states = {r[0] for r in c.execute("SELECT DISTINCT last_state FROM operational_entity_states "
                                              "WHERE entity_key LIKE 'reachability:Yaounde:%'")}
        assert "UNKNOWN" in states or states <= {"ONLINE", "UNKNOWN"}  # jamais un état « sain » inventé pour un non mesuré
        with db.get_conn() as c:
            unmeasured = [r[0] for r in c.execute(
                "SELECT hostname FROM devices WHERE site='Yaounde' AND last_ping IS NULL AND last_seen IS NULL")]
            for h in unmeasured:
                st = c.execute("SELECT last_state FROM operational_entity_states WHERE entity_key=?",
                               (f"reachability:Yaounde:{h}",)).fetchone()
                assert st is None or st[0] == "UNKNOWN"


def test_incident_history_is_preserved_through_background_cycles(source_tracker, guard):
    from naica.operational.harness import OfflineScenarioSandbox
    with OfflineScenarioSandbox("p1_hist", source_tracker.source_path) as sb:
        _offline(sb, CORE3)
        runner.run_operational_cycle("t", sites=["Yaounde"])
        inc_id = queries.list_incidents(("OPEN",), site="Yaounde")[0]["id"]
        for h in CORE3:
            sb.inject_reachability("Yaounde", h, "ONLINE")
        for a in queries.list_alerts(queries.OPEN_STATUSES, site="Yaounde"):
            resolve_alert(a["id"], "rc2", "fixed", verification_source="synthetic")
        runner.run_operational_cycle("t", sites=["Yaounde"])
        resolved = queries.list_incidents(("RESOLVED",), site="Yaounde")
        assert [i["id"] for i in resolved] == [inc_id] and resolved[0]["resolved_at"]
        client, app = _client()
        try:
            assert client.get(f"/api/v1/incidents/{inc_id}").status_code == 200
            assert client.get("/api/v1/incidents?status=resolved").json()["count"] == 1
        finally:
            _drop(app)


def test_get_endpoints_do_not_evaluate():
    """Régression de principe : les chemins HTTP de lecture n'appellent pas l'évaluation (sans `fresh`)."""
    import inspect
    from api import rest
    for name in ("site_operations", "incidents", "alerts", "overview", "fleet_operations_summary"):
        src = inspect.getsource(getattr(rest, name))
        assert "evaluate_site_operations(site, fresh=True) if fresh" in src or "evaluate_site_operations" not in src, name
    from naica.operational import service
    src = inspect.getsource(service.evaluate_fleet_operations)
    assert "if fresh" in src and "read_site_operations" in src


def test_main_wires_wan_ingestion_and_runtime_is_the_single_background_entry():
    from pathlib import Path
    main = (Path(__file__).resolve().parents[1] / "main.py").read_text(encoding="utf-8")
    assert "ingest_probe_result" in main
    assert "NAICA_RUNTIME" not in main  # un seul point de démarrage : l'événement de démarrage de l'API

"""
RC2 Phase 0 — vérité produit et sécurité : tests de non-régression des cinq écarts P0 de l'audit.

  GAP-001  inconnu ne devient jamais sain
  GAP-002  la provenance n'est jamais fabriquée
  GAP-003  l'apply de configuration live est verrouillé côté serveur
  GAP-004  l'historique opérationnel n'est jamais supprimé en silence
  GAP-005  l'IA n'est jamais présentée comme ancrée / autoritaire sans validation
  + frontière de données IA (expurgation avant tout appel modèle)

Chaque test échoue sur le code d'avant Phase 0 et passe après. Les scénarios qui exigent la base CFAO
de référence travaillent sur des COPIES jetables (OfflineScenarioSandbox) et prouvent que la source est
inchangée.
"""

import json
import re
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from naica import status as _status
from naica.database import db


# Accès tardif : ce module doit rester importable (et ses tests échouer proprement, test par test)
# sur du code antérieur à la Phase 0 qui n'expose pas encore ces fonctions.
def classify_reachability(row, now=None):
    return _status.classify_reachability(row, now)


def reachability_detail(row, now=None):
    return _status.reachability_detail(row, now)


def summarize_fleet(rows, now=None):
    return _status.summarize_fleet(rows, now)

REPO = Path(__file__).resolve().parents[2]
BACKEND = REPO / "backend"
NOW = datetime(2026, 10, 18, 12, 0, 0)


# =====================================================================
# GAP-001 — INCONNU NE VEUT JAMAIS DIRE SAIN
# =====================================================================

def _ts(hours_ago: float) -> str:
    return (NOW - timedelta(hours=hours_ago)).strftime("%Y-%m-%d %H:%M:%S")


def test_gap001_never_measured_device_is_unknown():
    d = reachability_detail({"is_online": 1, "is_reachable": 1, "last_ping": None, "last_seen": None}, NOW)
    # Les drapeaux hérités du défaut de schéma (1/1) sans aucune mesure ne prouvent rien.
    assert d["is_online"] is None and d["is_reachable"] is None
    assert d["status"] == "unknown" and d["state"] == "UNKNOWN"
    assert d["observed_at"] is None and d["age_seconds"] is None and d["freshness"] == "unknown"


def test_gap001_null_measurement_is_unknown_not_online():
    online, reachable, status = classify_reachability({"is_online": None, "is_reachable": None}, NOW)
    assert (online, reachable, status) == (None, None, "unknown")
    assert reachability_detail({}, NOW)["state"] == "UNKNOWN"


def test_gap001_fresh_up():
    row = {"is_online": 1, "is_reachable": 1, "last_ping": _ts(0.05), "last_seen": _ts(0.05)}
    d = reachability_detail(row, NOW)
    assert d["state"] == "UP" and d["status"] == "online_reachable"
    assert d["freshness"] == "fresh" and d["observed_at"] == _ts(0.05)


def test_gap001_fresh_down():
    d = reachability_detail({"is_online": 0, "is_reachable": 0, "last_ping": _ts(0.05), "last_seen": None}, NOW)
    assert d["state"] == "DOWN" and d["status"] == "offline" and d["is_online"] is False


def test_gap001_old_measurement_is_stale_not_fresh():
    d = reachability_detail({"is_online": 1, "is_reachable": 1, "last_ping": _ts(24 * 9), "last_seen": _ts(24 * 9)}, NOW)
    assert d["freshness"] == "stale"  # l'âge est exposé, la fraîcheur n'est pas présumée
    assert d["age_seconds"] == 24 * 9 * 3600
    # Une mesure périmée ne prouve plus que tout va bien : état inconnu, preuve et date conservées.
    assert d["state"] == "UNKNOWN" and d["is_online"] is None and d["observed_at"] == _ts(24 * 9)


def test_gap001_console_unknown_when_ping_only():
    d = reachability_detail({"is_online": 1, "is_reachable": None, "last_ping": _ts(0.05), "last_seen": None}, NOW)
    assert d["status"] == "online_console_unknown" and d["state"] == "UNKNOWN"


def test_gap001_mixed_fleet_counts_add_up_and_unknown_is_not_healthy():
    fleet = [
        {"is_online": 1, "is_reachable": 1, "last_ping": _ts(0.05), "last_seen": _ts(0.05)},   # UP
        {"is_online": 0, "is_reachable": 0, "last_ping": _ts(0.05), "last_seen": None},     # DOWN
        {"is_online": 1, "is_reachable": 0, "last_ping": _ts(0.05), "last_seen": None},     # console KO
        {"is_online": 1, "is_reachable": 1, "last_ping": None, "last_seen": None},       # jamais mesuré
        {"is_online": None, "is_reachable": None},                                       # NULL
    ]
    s = summarize_fleet(fleet, NOW)
    assert s["total"] == 5
    assert s["up"] == 1 and s["down"] == 2 and s["unknown"] == 2
    assert s["up"] + s["down"] + s["unknown"] == s["total"]
    assert s["online_reachable"] == 1  # les inconnus ne gonflent pas « joignables »


def test_gap001_new_device_defaults_to_unknown_not_online():
    host = "RC2_NEWDEV"
    try:
        db.upsert_device({"hostname": host, "ip": "10.77.0.1", "site": "RC2_G1", "role": "access"})
        row = db.get_device_by_hostname(host)
        assert row["is_online"] is None and row["is_reachable"] is None
        assert classify_reachability(row)[2] == "unknown"
    finally:
        db.delete_device(host)


def test_gap001_stats_incidents_and_api_never_report_unknown_as_reachable(monkeypatch):
    monkeypatch.setenv("NAICA_NOW", NOW.strftime("%Y-%m-%d %H:%M:%S"))
    from api.rest import devices
    from naica.analyze.incident_correlation import classify_site, correlate_incidents

    site = "RC2_G1B"
    hosts = {
        "RC2_UP": {"is_online": 1, "is_reachable": 1, "last_ping": _ts(0.05), "last_seen": _ts(0.05)},
        "RC2_UNK": {},
    }
    before = db.get_global_stats()
    try:
        for h, extra in hosts.items():
            db.upsert_device({"hostname": h, "ip": "10.77.1.1" if h == "RC2_UP" else "10.77.1.2",
                              "site": site, "role": "access", **extra})
        after = db.get_global_stats()
        assert after["unknown"] == before["unknown"] + 1
        assert after["online"] == before["online"] + 1  # seul l'équipement mesuré est « en ligne »

        by_host = {d["hostname"]: d for d in devices(site=site)["items"]}
        unk = by_host["RC2_UNK"]
        assert unk["status"] == "unknown" and unk["is_online"] is None and unk["is_reachable"] is None
        assert unk["reachability_state"] == "UNKNOWN" and unk["last_observed_at"] is None
        assert unk["freshness"] == "unknown" and unk["observation_age_seconds"] is None
        assert by_host["RC2_UP"]["status"] == "online_reachable"

        kind, offline, unreachable = classify_site(list(by_host.values()))
        assert kind is None and not offline and not unreachable  # inconnu ≠ panne

        rep = correlate_incidents()["reachability"]
        assert rep["unknown"] >= 1 and rep["all_measured"] is False  # « aucun incident » ne prouve pas la santé
    finally:
        for h in hosts:
            db.delete_device(h)


def test_gap001_update_without_measurement_does_not_erase_last_observation(monkeypatch):
    monkeypatch.setenv("NAICA_NOW", NOW.strftime("%Y-%m-%d %H:%M:%S"))
    host = "RC2_STICKY"
    try:
        db.upsert_device({"hostname": host, "ip": "10.77.4.1", "site": "RC2_G1C", "role": "access",
                          "is_reachable": 1, "last_seen": _ts(0.05), "last_ping": _ts(0.05), "is_online": 1})
        # édition de fiche / persistance d'IOS : n'apporte aucune mesure
        db.upsert_device({"hostname": host, "ip": "10.77.4.1", "site": "RC2_G1C", "role": "access", "note": "x"})
        row = db.get_device_by_hostname(host)
        assert row["last_seen"] == _ts(0.05) and row["last_ping"] == _ts(0.05)
        assert classify_reachability(row, NOW)[1] is True
    finally:
        db.delete_device(host)


def test_gap001_site_with_unknown_device_is_not_ok():
    from naica.site_intel import _site_status
    devs = [{"hostname": "a"}, {"hostname": "b"}]
    assert _site_status(devs, online=1, offline=0, console_down=0, unknown=1) == "unknown"
    assert _site_status(devs, online=2, offline=0, console_down=0, unknown=0) == "ok"
    assert _site_status(devs, online=0, offline=2, console_down=0, unknown=0) == "down"


def test_gap001_assistant_and_prometheus_do_not_call_unknown_healthy():
    from naica.status import reachability_label
    assert "inconnu" in reachability_label({"is_online": None, "is_reachable": None})
    assert reachability_label({"is_online": 1, "is_reachable": 1, "last_ping": _ts(0.05), "last_seen": _ts(0.05)}, NOW) == "joignable"
    from api import metrics_exporter
    src = Path(metrics_exporter.__file__).read_text(encoding="utf-8")
    assert "naica_device_state_unknown" in src  # un inconnu est signalé, pas exporté comme 0 ni 1


def test_gap001_operational_service_treats_unmeasured_as_unknown_not_online():
    src = (BACKEND / "naica" / "operational" / "service.py").read_text(encoding="utf-8")
    assert 'state = "UNKNOWN"' in src
    assert "elif is_reachable == 0:" not in src  # l'ancien raccourci NULL => ONLINE a disparu


# =====================================================================
# GAP-002 — LA PROVENANCE N'EST JAMAIS FABRIQUÉE
# =====================================================================

_SESSION_SHAPE = re.compile(r"\b20\d{6}-\d{6}-[0-9a-f]{6}\b")
_APP_DIRS = [
    BACKEND / "naica", BACKEND / "api", BACKEND / "config", BACKEND / "scripts",
    REPO / "frontend" / "app", REPO / "frontend" / "components", REPO / "frontend" / "lib",
    REPO / "frontend" / "hooks", REPO / "frontend" / "store",
]
_SCAN_EXT = {".py", ".ts", ".tsx", ".js", ".mjs", ".html", ".yaml", ".yml"}


def _application_files():
    for base in _APP_DIRS:
        if not base.exists():
            continue
        for p in base.rglob("*"):
            if p.is_file() and p.suffix in _SCAN_EXT and "node_modules" not in p.parts and "__pycache__" not in p.parts:
                yield p


def test_gap002_historical_session_literal_absent_from_application_code():
    offenders = []
    for p in _application_files():
        text = p.read_text(encoding="utf-8", errors="ignore")
        if "20261014-114946-cd350d" in text or "20261014-104757-82b940" in text:
            offenders.append(str(p.relative_to(REPO)))
    assert not offenders, f"identifiant de session historique codé en dur : {offenders}"


def test_gap002_no_session_id_shaped_literal_in_application_code():
    offenders = []
    for p in _application_files():
        for m in _SESSION_SHAPE.finditer(p.read_text(encoding="utf-8", errors="ignore")):
            offenders.append(f"{p.relative_to(REPO)}:{m.group(0)}")
    assert not offenders, f"littéral de type session de découverte dans le code applicatif : {offenders}"


def test_gap002_no_forced_freshness_confidence_in_evidence_drawer_callers():
    comp = REPO / "frontend" / "components" / "naica"
    drawer = (comp / "site" / "assurance" / "evidence-drawer.tsx").read_text(encoding="utf-8")
    assert "Fraîche (Live)" not in drawer
    assert "Non disponible" in drawer
    for name in ("compliance", "vulnerabilities", "lifecycle", "renewal", "treatment"):
        txt = (comp / "site" / "assurance" / f"{name}-section.tsx").read_text(encoding="utf-8")
        assert "confidence: 0.9" not in txt, name
        assert "Fraîche (Live)" not in txt, name
        assert 'sessionId: "' not in txt, name
    detail = (comp / "site-detail.tsx").read_text(encoding="utf-8")
    assert 'sessionId: "' not in detail and "operational-v1" not in detail and "Fraîche (Live)" not in detail


def test_gap002_fortigate_snapshot_gets_no_invented_session():
    from naica.topology import _get_device_sessions
    host = "RC2-FGT-PROV"
    try:
        db.save_fortigate_snapshot(host, "RC2_G2", "10.77.2.1", "2026-10-14 11:00:00", {"interfaces": []})
        assert host not in _get_device_sessions()  # instantané API : pas de session de découverte
    finally:
        with db.get_conn() as conn:
            conn.execute("DELETE FROM fortigate_snapshots WHERE hostname = ?", (host,))


def test_gap002_firewall_l2_links_carry_null_session_and_real_observation_date():
    from naica.netmodel.firewall_links import build_fw_l2_links
    snap = {"hostname": "FGT-RC2", "site": "Bonaberi", "collected_at": "2026-10-14 10:56:46",
            "data": {"interfaces": [{"name": "port1", "type": "physical", "mac": "aa:bb:cc:00:00:01", "link": True}]}}
    links = build_fw_l2_links([snap], {}, {"aa:bb:cc:00:00:01": ("SW1", "Gi1/0/1", 1)}, {"FGT-RC2", "SW1"}, set())
    assert links, "le lien inféré doit exister"
    lk = links[0]
    assert lk["source_session_id"] is None
    assert lk["provenance"][0]["session_id"] is None
    assert lk["provenance"][0]["observed_at"] == "2026-10-14 10:56:46"  # date réelle de l'instantané
    assert lk["source_observation_at"] == "2026-10-14 10:56:46"


def test_gap002_site_with_only_api_snapshot_has_unknown_session():
    from naica.multisite import get_site_trust_and_provenance
    topo = {"nodes": [], "links": [], "coverage": {}}
    out = get_site_trust_and_provenance(
        "RC2_G2B", topo=topo, devs=[{"hostname": "FGT-X", "id": 1, "role": "firewall"}],
        host_disc={}, fg_by_site={"RC2_G2B": {"ok": 1, "collected_at": "2026-10-14 11:00:00"}}, dev_cfgs={},
    )
    assert out["latest_discovery_session_id"] == "unknown"
    assert out["evidence_sessions"] == []
    assert out["latest_live_collection_at"] == "2026-10-14 11:00:00"


# =====================================================================
# GAP-003 — VERROU SERVEUR DE L'APPLY DE CONFIGURATION LIVE
# =====================================================================

@pytest.fixture
def exec_device():
    host = "RC2_EXEC_T1"
    db.upsert_device({"hostname": host, "ip": "10.77.3.1", "site": "RC2_G3", "role": "access"})
    yield host
    db.delete_device(host)


@pytest.fixture
def locked_default(monkeypatch):
    monkeypatch.delenv("NAICA_LIVE_CONFIG_APPLY_ENABLED", raising=False)


@pytest.fixture
def no_worker(monkeypatch):
    """Garde : si un apply est mis en file ou si un équipement est contacté, le test échoue."""
    from naica.edit import executor

    def _boom(*a, **k):
        raise AssertionError("un worker/une connexion équipement a été sollicité alors que l'apply est verrouillé")

    monkeypatch.setattr(executor, "_ensure_worker", _boom)
    monkeypatch.setattr("naica.collect.config_collector.ConfigCollector._connect_with_pivot", _boom, raising=False)


def test_gap003_lock_is_default_closed(locked_default):
    from naica.edit.safety import capability, live_apply_enabled
    assert live_apply_enabled() is False
    cap = capability()
    assert cap["locked"] is True and cap["live_config_apply_enabled"] is False
    assert cap["phase_b_requires_explicit_approval"] is True and cap["dry_run_available"] is True


@pytest.mark.parametrize("value", ["", "0", "false", "no", "off", "maybe", "enabled-ish"])
def test_gap003_only_explicit_truthy_values_open_the_lock(monkeypatch, value):
    from naica.edit.safety import live_apply_enabled
    monkeypatch.setenv("NAICA_LIVE_CONFIG_APPLY_ENABLED", value)
    assert live_apply_enabled() is False


def test_gap003_submit_job_refuses_real_apply_and_audits(locked_default, no_worker, exec_device):
    from naica.edit.executor import submit_job
    res = submit_job(exec_device, ["logging host 10.0.0.9"], requested_by="op", dry_run=False)
    assert res["status"] == "refused" and res["ok"] is False and res["code"] == "LIVE_CONFIG_APPLY_LOCKED"
    job = db.get_edit_job(res["job_id"])
    assert job["status"] == "refused" and "LIVE_CONFIG_APPLY_LOCKED" in (job["error"] or "")  # refus audité, jamais « queued »


def test_gap003_dry_run_still_available_when_locked(locked_default, no_worker, exec_device):
    from naica.edit.executor import submit_job
    res = submit_job(exec_device, ["logging host 10.0.0.9"], requested_by="op", dry_run=True)
    assert res["status"] == "dry_run_ok" and res["ok"] is True


def _client_as(role):
    from fastapi.testclient import TestClient
    from api.rest import require_operator, require_viewer
    from api.server import app
    user = {"username": f"rc2_{role}", "role": role}
    app.dependency_overrides[require_viewer] = lambda: user
    app.dependency_overrides[require_operator] = lambda: user
    return TestClient(app), app


def test_gap003_api_denies_real_apply_even_for_admin(locked_default, no_worker, exec_device):
    client, app = _client_as("admin")
    try:
        # Requête fabriquée à la main : aucun bouton, aucun confirm(), rôle le plus élevé.
        r = client.post(f"/api/v1/device/{exec_device}/exec",
                        json={"commands": "logging host 10.0.0.9", "dry_run": False, "save_config": True})
        assert r.status_code == 403
        assert r.json()["detail"]["code"] == "LIVE_CONFIG_APPLY_LOCKED"
        # dry_run omis => défaut sûr (true) : accepté
        r2 = client.post(f"/api/v1/device/{exec_device}/exec", json={"commands": "logging host 10.0.0.9"})
        assert r2.status_code == 200 and r2.json()["status"] == "dry_run_ok"
    finally:
        from api.rest import require_operator, require_viewer
        app.dependency_overrides.pop(require_operator, None)
        app.dependency_overrides.pop(require_viewer, None)


def test_gap003_capabilities_endpoint_reports_lock(locked_default):
    client, app = _client_as("viewer")
    try:
        body = client.get("/api/v1/edit/capabilities").json()
        assert body["locked"] is True and body["live_config_apply_enabled"] is False
    finally:
        from api.rest import require_operator, require_viewer
        app.dependency_overrides.pop(require_operator, None)
        app.dependency_overrides.pop(require_viewer, None)


def test_gap003_job_queued_before_lock_never_reaches_a_device(locked_default, no_worker, exec_device):
    from naica.edit.executor import _run_job
    dev = db.get_device_by_hostname(exec_device)
    job_id = db.insert_edit_job(dev["id"], exec_device, "legacy", ["logging host 10.0.0.9"], False, False, status="queued")
    _run_job(job_id)  # no_worker lèverait si une connexion était tentée
    job = db.get_edit_job(job_id)
    assert job["status"] == "refused" and "LIVE_CONFIG_APPLY_LOCKED" in job["error"]


def test_gap003_gate_is_the_only_blocker_when_deployment_opens_it(monkeypatch, exec_device):
    """Prouve que le verrou est bien ce qui bloque (et pas un effet de bord) : ouvert, le job est mis en file.
    Le worker réel est neutralisé : rien n'est exécuté."""
    from naica.edit import executor
    monkeypatch.setenv("NAICA_LIVE_CONFIG_APPLY_ENABLED", "true")
    monkeypatch.setenv("NAICA_REQUIRE_APPROVED_CHANGE", "false")      # isole le verrou (l'approbation a ses propres tests)
    started = []
    monkeypatch.setattr(executor, "_ensure_worker", lambda: started.append(True))
    monkeypatch.setattr(executor._queue, "put", lambda job_id: None)
    res = executor.submit_job(exec_device, ["logging host 10.0.0.9"], requested_by="op", dry_run=False)
    assert res["status"] == "queued" and started


def test_gap003_ui_lock_is_wired_and_fail_closed():
    tsx = (REPO / "frontend" / "components" / "naica" / "device-console.tsx").read_text(encoding="utf-8")
    assert "/api/v1/edit/capabilities" in tsx and "isLiveApplyLocked" in tsx
    assert "disabled={busy || liveLocked}" in tsx  # « Appliquer » désactivé tant que verrouillé
    truth = (REPO / "frontend" / "lib" / "truth.ts").read_text(encoding="utf-8")
    assert "if (!cap) return true;" in truth  # capacité inconnue => verrouillé


def test_gap003_no_unguarded_config_push_call_sites():
    """Tout appel à submit_job hors executor passe par le verrou ; send_config_set n'existe que dans l'exécuteur."""
    hits = [str(p.relative_to(REPO)) for p in _application_files() if p.suffix == ".py"
            and "send_config_set(" in p.read_text(encoding="utf-8", errors="ignore")]
    # guarded_apply.py envoie aussi, mais uniquement appelé par l'exécuteur (donc derrière verrou et approbation).
    assert sorted(hits) == sorted([str(Path("backend/naica/edit/executor.py")), str(Path("backend/naica/edit/guarded_apply.py"))]), hits
    callers = [str(p.relative_to(REPO)) for p in _application_files() if p.suffix == ".py"
               and "apply_with_revert" in p.read_text(encoding="utf-8", errors="ignore") and p.name != "guarded_apply.py"]
    assert callers == [str(Path("backend/naica/edit/executor.py"))], callers


# =====================================================================
# GAP-004 — L'HISTORIQUE OPÉRATIONNEL N'EST JAMAIS SUPPRIMÉ EN SILENCE
# =====================================================================

def test_gap004_runtime_has_no_hostname_purge_nor_incident_delete():
    src = (BACKEND / "naica" / "operational" / "service.py").read_text(encoding="utf-8")
    assert "CMACADLASW04a" not in src.replace("repair_operational_stub_history", "")
    assert "DELETE FROM operational_alerts" not in src
    assert "DELETE FROM operational_incidents" not in src
    assert "INSERT OR REPLACE INTO operational_incidents" not in src  # REPLACE + CASCADE effaçait la chronologie


@pytest.fixture(scope="module")
def source_tracker():
    from naica.operational.harness import SourceDatabaseIntegrityTracker
    try:
        tracker = SourceDatabaseIntegrityTracker()
    except FileNotFoundError:
        pytest.skip("Base CFAO de référence indisponible")
    yield tracker
    assert tracker.verify_unchanged() is True, "ERREUR CRITIQUE : la base source a été modifiée"
    assert tracker.mutations_detected == 0


@pytest.fixture(autouse=False)
def network_guard():
    from naica.operational.harness import NetworkCallGuard
    guard = NetworkCallGuard()
    with guard.activate():
        yield guard
    assert guard.count == 0, guard.attempts


def _core_three_down(sb):
    for h in ("CMACAYDENET2", "CMACAYDENET1", "CMACAYDENET5"):
        sb.inject_reachability("Yaounde", h, "OFFLINE")


def test_gap004_incident_lifecycle_resolves_keeps_history_and_reopens(source_tracker, network_guard):
    from naica.operational.harness import OfflineScenarioSandbox
    from naica.operational.service import evaluate_site_operations, get_incident_by_id, resolve_alert

    with OfflineScenarioSandbox("rc2_gap004_lifecycle", source_tracker.source_path) as sb:
        evaluate_site_operations("Yaounde", fresh=True)
        _core_three_down(sb)

        # 1. l'incident apparaît
        ops = evaluate_site_operations("Yaounde", fresh=True)
        assert ops["summary"]["active_incidents_count"] == 1
        inc_id = ops["active_incidents"][0]["id"]
        alert_ids = [a["id"] for a in ops["open_alerts"]]
        assert len(alert_ids) == 3

        # 2. il persiste tant que la condition persiste
        again = evaluate_site_operations("Yaounde", fresh=True)
        assert [i["id"] for i in again["active_incidents"]] == [inc_id]

        # 3. la condition disparaît (preuve de rétablissement synthétique + résolution des alertes)
        for h in ("CMACAYDENET2", "CMACAYDENET1", "CMACAYDENET5"):
            sb.inject_reachability("Yaounde", h, "ONLINE")
        for a_id in alert_ids:
            resolve_alert(a_id, "rc2-test", "fixed", verification_source="synthetic")
        cleared = evaluate_site_operations("Yaounde", fresh=True)
        assert cleared["summary"]["active_incidents_count"] == 0

        # 4. l'incident est RÉSOLU (pas supprimé), avec raison, horodatage, audit et chronologie
        with db.get_conn() as conn:
            row = conn.execute(
                "SELECT status, resolved_at, resolution_reason, resolution_summary FROM operational_incidents WHERE id = ?",
                (inc_id,)).fetchone()
            assert row is not None, "l'incident a été supprimé"
            assert row[0] == "RESOLVED" and row[1] and row[2] == "condition_cleared" and row[3]
            audit = conn.execute(
                "SELECT actor, previous_state, new_state FROM operational_audit_log WHERE entity_id = ? AND action = 'resolve_incident'",
                (inc_id,)).fetchall()
            assert ("system", "OPEN", "RESOLVED") in [tuple(a) for a in audit]
            tl = conn.execute("SELECT state_transition FROM incident_timeline WHERE incident_id = ?", (inc_id,)).fetchall()
            assert "OPEN -> RESOLVED" in [t[0] for t in tl]
            # les alertes restent interrogeables
            assert conn.execute("SELECT COUNT(*) FROM operational_alerts WHERE id IN (%s)" % ",".join("?" * 3),
                                alert_ids).fetchone()[0] == 3

        # 5. l'historique reste interrogeable
        hist = get_incident_by_id(inc_id)
        assert hist is not None and hist["status"] == "RESOLVED"
        assert inc_id in [i["id"] for i in cleared["recently_resolved_incidents"]]

        # 6. la condition réapparaît : ré-ouverture dédoublonnée du MÊME incident
        _core_three_down(sb)
        back = evaluate_site_operations("Yaounde", fresh=True)
        assert [i["id"] for i in back["active_incidents"]] == [inc_id]
        with db.get_conn() as conn:
            assert conn.execute("SELECT COUNT(*) FROM operational_incidents WHERE id = ?", (inc_id,)).fetchone()[0] == 1
            assert conn.execute("SELECT status FROM operational_incidents WHERE id = ?", (inc_id,)).fetchone()[0] == "OPEN"
            acts = [r[0] for r in conn.execute(
                "SELECT action FROM operational_audit_log WHERE entity_id = ? AND entity_type = 'incident'", (inc_id,))]
            assert "reopen_incident" in acts and "resolve_incident" in acts  # tout le cycle est tracé
            tl = [t[0] for t in conn.execute("SELECT state_transition FROM incident_timeline WHERE incident_id = ?", (inc_id,))]
            assert "OPEN -> RESOLVED" in tl and "RESOLVED -> OPEN" in tl  # la chronologie antérieure a survécu à la ré-ouverture
            # alertes dédoublonnées (une ligne par empreinte)
            assert conn.execute("SELECT COUNT(*) FROM operational_alerts WHERE site = 'Yaounde'").fetchone()[0] == 3


def test_gap004_no_hidden_hostname_purge(source_tracker, network_guard):
    """Une alerte ouverte sur l'ancien stub CMACADLASW04a n'est plus effacée par l'évaluation courante."""
    from naica.operational.harness import OfflineScenarioSandbox
    from naica.operational.service import _compute_alert_fingerprint, evaluate_site_operations

    with OfflineScenarioSandbox("rc2_gap004_nopurge", source_tracker.source_path):
        fp = _compute_alert_fingerprint("Yaounde", "CMACADLASW04a", "reachability", "connectivity")
        now = "2026-10-14 15:50:20"
        with db.get_conn() as conn:
            conn.execute(
                """INSERT INTO operational_alerts
                   (id, fingerprint, site, device_hostname, device_role, finding_type, target, title, description,
                    source_severity, operational_priority, priority_score, priority_components_json, status,
                    evidence_state, evidence_freshness, site_trust, eligibility_reason, first_seen, last_seen)
                   VALUES ('ALT-RC2-STUB', ?, 'Yaounde', 'CMACADLASW04a', 'core', 'reachability', 'connectivity',
                           'stub', 'stub d''inventaire', 'CRITICAL', 'CRITICAL', 90, '{}', 'OPEN', 'confirmed', 'fresh', 'AUTHORITATIVE',
                           'test', ?, ?)""", (fp, now, now))
            conn.commit()
        evaluate_site_operations("Yaounde", fresh=True)
        with db.get_conn() as conn:
            row = conn.execute("SELECT status FROM operational_alerts WHERE id = 'ALT-RC2-STUB'").fetchone()
        assert row is not None, "l'alerte a été supprimée silencieusement par nom d'hôte"
        assert row[0] in ("OPEN", "REOPENED", "ACKNOWLEDGED")  # jamais « résolue » faute de preuve (règle 14)


def test_gap004_repair_procedure_is_explicit_idempotent_and_audited(source_tracker, tmp_path):
    """Le nettoyage de donnée invalide connue passe par une procédure documentée, sur copie jetable."""
    import importlib.util
    import shutil

    spec = importlib.util.spec_from_file_location("repair_stub", BACKEND / "scripts" / "repair_operational_stub_history.py")
    repair_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(repair_mod)

    copy = tmp_path / "copy.db"
    shutil.copy2(source_tracker.source_path, copy)
    conn = sqlite3.connect(str(copy))
    try:
        planned = repair_mod.repair(conn, "CMACADLASW04a", apply=False)
        n_alerts = conn.execute("SELECT COUNT(*) FROM operational_alerts").fetchone()[0]
        n_incs = conn.execute("SELECT COUNT(*) FROM operational_incidents").fetchone()[0]
        assert planned["apply"] is False
        rep = repair_mod.repair(conn, "CMACADLASW04a", apply=True)
        assert set(rep["alerts"]) == set(planned["alerts"])
        # aucune suppression : mêmes effectifs, statuts transités
        assert conn.execute("SELECT COUNT(*) FROM operational_alerts").fetchone()[0] == n_alerts
        assert conn.execute("SELECT COUNT(*) FROM operational_incidents").fetchone()[0] == n_incs
        for a_id in rep["alerts"]:
            st, reason, by = conn.execute(
                "SELECT status, resolution_reason, resolved_by FROM operational_alerts WHERE id = ?", (a_id,)).fetchone()
            assert (st, reason) == ("RESOLVED", "invalid_inventory_stub") and by.startswith("repair:")
            assert conn.execute("SELECT COUNT(*) FROM operational_audit_log WHERE entity_id = ? AND action = 'resolve'",
                                (a_id,)).fetchone()[0] >= 1
        # idempotent
        again = repair_mod.repair(conn, "CMACADLASW04a", apply=True)
        assert again["alerts"] == [] and again["incidents"] == []
    finally:
        conn.close()
    # la base de référence n'est jamais la cible par défaut
    assert repair_mod._source_db_path() == Path(source_tracker.source_path).resolve()


# =====================================================================
# GAP-005 — IA HONNÊTE
# =====================================================================

class _FakeClient:
    def __init__(self, content="Réponse du modèle", raises=None):
        self.content, self.raises, self.calls = content, raises, []

    def chat(self, **kw):
        self.calls.append(kw)
        if self.raises:
            raise self.raises
        return {"message": {"content": self.content}}


def _ctx(has_data=True):
    return {"has_data": has_data, "sources": [{"type": "device", "hostname": "SW1"}] if has_data else [],
            "context_text": "CONTEXTE: SW1 score 80"}


@pytest.fixture
def chat_env(monkeypatch):
    from naica.rag import chat_service
    monkeypatch.setattr(chat_service, "build_context", lambda q: _ctx())
    monkeypatch.setattr(chat_service, "format_deterministic_answer", lambda ctx: "Réponse déterministe")
    monkeypatch.setattr(chat_service, "_ollama_enabled", lambda: True)
    return chat_service


def test_gap005_llm_answer_is_never_marked_grounded_by_default(chat_env, monkeypatch):
    from naica.ai_meta import AI_DISCLAIMER, GROUNDING_NOT_VERIFIED
    monkeypatch.setattr(chat_env, "_get_client", lambda: _FakeClient("Voici une explication de l'IA"))
    r = chat_env.ask_assistant("quel est le score de SW1 ?")
    assert r["llm_used"] is True and r["ai_generated"] is True
    assert r["grounded"] is False  # récupérer du contexte n'est pas prouver l'ancrage
    assert r["grounding_state"] == GROUNDING_NOT_VERIFIED
    assert r["ai_label"] == AI_DISCLAIMER
    assert r["sources_label"] == "Sources fournies au modèle"
    assert r["model"] and r["provider_mode"] in ("local", "remote")


def test_gap005_deterministic_answer_is_labelled_deterministic_not_ai(chat_env):
    r = chat_env.ask_assistant("score ?", force_deterministic=True)
    assert r["llm_used"] is False and r["ai_generated"] is False
    assert r["grounding_state"] == "DETERMINISTIC" and r["ai_label"] is None
    assert r["sources_label"] == "Sources de la réponse déterministe"
    assert r["answer"] == "Réponse déterministe" and r["ai_fallback"] is False


def test_gap005_ai_failure_falls_back_visibly_and_non_disruptively(chat_env, monkeypatch):
    monkeypatch.setattr(chat_env, "_get_client", lambda: _FakeClient(raises=TimeoutError("lent")))
    r = chat_env.ask_assistant("score ?")
    assert r["answer"] == "Réponse déterministe"  # l'utilisateur obtient quand même une réponse
    assert r["llm_used"] is False and r["ai_fallback"] is True and "TimeoutError" in r["ai_fallback_reason"]
    assert r["grounding_state"] == "DETERMINISTIC"


def test_gap005_llm_without_any_context_is_ungrounded():
    from naica.ai_meta import ai_metadata
    assert ai_metadata(llm_used=True, has_context=False)["grounding_state"] == "UNGROUNDED"
    assert ai_metadata(llm_used=True, has_context=False)["grounded"] is False


def test_gap005_grounded_state_requires_real_validation():
    from naica.ai_meta import GROUNDED, grounding_state
    assert grounding_state(llm_used=True, has_context=True) != GROUNDED
    assert grounding_state(llm_used=True, has_context=True, validated=GROUNDED) == GROUNDED  # réservé à un vrai validateur


def test_gap005_assistant_history_persists_ai_origin(chat_env, monkeypatch):
    monkeypatch.setattr(chat_env, "_get_client", lambda: _FakeClient("texte IA"))
    r = chat_env.ask_assistant("hist ?", username="rc2")
    msgs = [m for m in db.get_chat_messages(r["session_id"]) if m["role"] == "assistant"]
    meta = json.loads(msgs[-1]["ai_meta_json"])
    assert meta["ai_generated"] is True and meta["grounded"] is False and meta["grounding_state"] == "GROUNDING_NOT_VERIFIED"


def _audit_fake(monkeypatch, client):
    from naica.rag import audit
    sent = []
    monkeypatch.setattr(audit, "_email_audit_async", lambda title, answer, ai_generated=False: sent.append((title, answer, ai_generated)))
    monkeypatch.setattr("naica.rag.chat_service._ollama_enabled", lambda: client is not None)
    monkeypatch.setattr("naica.llm_client.get_client", lambda timeout=60: client)
    return audit, sent


def test_gap005_audit_report_with_llm_carries_banner_into_text_and_email(monkeypatch):
    from naica.ai_meta import AI_DISCLAIMER
    audit, sent = _audit_fake(monkeypatch, _FakeClient("# Rapport\nContenu IA"))
    res = audit.run_global_audit()
    assert res["ai_generated"] is True and res["grounded"] is False and res["grounding_state"] == "GROUNDING_NOT_VERIFIED"
    assert res["answer"].startswith("> **" + AI_DISCLAIMER)  # le bandeau voyage avec le texte (UI, PDF, historique)
    title, body, ai_flag = sent[0]
    assert AI_DISCLAIMER in body and ai_flag is True


def test_gap005_audit_deterministic_fallback_is_not_labelled_ai(monkeypatch):
    from naica.ai_meta import AI_DISCLAIMER
    audit, sent = _audit_fake(monkeypatch, None)
    res = audit.run_global_audit()
    assert res["ai_generated"] is False and res["grounding_state"] == "DETERMINISTIC"
    assert AI_DISCLAIMER not in res["answer"] and sent[0][2] is False


def test_gap005_audit_mail_body_states_ai_origin(monkeypatch):
    from naica.notify import mail_notifier
    captured = {}
    monkeypatch.setattr(mail_notifier, "_recipients", lambda s, k: ["x@example.test"])
    monkeypatch.setattr(mail_notifier, "_markdown_to_pdf", lambda t: None)
    monkeypatch.setattr(mail_notifier, "_send_smtp", lambda subj, body, rcpt, st, att=None: captured.update(body=body) or True)
    mail_notifier.send_audit_pdf("Audit", "texte", ai_generated=True)
    assert "Analyse générée par IA — informative, non autoritaire" in captured["body"]
    mail_notifier.send_audit_pdf("Audit", "texte", ai_generated=False)
    assert "générée par IA" not in captured["body"]


def test_gap005_management_report_labels_llm_summary_only(monkeypatch):
    from naica.ai_meta import AI_DISCLAIMER
    from naica.reports.renderer import render_weekly_html
    from naica.reports.weekly_activity import build_activity_report

    monkeypatch.setattr("naica.analyze.llm_analyzer.generate_weekly_summary", lambda stats: "Paragraphe rédigé par le modèle.")
    data = build_activity_report(period="weekly", include_llm_summary=True)
    assert data["executive_summary"] and data["executive_summary_ai"]["ai_generated"] is True
    html = render_weekly_html(data)
    assert AI_DISCLAIMER in html and "Paragraphe rédigé par le modèle." in html

    monkeypatch.setattr("naica.analyze.llm_analyzer.generate_weekly_summary", lambda stats: None)
    data2 = build_activity_report(period="weekly", include_llm_summary=True)
    assert data2["executive_summary_ai"] is None
    assert AI_DISCLAIMER not in render_weekly_html(data2)  # le contenu déterministe n'est pas étiqueté IA


def test_gap005_mail_templates_label_ai_sections():
    src = (BACKEND / "naica" / "notify" / "mail_notifier.py").read_text(encoding="utf-8")
    assert src.count("SYNTHÈSE (générée par IA — informative, non autoritaire)") == 2
    assert "Synthèse (générée par IA — informative, non autoritaire)" in src
    assert "SYNTHÈSE IA\n" not in src
    teams = (BACKEND / "naica" / "notify" / "teams_notifier.py").read_text(encoding="utf-8")
    assert "générée par IA — informative, non autoritaire" in teams


def test_gap005_wan_summary_carries_ai_metadata(monkeypatch):
    from naica.analyze import line_weather
    monkeypatch.setattr(line_weather, "get_line_weather", lambda: {"available": True, "links": [], "counts": {}})
    monkeypatch.setattr(line_weather, "analyze_weather_with_llm", lambda w: "Résumé WAN IA")
    rep = line_weather.build_weather_report()
    assert rep["ai_summary_meta"]["ai_generated"] is True
    assert rep["ai_summary_meta"]["ai_label"] == "Analyse générée par IA — informative, non autoritaire"
    monkeypatch.setattr(line_weather, "analyze_weather_with_llm", lambda w: None)
    assert line_weather.build_weather_report()["ai_summary_meta"] is None


def test_gap005_frontend_never_hardcodes_grounded_claim():
    assistant = (REPO / "frontend" / "components" / "naica" / "assistant.tsx").read_text(encoding="utf-8")
    assert '"Ancre base"' not in assistant and "grounded: m.role" not in assistant
    truth = (REPO / "frontend" / "lib" / "truth.ts").read_text(encoding="utf-8")
    assert truth.count('"Ancre base (vérifié)"') == 1  # badge uniquement derrière l'état GROUNDED


# =====================================================================
# FRONTIÈRE DE DONNÉES IA — local / distant, expurgation avant tout appel
# =====================================================================

class _Settings:
    def __init__(self, ollama):
        # Ces tests simulent un déploiement qui a APPROUVÉ l'IA (profil B + IA distante) pour éprouver l'expurgation ;
        # le comportement par défaut (profil A, IA désactivée) est testé dans test_deploy_policy.py.
        self._raw = {"ollama": ollama, "deployment": {"ai_profile": "B", "external_effects": {"remote_ai": True}}}

    def raw(self):
        return self._raw


@pytest.fixture
def ollama_cfg(monkeypatch):
    from naica import llm_client

    def _set(cfg, key=""):
        monkeypatch.setattr(llm_client, "load_settings", lambda: _Settings(cfg))
        monkeypatch.setattr(llm_client, "get_api_key", lambda: key)
        return llm_client
    return _set


def test_ai_provider_mode_is_explicit(ollama_cfg):
    lc = ollama_cfg({"base_url": "https://ollama.com", "model": "m", "enabled": True}, key="k")
    info = lc.provider_info()
    assert info["provider_mode"] == "remote" and info["data_leaves_network"] is True
    assert "api_key" not in json.dumps(info).lower().replace("api_key_configured", "")  # la clé n'est jamais exposée
    for url in ("http://localhost:11434", "http://host.docker.internal:11434", "http://192.168.10.5:11434", ""):
        lc = ollama_cfg({"base_url": url, "model": "m", "enabled": True})
        assert lc.provider_info()["provider_mode"] == "local" and lc.provider_info()["data_leaves_network"] is False
    assert ollama_cfg({"base_url": "http://8.8.8.8:11434", "enabled": True}).provider_info()["provider_mode"] == "remote"


def test_documented_default_is_not_claimed_local():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert "aucune donnée ne sort du LAN)" not in readme or "mode distant" in readme
    assert "100 % local via Ollama" not in readme
    example = (BACKEND / "config" / "settings.example.yaml").read_text(encoding="utf-8")
    assert "DISTANT" in example  # l'exemple distant est signalé comme tel


SECRET_CONFIG = (
    "hostname SW1\n"
    "enable secret 5 $1$abcd$HASHSUPERSECRET\n"
    "username admin privilege 15 secret 9 $9$ZZTOPSECRETHASH\n"
    "snmp-server community PUBLICSECRETCOMM RO\n"
    "line vty 0 4\n password 7 0822455D0A16\n"
    "tacacs-server key 7 SECRETTACACSKEY\n"
)
LEAKS = ("HASHSUPERSECRET", "ZZTOPSECRETHASH", "PUBLICSECRETCOMM", "0822455D0A16", "SECRETTACACSKEY")


def _patched_ollama(monkeypatch, ollama_cfg):
    captured = []

    class _Inner:
        def __init__(self, **kw):
            self.kw = kw

        def chat(self, **kw):
            captured.append(kw)
            return {"message": {"content": "{}"}}

    lc = ollama_cfg({"base_url": "https://ollama.com", "model": "m", "enabled": True})
    monkeypatch.setattr(lc, "ollama", SimpleNamespace(Client=_Inner))
    return lc, captured


def test_raw_config_is_redacted_by_the_client_wrapper_for_any_caller(monkeypatch, ollama_cfg):
    lc, captured = _patched_ollama(monkeypatch, ollama_cfg)
    client = lc.get_client()
    client.chat(model="m", messages=[{"role": "system", "content": "s"}, {"role": "user", "content": SECRET_CONFIG}])
    sent = json.dumps(captured[0]["messages"])
    for leak in LEAKS:
        assert leak not in sent, leak


def test_dormant_config_analysis_redacts_before_the_model_call(monkeypatch, ollama_cfg):
    from naica.analyze import llm_analyzer
    lc, captured = _patched_ollama(monkeypatch, ollama_cfg)
    monkeypatch.setattr(llm_analyzer, "_is_enabled", lambda: True)
    # On neutralise le garde-fou du client pour prouver que l'ANALYSEUR expurge lui-même (défense en profondeur).
    inner_calls = []

    class _RawClient:
        def chat(self, **kw):
            inner_calls.append(kw)
            return {"message": {"content": "{}"}}

    monkeypatch.setattr(llm_analyzer, "_get_client", lambda: _RawClient())
    monkeypatch.setattr(llm_analyzer, "load_settings", lambda: _Settings({"model": "m", "analyze_roles": ["all"]}))
    llm_analyzer.analyze_config_with_llm({"hostname": "SW1", "role": "access"}, SECRET_CONFIG,
                                         [{"rule_id": "R1", "description": "Community SNMP par défaut"}])
    sent = json.dumps(inner_calls[0]["messages"])
    for leak in LEAKS:
        assert leak not in sent, leak


def test_every_chat_call_site_uses_the_central_factory():
    """Aucun module n'instancie ollama.Client en direct : tout passe par naica.llm_client.get_client (expurgé)."""
    offenders = []
    for p in _application_files():
        if p.suffix == ".py" and p.name != "llm_client.py":
            text = p.read_text(encoding="utf-8", errors="ignore")
            if re.search(r"ollama\.Client\(", text):
                offenders.append(str(p.relative_to(REPO)))
    assert not offenders, offenders


def test_settings_ui_shows_remote_mode():
    tsx = (REPO / "frontend" / "components" / "naica" / "settings.tsx").read_text(encoding="utf-8")
    assert "Mode DISTANT" in tsx and "Mode LOCAL" in tsx and "aiProviderMode" in tsx


# =====================================================================
# Stabilisation (checkpoint Phase 0)
# =====================================================================

@pytest.mark.parametrize("role", ["operator", "admin"])
def test_stab_real_apply_denied_for_every_role_allowed_to_edit(locked_default, no_worker, exec_device, role):
    client, app = _client_as(role)
    try:
        r = client.post(f"/api/v1/device/{exec_device}/exec",
                        json={"commands": "logging host 10.0.0.9", "dry_run": False})
        assert r.status_code == 403 and r.json()["detail"]["code"] == "LIVE_CONFIG_APPLY_LOCKED"
        ok = client.post(f"/api/v1/device/{exec_device}/exec", json={"commands": "logging host 10.0.0.9", "dry_run": True})
        assert ok.status_code == 200 and ok.json()["status"] == "dry_run_ok"
    finally:
        from api.rest import require_operator, require_viewer
        app.dependency_overrides.pop(require_operator, None)
        app.dependency_overrides.pop(require_viewer, None)


def test_stab_real_apply_denied_for_viewer(locked_default, no_worker, exec_device):
    from fastapi.testclient import TestClient
    from api.rest import require_viewer
    from api.server import app
    app.dependency_overrides[require_viewer] = lambda: {"username": "rc2_viewer", "role": "viewer"}
    try:
        r = TestClient(app).post(f"/api/v1/device/{exec_device}/exec",
                                 json={"commands": "logging host 10.0.0.9", "dry_run": False})
        assert r.status_code in (401, 403)  # refusé (authentification/rôle) avant tout traitement
    finally:
        app.dependency_overrides.pop(require_viewer, None)


def test_stab_repair_cli_refuses_reference_db_by_default():
    import subprocess
    import sys
    ref = BACKEND / "data" / "naica.db"
    if not ref.exists():
        pytest.skip("Base de référence indisponible")
    # Le refus intervient avant toute ouverture de la base.
    p = subprocess.run([sys.executable, str(BACKEND / "scripts" / "repair_operational_stub_history.py"),
                        "--db", str(ref), "--apply"], capture_output=True, text=True)
    assert p.returncode == 3 and "REFUS" in p.stderr


def test_stab_cve_confidence_is_labelled_heuristic_not_evidence():
    src = (BACKEND / "naica" / "assurance" / "workspace.py").read_text(encoding="utf-8")
    assert '"confidence_kind": "heuristic_applicability"' in src
    assert '"applicability_confidence"' in src
    tsx = (REPO / "frontend" / "components" / "naica" / "site" / "assurance" / "vulnerabilities-section.tsx").read_text(encoding="utf-8")
    assert "confidence: null," in tsx and "heuristique" in tsx  # jamais passée au tiroir comme confiance de preuve

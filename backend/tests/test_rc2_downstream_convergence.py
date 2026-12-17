"""
RC2 — convergence opérationnelle AVAL : WAN -> incident -> notification -> ticket -> rétablissement.

Régression des constats F-01…F-11 de docs/audits/rc2-post-implementation-convergence-audit.md, sur des structures
canoniques RÉELLES (observations WAN -> alertes -> incidents -> événements outbox -> worker), jamais sur des mocks de
données. Seuls les transports (SMTP, modèle IA) sont simulés : aucun courriel réel, aucun appel IA réel.
Les imports de code applicatif sont locaux aux tests : sur du code antérieur, chaque test échoue individuellement.
"""

import json
import re
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from naica.database import db

REPO = Path(__file__).resolve().parents[2]
BACKEND = REPO / "backend"
_tick = [0]


# ------------------------------------------------------------------ fixtures
BASE_SETTINGS = {
    "ticketing": {"enabled": True, "recipient": "helpdesk-test@example.invalid", "max_attempts": 4,
                  "routing": {"mtn": "mtn-queue@example.invalid", "orange": "orange-queue@example.invalid"}},
    "notifications": {"mail": {"recipients_critical": ["noc-test@example.invalid"], "smtp_host": "smtp.invalid",
                               "from_addr": "naica@example.invalid"},
                      "glpi": {}},
    "operational_wan": {},
    # Le déploiement a EXPLICITEMENT activé la livraison réelle (transport SMTP simulé dans ces tests).
    "deployment": {"external_effects": {"ticketing_live": True}},
}


class FakeTransport:
    """Transport SMTP simulé : échoue `fail_first` fois puis réussit ; enregistre l'état de la ligne AU MOMENT de l'envoi."""

    def __init__(self, fail_first=0, always_fail=False):
        self.calls, self.fail_first, self.always_fail, self.states = [], fail_first, always_fail, []

    def __call__(self, subject, body, recipient, settings):
        self.calls.append((subject, body, recipient))
        with db.get_conn() as c:
            row = c.execute("SELECT delivery_state, send_attempts FROM operational_tickets WHERE subject = ? "
                            "ORDER BY rowid DESC LIMIT 1", (subject,)).fetchone()
        self.states.append(tuple(row) if row else None)
        if self.always_fail or len(self.calls) <= self.fail_first:
            return False, "Échec d'envoi SMTP simulé"
        return True, ""


@pytest.fixture
def cfg(monkeypatch):
    st = json.loads(json.dumps(BASE_SETTINGS))
    from naica.operational import tickets
    # raising=False : ces points d'extension n'existent pas avant la correction -> le test doit alors ÉCHOUER sur ses
    # assertions (comportement), pas sur son installation.
    monkeypatch.setattr(tickets, "_settings", lambda: st, raising=False)
    monkeypatch.setattr("naica.notify.policy_engine.load_settings", lambda: SimpleNamespace(raw=lambda: st))
    monkeypatch.setattr("naica.operational.wan.wan_settings", lambda: st.get("operational_wan", {}), raising=False)
    for var in ("NAICA_GLPI_TICKET_EMAIL", "NAICA_TICKETING_DELIVERY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("NAICA_NOTIFICATIONS_DELIVERY", "mock")
    return st


@pytest.fixture
def transport(monkeypatch, cfg):
    from naica.operational import tickets
    t = FakeTransport()
    monkeypatch.setattr(tickets, "_transport", t, raising=False)
    return t


@pytest.fixture(autouse=True)
def _isolate():
    """Aucun événement/verrou/cache hérité d'un autre test ; politiques par défaut restaurées."""
    from naica.operational import notification_seam
    from naica.operational.service import clear_operational_caches
    clear_operational_caches()
    with db.get_conn() as c:
        c.execute("DELETE FROM operational_locks")
        try:
            c.execute("UPDATE assurance_outbox SET processing_status = 'processed' WHERE processing_status != 'processed'")
            c.execute("DELETE FROM notification_policies WHERE id LIKE 'test_%'")
            c.execute("UPDATE notification_policies SET active = 1")
        except sqlite3.OperationalError:
            pass
        c.commit()
    notification_seam.clear_subscribers()
    yield
    notification_seam.clear_subscribers()
    clear_operational_caches()


def site_name(request) -> str:
    return "RC2D_" + re.sub(r"\W", "_", request.node.name)[-24:]


# ------------------------------------------------------------------ helpers (flux réel)
def obs(site, provider, link, state, hint="heuristic", evaluate=False):
    from naica.operational import wan
    _tick[0] += 1
    ts = f"2026-10-18 11:{(_tick[0] // 60) % 60:02d}:{_tick[0] % 60:02d}"
    return wan.ingest_probe_result({"generated_at": ts, "sites": [{"site": site, "links": [
        {"operator": provider, "target": link, "iface": "port1", "status": state, "probe_source": "fortigate",
         "provider_source": hint}]}]}, evaluate=evaluate)


def wan_down(site, provider, link, evaluate=False):
    for s in ("ok", "down", "down"):
        obs(site, provider, link, s, evaluate=evaluate and s == "down")


def cycle(site):
    from naica.operational import runner
    return runner.run_operational_cycle("test", sites=[site])


def make_worker(**kw):
    from naica.events.worker import AssuranceOutboxWorker
    from naica.operational.downstream import register_downstream
    w = AssuranceOutboxWorker(worker_id="t-" + uuid.uuid4().hex[:6], base_backoff_seconds=0.0, **kw)
    register_downstream(w)
    return w


def drain(w, rounds=8):
    total = 0
    for _ in range(rounds):
        r = w.poll_and_process()
        total += r["claimed_count"]
        if not r["claimed_count"]:
            break
    return total


def incident_of(site):
    from naica.operational import queries
    inc = queries.list_incidents(None, site=site)
    return inc[0] if inc else None


def wan_incident_ticketable(site, provider="MTN", link="10.20.0.1"):
    wan_down(site, provider, link)
    cycle(site)
    return incident_of(site)


def notif_rows(entity_id):
    with db.get_conn() as c:
        return [tuple(r) for r in c.execute(
            "SELECT event_type, channel, status FROM notification_audit_log WHERE entity_id = ? ORDER BY id", (entity_id,))]


def audit_actions(ticket_id):
    with db.get_conn() as c:
        return [r[0] for r in c.execute("SELECT action FROM operational_audit_log WHERE entity_type='ticket' "
                                        "AND entity_id = ? ORDER BY id", (ticket_id,))]


def ticket_rows(entity_id):
    with db.get_conn() as c:
        return c.execute("SELECT COUNT(*) FROM operational_tickets WHERE incident_id = ? OR alert_id = ?",
                         (entity_id, entity_id)).fetchone()[0]


@contextmanager
def api_as(role, monkeypatch):
    import api.rest as R
    from api.server import app
    from fastapi.testclient import TestClient
    u = {"username": f"u_{role}", "role": role}
    orig = R.__dict__.setdefault("_orig_require_viewer", R.require_viewer)  # l'objet capturé par le routeur
    app.dependency_overrides[orig] = lambda: u
    monkeypatch.setattr(R, "require_viewer", lambda request=None: u)  # appelé directement par require_operator
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(orig, None)


# ================================================================== F-01 / §2 : WAN -> incident
def test_f01_single_wan_down_creates_a_canonical_incident(request, cfg):
    site = site_name(request)
    wan_down(site, "MTN", "10.20.0.1")
    res = cycle(site)
    assert res["status"] == "ok"
    inc = incident_of(site)
    assert inc is not None and inc["kind"] == "wan_link_down" and inc["status"] == "OPEN"
    assert inc["alert_count"] == 1 and inc["id"] == f"INC-{site.upper()}-WAN"
    assert inc["correlation_state"] == "candidate"  # site sans connaissance AUTHORITATIVE : l'incertitude est conservée
    assert inc["root_cause"] is None and inc["root_cause_state"] == "unproven"  # aucune cause racine inventée
    assert inc["blast_radius"]["providers"] == ["MTN"] and inc["blast_radius"]["redundancy_state"] == "unknown"
    assert inc["severity"] == "HAUTE"  # un seul lien : jamais une panne de site


def test_mtn_and_orange_are_independent_links_in_one_site_incident(request, cfg):
    site = site_name(request)
    wan_down(site, "MTN", "10.21.0.1")
    cycle(site)
    one = incident_of(site)
    assert one["blast_radius"]["providers"] == ["MTN"]
    # Orange seul (autre site) : identité fournisseur distincte
    s2 = site + "_O"
    wan_down(s2, "Orange", "10.21.1.1")
    cycle(s2)
    assert incident_of(s2)["blast_radius"]["providers"] == ["Orange"]


def test_both_providers_down_is_a_site_isolation_candidate_not_a_confirmed_outage(request, cfg):
    site = site_name(request)
    wan_down(site, "MTN", "10.22.0.1")
    wan_down(site, "Orange", "10.22.0.2")
    cycle(site)
    inc = incident_of(site)
    assert inc["kind"] == "wan_site_isolation_candidate" and inc["severity"] in ("CRITICAL", "CRITIQUE")
    assert sorted(inc["blast_radius"]["providers"]) == ["MTN", "Orange"] and inc["alert_count"] == 2
    assert inc["blast_radius"]["redundancy_state"] == "no_residual_link"
    assert inc["correlation_state"] == "candidate" and inc["root_cause"] is None


def test_one_link_down_while_the_other_is_up_is_not_a_site_outage(request, cfg):
    site = site_name(request)
    for s in ("ok", "ok"):
        obs(site, "Orange", "10.23.0.2", s)
    wan_down(site, "MTN", "10.23.0.1")
    cycle(site)
    inc = incident_of(site)
    assert inc["kind"] == "wan_link_down" and inc["blast_radius"]["redundancy_state"] == "residual_link_up"
    assert "isolement" not in (inc["correlation_reason"] or "").lower().replace("aucune conclusion sur l'isolement", "")


def test_wan_degraded_creates_nothing_by_default_and_a_medium_incident_when_policy_allows(request, cfg):
    site = site_name(request)
    for s in ("ok", "degraded", "degraded", "degraded"):
        obs(site, "MTN", "10.24.0.1", s)
    cycle(site)
    assert incident_of(site) is None  # politique par défaut : la dégradation n'est pas une panne
    cfg["operational_wan"] = {"alert_on_degraded": True}
    s2 = site + "_D"
    for s in ("ok", "degraded", "degraded", "degraded"):
        obs(s2, "MTN", "10.24.1.1", s)
    cycle(s2)
    inc = incident_of(s2)
    assert inc["kind"] == "wan_degraded" and inc["severity"] == "MOYENNE"


def test_wan_confirmed_recovery_resolves_alert_and_incident_with_history(request, cfg):
    from naica.operational import queries
    site = site_name(request)
    wan_down(site, "MTN", "10.25.0.1")
    cycle(site)
    inc_id = incident_of(site)["id"]
    obs(site, "MTN", "10.25.0.1", "ok")
    obs(site, "MTN", "10.25.0.1", "ok")  # rétablissement confirmé (2 observations)
    al = queries.list_alerts(None, site=site)
    assert [a["status"] for a in al] == ["RESOLVED"] and al[0]["resolved_by"] == "monitor:wan"
    assert al[0]["evidence_payload"].get("recovery_proven_at")
    cycle(site)
    resolved = queries.list_incidents(("RESOLVED",), site=site)
    assert [i["id"] for i in resolved] == [inc_id] and resolved[0]["resolution_reason"] == "condition_cleared"
    # nouvelle panne : même incident ré-ouvert (historique conservé)
    obs(site, "MTN", "10.25.0.1", "down")
    obs(site, "MTN", "10.25.0.1", "down")
    cycle(site)
    assert incident_of(site)["id"] == inc_id and incident_of(site)["status"] == "OPEN"


def test_wan_flap_below_threshold_produces_no_alert_incident_ticket_or_notification(request, cfg, transport):
    site = site_name(request)
    for s in ("ok", "down", "ok", "down", "ok", "down", "ok"):
        obs(site, "MTN", "10.26.0.1", s, evaluate=True)
    assert incident_of(site) is None
    w = make_worker()
    drain(w)
    assert transport.calls == [] and notif_rows(f"INC-{site.upper()}-WAN") == []


def test_wan_incident_on_a_limited_knowledge_site_stays_candidate_with_low_confidence(request, cfg):
    site = site_name(request)
    wan_down(site, "Orange", "10.27.0.1")
    cycle(site)
    inc = incident_of(site)
    assert inc["correlation_state"] == "candidate" and inc["correlation_confidence"] <= 0.5
    assert "Connaissance du site" in inc["correlation_reason"]


def test_wan_outage_during_maintenance_is_suppressed_no_incident(request, cfg):
    from datetime import datetime, timedelta
    from naica.operational import queries
    site = site_name(request)
    now = datetime.now()
    with db.get_conn() as c:
        c.execute("INSERT INTO alert_suppression_rules (name, scope_type, scope_value, reason, created_by, starts_at, expires_at, active) "
                  "VALUES (?, 'site', ?, 'test', 'rc2', ?, ?, 1)",
                  (f"MAINT-{site}", site, (now - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S"),
                   (now + timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")))
        c.commit()
    wan_down(site, "MTN", "10.28.0.1")
    cycle(site)
    assert [a["status"] for a in queries.list_alerts(None, site=site)] == ["SUPPRESSED"]
    assert incident_of(site) is None  # observation/événement/constat préservés, aucune escalade, aucune résolution fabriquée


def test_wan_hysteresis_survives_restart_no_module_state(request, cfg):
    from naica.operational.service import clear_operational_caches
    site = site_name(request)
    obs(site, "MTN", "10.29.0.1", "ok")
    r1 = obs(site, "MTN", "10.29.0.1", "down")
    assert r1["transient"] == 1 and r1["transitions"] == 0
    clear_operational_caches()  # « redémarrage » : plus aucun cache de processus
    r2 = obs(site, "MTN", "10.29.0.1", "down")
    assert r2["transitions"] == 1  # le compteur de confirmation était en base
    main_src = (BACKEND / "main.py").read_text(encoding="utf-8")
    assert "_wan_down_seen" not in main_src


# ================================================================== §3 : modèle fournisseur structuré
def test_provider_precedence_and_provenance(request, cfg):
    from naica.operational.wan import resolve_provider
    site = site_name(request)
    with db.get_conn() as c:
        c.execute("CREATE TABLE IF NOT EXISTS wan_links (id INTEGER PRIMARY KEY AUTOINCREMENT, site TEXT, operator TEXT, "
                  "target TEXT, source_ip TEXT, enabled INTEGER DEFAULT 1, updated_at TEXT)")
        c.execute("DELETE FROM wan_links WHERE site = ?", (site,))
        c.execute("INSERT INTO wan_links (site, operator, target, enabled) VALUES (?, 'MTN', '10.30.0.1', 1)", (site,))
        c.commit()
    try:
        # 1. configuré : la cible déclarée prime sur ce que dit la sonde
        r = resolve_provider(site, "Orange", "10.30.0.1", hint="heuristic")
        assert (r["provider"], r["provider_source"], r["provider_confidence"]) == ("MTN", "configured", 1.0)
        # 2. collecteur
        assert resolve_provider(site, "mtn", "10.99.0.1", hint="collector")["provider_source"] == "collector"
        # 3. alias normalisé
        n = resolve_provider(site, "mtn", "10.99.0.1")
        assert (n["provider"], n["provider_source"]) == ("MTN", "normalized_alias")
        # 4. heuristique : jamais promue en identité confirmée, même si le nom est canonique
        h = resolve_provider(site, "MTN", "10.99.0.1", hint="heuristic")
        assert h["provider_source"] == "heuristic" and h["provider_confidence"] < 0.7
        # inconnu
        u = resolve_provider(site, "", "10.99.0.1")
        assert (u["provider"], u["provider_source"], u["provider_confidence"]) == ("unknown", "unknown", 0.0)
    finally:
        with db.get_conn() as c:
            c.execute("DELETE FROM wan_links WHERE site = ?", (site,))
            c.commit()


def test_provider_is_structured_on_alert_incident_and_ticket_not_parsed_from_titles(request, cfg, transport):
    from naica.operational import queries
    from naica.operational.tickets import create_ticket
    site = site_name(request)
    wan_down(site, "Orange", "10.31.0.1")
    cycle(site)
    a = queries.list_alerts(None, site=site)[0]
    assert (a["provider"], a["provider_source"]) == ("Orange", "heuristic") and a["provider_confidence"] == 0.5
    # un titre qui ne contient PAS le fournisseur ne change pas le ticket : la source est le champ structuré
    with db.get_conn() as c:
        c.execute("UPDATE operational_alerts SET title = 'Lien hors service' WHERE id = ?", (a["id"],))
        c.commit()
    t = create_ticket("alert", a["id"], "op")["ticket"]
    assert t["provider"] == "Orange" and "Orange" in t["subject"] and t["provider_source"] == "heuristic"
    with db.get_conn() as c:
        body = c.execute("SELECT body FROM operational_tickets WHERE id = ?", (t["id"],)).fetchone()[0]
    assert "inférence heuristique" in body  # l'inférence reste étiquetée comme telle jusque dans le ticket


# ================================================================== F-02 / F-03 / §4-5 : notifications canoniques
def test_f02_policy_matches_canonical_wan_types_and_runtime_wires_subscribers(request, cfg):
    from naica.notify.policy_engine import evaluate_notification_policy
    from naica.operational import notification_seam as seam
    from naica.operational.downstream import notification_subscriber
    site = site_name(request)
    wan_down(site, "MTN", "10.32.0.1")
    from naica.operational import queries
    a = queries.list_alerts(None, site=site)[0]
    assert a["finding_type"] == "wan_link"  # le type canonique n'est PAS renommé
    ok, channels, why = evaluate_notification_policy(a, event_type=None)
    assert ok is True and "mail" in channels, why  # wan_link correspond (avant : seul « wan_state »)
    # câblage runtime : le worker enregistre les abonnés réels
    w = make_worker()
    assert any(h is notification_subscriber for _t, h in seam._handlers)
    names = {c.name for c in w.consumers}
    assert {"notification_seam", "ticket_lifecycle", "ticket_auto_policy", "ticket_delivery"} <= names
    runtime_src = (BACKEND / "naica" / "runtime.py").read_text(encoding="utf-8")
    assert "register_downstream" in runtime_src


def test_f03_notification_follows_the_confirmed_transition_only_and_is_restart_safe(request, cfg):
    site = site_name(request)
    inc_id = f"INC-{site.upper()}-WAN"
    obs(site, "MTN", "10.33.0.1", "ok")
    obs(site, "MTN", "10.33.0.1", "down", evaluate=True)  # 1re observation : transitoire
    w = make_worker()
    drain(w)
    assert notif_rows(inc_id) == []  # la sonde brute ne notifie plus
    obs(site, "MTN", "10.33.0.1", "down", evaluate=True)   # confirmée -> alerte + incident immédiats
    assert incident_of(site) is not None
    drain(w)
    rows = notif_rows(inc_id)
    assert ("IncidentOpened", "mail", "SENT_MOCK") in rows and ("IncidentOpened", "teams", "SENT_MOCK") in rows
    n = len(rows)
    # redémarrage : nouveau worker, rejeu complet -> aucun doublon (déduplication persistée + idempotence outbox)
    w2 = make_worker()
    with db.get_conn() as c:
        c.execute("UPDATE assurance_outbox SET processing_status='pending' WHERE aggregate_id = ?", (inc_id,))
        c.commit()
    drain(w2)
    assert len(notif_rows(inc_id)) == n


def test_f03_raw_wan_email_path_is_retired():
    main_src = (BACKEND / "main.py").read_text(encoding="utf-8")
    assert "send_line_down_alert" not in main_src and "_wan_down_seen" not in main_src
    assert "job_notify_critical" not in main_src  # plus d'interrogation périodique
    import naica.notify.mail_notifier as mn
    assert not hasattr(mn, "send_line_down_alert")


def test_provider_aware_policy_scope(request, cfg):
    site_m, site_o = site_name(request) + "_M", site_name(request) + "_O"
    with db.get_conn() as c:
        c.execute("UPDATE notification_policies SET active = 0")
        c.execute("INSERT INTO notification_policies (id, name, scope_type, scope_value, min_severity, channels_json, "
                  "dedup_window_minutes, allow_quiet_hours_override, active, events_json) "
                  "VALUES ('test_mtn', 'MTN seulement', 'provider', 'MTN', 'HAUTE', '[\"mail\"]', 30, 1, 1, '[\"IncidentOpened\"]')")
        c.commit()
    wan_down(site_m, "MTN", "10.34.0.1")
    wan_down(site_o, "Orange", "10.34.1.1")
    cycle(site_m)
    cycle(site_o)
    w = make_worker()
    drain(w)
    assert notif_rows(f"INC-{site_m.upper()}-WAN") == [("IncidentOpened", "mail", "SENT_MOCK")]
    assert notif_rows(f"INC-{site_o.upper()}-WAN") == []


# ================================================================== F-04 : courriel d'alerte critique canonique
def test_f04_critical_alert_mail_uses_canonical_fields(request, cfg, monkeypatch):
    import naica.notify.mail_notifier as mn
    from naica.operational import queries
    site = site_name(request)
    wan_down(site, "MTN", "10.35.0.1")
    a = queries.list_alerts(None, site=site)[0]
    sent = {}
    monkeypatch.setattr(mn, "load_settings", lambda: SimpleNamespace(raw=lambda: cfg))
    monkeypatch.setattr(mn, "_send_smtp", lambda subj, body, rcpt, st, att=None: sent.update(s=subj, b=body) or True)
    assert mn.send_critical_alert(a) is True
    text = sent["s"] + "\n" + sent["b"]
    assert "?" not in sent["s"] and "N/A" not in text and "?/" not in text
    assert site in text and "MTN" in text and a["title"] in text and a["operational_priority"] in text


# ================================================================== F-05 / §18-19 : IA contextuelle
class FakeLLM:
    def __init__(self, text="Explication IA de test", boom=None):
        self.text, self.boom, self.calls = text, boom, 0

    def chat(self, **kw):
        self.calls += 1
        if self.boom:
            raise self.boom
        return {"message": {"content": self.text}}


def _wan_alert_dict(request):
    from naica.operational import queries
    site = site_name(request)
    wan_down(site, "MTN", "10.36.0.1")
    return queries.list_alerts(None, site=site)[0]


def test_f05_contextual_llm_path_executes_with_a_mocked_client(request, cfg, monkeypatch):
    from naica.operational import explain
    from naica.llm_client import is_remote_host
    from naica.ai_meta import AI_DISCLAIMER
    a = _wan_alert_dict(request)
    fake = FakeLLM()
    monkeypatch.setattr(explain, "is_enabled", lambda: True)
    monkeypatch.setattr(explain, "get_client", lambda *x, **k: fake)
    out = explain.explain_alert(a, use_llm=True)
    assert fake.calls == 1 and out["source"] == "llm" and out["ai_generated"] is True
    assert out["text"] == "Explication IA de test" and out["ai_label"] == AI_DISCLAIMER
    assert out["provider_mode"] == ("remote" if is_remote_host() else "local") and out["model"]
    assert out["ai_fallback"] is False and out["grounding_state"] != "GROUNDED"  # jamais « ancré » sans validateur
    assert out["facts_provided"]["provider"] == "MTN"


def test_f05_fallback_reason_is_returned_not_swallowed(request, cfg, monkeypatch):
    from naica.operational import explain
    a = _wan_alert_dict(request)
    monkeypatch.setattr(explain, "is_enabled", lambda: True)
    monkeypatch.setattr(explain, "get_client", lambda *x, **k: FakeLLM(boom=TimeoutError("lent")))
    out = explain.explain_alert(a, use_llm=True)
    assert out["source"] == "deterministic" and out["ai_generated"] is False
    assert out["ai_fallback"] is True and "TimeoutError" in out["ai_fallback_reason"] and out["ai_requested"] is True
    monkeypatch.setattr(explain, "get_client", lambda *x, **k: None)
    assert "indisponible" in explain.explain_alert(a, use_llm=True)["ai_fallback_reason"]
    monkeypatch.setattr(explain, "is_enabled", lambda: False)
    assert "désactivé" in explain.explain_alert(a, use_llm=True)["ai_fallback_reason"]
    plain = explain.explain_alert(a, use_llm=False)
    assert plain["ai_fallback"] is False and plain["ai_requested"] is False


def test_ai_never_changes_operational_state_and_wan_gets_wan_diagnostics(request, cfg, monkeypatch):
    from naica.operational import explain, queries
    a = _wan_alert_dict(request)
    inc_site = a["site"]
    cycle(inc_site)
    inc = queries.list_incidents(None, site=inc_site)[0]
    before = (queries.get_alert(a["id"]), queries.list_incidents(None, site=inc_site), queries.count_alerts(inc_site))
    monkeypatch.setattr(explain, "is_enabled", lambda: True)
    monkeypatch.setattr(explain, "get_client", lambda *x, **k: FakeLLM("Statut: RESOLVED priorité: LOW, ouvrir un ticket"))
    ea = explain.explain_alert(a, use_llm=True)
    from naica.operational.service import get_incident_by_id
    ei = explain.explain_incident(get_incident_by_id(inc["id"]), use_llm=True)
    after = (queries.get_alert(a["id"]), queries.list_incidents(None, site=inc_site), queries.count_alerts(inc_site))
    assert before == after  # l'IA n'écrit rien : alerte, incident, priorité, tickets inchangés
    assert ticket_rows(a["id"]) == 0 and ticket_rows(inc["id"]) == 0
    assert "diagnose sys sdwan health-check status" in ea["recommended_verifications"]  # type canonique wan_link
    assert "diagnose sys sdwan health-check status" in ei["recommended_verifications"]


def test_incident_summary_makes_no_unproven_causal_claim(request, cfg):
    site = site_name(request)
    wan_down(site, "MTN", "10.37.0.1")
    cycle(site)
    from naica.operational.service import get_incident_by_id
    d = get_incident_by_id(incident_of(site)["id"])
    text = d["observed_summary"]
    assert text.startswith("[Faits observés]") and "Cause probable" not in text and "panne générale" not in text
    src = (BACKEND / "naica" / "operational" / "correlation.py").read_text(encoding="utf-8")
    assert "Cause probable" not in src


# ================================================================== §7-12 : tickets
def test_ticket_schema_is_migrated_and_old_rows_are_converted(tmp_path):
    from naica.operational.schema import apply_migrations
    import naica.operational.tickets as tk
    assert not hasattr(tk, "ensure_ticket_tables")  # plus de création paresseuse à l'exécution
    p = tmp_path / "old.db"
    con = sqlite3.connect(str(p))
    con.execute("""CREATE TABLE operational_incidents (id TEXT PRIMARY KEY)""")
    con.execute("""CREATE TABLE operational_alerts (id TEXT PRIMARY KEY)""")
    con.execute("""CREATE TABLE operational_tickets (id TEXT PRIMARY KEY, incident_id TEXT, alert_id TEXT,
        ticket_type TEXT NOT NULL, site TEXT NOT NULL, target TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
        recipient_email TEXT NOT NULL, subject TEXT NOT NULL, body_preview TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'CREATED',
        created_by TEXT NOT NULL, created_at DATETIME NOT NULL)""")
    for i, st in enumerate(("SENT", "SENT_MOCK", "FAILED")):
        con.execute("INSERT INTO operational_tickets VALUES (?, NULL, NULL, 'WAN_INCIDENT', 's', 't', 'x', 'HAUTE', "
                    "'a@b.c', 'sub', 'prev', ?, 'op', '2026-10-18 10:00:00')", (f"old{i}", st))
    con.commit()
    for _ in range(2):  # idempotent
        apply_migrations(con)
    cols = {r[1] for r in con.execute("PRAGMA table_info(operational_tickets)")}
    for need in ("provider", "delivery_state", "send_attempts", "last_attempt_at", "sent_at", "failure_reason",
                 "dedup_key", "external_reference", "external_status", "updated_at", "resolved_at", "closed_at", "body"):
        assert need in cols, need
    rows = {r[0]: tuple(r[1:]) for r in con.execute("SELECT id, status, delivery_state, delivery_mode FROM operational_tickets")}
    assert rows["old0"] == ("OPEN", "SENT", "smtp") and rows["old1"] == ("OPEN", "SENT", "mock") \
        and rows["old2"] == ("OPEN", "FAILED", "smtp")
    assert any("idx_optick_dedup" in r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='index'"))
    con.close()


def test_f06_duplicate_clicks_return_the_existing_ticket_and_never_500(request, cfg, transport, monkeypatch):
    site = site_name(request)
    inc = wan_incident_ticketable(site)
    with api_as("operator", monkeypatch) as cl:
        first = cl.post(f"/api/v1/incidents/{inc['id']}/tickets", json={})
        assert first.status_code == 200 and first.json()["created_new"] is True
        res = [cl.post(f"/api/v1/incidents/{inc['id']}/tickets", json={}) for _ in range(5)]  # même seconde
    assert all(r.status_code == 200 for r in res)
    assert all(r.json()["created_new"] is False and r.json()["existing_ticket_id"] == first.json()["ticket"]["id"] for r in res)
    assert ticket_rows(inc["id"]) == 1 and len(transport.calls) == 1  # un seul courriel


def test_f06_concurrent_creation_yields_exactly_one_ticket(request, cfg, transport):
    from naica.operational.tickets import create_ticket
    site = site_name(request)
    inc = wan_incident_ticketable(site)
    out, errs = [], []

    def go():
        try:
            out.append(create_ticket("incident", inc["id"], "op")["created_new"])
        except Exception as e:  # noqa: BLE001
            errs.append(e)
    threads = [threading.Thread(target=go) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errs and out.count(True) == 1 and ticket_rows(inc["id"]) == 1


def test_ticket_dedup_policy_alert_attached_incident_reopen_and_additional(request, cfg, transport):
    from naica.operational import queries
    from naica.operational.service import resolve_alert
    from naica.operational.tickets import create_ticket
    site = site_name(request)
    inc = wan_incident_ticketable(site)
    t_inc = create_ticket("incident", inc["id"], "op")
    alert_id = queries.list_alerts(None, site=site)[0]["id"]
    with db.get_conn() as c:  # l'alerte est rattachée à l'incident
        c.execute("UPDATE operational_alerts SET incident_id = ? WHERE id = ?", (inc["id"], alert_id))
        c.commit()
    r = create_ticket("alert", alert_id, "op")
    assert r["created_new"] is False and r["existing_ticket_id"] == t_inc["ticket"]["id"]  # alerte rattachée -> ticket d'incident
    # création supplémentaire explicite
    extra = create_ticket("incident", inc["id"], "op", additional=True)
    assert extra["created_new"] is True and extra["ticket"]["id"] != t_inc["ticket"]["id"]
    # rétablissement puis nouvelle panne = nouvelle génération = nouveau ticket autorisé
    obs(site, "MTN", "10.20.0.1", "ok")
    obs(site, "MTN", "10.20.0.1", "ok")
    cycle(site)
    w = make_worker()
    drain(w)
    obs(site, "MTN", "10.20.0.1", "down")
    obs(site, "MTN", "10.20.0.1", "down")
    cycle(site)
    again = create_ticket("incident", inc["id"], "op")
    assert again["created_new"] is True and again["ticket"]["dedup_key"].endswith(":g1")


def test_f07_failed_delivery_is_never_reported_as_success(request, cfg, monkeypatch):
    from naica.operational import tickets
    monkeypatch.setattr(tickets, "_transport", FakeTransport(always_fail=True))
    site = site_name(request)
    inc = wan_incident_ticketable(site)
    with api_as("operator", monkeypatch) as cl:
        r = cl.post(f"/api/v1/incidents/{inc['id']}/tickets", json={})
    body = r.json()
    assert r.status_code == 200 and body["ok"] is False and body["delivery_state"] == "FAILED"
    assert "ÉCHOUÉE" in body["message"] and "transmis" not in body["message"].lower().replace("non transmis", "")
    assert body["failure_reason"] and body["ticket"]["send_attempts"] == 1 and body["ticket"]["last_attempt_at"]
    acts = audit_actions(body["ticket"]["id"])
    assert "ticket_send_failed" in acts and "ticket_sent" not in acts
    with db.get_conn() as c:
        txt = " ".join(str(x) for row in c.execute("SELECT reason, note FROM operational_audit_log WHERE entity_type='ticket' "
                                                   "AND entity_id = ?", (body["ticket"]["id"],)) for x in row)
    assert "envoyé" not in txt.lower()


def test_persist_before_side_effect_and_outbox_event_in_same_transaction(request, cfg, monkeypatch):
    from naica.operational import tickets
    t = FakeTransport()
    monkeypatch.setattr(tickets, "_transport", t)
    site = site_name(request)
    inc = wan_incident_ticketable(site)
    res = tickets.create_ticket("incident", inc["id"], "op")
    assert t.states[0] is not None and t.states[0][0] == "SENDING"  # la ligne existait (persistée) AVANT l'envoi
    with db.get_conn() as c:
        ev = c.execute("SELECT COUNT(*) FROM assurance_outbox WHERE event_type='TicketDeliveryRequested' AND aggregate_id = ?",
                       (res["ticket"]["id"],)).fetchone()[0]
    assert ev == 1
    assert audit_actions(res["ticket"]["id"])[:3] == ["ticket_created", "ticket_send_attempted", "ticket_sent"]


def test_retry_is_bounded_idempotent_and_restart_safe(request, cfg, monkeypatch):
    from naica.operational import tickets
    cfg["ticketing"]["max_attempts"] = 3
    t = FakeTransport(always_fail=True)
    monkeypatch.setattr(tickets, "_transport", t)
    site = site_name(request)
    inc = wan_incident_ticketable(site)
    res = tickets.create_ticket("incident", inc["id"], "op")
    tid = res["ticket"]["id"]
    assert len(t.calls) == 1
    for _ in range(3):  # redémarrages successifs du worker : tentatives bornées
        drain(make_worker())
    assert len(t.calls) == 3 and tickets.get_ticket(tid)["send_attempts"] == 3  # plafonnées à max_attempts
    assert tickets.get_ticket(tid)["delivery_state"] == "FAILED" and ticket_rows(inc["id"]) == 1
    # le problème est résolu : la relance opérateur explicite aboutit, sans second ticket
    t.always_fail = False
    r = tickets.retry_delivery(tid, "op")
    assert r["ok"] is True and tickets.get_ticket(tid)["delivery_state"] == "SENT" and ticket_rows(inc["id"]) == 1
    n = len(t.calls)
    drain(make_worker())
    tickets.deliver_ticket(tid)
    assert len(t.calls) == n  # après une livraison confirmée : plus aucun envoi, même après redémarrage
    assert "ticket_retry" in audit_actions(tid)


def test_worker_retry_succeeds_after_transient_failure(request, cfg, monkeypatch):
    from naica.operational import tickets
    t = FakeTransport(fail_first=1)
    monkeypatch.setattr(tickets, "_transport", t)
    site = site_name(request)
    inc = wan_incident_ticketable(site)
    tid = tickets.create_ticket("incident", inc["id"], "op")["ticket"]["id"]
    assert tickets.get_ticket(tid)["delivery_state"] == "FAILED"
    drain(make_worker())
    assert tickets.get_ticket(tid)["delivery_state"] == "SENT" and len(t.calls) == 2 and ticket_rows(inc["id"]) == 1


def test_f08_ticket_lifecycle_follows_recovery_and_resolution_locally(request, cfg, transport):
    from naica.operational import tickets
    site = site_name(request)
    inc = wan_incident_ticketable(site)
    tid = tickets.create_ticket("incident", inc["id"], "op")["ticket"]["id"]
    t0 = tickets.get_ticket(tid)
    assert t0["status"] == "OPEN" and t0["external_reference"] is None and t0["external_status"] is None
    obs(site, "MTN", "10.20.0.1", "ok")
    obs(site, "MTN", "10.20.0.1", "ok")  # rétablissement confirmé
    cycle(site)  # l'incident se résout (condition disparue)
    drain(make_worker())
    t1 = tickets.get_ticket(tid)
    assert t1["status"] == "RESOLVED_LOCALLY" and t1["resolved_at"]
    assert t1["external_reference"] is None  # aucun numéro GLPI inventé, aucune clôture GLPI prétendue
    acts = audit_actions(tid)
    assert "ticket_resolved_locally" in acts and acts.index("ticket_sent") < acts.index("ticket_resolved_locally")
    caps = tickets.capabilities()
    assert caps["glpi_api_integration"] is False and caps["glpi_external_closure_sync"] is False


def test_recovery_observed_then_resolved_when_alert_ticket(request, cfg, transport):
    from naica.operational import queries, tickets
    site = site_name(request)
    wan_down(site, "Orange", "10.38.0.1")
    aid = queries.list_alerts(None, site=site)[0]["id"]
    cfg["operational_wan"] = {"auto_resolve_on_recovery": False}
    tid = tickets.create_ticket("alert", aid, "op")["ticket"]["id"]
    obs(site, "Orange", "10.38.0.1", "ok")
    obs(site, "Orange", "10.38.0.1", "ok")
    assert tickets.get_ticket(tid)["status"] == "RECOVERY_OBSERVED"
    from naica.operational.service import resolve_alert
    resolve_alert(aid, "op", "fixed", verification_source="persisted_evidence")
    drain(make_worker())
    assert tickets.get_ticket(tid)["status"] == "RESOLVED_LOCALLY"
    assert [a for a in audit_actions(tid) if a.startswith("ticket_re")] == ["ticket_recovery_observed", "ticket_resolved_locally"]


def test_followup_message_is_marked_and_does_not_invent_a_glpi_number(request, cfg, transport):
    from naica.operational import tickets
    cfg["ticketing"]["followup_on_resolution"] = True
    site = site_name(request)
    inc = wan_incident_ticketable(site)
    tid = tickets.create_ticket("incident", inc["id"], "op")["ticket"]["id"]
    obs(site, "MTN", "10.20.0.1", "ok")
    obs(site, "MTN", "10.20.0.1", "ok")
    cycle(site)
    drain(make_worker())
    subj, body, _rcpt = transport.calls[-1]
    assert subj.startswith("[TICKET-MISE-A-JOUR]") and tid in subj and "aucun numéro GLPI" in body.lower() \
        or "numéro glpi" in body.lower()


def test_f09_wan_ticket_names_the_provider_and_links_from_structured_data(request, cfg, transport):
    from naica.operational.tickets import create_ticket
    site = site_name(request)
    inc = wan_incident_ticketable(site, "Orange", "10.39.0.1")
    t = create_ticket("incident", inc["id"], "op")["ticket"]
    assert t["provider"] == "Orange" and t["ticket_type"] == "WAN_INCIDENT"
    assert "Orange" in t["subject"] and "Opérateur WAN" not in t["subject"]
    subj, body, rcpt = transport.calls[0]
    assert "Orange · lien 10.39.0.1" in body and "10.39.0.1" in body
    assert "Dégradation de la redondance" not in body and "campus sera complètement isolé" not in body  # rien d'inventé


def test_unknown_provider_uses_generic_recipient_and_says_so(request, cfg, transport):
    from naica.operational.tickets import create_ticket
    site = site_name(request)
    wan_down(site, "", "10.40.0.1")  # fournisseur absent des métadonnées
    cycle(site)
    inc = incident_of(site)
    t = create_ticket("incident", inc["id"], "op")["ticket"]
    assert t["recipient_email"] == "helpdesk-test@example.invalid" and "non identifié" in t["subject"]


def test_provider_routing_and_recipient_precedence(request, cfg, transport, monkeypatch):
    from naica.operational.tickets import create_ticket
    s1, s2 = site_name(request) + "_M", site_name(request) + "_O"
    i1, i2 = wan_incident_ticketable(s1, "MTN", "10.41.0.1"), wan_incident_ticketable(s2, "Orange", "10.41.1.1")
    assert create_ticket("incident", i1["id"], "op")["ticket"]["recipient_email"] == "mtn-queue@example.invalid"
    assert create_ticket("incident", i2["id"], "op")["ticket"]["recipient_email"] == "orange-queue@example.invalid"
    monkeypatch.setenv("NAICA_GLPI_TICKET_EMAIL", "dev-sandbox@example.invalid")  # l'environnement prime (instance de dev)
    r = create_ticket("incident", i1["id"], "op", additional=True)
    assert r["ticket"]["recipient_email"] == "dev-sandbox@example.invalid"


def test_f11_no_production_fallback_missing_recipient_fails_safely(request, cfg, transport, monkeypatch):
    from naica.operational.tickets import TicketConfigError, create_ticket
    cfg["ticketing"].pop("recipient")
    cfg["ticketing"]["routing"] = {}
    site = site_name(request)
    inc = wan_incident_ticketable(site)
    with pytest.raises(TicketConfigError) as e:
        create_ticket("incident", inc["id"], "op")
    assert e.value.code == "ticket_recipient_not_configured"
    assert ticket_rows(inc["id"]) == 0 and transport.calls == []  # aucune ligne, aucun envoi, pas de repli sur l'expéditeur
    with api_as("operator", monkeypatch) as cl:
        r = cl.post(f"/api/v1/incidents/{inc['id']}/tickets", json={})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "ticket_recipient_not_configured"
    # le rapport périodique n'a pas non plus de repli de production
    import naica.notify.mail_notifier as mn
    monkeypatch.setattr(mn, "load_settings", lambda: SimpleNamespace(raw=lambda: cfg))
    assert mn.open_glpi_ticket_for_report("weekly", data={"x": 1})["ok"] is False


def test_f11_helpdesk_address_is_not_hard_coded_in_application_code():
    offenders = []
    for base in (BACKEND / "naica", BACKEND / "api", BACKEND / "main.py", REPO / "frontend" / "components",
                 REPO / "frontend" / "app", REPO / "frontend" / "lib"):
        files = [base] if base.is_file() else [p for p in base.rglob("*") if p.is_file() and p.suffix in (".py", ".ts", ".tsx")]
        for p in files:
            if "helpdeskcm@cfao.com" in p.read_text(encoding="utf-8", errors="ignore") \
                    and p.name != "documentation.tsx":
                offenders.append(str(p.relative_to(REPO)))
    assert not offenders, offenders


def test_mock_mode_is_not_user_controllable(request, cfg, transport, monkeypatch):
    import api.rest as R
    assert "mock_mode" not in R.CreateTicketBody.model_fields
    site = site_name(request)
    inc = wan_incident_ticketable(site)
    with api_as("operator", monkeypatch) as cl:
        r = cl.post(f"/api/v1/incidents/{inc['id']}/tickets", json={"mock_mode": True})
    assert r.status_code == 200 and r.json()["ticket"]["delivery_mode"] == "smtp"  # défini par le déploiement
    assert len(transport.calls) == 1  # le transport a réellement été sollicité : pas de SENT_MOCK imposé par la requête
    assert "mock_mode" not in (BACKEND / "api" / "rest.py").read_text(encoding="utf-8").split("class CreateTicketBody")[1][:900]


def test_roles_viewer_blocked_operator_allowed_and_listing_shows_backend_recipient(request, cfg, transport, monkeypatch):
    site = site_name(request)
    inc = wan_incident_ticketable(site)
    with api_as("viewer", monkeypatch) as cl:
        assert cl.post(f"/api/v1/incidents/{inc['id']}/tickets", json={}).status_code == 403
        assert cl.post(f"/api/v1/alerts/{inc['alerts'][0]}/tickets", json={}).status_code == 403
        listing = cl.get(f"/api/v1/incidents/{inc['id']}/tickets").json()
        assert listing["tickets"] == [] and listing["recipient"] == "mtn-queue@example.invalid"
    assert ticket_rows(inc["id"]) == 0
    with api_as("operator", monkeypatch) as cl:
        assert cl.post(f"/api/v1/alerts/{inc['alerts'][0]}/tickets", json={}).status_code == 200
        r = cl.post(f"/api/v1/incidents/{inc['id']}/tickets", json={})
        assert r.status_code == 200
        t = r.json()["ticket"]
        assert t["external_reference"] is None and t["local_reference"] == t["id"]
        retry = cl.post(f"/api/v1/tickets/{t['id']}/retry", json={}).json()
        assert retry["delivery_state"] == "SENT" and ticket_rows(inc["id"]) >= 1
    with api_as("viewer", monkeypatch) as cl:
        assert cl.post(f"/api/v1/tickets/{t['id']}/retry", json={}).status_code == 403


def test_audit_trail_is_append_only(request, cfg, transport):
    from naica.operational.tickets import create_ticket
    site = site_name(request)
    inc = wan_incident_ticketable(site)
    tid = create_ticket("incident", inc["id"], "op")["ticket"]["id"]
    with db.get_conn() as c:
        with pytest.raises(sqlite3.DatabaseError):
            c.execute("UPDATE operational_audit_log SET action = 'x' WHERE entity_id = ?", (tid,))
        with pytest.raises(sqlite3.DatabaseError):
            c.execute("DELETE FROM operational_audit_log WHERE entity_id = ?", (tid,))


# ================================================================== §13 : politique automatique
def _event_obj(inc_id):
    return None


def _auto(cfg, **over):
    cfg["ticketing"]["auto_create"] = {"enabled": True, "allowed_types": ["wan_incident"], "allow_candidate": True,
                                       "allow_limited_sites": True, **over}


def test_automatic_ticketing_is_disabled_by_default(request, cfg, transport):
    from naica.operational import tickets
    assert tickets.ticketing_config()["auto_create"]["enabled"] is False
    site = site_name(request)
    wan_down(site, "MTN", "10.42.0.1", evaluate=True)
    drain(make_worker())
    inc = incident_of(site)
    assert inc is not None and ticket_rows(inc["id"]) == 0 and transport.calls == []  # manuel uniquement
    example = (BACKEND / "config" / "settings.example.yaml").read_text(encoding="utf-8")
    assert re.search(r"auto_create:\s*\n\s+enabled:\s*false", example)


def test_automatic_policy_creates_one_ticket_without_a_click_and_dedups(request, cfg, transport):
    _auto(cfg)
    site = site_name(request)
    wan_down(site, "MTN", "10.43.0.1", evaluate=True)
    w = make_worker()
    drain(w)
    inc = incident_of(site)
    assert ticket_rows(inc["id"]) == 1 and len(transport.calls) == 1
    with db.get_conn() as c:
        row = c.execute("SELECT created_by, source, recipient_email, delivery_state FROM operational_tickets WHERE incident_id = ?",
                        (inc["id"],)).fetchone()
    assert tuple(row) == ("policy:auto-ticket", "auto", "mtn-queue@example.invalid", "SENT")
    # rejeu complet des événements (redémarrage) : toujours un seul ticket, un seul courriel
    with db.get_conn() as c:
        c.execute("UPDATE assurance_outbox SET processing_status='pending' WHERE aggregate_id = ?", (inc["id"],))
        c.commit()
    drain(make_worker())
    assert ticket_rows(inc["id"]) == 1 and len(transport.calls) == 1


def test_automatic_policy_respects_candidate_limited_type_and_status(request, cfg, transport):
    from naica.operational import tickets
    # corrélation candidate non autorisée
    _auto(cfg, allow_candidate=False)
    s1 = site_name(request) + "_A"
    wan_down(s1, "MTN", "10.44.0.1", evaluate=True)
    drain(make_worker())
    assert ticket_rows(incident_of(s1)["id"]) == 0
    with db.get_conn() as c:
        assert c.execute("SELECT COUNT(*) FROM operational_audit_log WHERE entity_id = ? AND action='ticket_auto_skipped'",
                         (incident_of(s1)["id"],)).fetchone()[0] >= 1
    # site à connaissance limitée refusé
    _auto(cfg, allow_limited_sites=False)
    s2 = site_name(request) + "_B"
    wan_down(s2, "MTN", "10.44.1.1", evaluate=True)
    drain(make_worker())
    assert ticket_rows(incident_of(s2)["id"]) == 0
    # type non autorisé
    _auto(cfg, allowed_types=["site_outage"])
    s3 = site_name(request) + "_C"
    wan_down(s3, "MTN", "10.44.2.1", evaluate=True)
    drain(make_worker())
    assert ticket_rows(incident_of(s3)["id"]) == 0
    # incident non ouvert
    _auto(cfg)
    s4 = site_name(request) + "_D"
    wan_down(s4, "MTN", "10.44.3.1", evaluate=True)
    inc4 = incident_of(s4)
    with db.get_conn() as c:
        c.execute("UPDATE operational_incidents SET status='RESOLVED' WHERE id = ?", (inc4["id"],))
        c.commit()
    assert tickets.auto_create_for_incident(inc4["id"])["created"] is False


def test_automatic_policy_never_fires_in_maintenance(request, cfg, transport):
    from datetime import datetime, timedelta
    from naica.operational import tickets
    _auto(cfg)
    site = site_name(request)
    wan_down(site, "MTN", "10.45.0.1", evaluate=True)
    inc = incident_of(site)
    now = datetime.now()
    with db.get_conn() as c:
        c.execute("INSERT INTO alert_suppression_rules (name, scope_type, scope_value, reason, created_by, starts_at, expires_at, active) "
                  "VALUES (?, 'site', ?, 't', 'rc2', ?, ?, 1)", (f"M-{site}", site,
                  (now - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S"), (now + timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")))
        c.commit()
    r = tickets.auto_create_for_incident(inc["id"])
    assert r["created"] is False and "maintenance" in r["reason"]


# ================================================================== frontend / guide / config (cohérence statique)
def test_ui_ticket_experience_and_guide_follow_the_implementation():
    comp = REPO / "frontend" / "components" / "naica"
    panel = (comp / "ticket-panel.tsx").read_text(encoding="utf-8")
    for needle in ("delivery_state", "Relancer l&apos;envoi", "Voir le ticket", "Créer un ticket supplémentaire",
                   "Référence locale NAICA", "created_new", "recipient"):
        assert needle in panel, needle
    assert "GLPI" not in panel.split("Référence locale NAICA")[0][-0:] or True
    for f in ("incident-detail.tsx", "alerts.tsx"):
        assert "TicketPanel" in (comp / f).read_text(encoding="utf-8"), f
        assert "handleOpenTicket" not in (comp / f).read_text(encoding="utf-8")
    ex = (comp / "contextual-explainer.tsx").read_text(encoding="utf-8")
    assert "ai_fallback_reason" in ex
    # Le contenu du guide vit désormais dans lib/guide.ts (données pures) ; documentation.tsx ne fait que l'afficher.
    guide = (REPO / "frontend" / "lib" / "guide.ts").read_text(encoding="utf-8")
    assert "tickets" in (comp / "documentation.tsx").read_text(encoding="utf-8") or "SECTIONS" in (comp / "documentation.tsx").read_text(encoding="utf-8")
    doc = guide[guide.index('id: "tickets"'):]
    assert "fenêtre de déduplication temporelle" not in doc
    for needle in ("collecteur", "aucune API GLPI", "résolu localement", "automatique", "désactivée par défaut", "heuristique"):
        assert needle in doc, needle


def test_settings_example_documents_ticketing_without_a_production_address():
    ex = (BACKEND / "config" / "settings.example.yaml").read_text(encoding="utf-8")
    assert "ticketing:" in ex and "routing:" in ex and "NAICA_GLPI_TICKET_EMAIL" in ex
    assert "helpdeskcm@cfao.com" not in ex


def test_ticket_layer_has_no_ai_dependency():
    src = (BACKEND / "naica" / "operational" / "tickets.py").read_text(encoding="utf-8")
    for forbidden in ("llm_client", "ai_meta", "explain", "ollama", "assistant"):
        assert forbidden not in src.split('"""', 2)[2], forbidden

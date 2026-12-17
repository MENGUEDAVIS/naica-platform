"""RC2 Reporting & Decision Support : rapports par public, provenance, IA bornée, tendances fondées sur la preuve."""

import json
from datetime import datetime, timedelta

import pytest

from naica.compliance import model as M
from naica.compliance.bridge import evaluate_and_store
from naica.compliance.governance import approve_exception, request_exception
from naica.database import db
from naica.reports import audiences as A
from naica.reports import structured as S
from naica.reports import weekly_activity as wa
from naica.reports.renderer import render_audience_html

NOW = datetime(2026, 10, 19, 12, 0, 0)
TS = "%Y-%m-%d %H:%M:%S"
BAD = "line vty 0 4\n transport input telnet\n!\n"


def ts(delta_days: float) -> str:
    return (NOW + timedelta(days=delta_days)).strftime(TS)


@pytest.fixture(autouse=True)
def _init():
    db.init_db()


@pytest.fixture
def reports_tmp(tmp_path, monkeypatch):
    monkeypatch.setattr(wa, "reports_dir", lambda period_key="weekly": tmp_path)
    return tmp_path


# ------------------------------------------------------------------ fabriques de données

def add_device(host: str, site: str, **extra) -> int:
    return db.upsert_device({"hostname": host, "ip": extra.pop("ip", "10.77.0.1"), "site": site, "role": "access", **extra})


def add_alert(aid: str, site: str, *, status="OPEN", prio="CRITICAL", first_seen=None, resolved_at=None,
              freshness="fresh", host="rpt-sw", incident_id=None):
    first_seen = first_seen or ts(-1)
    with db.get_conn() as c:
        c.execute(
            """INSERT INTO operational_alerts
               (id, fingerprint, site, device_hostname, device_role, finding_type, target, title, description,
                source_severity, operational_priority, priority_score, priority_components_json, status,
                evidence_state, evidence_freshness, site_trust, eligibility_reason, first_seen, last_seen,
                resolved_at, incident_id)
               VALUES (?,?,?,?, 'access','reachability','connectivity', ?, 'd', 'CRITICAL', ?, 90, '{}', ?,
                       'confirmed', ?, 'AUTHORITATIVE', 'test', ?, ?, ?, ?)""",
            (aid, "fp-" + aid, site, host, f"Alerte {aid}", prio, status, freshness, first_seen, first_seen, resolved_at, incident_id))
        c.commit()


def add_incident(iid: str, number: int, site: str, *, status="OPEN", created=None, resolved_at=None,
                 root_state="unproven", root_cause=None, severity="CRITIQUE"):
    created = created or ts(-1)
    with db.get_conn() as c:
        c.execute(
            """INSERT INTO operational_incidents
               (id, incident_number, site, title, kind, status, severity, priority_score, primary_device, created_at, updated_at,
                resolved_at, scope_json, correlation_state, root_cause, root_cause_state)
               VALUES (?,?,?,?, 'WAN_OUTAGE', ?, ?, 80, 'rpt-fw', ?, ?, ?, '{}', 'candidate', ?, ?)""",
            (iid, number, site, f"Incident {iid}", status, severity, created, created, resolved_at, root_cause, root_state))
        c.commit()


def add_ticket(tid: str, site: str, *, incident_id=None, status="OPEN", delivery="SENT", created=None,
               failure=None, external=None, alert_id=None):
    created = created or ts(-1)
    with db.get_conn() as c:
        c.execute(
            """INSERT INTO operational_tickets
               (id, incident_id, alert_id, ticket_type, site, target, title, severity, recipient_email, subject, body_preview,
                status, created_by, created_at, delivery_state, delivery_mode, send_attempts, failure_reason, external_reference)
               VALUES (?,?,?, 'WAN_INCIDENT', ?, 't', 'ticket', 'HAUTE', 'h@x', 's', 'b', ?, 'op', ?, ?, 'smtp', 1, ?, ?)""",
            (tid, incident_id, alert_id, site, status, created, delivery, failure, external))
        c.commit()


def fake_sa(trust="AUTHORITATIVE", *, confirmed=0, possible=0, blocked=False, lifecycle=None):
    items = []
    if confirmed:
        items.append({"cve_id": "CVE-2026-0001", "severity": "CRITIQUE", "cvss_score": 9.8, "applicability_state": "confirmed",
                      "affected_devices": [{"hostname": "rpt-sw", "applicability_state": "confirmed"}]})
    if possible:
        items.append({"cve_id": "CVE-2026-0002", "severity": "HAUTE", "cvss_score": 8.1, "applicability_state": "possible",
                      "affected_devices": [{"hostname": "rpt-sw", "applicability_state": "possible"}]})
    return {
        "trust_state": trust, "trust_reason": f"test {trust}",
        "knowledge_coverage": {"governing_score": 40 if trust == "LIMITED" else 90, "active_knowledge_gaps": []},
        "provenance": {"latest_live_collection_at": ts(-1)},
        "compliance": {"counts": {"PASS": 1, "FAIL": 1, "UNKNOWN": 2, "NOT_APPLICABLE": 0}, "stale_evaluations_count": 1},
        "vulnerabilities": {"summary": {"confirmed_exposures": confirmed, "possible_exposures": possible,
                                        "critical_exposures": confirmed, "not_applicable": 0, "unknown": 0}, "items": items},
        "lifecycle": {"summary": lifecycle or {"past_eol": 1, "supported": 2, "unknown": 1},
                      "assets": [{"hostname": "rpt-sw", "pid": "WS-C2960", "overall_status": "end_of_support", "reliability": "high"}]},
        "renewal": {"summary": {"by_horizon": {"immediate": 1}}, "items": []},
        "treatment": {"summary": {}, "plans": ([{"policy_id": "NAICA-MGMT-001", "target_device": "rpt-sw", "options": [
            {"status": "blocked", "title": "Désactiver telnet", "blockers": ["Prérequis inconnu : SSH actif"]}]}] if blocked else [])},
        "network_truth": {"critical_stale_evidence": []},
    }


@pytest.fixture
def stub_assurance(monkeypatch):
    holder = {"by_site": {}, "default": fake_sa()}

    def _get(site):
        return holder["by_site"].get(site, holder["default"])
    monkeypatch.setattr(S, "_site_assurance", _get)
    monkeypatch.setattr(S, "_wan_current", lambda: {})
    return holder


def build(sites, audience=None, **kw):
    kw.setdefault("now", NOW)
    rep = S.build_structured_report("weekly", sites=sites, now=kw.pop("now"))
    return rep if audience is None else A.project(rep, audience)


# ------------------------------------------------------------------ 1. filtrage par public

def test_audiences_are_distinct_views_of_one_model(stub_assurance):
    site = "RPT-AUD"
    add_device("rpt-aud-sw", site)
    add_alert("ALT-AUD-1", site)
    add_incident("INC-AUD-1", 9001, site)
    rep = build([site])
    views = {a: A.project(rep, a) for a in A.AUDIENCES}
    assert set(views) == {"OPERATOR", "IT_MANAGER", "MANAGEMENT", "AUDITOR"}
    # même provenance et mêmes lignes de synthèse : un seul modèle, pas de moteur dupliqué
    assert len({json.dumps(v["provenance"], sort_keys=True) for v in views.values()}) == 1
    assert len({tuple(v["summary_lines"]) for v in views.values()}) == 1
    assert "next_actions" in views["OPERATOR"]["sections"]
    assert "operational_incidents" in views["IT_MANAGER"]["sections"]
    assert "sites_requiring_attention" in views["MANAGEMENT"]["sections"]
    assert "audit_trail" in views["AUDITOR"]["sections"]
    assert views["OPERATOR"]["trends"] is None and views["MANAGEMENT"]["trends"] is not None


def test_management_report_is_concise_without_low_level_noise(stub_assurance, reports_tmp):
    site = "RPT-MGT"
    add_device("rpt-mgt-sw-9", site)
    add_alert("ALT-MGT-1", site, host="rpt-mgt-sw-9")
    add_incident("INC-MGT-1", 9002, site)
    view = build([site], "MANAGEMENT")
    forbidden = {"devices_to_verify", "recent_changes", "audit_trail", "alerts_requiring_action", "next_actions", "controls"}
    assert forbidden.isdisjoint(view["sections"])
    html = render_audience_html(A.attach_ai_summary(view, enabled=False))
    assert "rpt-mgt-sw-9" not in html            # pas d'équipement unitaire
    assert "ALT-MGT-1" not in html               # pas d'alerte unitaire
    assert "show running-config" not in html and "line vty" not in html
    assert "Sites nécessitant une attention" in html and "Là où NAICA manque de preuves" in html


def test_operator_report_focuses_on_next_actions(stub_assurance):
    site = "RPT-OPS"
    add_device("rpt-ops-sw", site)
    add_incident("INC-OPS-1", 9003, site)
    add_ticket("TCK-OPS-1", site, incident_id="INC-OPS-1", delivery="FAILED", failure="SMTP refusé")
    add_alert("ALT-OPS-1", site, status="OPEN", prio="CRITICAL")
    stub_assurance["by_site"][site] = fake_sa(blocked=True)
    sec = build([site], "OPERATOR")["sections"]
    text = " ".join(sec["next_actions"])
    assert "INC-OPS-1" in text or "#9003" in text
    assert "TCK-OPS-1" in text and "relancer" in text
    assert "ALT-OPS-1" in text
    assert sec["blocked_treatments"] and sec["blocked_treatments"][0]["blockers"]
    assert sec["failed_deliveries"]["tickets"][0]["failure_reason"] == "SMTP refusé"
    assert any(d["hostname"] == "rpt-ops-sw" for d in sec["devices_to_verify"]["items"])  # jamais mesuré => à vérifier


# ------------------------------------------------------------------ 2. CVE confirmées vs possibles

def test_confirmed_and_possible_cves_are_never_merged(stub_assurance, reports_tmp):
    site = "RPT-CVE"
    add_device("rpt-cve-sw", site)
    stub_assurance["by_site"][site] = fake_sa(confirmed=1, possible=1)
    rep = build([site])
    v = rep["sections"]["vulnerabilities"]
    assert v["summary"]["confirmed"] == 1 and v["summary"]["possible"] == 1
    assert [c["cve_id"] for c in v["confirmed"]] == ["CVE-2026-0001"]
    assert [c["cve_id"] for c in v["possible"]] == ["CVE-2026-0002"]
    mgmt = A.project(rep, "MANAGEMENT")["sections"]["confirmed_security_risks"]
    assert mgmt["confirmed_cves"] == 1 and mgmt["possible_not_counted"] == 1
    assert [t["cve_id"] for t in mgmt["top"]] == ["CVE-2026-0001"]      # le « possible » n'est pas un risque confirmé
    html = render_audience_html(A.attach_ai_summary(A.project(rep, "IT_MANAGER"), enabled=False))
    assert "Exposition confirmée" in html and "Exposition possible — non confirmée" in html


# ------------------------------------------------------------------ 3. UNKNOWN

def test_unknown_is_never_counted_as_fresh_or_compliant(stub_assurance, reports_tmp):
    site = "RPT-UNK"
    add_device("rpt-unk-sw", site)
    add_alert("ALT-UNK-1", site, freshness="mystery")           # valeur inconnue => unknown, pas fresh
    add_alert("ALT-UNK-2", site, freshness="fresh")
    add_alert("ALT-UNK-3", site, freshness="stale")
    stub_assurance["by_site"][site] = None                       # assurance indisponible => site UNKNOWN
    rep = build([site])
    ev = rep["provenance"]["evidence_freshness"]["by_source"]["active_alerts"]
    assert ev == {"fresh": 1, "stale": 1, "unknown": 1}
    row = rep["sections"]["sites"][0]
    assert row["trust_state"] == "UNKNOWN" and row["assurance_available"] is False and row["requires_attention"]
    assert any("ssurance du site" in l for l in rep["provenance"]["known_limitations"])
    html = render_audience_html(A.attach_ai_summary(A.project(rep, "AUDITOR"), enabled=False))
    assert "UNKNOWN" in html


def test_compliance_unknown_stays_separate_from_pass(stub_assurance):
    site = "RPT-UNK2"
    did = add_device("rpt-unk2-sw", site, ip="10.77.0.22")
    evaluate_and_store({"id": did, "hostname": "rpt-unk2-sw", "site": site, "role": "access", "ip": "10.77.0.22",
                        "ios_version": "15.2(7)E4"}, None)       # pas de configuration => états UNKNOWN, jamais PASS
    comp = build([site])["sections"]["compliance"]
    assert comp["totals"].get("UNKNOWN", 0) > 0 and comp["totals"].get("PASS", 0) == 0


# ------------------------------------------------------------------ 4. étiquetage IA

def _ok_llm(prompt):
    return "Le périmètre compte 1 incident actif et 1 alerte ouverte."


def test_ai_text_is_labeled_and_never_replaces_deterministic_values(stub_assurance, reports_tmp):
    site = "RPT-AI"
    add_device("rpt-ai-sw", site)
    add_incident("INC-AI-1", 9004, site)
    add_alert("ALT-AI-1", site)
    base = build([site], "IT_MANAGER")
    without = A.attach_ai_summary(json.loads(json.dumps(base)), enabled=False)
    with_ai = A.attach_ai_summary(json.loads(json.dumps(base)), enabled=True, llm=_ok_llm)
    assert with_ai["ai_summary"]["ai_generated"] is True
    assert with_ai["ai_summary"]["label"] == "Analyse générée par IA — informative, non autoritaire"
    assert with_ai["summary_lines"] == without["summary_lines"] and with_ai["sections"] == without["sections"]
    html = render_audience_html(with_ai)
    assert "Analyse générée par IA — informative, non autoritaire" in html
    assert html.index("Synthèse déterministe") < html.index("Analyse générée par IA")  # les faits d'abord, l'IA après
    assert "Analyse générée par IA" not in render_audience_html(without)


@pytest.mark.parametrize("llm, reason_part", [
    (lambda p: "Il y a 47 incidents critiques sur 12 sites.", "rejeté"),      # valeurs inventées => rejetées
    (lambda p: None, "indisponible"),
    (lambda p: (_ for _ in ()).throw(RuntimeError("down")), "indisponible"),
])
def test_ai_failure_or_invented_numbers_fall_back_to_deterministic(stub_assurance, llm, reason_part):
    site = "RPT-AI2"
    add_device("rpt-ai2-sw", site)
    out = A.attach_ai_summary(build([site], "MANAGEMENT"), enabled=True, llm=llm)
    ai = out["ai_summary"]
    assert ai["ai_generated"] is False and ai["label"] is None and ai["text"] is None
    assert ai["fallback"] is True and reason_part in ai["fallback_reason"]
    assert out["summary_lines"]                                   # le repli déterministe est toujours présent


def test_auditor_report_declares_ai_sections_explicitly(stub_assurance, reports_tmp):
    site = "RPT-AI3"
    add_device("rpt-ai3-sw", site)
    add_incident("INC-AI3-1", 9008, site)      # _ok_llm cite « 1 incident » et « 1 alerte » : valeurs présentes dans les faits
    add_alert("ALT-AI3-1", site)
    ai_on = render_audience_html(A.attach_ai_summary(build([site], "AUDITOR"), enabled=True, llm=_ok_llm))
    ai_off = render_audience_html(A.attach_ai_summary(build([site], "AUDITOR"), enabled=False))
    assert "Sections générées par IA" in ai_on and "Analyse générée par IA — informative, non autoritaire" in ai_on
    assert "Aucune section de ce rapport n'est générée par IA" in ai_off


# ------------------------------------------------------------------ 5. data cutoff & provenance

def test_data_cutoff_excludes_later_records(stub_assurance):
    site = "RPT-CUT"
    add_device("rpt-cut-sw", site)
    add_alert("ALT-CUT-BEFORE", site, first_seen=ts(-1))
    add_alert("ALT-CUT-AFTER", site, first_seen=ts(+1))                 # postérieure à la coupure
    add_incident("INC-CUT-AFTER", 9005, site, created=ts(+1))
    add_ticket("TCK-CUT-AFTER", site, created=ts(+1))
    # résolue APRÈS la coupure : à la coupure, elle était encore active
    add_alert("ALT-CUT-LATE-RESOLVED", site, status="RESOLVED", first_seen=ts(-2), resolved_at=ts(+1))
    rep = build([site])
    ids = {a["id"] for a in rep["sections"]["operations"]["alerts_requiring_action"]}
    assert "ALT-CUT-BEFORE" in ids and "ALT-CUT-AFTER" not in ids
    assert rep["sections"]["operations"]["counts"]["active_incidents"] == 0
    assert rep["sections"]["tickets"]["total"] == 0
    assert rep["provenance"]["data_cutoff"] == NOW.strftime(TS)
    assert any("coupure des données précède la génération" in l for l in rep["provenance"]["known_limitations"])


def test_provenance_is_complete_and_not_fabricated(stub_assurance):
    site = "RPT-PRV"
    add_device("rpt-prv-sw", site)
    rep = S.build_structured_report("weekly", sites=[site])
    p = rep["provenance"]
    for key in ("generated_at", "data_cutoff", "period", "scope", "source_model", "evidence_freshness", "known_limitations"):
        assert p.get(key) not in (None, {}, []), key
    assert p["scope"] == {"kind": "sites", "sites": [site], "site_count": 1}
    assert {"fresh", "stale", "unknown"} <= set(p["evidence_freshness"])
    assert p["source_model"]["report_schema"] == S.REPORT_SCHEMA_VERSION
    assert p["data_cutoff"] <= p["generated_at"]
    # aucune version de modèle opérationnel n'existe dans le code : elle n'est pas inventée
    assert "operational_model_version" not in p["source_model"]
    html = render_audience_html(A.attach_ai_summary(A.project(rep, "AUDITOR"), enabled=False))
    for label in ("Généré le", "Coupure des données", "Périmètre", "Fraîcheur des preuves", "Limites connues"):
        assert label in html


# ------------------------------------------------------------------ 6. tickets / incidents

def test_ticket_statuses_are_local_and_never_imply_glpi_closure(stub_assurance, reports_tmp):
    site = "RPT-TCK"
    add_device("rpt-tck-sw", site)
    add_incident("INC-TCK-1", 9006, site)
    add_ticket("TCK-OPEN", site, incident_id="INC-TCK-1", status="OPEN", delivery="SENT")
    add_ticket("TCK-RECO", site, status="RECOVERY_OBSERVED", delivery="SENT")
    add_ticket("TCK-DONE", site, status="RESOLVED_LOCALLY", delivery="SENT")
    add_ticket("TCK-FAIL", site, status="OPEN", delivery="FAILED", failure="timeout SMTP")
    t = build([site])["sections"]["tickets"]
    assert t["by_status"] == {"OPEN": 2, "RECOVERY_OBSERVED": 1, "RESOLVED_LOCALLY": 1}
    assert t["by_delivery_state"] == {"SENT": 3, "FAILED": 1}
    assert [x["local_reference"] for x in t["delivery_failures"]] == ["TCK-FAIL"]
    assert {x["local_reference"] for x in t["local_recovery"]} == {"TCK-RECO", "TCK-DONE"}
    assert t["with_external_reference"] == 0 and "LOCAUX" in t["external_closure_note"]
    inc = build([site], "OPERATOR")["sections"]["active_incidents"][0]
    assert inc["tickets"][0]["local_reference"] == "TCK-OPEN"
    for aud in A.AUDIENCES:
        html = render_audience_html(A.attach_ai_summary(build([site], aud), enabled=False))
        assert "clôturé côté GLPI" not in html and "fermé dans GLPI" not in html
    html = render_audience_html(A.attach_ai_summary(build([site], "AUDITOR"), enabled=False))
    assert "RESOLVED_LOCALLY" in html and "LOCAUX" in html and "aucune" in html   # réf. externe : aucune


def test_candidate_root_cause_is_not_presented_as_confirmed(stub_assurance):
    site = "RPT-RC"
    add_device("rpt-rc-sw", site)
    add_incident("INC-RC-1", 9007, site, root_state="unproven", root_cause="Coupure fournisseur X")
    inc = build([site], "OPERATOR")["sections"]["active_incidents"][0]
    assert inc["root_cause"] is None and inc["root_cause_candidate"] == "Coupure fournisseur X"
    html = render_audience_html(A.attach_ai_summary(build([site], "OPERATOR"), enabled=False))
    assert "CANDIDATE" in html and "CONFIRMÉE" not in html


# ------------------------------------------------------------------ 7. sites LIMITED

def test_limited_sites_are_flagged_everywhere_and_never_read_as_healthy(stub_assurance, reports_tmp):
    site = "RPT-LIM"
    add_device("rpt-lim-sw", site)                     # aucune alerte : silence sur un site LIMITED
    stub_assurance["by_site"][site] = fake_sa("LIMITED")
    rep = build([site])
    row = rep["sections"]["sites"][0]
    assert row["trust_state"] == "LIMITED" and row["requires_attention"]
    assert any("n'implique PAS un site sain" in r for r in row["attention_reasons"])
    assert any("connaissance limitée" in l and site in l for l in rep["sections"]["summary_lines"])
    assert any(site in l and "n'y implique pas une infrastructure saine" in l for l in rep["provenance"]["known_limitations"])
    mgmt = A.project(rep, "MANAGEMENT")["sections"]
    assert site in mgmt["evidence_insufficient"]["limited_sites"]
    assert mgmt["sites_requiring_attention"][0]["site"] == site
    html = render_audience_html(A.attach_ai_summary(A.project(rep, "IT_MANAGER"), enabled=False))
    assert "connaissance limitée" in html and "n'implique PAS une infrastructure saine" in html


# ------------------------------------------------------------------ 8. exceptions acceptées

def test_accepted_exceptions_are_listed_for_auditor_with_owner_and_expiry(stub_assurance, reports_tmp):
    site, host = "RPT-EXC", "rpt-exc-sw"
    did = add_device(host, site, ip="10.77.0.31")
    evaluate_and_store({"id": did, "hostname": host, "site": site, "role": "access", "ip": "10.77.0.31",
                        "ios_version": "15.2(7)E4"}, BAD)
    now = datetime.now()
    eid = request_exception(policy_id="NAICA-MGMT-001", scope_type="device", scope_value=host,
                            justification="Migration SSH planifiée T1", compensating_controls=["ACL VTY restreinte"],
                            owner="alice", expires_at=(now + timedelta(days=60)).strftime("%Y-%m-%d"), now=now)
    approve_exception(eid, "bob", now)
    rep = S.build_structured_report("weekly", sites=[site])
    aud = A.project(rep, "AUDITOR")["sections"]
    mine = [e for e in aud["accepted_exceptions"] if e["hostname"] == host]
    assert len(mine) == 1 and mine[0]["owner"] == "alice" and mine[0]["compensating_controls"]
    # l'exception n'efface pas le FAIL technique : il reste compté FAIL dans les contrôles
    ctrl = next(c for c in aud["controls"]["items"] if c["policy_id"] == "NAICA-MGMT-001")
    assert ctrl["counts"].get("FAIL", 0) >= 1
    html = render_audience_html(A.attach_ai_summary(A.project(rep, "AUDITOR"), enabled=False))
    assert "Exceptions acceptées" in html and "alice" in html and "ACL VTY restreinte" in html


# ------------------------------------------------------------------ 9. tendances

def test_no_trend_is_manufactured_without_history(stub_assurance, monkeypatch):
    site = "RPT-TRD0"
    add_device("rpt-trd0-sw", site)
    monkeypatch.setattr(S, "_history_start", lambda: None)
    t = build([site], "IT_MANAGER")["trends"]
    assert t["status"] == "unavailable" and "operations" not in t and "compliance" not in t
    html = render_audience_html(A.attach_ai_summary(build([site], "IT_MANAGER"), enabled=False))
    assert "Comparaison indisponible" in html
    # historique plus récent que le début de période : toujours indisponible
    monkeypatch.setattr(S, "_history_start", lambda: NOW - timedelta(days=2))
    assert build([site], "IT_MANAGER")["trends"]["status"] == "unavailable"


def test_trends_partial_and_full_counts_new_resolved_reopened(stub_assurance, monkeypatch):
    site = "RPT-TRD1"
    add_device("rpt-trd1-sw", site)
    add_alert("ALT-T-NEW1", site, first_seen=ts(-2))
    add_alert("ALT-T-NEW2", site, first_seen=ts(-3))
    add_alert("ALT-T-RES", site, status="RESOLVED", first_seen=ts(-5), resolved_at=ts(-1))
    add_alert("ALT-T-PREV", site, status="RESOLVED", first_seen=ts(-10), resolved_at=ts(-9))   # période précédente
    add_incident("INC-T-1", 9101, site, created=ts(-2))
    with db.get_conn() as c:
        c.execute("INSERT INTO operational_audit_log (entity_type, entity_id, action, actor, timestamp) "
                  "VALUES ('alert','ALT-T-RES','reopen','system',?)", (ts(-1),))
        c.commit()
    monkeypatch.setattr(S, "_history_start", lambda: NOW - timedelta(days=20))
    t = build([site], "IT_MANAGER")["trends"]
    assert t["status"] == "full"
    ops = t["operations"]
    assert ops["current"]["alerts_new"] == 3 and ops["current"]["alerts_resolved"] == 1
    assert ops["previous"]["alerts_new"] == 1 and ops["previous"]["alerts_resolved"] == 1
    assert ops["current"]["incidents_new"] == 1 and ops["reopened"] >= 1
    monkeypatch.setattr(S, "_history_start", lambda: NOW - timedelta(days=10))               # historique tronqué
    t2 = build([site], "IT_MANAGER")["trends"]
    assert t2["status"] == "partial" and "tronquée" in t2["reason"]


def test_compliance_trend_improved_and_degraded_from_persisted_history(stub_assurance, monkeypatch):
    site = "RPT-TRD2"
    d1 = add_device("rpt-trd2-a", site, ip="10.77.0.41")
    d2 = add_device("rpt-trd2-b", site, ip="10.77.0.42")
    with db.get_conn() as c:
        rows = [(d1, "NAICA-MGMT-001", "FAIL", ts(-12)), (d1, "NAICA-MGMT-001", "PASS", ts(-1)),
                (d2, "NAICA-MGMT-001", "PASS", ts(-12)), (d2, "NAICA-MGMT-001", "FAIL", ts(-1))]
        for dev, pol, st, at in rows:
            c.execute("INSERT INTO policy_evaluation_history (device_id, policy_id, state, reason, at) VALUES (?,?,?,?,?)",
                      (dev, pol, st, "t", at))
        for dev, st in ((d1, "PASS"), (d2, "FAIL")):
            c.execute("""INSERT OR REPLACE INTO policy_evaluations (device_id, policy_id, policy_version, evaluator_version, state,
                         reason, evidence, config_id, stale, details, state_since, evaluated_at)
                         VALUES (?, 'NAICA-MGMT-001', '1', '1', ?, 't', '[]', NULL, 0, '{}', ?, ?)""", (dev, st, ts(-1), ts(-1)))
        c.commit()
    monkeypatch.setattr(S, "_history_start", lambda: NOW - timedelta(days=30))
    comp = build([site])["trends"]["compliance"]
    assert comp["available"] and comp["improved"] == 1 and comp["degraded"] == 1


# ------------------------------------------------------------------ 10. formats & API

def test_html_and_pdf_outputs_and_listing_exposes_audience(stub_assurance, reports_tmp):
    site = "RPT-FMT"
    add_device("rpt-fmt-sw", site)
    data = A.build_audience_report("AUDITOR", sites=[site], now=NOW, include_ai=False)
    html_path = A.save_audience_report("AUDITOR", data=data)
    assert html_path.suffix == ".html" and "Provenance du rapport" in html_path.read_text(encoding="utf-8")
    pdf_path = A.save_audience_report("MANAGEMENT", fmt="pdf", data=A.build_audience_report("MANAGEMENT", sites=[site], now=NOW, include_ai=False))
    try:
        import xhtml2pdf  # noqa: F401
        assert pdf_path.suffix == ".pdf" and pdf_path.read_bytes().startswith(b"%PDF")
    except ImportError:
        assert pdf_path.suffix == ".html"                    # repli documenté : pas de PDF => HTML conservé
    wa_dir = reports_tmp
    assert wa.audience_of_report(html_path.name) == "AUDITOR" and wa.audience_of_report("NAICA_rapport_hebdo_S42_20261019.html") is None
    listed = wa.list_saved_reports(limit=10)
    assert {r["audience"] for r in listed if r["name"] == html_path.name} == {"AUDITOR"} and wa_dir.exists()


def test_audience_normalization_and_api_entrypoint(stub_assurance, reports_tmp):
    assert A.normalize_audience("direction") == "MANAGEMENT" and A.normalize_audience("auditeur") == "AUDITOR"
    assert A.normalize_audience("n_importe_quoi") == "IT_MANAGER" and A.normalize_audience(None, A.OPERATOR) == "OPERATOR"
    site = "RPT-API"
    add_device("rpt-api-sw", site)
    from api import rest
    out = rest._generate_audience_report("operateur", "weekly", "html", [site], False)
    assert out["ok"] and out["audience"] == "OPERATOR" and out["ai_generated"] is False
    assert out["provenance"]["scope"]["sites"] == [site] and (reports_tmp / out["file"]).exists()


def test_failed_section_is_declared_not_guessed(stub_assurance, monkeypatch):
    site = "RPT-FAIL"
    add_device("rpt-fail-sw", site)
    monkeypatch.setattr(S, "_section_notifications", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("table absente")))
    rep = build([site])
    assert "notifications" in rep["provenance"]["failed_sections"]
    assert any("notifications" in l and "aucune valeur n'est déduite" in l for l in rep["provenance"]["known_limitations"])
    assert rep["sections"]["notifications"]["total"] == 0

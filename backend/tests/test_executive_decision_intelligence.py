"""Decision Intelligence (couche DSI) — règles déterministes + contrat API + persona.

Le moteur (`naica.executive.engine`) est pur : les tests lui passent des faits synthétiques, sans base ni réseau.
Les tests d'intégration tournent sur la base temporaire de conftest (jamais data/naica.db) et ne déclenchent aucune sonde WAN.
"""

import pytest
from fastapi.testclient import TestClient

from api.server import app
from api.rest import require_viewer, require_operator, require_admin
from naica import auth as naica_auth
from naica.database import db
from naica.executive import engine as E


def _item(host, site, role, horizon, unknown=None, score=50.0):
    return {"hostname": host, "site": site, "role": role, "horizon": horizon, "score": score,
            "unknown_components": unknown or [], "rationale": [f"{host} rationale"]}


def _facts(**kw):
    base = {"generated_at": "2026-11-15T10:00:00", "sites": {"A": {"trust_state": "AUTHORITATIVE", "has_structural_devices": True}},
            "renewal_items": [], "incidents": [], "cves": [], "gaps": [], "wan": {}, "compliance": {}, "compliance_history": [],
            "tickets": [], "incidents_known": True}
    base.update(kw)
    return base


# ---------------------------------------------------------------- UNKNOWN n'est jamais LOW
def test_unknown_data_never_becomes_low_risk():
    o = E.build_overview(_facts(sites={}, incidents_known=False))
    for dom in ("technology_debt", "cyber", "compliance", "wan_resilience"):
        assert o["risks"][dom]["state"] == "UNKNOWN", dom
    assert o["risks"]["knowledge_quality"]["state"] == "UNKNOWN"
    assert o["state"] == "UNKNOWN"
    assert o["kpis"]["compliance"]["value"] is None and o["kpis"]["wan_links_up"]["value"] is None


def test_unconfirmed_lifecycle_cannot_conclude_low_debt():
    items = [_item("sw1", "A", "access", "monitor"), _item("sw2", "A", "access", "monitor", unknown=["lifecycle_hardware"])]
    r = E.build_overview(_facts(renewal_items=items))
    assert r["renewal"]["to_confirm"] == 1
    assert r["risks"]["technology_debt"]["state"] != "LOW"
    only_unknown = E.build_overview(_facts(renewal_items=[_item("x", "A", "access", "monitor", unknown=["lifecycle_hardware"])]))
    assert only_unknown["risks"]["technology_debt"]["state"] == "UNKNOWN"


# ---------------------------------------------------------------- renouvellement : cœur vs accès
def test_critical_core_lifecycle_produces_decision_candidate():
    o = E.build_overview(_facts(renewal_items=[_item("core1", "A", "core", "immediate"), _item("core2", "A", "core", "immediate")]))
    d = next(x for x in o["decisions"] if x["id"] == "renewal-core:A")
    assert d["decision_required"] and d["decision_class"] == "DECIDE" and d["severity"] == "CRITICAL"
    assert d["affected_assets_count"] == 2 and d["expected_decision"] == "Validation budgétaire"
    assert d["why"]["rule"] and d["why"]["facts"] and d["source_refs"]
    assert o["sites"][0]["executive_state"] == "CRITICAL"
    assert o["decisions"][0]["id"] == "renewal-core:A"        # DECIDE en premier


def test_access_switch_lifecycle_has_lower_priority_than_core():
    items = [_item("acc1", "A", "access", "immediate"), _item("core1", "A", "core", "0-6 months")]
    o = E.build_overview(_facts(renewal_items=items))
    ids = [d["id"] for d in o["decisions"]]
    assert "renewal-core:A" in ids
    core = next(d for d in o["decisions"] if d["id"] == "renewal-core:A")
    wave = next(d for d in o["decisions"] if d["id"] == "renewal-wave:fleet")
    assert not wave["decision_required"]                     # sous le seuil d'arbitrage
    assert E._SEV_RANK[core["severity"]] < E._SEV_RANK[wave["severity"]]
    assert ids.index("renewal-core:A") < ids.index("renewal-wave:fleet")


def test_large_access_wave_requires_capex_arbitration():
    items = [_item(f"acc{i}", "A", "access", "6-12 months") for i in range(E.WAVE_THRESHOLD)]
    o = E.build_overview(_facts(renewal_items=items))
    wave = next(d for d in o["decisions"] if d["id"] == "renewal-wave:fleet")
    assert wave["decision_required"] and wave["expected_decision"] == "Arbitrage CAPEX"


# ---------------------------------------------------------------- CVE
def _cve(app_state, cvss=9.8, role="core", host="core1", resolved=False):
    return {"cve_id": "CVE-X", "cvss": cvss, "applicability": app_state, "resolved": resolved, "hostname": host, "role": role, "site": "A"}


def test_critical_cve_without_applicability_is_not_executive_emergency():
    for st in ("possible", "unknown", None, "legacy", "not_applicable"):
        o = E.build_overview(_facts(cves=[_cve(st)]))
        assert not [d for d in o["decisions"] if d["category"] == "cyber" and d["decision_required"]], st
        assert o["sites"][0]["executive_state"] != "CRITICAL"
        assert o["cyber_exposure"]["critical_applicable"] == 0
    o = E.build_overview(_facts(cves=[_cve("confirmed")]))
    assert [d for d in o["decisions"] if d["id"] == "security-critical-confirmed"][0]["decision_required"]
    assert o["cyber_exposure"]["critical_assets"] == 1 and o["sites"][0]["executive_state"] == "AT_RISK"


def test_cyber_exposure_is_unknown_without_findings():
    assert E.build_overview(_facts())["cyber_exposure"]["state"] == "UNKNOWN"


# ---------------------------------------------------------------- état exécutif ≠ trust_state
@pytest.mark.parametrize("trust,expected", [("LIMITED", "UNKNOWN"), ("UNKNOWN", "UNKNOWN"), ("PARTIAL", "WATCH"), ("AUTHORITATIVE", "STABLE")])
def test_site_with_limited_trust_does_not_display_false_healthy_state(trust, expected):
    assert E.site_executive_state({"trust_state": trust})["state"] == expected


def test_executive_state_diverges_from_trust_state_both_ways():
    known_but_risky = E.site_executive_state({"trust_state": "AUTHORITATIVE", "renewal_urgent_structural": True})
    assert known_but_risky["state"] == "CRITICAL"
    # signal défavorable connu : pas masqué par une connaissance limitée
    assert E.site_executive_state({"trust_state": "LIMITED", "critical_incident": True})["state"] == "CRITICAL"
    assert E.site_executive_state({"trust_state": "AUTHORITATIVE", "wan_state": "unknown"})["state"] == "WATCH"


def test_overall_state_never_stable_when_some_sites_unknown():
    o = E.build_overview(_facts(sites={"A": {"trust_state": "AUTHORITATIVE"}, "B": {"trust_state": "LIMITED"}},
                                wan={"A": [{"operator": "x", "status": "ok"}]}))
    assert o["state"] == "WATCH"
    assert o["kpis"]["sites_nominal"] == {"value": 1, "total": 2, "link": "/direction#sites"}


# ---------------------------------------------------------------- incidents
def _inc(status="OPEN", sev="CRITICAL", kind="core_down", iid="I1"):
    return {"id": iid, "site": "A", "title": "Core down", "kind": kind, "status": status, "severity": sev, "alert_count": 3, "primary_device": "core1"}


def test_resolved_incident_is_removed_from_major_active_incidents():
    o = E.build_overview(_facts(incidents=[_inc("RESOLVED")]))
    assert o["major_incidents"] == [] and not [d for d in o["decisions"] if d["category"] == "incident"]
    o = E.build_overview(_facts(incidents=[_inc("OPEN")]))
    assert len(o["major_incidents"]) == 1 and o["kpis"]["major_incidents"]["value"] == 1


def test_minor_incident_not_listed_and_non_critical_major_needs_no_dsi_action():
    assert E.build_overview(_facts(incidents=[_inc(sev="MEDIUM", kind="port_flap")]))["major_incidents"] == []
    o = E.build_overview(_facts(incidents=[_inc(sev="HIGH", kind="site_isolation")]))
    assert o["major_incidents"][0]["decision"] == E.NO_ACTION
    assert not [d for d in o["decisions"] if d["category"] == "incident"][0]["decision_required"]


# ---------------------------------------------------------------- pas de faux chiffres
def test_no_budget_is_fabricated():
    o = E.build_overview(_facts(renewal_items=[_item("c", "A", "core", "immediate")]))
    assert o["renewal"]["budget_estimate"] is None and o["renewal"]["budget_state"] == "UNAVAILABLE"
    for d in o["decisions"]:
        assert d["budget_estimate"] is None and d["budget_label"] == "Budget estimate unavailable"
        assert d["business_impact"] is None and d["business_impact_state"] == "UNAVAILABLE"


def test_no_deadline_is_fabricated():
    o = E.build_overview(_facts(renewal_items=[_item("c", "A", "core", "immediate")], incidents=[_inc()]))
    assert o["decisions"]
    for d in o["decisions"]:
        assert d["deadline"] is None and d["deadline_state"] == "UNAVAILABLE"


# ---------------------------------------------------------------- inconnu ≠ décision, tendances, WAN, actions
def test_knowledge_gap_has_no_executive_action_by_default():
    o = E.build_overview(_facts(sites={"N": {"trust_state": "LIMITED", "has_structural_devices": False, "open_incidents": 0}},
                                gaps=[{"code": "inv", "site": "N", "message": "Aucun switch Cisco confirmé"}]))
    d = next(x for x in o["decisions"] if x["id"] == "knowledge:N")
    assert not d["decision_required"] and d["executive_action"] == E.NO_ACTION and d["technical_action"]
    assert o["sites"][0]["executive_state"] == "UNKNOWN" and o["sites"][0]["technical_action_required"]


def test_trend_requires_history():
    assert E.compliance_trend([])["state"] == E.NOT_ENOUGH_HISTORY
    assert E.compliance_trend([{"day": "2026-11-10", "avg": 70}, {"day": "2026-11-12", "avg": 90}])["state"] == E.NOT_ENOUGH_HISTORY
    t = E.compliance_trend([{"day": "2026-10-01", "avg": 70}, {"day": "2026-11-01", "avg": 80}])
    assert t["direction"] == "improving"
    tr = E.build_overview(_facts())["trends"]
    assert all(v["state"] == E.NOT_ENOUGH_HISTORY for k, v in tr.items() if k != "compliance")


def test_wan_states():
    assert E.wan_site_state([]) == "unknown"
    assert E.wan_site_state([{"status": "down"}, {"status": "down"}]) == "down"
    assert E.wan_site_state([{"status": "ok"}, {"status": "down"}]) == "degraded"
    o = E.build_overview(_facts(wan={"A": [{"operator": "x", "status": "ok"}, {"operator": "y", "status": "down"}]}))
    d = next(x for x in o["decisions"] if x["id"] == "wan-degraded:A")
    assert not d["decision_required"] and d["executive_action"] == E.NO_ACTION


def test_actions_do_not_invent_blocked_or_progress():
    a = E.build_overview(_facts(tickets=[{"id": "T1", "title": "t", "site": "A", "status": "OPEN", "created_by": "x"}]))["actions"]
    assert a["blocked"] == {"count": None, "state": "NOT_TRACKED"}
    assert a["in_progress"]["count"] == 1 and a["in_progress"]["items"][0]["progress"] is None


def test_priorities_derived_from_decisions_and_sorted_decide_first():
    o = E.build_overview(_facts(renewal_items=[_item("c", "A", "core", "0-6 months")],
                                gaps=[{"code": "g", "site": "A", "message": "m"}], sites={"A": {"trust_state": "PARTIAL"}}))
    assert any(p["id"] == "renewal-core:A" for p in o["priorities"]["90d"])
    classes = [d["decision_class"] for d in o["decisions"]]
    assert classes == sorted(classes, key=lambda c: E._CLASS_RANK[c])


# ---------------------------------------------------------------- API + persona (base temporaire)
@pytest.fixture()
def client():
    for dep in (require_viewer, require_operator, require_admin):
        app.dependency_overrides[dep] = lambda: {"username": "dsi_t", "role": "viewer"}
    yield TestClient(app)
    for dep in (require_viewer, require_operator, require_admin):
        app.dependency_overrides.pop(dep, None)


def test_executive_overview_contract_on_empty_db(client):
    r = client.get("/api/v1/executive/overview?fresh=true")
    assert r.status_code == 200
    o = r.json()
    for k in ("state", "generated_at", "kpis", "decisions", "risks", "priorities", "renewal", "sites", "major_incidents",
              "cyber_exposure", "actions", "trends", "review_export", "watch_sources"):
        assert k in o, k
    assert set(o["priorities"]) == {"30d", "90d", "365d"}
    assert set(o["risks"]) == {"availability", "cyber", "technology_debt", "compliance", "wan_resilience", "knowledge_quality"}
    assert o["risks"]["compliance"]["state"] in E.RISK_LEVELS
    assert client.get("/api/v1/executive/decisions").status_code == 200
    assert client.get("/api/v1/executive/risks").status_code == 200
    assert client.get("/api/v1/executive/renewal").status_code == 200
    assert client.get("/api/v1/executive/sites").status_code == 200
    assert client.get("/api/v1/executive/decisions/nope").status_code == 404


def test_overview_cache_is_visible():
    from naica.executive import facts
    facts.clear_cache()
    assert facts.get_overview()["cache"]["hit"] is False
    assert facts.get_overview()["cache"]["hit"] is True
    assert facts.get_overview(fresh=True)["cache"]["hit"] is False


def test_persona_is_independent_from_role():
    assert naica_auth.home_for_persona("dsi") == "/direction"
    assert naica_auth.home_for_persona("network_operator") == "/"
    assert naica_auth.home_for_persona(None) == "/" and naica_auth.home_for_persona("hacker") == "/"
    assert naica_auth.normalize_persona("DSI") == "dsi" and naica_auth.normalize_persona("root") is None
    assert naica_auth.ROLES == ("viewer", "operator", "admin")          # RBAC inchangé
    assert naica_auth.has_min_role("viewer", "operator") is False        # persona=dsi n'élève aucun droit


def test_persona_persisted_and_returned_at_login():
    name = "dsi_login_t"
    db.create_user(name, naica_auth.hash_password("S3cret!pass-123"), "viewer", "dsi")
    try:
        c = TestClient(app)
        r = c.post("/api/v1/auth/login", json={"username": name, "password": "S3cret!pass-123"})
        assert r.status_code == 200
        j = r.json()
        assert j["role"] == "viewer" and j["persona"] == "dsi" and j["home"] == "/direction"
        me = c.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {j['token']}"}).json()
        assert me["persona"] == "dsi" and me["role"] == "viewer"
        # un viewer-DSI ne peut toujours pas administrer
        assert c.post(f"/api/v1/users/{name}/persona", json={"persona": "dsi"}, headers={"Authorization": f"Bearer {j['token']}"}).status_code == 403
    finally:
        db.delete_user(name) if hasattr(db, "delete_user") else None

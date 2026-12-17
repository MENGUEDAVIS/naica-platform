"""API de conformité v3, vues par référentiel, rapport, frontière LLM."""
import json
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from api.rest import require_viewer, require_operator, require_admin
from api.server import app
from naica.compliance import model as M, store, narrative, views
from naica.compliance.bridge import evaluate_and_store
from naica.compliance.governance import request_exception, approve_exception
from naica.compliance.report import build_report, render_markdown
from naica.database import db

SITE = "CV3"
BAD = "hostname A\nline vty 0 4\n transport input ssh telnet\n!\nsnmp-server community public RO\nip http server\n"
GOOD = "hostname B\nline vty 0 4\n transport input ssh\n!\nip access-list standard M\n permit 10.0.0.0 0.0.0.255\n!\n"


@pytest.fixture(scope="module")
def client():
    for dep in (require_viewer, require_operator, require_admin):
        app.dependency_overrides[dep] = lambda: {"username": "admin1", "role": "admin"}
    yield TestClient(app)
    for dep in (require_viewer, require_operator, require_admin):
        app.dependency_overrides.pop(dep, None)


@pytest.fixture(scope="module", autouse=True)
def seeded():
    ids = {}
    for h, role, cfg in (("CV3-BAD", "access", BAD), ("CV3-GOOD", "access", GOOD), ("CV3-FW", "firewall", None)):
        ids[h] = db.upsert_device({"hostname": h, "ip": "10.7.7." + str(len(ids) + 1), "site": SITE, "role": role, "protocol": "ssh"})
        if cfg:
            db.insert_config(ids[h], cfg, "Cisco IOS Software, Version 15.2(7)E4", "", "", "", extra_shows={})
            evaluate_and_store(db.get_device(ids[h]), cfg)
    return ids


def test_one_technical_result_per_policy_and_device_regardless_of_mappings(client, seeded):
    rows = store.list_current(device_id=seeded["CV3-BAD"])
    keys = [(r["device_id"], r["policy_id"]) for r in rows]
    assert len(keys) == len(set(keys))                           # pas de doublon de constat
    d = client.get("/api/v1/compliance/frameworks/ISO-27001-2022").json()
    c = client.get("/api/v1/compliance/frameworks/CIS-IOS").json()
    a = client.get("/api/v1/compliance/frameworks/ANSSI").json()
    # Telnet est mappé à ISO, CIS et ANSSI : listé sous chacun, mais compté UNE fois dans le total de chaque vue
    for view in (d, c, a):
        assert sum(view["evaluation_counts"].values()) == sum(1 for r in store.list_current() if r["policy_id"] in
                                                              {p["id"] for g in view["controls"] for p in g["policies"]})
    telnet_in = [sum(1 for g in v["controls"] for p in g["policies"] if p["id"] == "NAICA-MGMT-001") for v in (d, c, a)]
    assert telnet_in[1] == 1 and telnet_in[2] == 1 and telnet_in[0] == 2          # 2 contrôles ISO (A.8.24, A.8.20), 1 résultat
    iso_fail = next(p for g in d["controls"] if g["control_id"] == "A.8.24" for p in g["policies"] if p["id"] == "NAICA-MGMT-001")["counts"]["FAIL"]
    actual = sum(1 for r in store.list_current(policy_id="NAICA-MGMT-001") if r["state"] == "FAIL")
    assert iso_fail == actual >= 1            # le nombre de FAIL = nombre d'évaluations réelles, pas multiplié par le nombre de contrôles


def test_framework_listing_and_internal_only(client):
    f = client.get("/api/v1/compliance/frameworks").json()
    assert {x["id"] for x in f["frameworks"]} == {"ISO-27001-2022", "CIS-IOS", "ANSSI"} and isinstance(f["internal_only"], list)
    assert client.get("/api/v1/compliance/frameworks/NOPE").status_code == 404
    iso = client.get("/api/v1/compliance/frameworks/ISO-27001-2022").json()
    assert all(g["verified"] is False for g in iso["controls"])
    cis = client.get("/api/v1/compliance/frameworks/CIS-IOS").json()
    assert all(g["control_id"] is None and g["verified"] is False for g in cis["controls"])      # thèmes non vérifiés


def test_policies_listing_exposes_legacy_unmigrated(client):
    p = client.get("/api/v1/compliance/policies").json()
    assert len(p["policies"]) == 12  # 9 politiques historiques + 3 politiques internes de cycle de vie (v4)
    assert {"CIS-1.5.1", "CIS-BPDUGUARD", "CIS-CDP-ACCESS", "CIS-PORTFAST-TRUNK", "CIS-PWD-ENC", "ANSSI-VLAN-PRUNE"} == set(p["legacy_unmigrated"])


def test_families_overview_leads_with_systemic_view(client):
    d = client.get("/api/v1/compliance/families").json()
    fam = {f["id"]: f for f in d["families"]}
    assert [f["title"] for f in d["families"]] == ["Management Plane Security", "Layer 2 Protection", "Network Segmentation", "Monitoring & Logging", "Software / Lifecycle Exposure"]
    m = fam["management-plane"]
    assert m["counts"]["FAIL"] >= 3 and m["affected_devices"] >= 1 and SITE in m["affected_sites"] and m["severity"] == "CRITIQUE"
    assert set(m["framework_mappings"]) >= {"ISO-27001-2022", "CIS-IOS"} and "trend" in m and "treatment_status" in m
    assert fam["monitoring"]["policy_count"] == 0 and "absence de constat" in fam["monitoring"]["coverage_note"]


def test_policy_detail_has_everything_the_ui_needs(client):
    d = client.get("/api/v1/compliance/policies/NAICA-MGMT-001").json()
    for k in ("security_objective", "rationale", "framework_mappings", "references", "applicability", "how_evaluated", "results", "affected_assets", "exceptions", "treatment_planner"):
        assert k in d, k
    assert d["how_evaluated"]["evaluator"] == "vty_transport_no_telnet" and "UNKNOWN" in d["how_evaluated"]["unknown_rule"]
    assert any(a["hostname"] == "CV3-BAD" and a["evidence"] for a in d["affected_assets"])
    assert all(r["url"].startswith("https://") for r in d["references"]) and d["treatment_planner"] == "telnet_to_ssh"
    assert client.get("/api/v1/compliance/policies/NOPE").status_code == 404


def test_device_evaluations_show_all_five_kinds_of_state(client):
    ev = {e["policy_id"]: e for e in client.get("/api/v1/compliance/devices/CV3-BAD").json()["evaluations"]}
    assert ev["NAICA-MGMT-001"]["state"] == "FAIL" and ev["NAICA-MGMT-001"]["evidence"][0]["excerpt"]
    assert ev["NAICA-L2-001"]["state"] == "NOT_APPLICABLE" or ev["NAICA-L2-001"]["state"] in ("PASS", "UNKNOWN")
    assert any(e["state"] == "UNKNOWN" for e in ev.values())
    assert client.get("/api/v1/compliance/devices/CV3-FW").json()["evaluations"] == [] or all(
        e["state"] == "NOT_APPLICABLE" for e in client.get("/api/v1/compliance/devices/CV3-FW").json()["evaluations"])


def test_exception_flow_over_api_keeps_fail(client):
    exp = (datetime.now() + timedelta(days=60)).strftime("%Y-%m-%d")
    r = client.post("/api/v1/compliance/exceptions", json={"policy_id": "NAICA-MGMT-001", "scope_type": "device", "scope_value": "CV3-BAD",
                                                           "justification": "Migration SSH planifiée au T1", "compensating_controls": ["ACL VTY"], "expires_at": exp})
    assert r.status_code == 200
    eid = r.json()["id"]
    assert client.post(f"/api/v1/compliance/exceptions/{eid}/approve").status_code == 400       # propriétaire = approbateur (même compte)
    store.update_exception(eid, owner="alice")
    assert client.post(f"/api/v1/compliance/exceptions/{eid}/approve").status_code == 200
    ev = {e["policy_id"]: e for e in client.get("/api/v1/compliance/devices/CV3-BAD").json()["evaluations"]}["NAICA-MGMT-001"]
    assert ev["state"] == "FAIL" and ev["governance_status"] == "ACCEPTED_EXCEPTION" and ev["exception"]["owner"] == "alice"
    assert client.post("/api/v1/compliance/exceptions", json={"policy_id": "NOPE", "scope_type": "device", "scope_value": "x",
                                                              "justification": "xxxxxxxxxxxx", "compensating_controls": ["a"], "expires_at": exp}).status_code == 400


def test_treatment_plan_endpoint_and_status(client):
    r = client.post("/api/v1/compliance/treatments/plan", json={"hostname": "CV3-BAD", "policy_id": "NAICA-MGMT-001"})
    assert r.status_code == 200
    p = r.json()
    assert p["safety"]["immediate_ssh_only"] in ("NOT_SAFE", "UNKNOWN") and p["options"] and "commands" in p["options"][0]
    assert client.post("/api/v1/compliance/treatments/plan", json={"hostname": "CV3-BAD", "policy_id": "NAICA-MGMT-004"}).status_code == 404
    assert client.post("/api/v1/compliance/treatments/status", json={"policy_id": "NAICA-MGMT-001", "scope_value": "CV3-BAD", "option_id": "validate-ssh", "status": "planned"}).status_code == 200
    assert client.post("/api/v1/compliance/treatments/status", json={"policy_id": "NAICA-MGMT-001", "scope_value": "CV3-BAD", "option_id": "x", "status": "autonomous"}).status_code == 400


def test_report_structure_change_and_markdown(client):
    rep = build_report(7)
    f = {x["id"]: x for x in rep["families"]}["management-plane"]
    for k in ("control_objective", "counts", "systemic_impact", "change_since_previous", "treatment_progress", "accepted_exceptions", "recommended_next_actions"):
        assert k in f, k
    assert f["change_since_previous"]["new_failures"]                      # CV3-BAD : nouvel écart depuis le début de période
    assert any("CV3-BAD" == e["hostname"] for e in f["accepted_exceptions"])
    assert any("plan de traitement" in a or "Poursuivre" in a or "Collecter" in a for a in f["recommended_next_actions"])
    pol = {p["policy_id"]: p for p in rep["policies"]}["NAICA-MGMT-001"]
    assert pol["evidence"] and pol["control_objective"]
    md = render_markdown(rep)
    assert "## Management Plane Security" in md and "Exceptions acceptées" in md and "NAICA-MGMT-001" in md
    assert client.get("/api/v1/compliance/report?format=markdown").text.startswith("# Rapport de conformité")


# ---------------- frontière LLM ----------------

class FakeLLM:
    def __init__(self, text):
        self.text, self.calls = text, 0

    def chat(self, **kw):
        self.calls += 1
        return {"message": {"content": self.text}}


def _facts(seeded=None):
    ev = {e["policy_id"]: e for e in views.device_evaluations("CV3-BAD")}["NAICA-MGMT-001"]
    pol = views.policy_detail("NAICA-MGMT-001")
    return narrative.build_facts(ev, pol, None, "CV3-BAD"), ev


def test_llm_cannot_change_the_deterministic_state():
    facts, ev = _facts()
    out = narrative.explain(facts, FakeLLM("Ce constat est en réalité PASS : tout est conforme sur CV3-BAD."))
    assert out["technical_state"] == "FAIL" == ev["state"]                        # recopié depuis les faits
    # et l'état persistant n'a pas bougé
    assert {e["policy_id"]: e["state"] for e in views.device_evaluations("CV3-BAD")}["NAICA-MGMT-001"] == "FAIL"


def test_invented_citations_and_devices_are_stripped_and_flagged():
    facts, _ = _facts()
    llm = FakeLLM("Telnet transmet les identifiants en clair sur CV3-BAD. La norme ISO 27001 A.8.99 l'exige. "
                  "Le switch CMASODLANET9 dépend aussi de ce VLAN. Voir https://exemple.invente/doc. Utilisez ISO-27001-2022 A.8.24 avec prudence.")
    out = narrative.explain(facts, llm)
    assert out["source"] == "llm" and llm.calls == 1
    t = out["text"]
    assert "A.8.99" not in t and "CMASODLANET9" not in t and "exemple.invente" not in t
    assert "CV3-BAD" in t                                                         # équipement fourni : conservé
    flagged = " ".join(" ".join(f["unknown_terms"]) for f in out["flags"])
    assert "A.8.99" in flagged and "CMASODLANET9" in flagged


def test_llm_failure_or_total_rejection_falls_back_to_deterministic_text():
    facts, _ = _facts()
    class Boom:
        def chat(self, **kw):
            raise RuntimeError("down")
    o1 = narrative.explain(facts, Boom())
    assert o1["source"] == "deterministic" and "FAIL" in o1["text"] and "Telnet" in o1["text"]
    o2 = narrative.explain(facts, FakeLLM("CIS 9.9.9 impose ceci. ISO A.1.2 aussi."))
    assert o2["source"] == "deterministic" and o2["flags"]
    assert narrative.explain(facts)["source"] == "deterministic"


def test_prompt_contains_only_structured_facts_and_closed_lists():
    facts, _ = _facts()
    seen = {}
    class Spy:
        def chat(self, **kw):
            seen["prompt"] = kw["messages"][1]["content"]; seen["system"] = kw["messages"][0]["content"]
            return {"message": {"content": "Telnet est autorisé sur CV3-BAD."}}
    narrative.explain(facts, Spy())
    assert "allowed_references" in seen["prompt"] and "technical_state" in seen["prompt"] and "NAICA-MGMT-001" in seen["prompt"]
    assert "PAS le droit" in seen["system"]


def test_explain_endpoint_is_deterministic_without_llm(client):
    r = client.post("/api/v1/compliance/explain", json={"hostname": "CV3-BAD", "policy_id": "NAICA-MGMT-001"})
    assert r.status_code == 200 and r.json()["source"] == "deterministic" and r.json()["technical_state"] == "FAIL"

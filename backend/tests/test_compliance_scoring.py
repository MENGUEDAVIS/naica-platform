from naica.compliance import scoring as sc
from naica.analyze.cis_engine import RULES

W = {k: v["weight"] for k, v in RULES.items()}
ALL = list(RULES)


def outcomes(fail=(), na=(), accepted=()):
    return {r: ("ACCEPTED" if r in accepted else "FAIL" if r in fail else "NOT_APPLICABLE" if r in na else "PASS") for r in ALL}


def test_old_formula_saturated_new_one_discriminates():
    many = sc.compute(outcomes(fail=ALL[:12]), W)["score"]
    nearly_all = sc.compute(outcomes(fail=ALL[:14]), W)["score"]
    assert many > nearly_all >= 0                    # l'ancienne formule donnait 0 aux deux
    assert sc.compute(outcomes(), W)["score"] == 100


def test_unmeasured_rules_leave_the_denominator_and_lower_coverage():
    r = sc.compute({"CIS-3.2.1": "PASS", "CIS-1.5.2": "UNKNOWN", "CIS-1.5.3": "ERROR"}, W, total_rules=len(RULES))
    assert r["score"] == 100 and r["coverage_pct"] == int(round(100 / len(RULES)))
    assert sc.compute({"CIS-1.5.2": "UNKNOWN"}, W)["score"] is None          # rien de mesuré ⇒ pas de note inventée


def test_accepted_exception_raises_governed_score_but_never_the_technical_one():
    base = outcomes(fail=["CIS-2.1.1", "ANSSI-R15"])
    acc = outcomes(accepted=["CIS-2.1.1", "ANSSI-R15"])
    a, b = sc.compute(base, W), sc.compute(acc, W)
    assert b["score"] == 100 and b["technical"] == a["technical"] == a["score"] < 100
    assert b["accepted_weight"] == W["CIS-2.1.1"] + W["ANSSI-R15"]


def test_axes_are_scored_separately():
    r = sc.compute(outcomes(fail=["CIS-3.2.1", "CIS-1.5.2"]), W)
    assert r["architecture"] == 100 and r["system"] < 100


def test_trunk_rules_not_applicable_without_trunk():
    assert sc.classify_rule_outcome("CIS-2.1.1", "FAIL", has_trunk=False) == "NOT_APPLICABLE"
    assert sc.classify_rule_outcome("CIS-3.2.1", "FAIL", has_trunk=False) == "FAIL"
    assert sc.classify_rule_outcome("CIS-2.1.1", "FAIL", has_trunk=True, accepted=True) == "ACCEPTED"
    assert sc.classify_rule_outcome("CIS-2.1.1", "PASS", has_trunk=True, accepted=True) == "PASS"   # seule une non-conformité s'accepte


def test_fleet_summary_ignores_unmeasured_devices():
    s = sc.fleet_summary([{"score": 80, "technical": 80, "architecture": 90, "system": 70}, {"score": None}])
    assert s["score"] == 80 and s["unmeasured"] == 1


def test_stale_evidence_is_excluded_symmetrically():
    fresh = sc.compute({"CIS-3.2.1": "PASS", "CIS-1.5.2": "FAIL"}, W)["score"]
    with_stale = sc.compute({"CIS-3.2.1": "PASS", "CIS-1.5.2": "FAIL", "CIS-1.5.3": "STALE", "CIS-1.3.1": "STALE"}, W, total_rules=len(RULES))
    assert with_stale["score"] == fresh and with_stale["coverage_pct"] < 100


def test_fleet_scope_exception_matches_every_device_and_stays_governed():
    from naica.compliance import governance as g
    exc = [{"id": 1, "policy_id": "NAICA-L2-001", "status": "approved", "scope_type": "fleet", "scope_value": "*", "owner": "a",
            "approved_by": "b", "approved_at": "2026-11-01 00:00:00", "expires_at": "2099-01-01 00:00:00", "justification": "x" * 12,
            "compensating_controls": ["acl"]}]
    r = g.governance_for({"hostname": "ANY", "site": "S", "role": "access"}, "NAICA-L2-001", "FAIL", exc)
    assert r["governance_status"] == "ACCEPTED_EXCEPTION" and r["technical_status"] == "FAIL"
    assert g.governance_for({"hostname": "ANY"}, "NAICA-L2-001", "PASS", exc)["governance_status"] == "NONE"


def test_score_breakdown_route(tmp_path, monkeypatch):
    from naica.database import db
    from api import rest
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "b.db")
    db.init_db()
    did = db.upsert_device({"hostname": "D1", "ip": "10.0.0.1", "site": "S", "role": "access"})
    db.insert_compliance_score(did, "S", 60, technical_score=50, architecture_score=70, system_score=40, coverage_pct=80)
    out = rest.compliance_score_breakdown()
    assert out["score"] == 60 and out["technical"] == 50 and out["architecture"] == 70 and out["system"] == 40 and out["coverage_pct"] == 80

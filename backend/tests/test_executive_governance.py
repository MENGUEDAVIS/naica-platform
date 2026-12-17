import pytest
from naica.executive.engine import build_overview
from naica.executive.governance import ExecutivePolicy


def facts(count, threshold=None):
    out = {"generated_at": "2026-11-16T12:00:00", "renewal_items": [
        {"hostname": f"SW{i}", "site": "S", "role": "access", "horizon": "6-12 months", "unknown_components": []}
        for i in range(count)]}
    if threshold is not None:
        out["governance_policy"] = {"renewal_wave_threshold": threshold}
    return out


def wave(payload):
    return next(d for d in payload["decisions"] if d["id"] == "renewal-wave:fleet")


def test_historical_boundary_is_preserved():
    assert not wave(build_overview(facts(9)))["decision_required"]
    decision = wave(build_overview(facts(10)))
    assert decision["decision_required"]
    assert decision["governance_rule"]["source"] == "internal_governance_policy"
    assert decision["governance_rule"]["business_criticality"] == "UNKNOWN"


def test_explicit_policy_changes_boundary_explainably():
    decision = wave(build_overview(facts(4, 4)))
    assert decision["decision_required"]
    assert decision["governance_rule"]["configurable_parameters"] == {"renewal_wave_threshold": 4}
    assert "4" in decision["governance_rule"]["rationale"]


@pytest.mark.parametrize("value", (0, -1, True, "10", 2.5))
def test_invalid_threshold_rejected(value):
    with pytest.raises(ValueError):
        ExecutivePolicy(value)

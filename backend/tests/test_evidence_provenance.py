from datetime import datetime, timedelta
import pytest
from naica.assurance.provenance import EvidenceFact, SourceType, legacy_source_type

NOW = datetime(2026, 11, 16, 12)


def test_inference_never_becomes_observation_with_high_confidence():
    fact = EvidenceFact("core", SourceType.INFERRED, "role_rule", NOW, 1.0, NOW + timedelta(hours=1))
    assert fact.to_dict(NOW)["source_type"] == "INFERRED"
    assert fact.freshness(NOW) == "CURRENT"


def test_stale_value_is_retained():
    fact = EvidenceFact("up", SourceType.OBSERVED, "icmp:1", NOW - timedelta(days=1), .9, NOW - timedelta(hours=1))
    assert fact.to_dict(NOW)["value"] == "up"
    assert fact.freshness(NOW) == "STALE"


@pytest.mark.parametrize("confidence", (-.1, 1.1, float("nan"), float("inf"), True))
def test_invalid_confidence_is_rejected(confidence):
    with pytest.raises(ValueError):
        EvidenceFact("v", SourceType.DECLARED, "inventory", confidence=confidence)


def test_unknown_is_never_a_healthy_value():
    with pytest.raises(ValueError):
        EvidenceFact("healthy")
    assert EvidenceFact().to_dict(NOW)["value"] is None


def test_confirmed_legacy_state_does_not_prove_observation():
    assert legacy_source_type("confirmed") == SourceType.UNKNOWN
    assert legacy_source_type("confirmed", "EXTERNAL") == SourceType.EXTERNAL


def test_future_timestamp_is_not_fresh():
    fact = EvidenceFact("v", SourceType.EXTERNAL, "vendor", NOW + timedelta(hours=1), .8, NOW + timedelta(days=1))
    assert fact.freshness(NOW) == "UNKNOWN"

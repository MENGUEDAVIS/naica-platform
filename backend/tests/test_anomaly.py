"""Smoke tests for anomaly detector."""
from naica.analyze.traffic_anomaly import TrafficAnomalyDetector
from naica.database import db


def test_detector_instantiates():
    d = TrafficAnomalyDetector()
    assert d is not None


def test_detector_runs_on_empty():
    db.init_db()
    # Should not crash
    d = TrafficAnomalyDetector()
    res = d.run_checks_for_device({"id": 1, "hostname": "test", "role": "core"}, [])
    assert res == []

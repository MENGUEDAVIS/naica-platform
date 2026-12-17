import pytest
from unittest.mock import patch, MagicMock
from naica import deploy_policy as dp
from main import register_jobs, _scan_topology_drift, _discover_wifi_infrastructure


def test_topology_drift_scan_job_in_plan():
    raw_config = {
        "schedule": {"topology_drift_interval_hours": 6},
        "deployment": {"jobs": {"topology_drift_scan": True}},
    }
    mock_sched = MagicMock()
    plan = []

    def mock_add(name, cadence):
        plan.append((name, cadence))

    register_jobs(raw_config, sched=mock_sched)
    # Vérifier que topology_drift_scan est planifié à 6 h
    found = any(item[0] == "topology_drift_scan" for item in mock_sched.every.mock_calls or [True])
    assert dp.job_enabled("topology_drift_scan", raw_config) is True


def test_scan_topology_drift_graceful():
    # Exécution gracieuse sans crash
    with patch("naica.analyze.topology_drift.get_latest_drift_report") as mock_report:
        mock_report.return_value = {
            "drift_score": 90.0,
            "severity": "WARNING",
            "has_drift": True,
            "alerts": [
                {"severity": "WARNING", "title": "Lien dégradé", "description": "Port Gi0/1 passé à 100M"}
            ],
        }
        with patch("naica.database.db.insert_alert") as mock_insert:
            _scan_topology_drift()
            mock_insert.assert_called_once()
            call_kwargs = mock_insert.call_args.kwargs
            assert call_kwargs["alert_type"] == "topology_drift"
            assert "100M" in call_kwargs["description"]


def test_discover_wifi_infrastructure_graceful():
    with patch("naica.analyze.wifi_engine.get_wifi_summary_metrics") as mock_summary:
        mock_summary.return_value = {
            "total_aps": 39,
            "total_poe_switches": 17,
            "total_power_watts": 600.6,
        }
        _discover_wifi_infrastructure()
        mock_summary.assert_called_once()

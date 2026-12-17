"""Politique de déploiement RC2 : profil d'exécution, effets externes OFF par défaut, IA profil A, cadence WAN sûre.

Aucun réseau, aucun envoi : les travaux ne sont jamais exécutés, seulement planifiés (ou non).
"""

import sys
from pathlib import Path

import pytest
import schedule
import yaml

from naica import deploy_policy as dp

BACKEND = Path(__file__).resolve().parent.parent

# Réglages « historiques dangereux » : tout est actif, cadence WAN à 1 min, IA distante, envois réels.
LEGACY_UNSAFE = {
    "collection": {"ping_interval_minutes": 2, "snmp_interval_minutes": 5, "config_interval_hours": 6},
    "schedule": {"auto_collect": True, "daily_report_enabled": True, "weekly_report_enabled": True,
                 "monthly_report_enabled": True, "line_weather_times": ["08:00", "17:00"],
                 "opennms_sync_minutes": 15, "wan_probe_minutes": 1},
    "notifications": {"glpi": {"enabled": True, "auto_ticket_monthly": True}},
    "reports": {"daily": {"include_llm_summary": True}},
    "ollama": {"base_url": "https://ollama.com", "enabled": True},
}


@pytest.fixture
def main_mod(monkeypatch):
    """`main.py` importé sans lancer quoi que ce soit ; aucun travail n'est appelé."""
    sys.path.insert(0, str(BACKEND))
    import main
    for name in [n for n in dir(main) if n.startswith("job_")]:
        monkeypatch.setattr(main, name, lambda *a, **k: pytest.fail("un travail a été EXÉCUTÉ pendant la planification"))
    return main


def _names(plan):
    return {n.split(":")[0] for n, _ in plan}


def test_all_external_effects_default_off():
    for e in dp.EXTERNAL_EFFECTS:
        assert dp.external_effect(e, {}) is False and dp.external_effect(e, LEGACY_UNSAFE) is False
    # seule la valeur booléenne vraie active ; ni "true" textuel ni 1
    assert dp.external_effect("reports_mail", {"deployment": {"external_effects": {"reports_mail": "true"}}}) is False
    assert dp.external_effect("reports_mail", {"deployment": {"external_effects": {"reports_mail": True}}}) is True


def test_default_profile_schedules_only_approved_internal_jobs(main_mod):
    plan = main_mod.register_jobs(LEGACY_UNSAFE, schedule.Scheduler())
    names = _names(plan)
    assert names == {"fleet_ping", "snmp_poll", "wan_probe", "cleanup", "executive_snapshot", "wal_checkpoint",
                     "topology_drift_scan"}
    for forbidden in ("line_weather", "daily_report", "weekly_report", "monthly_report", "audience_report",
                      "opennms_sync", "auto_collect"):
        assert forbidden not in names, forbidden


def test_wan_probe_cadence_has_a_safe_floor(main_mod):
    assert dp.wan_probe_minutes({"schedule": {"wan_probe_minutes": 1}}) == 5
    assert dp.wan_probe_minutes({"schedule": {"wan_probe_minutes": 0}}) == 5
    assert dp.wan_probe_minutes({"schedule": {"wan_probe_minutes": "x"}}) == 5
    assert dp.wan_probe_minutes({"schedule": {"wan_probe_minutes": 15}}) == 15
    assert dp.wan_probe_minutes({}) == dp.SAFE_WAN_PROBE_MINUTES == 5
    plan = dict(main_mod.register_jobs(LEGACY_UNSAFE, schedule.Scheduler()))
    assert plan["wan_probe"] == "5 min"        # configuré à 1 min, relevé au plancher


def test_external_job_needs_profile_and_effect_and_legacy_flag(main_mod):
    raw = {**LEGACY_UNSAFE, "deployment": {"external_effects": {"reports_mail": True}, "jobs": {"daily_report": True}}}
    names = _names(main_mod.register_jobs(raw, schedule.Scheduler()))
    assert "daily_report" in names and "weekly_report" not in names     # chaque travail est activé individuellement
    raw2 = {**LEGACY_UNSAFE, "schedule": {**LEGACY_UNSAFE["schedule"], "daily_report_enabled": False},
            "deployment": {"external_effects": {"reports_mail": True}, "jobs": {"daily_report": True}}}
    assert "daily_report" not in _names(main_mod.register_jobs(raw2, schedule.Scheduler()))   # l'ancien drapeau reste un veto


def test_disabled_jobs_are_not_registered_at_all(main_mod):
    sched = schedule.Scheduler()
    main_mod.register_jobs({"deployment": {"jobs": {"fleet_ping": False, "snmp_poll": False, "wan_probe": False,
                                                    "cleanup": False, "executive_snapshot": False, "wal_checkpoint": False,
                                                    "topology_drift_scan": False}}}, sched)
    assert sched.jobs == []


def test_delivery_is_mock_unless_explicitly_activated(monkeypatch):
    from naica.notify import policy_engine
    from naica.operational import tickets
    monkeypatch.delenv("NAICA_NOTIFICATIONS_DELIVERY", raising=False)
    monkeypatch.delenv("NAICA_TICKETING_DELIVERY", raising=False)
    raw = {}
    monkeypatch.setattr(policy_engine, "load_settings", lambda: type("S", (), {"raw": lambda self: raw})())
    assert policy_engine.delivery_mode() == "mock"              # variable d'environnement ABSENTE : sûr quand même
    assert tickets.ticketing_config(raw)["delivery_mode"] == "mock"
    raw.update({"deployment": {"external_effects": {"notifications_live": True, "ticketing_live": True}}})
    assert policy_engine.delivery_mode() == "live"
    assert tickets.ticketing_config({**raw, "ticketing": {"delivery_mode": "smtp"}})["delivery_mode"] == "smtp"
    monkeypatch.setenv("NAICA_NOTIFICATIONS_DELIVERY", "mock")
    assert policy_engine.delivery_mode() == "mock"              # l'environnement peut toujours FORCER mock


def test_ai_profile_a_is_default_and_disables_every_llm_path(monkeypatch):
    from naica import llm_client
    raw = {"ollama": {"base_url": "https://ollama.com", "enabled": True}}
    monkeypatch.setattr(llm_client, "load_settings", lambda: type("S", (), {"raw": lambda self: raw})())
    monkeypatch.setattr(llm_client, "ollama", object())
    assert dp.ai_profile(raw) == "A"
    assert llm_client.is_enabled() is False and llm_client.get_client() is None
    info = llm_client.provider_info()
    assert info["enabled"] is False and info["disabled_by_policy"] is True and info["deployment_profile"] == "A"
    assert "politique de déploiement" in info["status_label"] and "cassée" not in info["status_label"]


def test_ai_profile_b_needs_remote_approval_for_a_remote_provider(monkeypatch):
    from naica import llm_client
    base = {"ollama": {"base_url": "https://ollama.com", "enabled": True}, "deployment": {"ai_profile": "B"}}
    monkeypatch.setattr(llm_client, "ollama", object())
    monkeypatch.setattr(llm_client, "load_settings", lambda: type("S", (), {"raw": lambda self: base})())
    assert llm_client.is_enabled() is False                      # B sans approbation de la frontière de données
    base["deployment"]["external_effects"] = {"remote_ai": True}
    assert llm_client.is_enabled() is True
    local = {"ollama": {"base_url": "http://localhost:11434", "enabled": True}, "deployment": {"ai_profile": "B"}}
    monkeypatch.setattr(llm_client, "load_settings", lambda: type("S", (), {"raw": lambda self: local})())
    assert llm_client.is_enabled() is True                       # fournisseur local : la donnée ne quitte pas le réseau


def test_runtime_profile_gates_threads(monkeypatch):
    from naica.runtime import OperationalRuntime
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.delenv("NAICA_RUNTIME_ENABLED", raising=False)
    off = {"deployment": {"jobs": {"outbox_worker": False, "operational_evaluator": False}}}
    import config.loader as loader
    monkeypatch.setattr(loader, "load_settings", lambda: type("S", (), {"raw": lambda self: off})())
    rt = OperationalRuntime()
    assert rt.start() is False and rt._threads == {} and rt.started_at is None


def test_runtime_profile_matrix_is_machine_readable_and_complete():
    table = dp.runtime_profile_table()
    needed = {"outbox_worker", "operational_evaluator", "fleet_ping", "wan_probe", "snmp_poll", "opennms_sync",
              "fortigate_collection", "line_weather", "daily_report", "weekly_report", "monthly_report",
              "audience_reports", "notification_dispatch", "ticket_retry", "cleanup", "wal_maintenance"}
    assert needed <= {r["COMPONENT"] for r in table}
    for r in table:
        assert {"COMPONENT", "ENABLED_INITIAL", "CADENCE", "SIDE_EFFECT", "OWNER", "KILL_SWITCH"} <= set(r)
    by = {r["COMPONENT"]: r for r in table}
    for c in ("line_weather", "daily_report", "weekly_report", "monthly_report", "audience_reports",
              "notification_dispatch", "ticket_retry", "remote_ai", "opennms_sync", "fortigate_collection"):
        assert by[c]["ENABLED_INITIAL"] is False, c


def test_shipped_example_settings_are_production_safe():
    d = yaml.safe_load((BACKEND / "config" / "settings.example.yaml").read_text(encoding="utf-8"))
    assert d["schedule"]["wan_probe_minutes"] >= 5 and d["schedule"]["auto_collect"] is False
    assert not d["schedule"]["line_weather_times"]
    for k in ("daily_report_enabled", "weekly_report_enabled", "monthly_report_enabled"):
        assert d["schedule"][k] is False, k
    for period in ("daily", "weekly", "monthly"):
        assert d["reports"][period]["include_llm_summary"] is False
    assert d["notifications"]["glpi"]["auto_ticket_monthly"] is False
    assert d["ticketing"]["auto_create"]["enabled"] is False and d["ticketing"]["delivery_mode"] == "mock"
    assert d["deployment"]["ai_profile"] == "A"
    assert all(v is False for v in d["deployment"]["external_effects"].values())
    assert set(d["deployment"]["external_effects"]) == set(dp.EXTERNAL_EFFECTS)


def test_ready_exposes_ai_policy_without_failing_readiness():
    import asyncio
    import json
    from api import server
    body = json.loads(asyncio.run(server.ready()).body)
    ai = body["checks"]["ai"]
    assert ai["profile"] == "A" and ai["disabled_by_policy"] is True and ai["active"] is False


def test_smtp_and_teams_are_blocked_without_explicit_activation(monkeypatch):
    """Dernier garde-fou : aucune socket SMTP, aucun POST Teams sans effet externe activé (même config « complète »)."""
    from naica.notify import mail_notifier, teams_notifier
    opened = []
    monkeypatch.setattr(mail_notifier.smtplib, "SMTP", lambda *a, **k: opened.append(a) or pytest.fail("socket SMTP ouverte"))
    monkeypatch.setattr(teams_notifier.requests, "post", lambda *a, **k: pytest.fail("POST Teams émis"))
    settings = {"notifications": {"mail": {"smtp_host": "smtp.invalid", "from_addr": "n@x.invalid"},
                                  "teams": {"enabled": True, "webhook_url": "https://hook.invalid"}}}
    assert mail_notifier._send_smtp("s", "b", ["a@x.invalid"], settings) is False
    monkeypatch.setattr(teams_notifier, "load_settings", lambda: type("S", (), {"raw": lambda self: settings})())
    assert teams_notifier.send_teams_alert({"severity": "CRITIQUE"}) is False
    assert teams_notifier.send_teams_summary("t", ["l"]) is False
    assert teams_notifier.send_line_weather_card({"counts": {}}) is False
    assert opened == []

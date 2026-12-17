"""E2E (MOCK transport): localized outage -> alert -> canonical alert -> outbox -> notification policy -> audited delivery.

Real structures end to end; only the transports are replaced. No mail, Teams or GLPI request can leave this test: the SMTP and
webhook functions raise if they are ever reached.
"""
import json
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace
import pytest

from naica import outage_alerting as oa
from naica.database import db
from tests.test_outage_rca import campus, FRESH
from tests.purity_support import forbid_network_io

T0 = datetime(2026, 11, 16, 14, 0, 0)
HOSTS = ["FW", "NET1", "NET2", "NET3", "A1", "A2", "A3", "A4", "AP1", "SRV1"]
SETTINGS = {"notifications": {"mail": {"recipients_critical": ["noc@example.invalid"], "smtp_host": "smtp.invalid", "from_addr": "n@example.invalid"},
                              "teams": {"enabled": False}},
            "ticketing": {"enabled": False}, "deployment": {}}


@pytest.fixture
def world(tmp_path, monkeypatch, forbid_network_io):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "e2e.db")
    db.init_db()
    for i, h in enumerate(HOSTS):
        db.upsert_device({"hostname": h, "ip": "10.0.0.%d" % (i + 1), "site": "Bonaberi", "role": "core" if h.startswith("NET") else "access", "protocol": "none"})
    st = json.loads(json.dumps(SETTINGS))
    monkeypatch.setattr("naica.notify.policy_engine.load_settings", lambda: SimpleNamespace(raw=lambda: st))
    monkeypatch.setenv("NAICA_NOTIFICATIONS_DELIVERY", "mock")
    def boom(*a, **k):
        raise AssertionError("a real transport was reached")
    monkeypatch.setattr("naica.notify.mail_notifier._send_smtp", boom)
    monkeypatch.setattr("naica.notify.teams_notifier.send_teams_summary", boom)
    from naica.operational import notification_seam
    notification_seam.clear_subscribers()
    yield st
    notification_seam.clear_subscribers()


def run_outage(down):
    def topo(site):
        t = campus(**{h: True for h in down})
        for n in t["nodes"]:
            n["last_ping"] = FRESH
        return t
    for h in HOSTS:
        db.set_device_ping_result(h, h not in down)
    return oa.evaluate(now=T0, cfg={**oa.DEFAULTS, "confirm_cycles": 1}, topology_fn=topo)


def drain():
    from naica.events.worker import AssuranceOutboxWorker
    from naica.operational.downstream import register_downstream
    from naica.operational import legacy_adapter
    legacy_adapter.ingest_legacy_alerts()
    w = AssuranceOutboxWorker(worker_id="e2e-" + uuid.uuid4().hex[:6], base_backoff_seconds=0.0)
    register_downstream(w)
    total = 0
    for _ in range(8):
        r = w.poll_and_process()
        total += r["claimed_count"]
        if not r["claimed_count"]:
            break
    return total


def audit_rows():
    with db.get_conn() as c:
        return [dict(r) for r in c.execute("SELECT entity_id, channel, status, recipient, subject, event_type FROM notification_audit_log")]


def test_localized_outage_reaches_a_mock_notification_with_an_audit_row(world):
    assert run_outage(["NET2", "A1", "AP1"])["alerts_opened"] == 1
    assert drain() >= 1
    rows = audit_rows()
    assert rows, "the HAUTE outage alert produced no notification decision at all"
    assert {r["status"] for r in rows} == {"SENT_MOCK"} and all(r["event_type"] == "AlertOpened" for r in rows)
    assert any("Panne localisée sur Bonaberi : NET2" in r["subject"] for r in rows)


def test_mock_delivery_is_idempotent_across_worker_cycles(world):
    run_outage(["NET2", "A1", "AP1"])
    drain()
    first = len(audit_rows())
    drain()
    assert len(audit_rows()) == first


def test_live_cannot_be_reached_without_the_explicit_deployment_flag(world, monkeypatch):
    from naica.notify import policy_engine
    monkeypatch.setenv("NAICA_NOTIFICATIONS_DELIVERY", "live")           # the environment alone is never enough
    assert policy_engine.delivery_mode() == "mock"
    world["deployment"] = {"external_effects": {"notifications_live": True}}
    assert policy_engine.delivery_mode() == "live"                       # explicit flag + env: live would be allowed...
    monkeypatch.setenv("NAICA_NOTIFICATIONS_DELIVERY", "mock")
    assert policy_engine.delivery_mode() == "mock"                       # ...and the env can still force mock


def test_channel_report_never_sends_and_distinguishes_not_configured_mock_and_live(world):
    from naica.notify.validation import channel_report
    from config.loader import load_settings
    with db.get_conn() as c:
        rep = channel_report(c, world)["channels"]
        assert rep["email"]["status"] == "NOT_VALIDATED" and rep["glpi"]["status"] == "NOT_CONFIGURED"
    run_outage(["NET2", "A1", "AP1"]); drain()
    with db.get_conn() as c:
        rep = channel_report(c, world)
        assert rep["channels"]["email"]["status"] == "MOCK_OK" and rep["channels"]["email"]["last_mock_ok"]
        assert rep["live_validation"] == "NOT_VALIDATED"                 # a mock delivery never counts as live
        c.execute("INSERT INTO notification_audit_log (notification_type,entity_id,channel,recipient,subject,status,sent_at) VALUES ('alert','x','mail','a','s','SENT','2099-01-01 00:00:00')")
        c.execute("INSERT INTO notification_audit_log (notification_type,entity_id,channel,recipient,subject,status,sent_at) VALUES ('alert','y','mail','a','s','FAILED','2099-02-01 00:00:00')")
        assert channel_report(c, world)["channels"]["email"]["status"] == "LIVE_FAILED"           # last live attempt failed
        c.execute("INSERT INTO notification_audit_log (notification_type,entity_id,channel,recipient,subject,status,sent_at) VALUES ('alert','z','mail','a','s','SENT','2099-03-01 00:00:00')")
        assert channel_report(c, world)["channels"]["email"]["status"] == "LIVE_OK"
    world["ticketing"] = {"enabled": True, "recipient": "glpi@example.invalid"}
    with db.get_conn() as c:
        assert channel_report(c, world)["channels"]["glpi"]["status"] == "NOT_VALIDATED"


def test_validation_route_is_read_only(world, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from api.rest import router, require_viewer
    from tests.purity_support import logical_db_snapshot
    monkeypatch.setattr("config.loader.load_settings", lambda: SimpleNamespace(raw=lambda: world))
    app = FastAPI(); app.include_router(router)
    app.dependency_overrides[require_viewer] = lambda: {"username": "t", "role": "viewer"}
    before = logical_db_snapshot(db.DB_PATH)
    body = TestClient(app).get("/api/v1/notifications/validation").json()
    assert set(body["channels"]) == {"email", "glpi"} and body["live_validation"] == "NOT_VALIDATED"
    assert logical_db_snapshot(db.DB_PATH) == before


def test_the_outage_policy_is_added_once_and_a_deleted_one_is_never_recreated(world):
    from naica.database import db as _db
    with _db.get_conn() as c:
        assert c.execute("SELECT COUNT(*) FROM notification_policies WHERE id='default-localized-outage'").fetchone()[0] == 1
        p = c.execute("SELECT min_severity, allow_quiet_hours_override, channels_json, events_json FROM notification_policies WHERE id='default-localized-outage'").fetchone()
        assert (p[0], p[1]) == ("HAUTE", 1) and json.loads(p[2]) == ["mail", "teams"] and json.loads(p[3]) == ["AlertOpened", "AlertReopened"]
        c.execute("DELETE FROM notification_policies WHERE id='default-localized-outage'")
    _db.init_db()                                                         # a restart must not resurrect an operator's deletion
    with _db.get_conn() as c:
        assert c.execute("SELECT COUNT(*) FROM notification_policies WHERE id='default-localized-outage'").fetchone()[0] == 0


def test_flapping_alone_does_not_notify_it_is_below_the_threshold(world):
    from naica.persistence.repositories.state_history import StateHistoryRepository
    host = db.get_device_by_hostname("NET2")
    repo = StateHistoryRepository()
    for i, up in enumerate([False, True, False, True, False]):
        repo.record_transitions([{"device_id": host["id"], "hostname": "NET2", "site": "Bonaberi", "is_online": up,
                                  "previous_online": None if i == 0 else (not up)}], now=(T0 - timedelta(minutes=30 - i)).strftime("%Y-%m-%d %H:%M:%S"))
    out = run_outage([])
    assert out["alerts_opened"] == 1
    drain()
    assert audit_rows() == []                                             # MOYENNE: recorded as an alert, not pushed to people


def test_a_flapping_outage_cannot_spam_people_the_policy_bounds_it_per_channel(world):
    """Spam bound, measured with simulated time: 3 hours of AlertReopened every 5 minutes for the same alert must notify at most once per
    30-minute dedup window per channel. AlertOpened and AlertReopened are distinct events, each with its own window."""
    from naica.notify.policy_engine import dispatch_operational_alert_notification
    from naica.operational import queries, legacy_adapter
    assert run_outage(["NET2", "A1", "AP1"])["alerts_opened"] == 1
    legacy_adapter.ingest_legacy_alerts()
    alert = next(a for a in queries.list_alerts(None) if a["finding_type"] == "legacy_site_outage")
    start = datetime(2026, 11, 17, 12, 0, 0)
    sent = {"AlertOpened": 0, "AlertReopened": 0}
    for step in range(37):                                           # 0 .. 180 min, every 5 minutes
        for ev in ("AlertOpened", "AlertReopened"):
            res = dispatch_operational_alert_notification(alert, mock_mode=True, now=start + timedelta(minutes=5 * step), event_type=ev)
            if res["dispatched"]:
                sent[ev] += len(res["channels"])
    # The window is inclusive at its boundary (a send at minute 0 still blocks minute 30), so with 5-minute steps the next send is at minute 35:
    # sends at 0, 35, 70, 105, 140, 175 = 6 per event type per channel over 3 h.
    assert sent == {"AlertOpened": 2 * 6, "AlertReopened": 2 * 6}
    assert sum(sent.values()) == 24                                   # 148 candidate messages (74 dispatches x 2 channels) -> 24 sent: 84% suppressed

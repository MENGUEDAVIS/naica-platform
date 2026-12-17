"""Journal des transitions de ping : contrat SQLite/PostgreSQL, intermittence, intégration au ping, route."""
import os
from datetime import datetime
import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient

from naica.analyze.outage_rca import detect_flapping
from naica.database import db
from naica.persistence import engine as eng
from naica.persistence.repositories.state_history import StateHistoryRepository

PG_URL = os.environ.get("NAICA_PG_TEST_URL")
NOW = datetime(2026, 11, 16, 14, 0, 0)


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=pytest.mark.skipif(not PG_URL, reason="NAICA_PG_TEST_URL not set"))])
def repo(request, tmp_path, monkeypatch):
    if request.param == "sqlite":
        monkeypatch.setattr(db, "DB_PATH", tmp_path / "h.db")
        db.init_db()
        return StateHistoryRepository(eng.sqlite_engine(db.DB_PATH))
    engine = eng.postgres_engine(PG_URL)
    with engine.begin() as c:
        c.execute(sa.text("DROP SCHEMA public CASCADE"))
        c.execute(sa.text("CREATE SCHEMA public"))
    eng.metadata().create_all(engine)
    return StateHistoryRepository(engine)


def obs(host, online, prev, site="Bonaberi"):
    return {"device_id": 1, "hostname": host, "site": site, "is_online": online, "previous_online": prev, "latency_ms": 1.5}


def test_only_transitions_and_first_observation_are_written(repo):
    assert repo.record_transitions([obs("A", True, True), obs("B", False, True), obs("C", True, None)], now="2026-11-16 13:00:00") == 2
    rows = {r["hostname"]: r for r in repo.timeline("Bonaberi", 24, now=NOW)}
    assert set(rows) == {"B", "C"}
    assert (rows["B"]["state"], rows["B"]["previous_state"]) == ("DOWN", "UP")
    assert (rows["C"]["state"], rows["C"]["previous_state"]) == ("UP", None)


def test_timeline_window_site_filter_and_order(repo):
    repo.record_transitions([obs("A", False, True)], now="2026-11-16 10:00:00")
    repo.record_transitions([obs("A", True, False)], now="2026-11-16 12:00:00")
    repo.record_transitions([obs("Z", False, True, site="Beach")], now="2026-11-16 12:30:00")
    got = repo.timeline("Bonaberi", 24, now=NOW)
    assert [r["state"] for r in got] == ["UP", "DOWN"]            # newest first
    assert repo.timeline("Bonaberi", 1, now=NOW) == []              # outside the 1 h window
    assert [r["hostname"] for r in repo.timeline(None, 24, now=NOW)] == ["Z", "A", "A"]


def _flap(host, stamps):
    rows, state = [], "DOWN"
    for i, s in enumerate(stamps):
        rows.append({"hostname": host, "site": "Bonaberi", "changed_at": s, "state": state,
                     "previous_state": "UP" if state == "DOWN" else "DOWN"})
        state = "UP" if state == "DOWN" else "DOWN"
    return rows


def test_flapping_needs_enough_recent_transitions():
    ev = _flap("NET2", ["2026-11-16 13:05:00", "2026-11-16 13:15:00", "2026-11-16 13:30:00", "2026-11-16 13:45:00"])
    ev += _flap("CALM", ["2026-11-16 13:30:00", "2026-11-16 13:40:00"])
    ev += _flap("OLD", ["2026-11-16 08:00:00", "2026-11-16 08:05:00", "2026-11-16 08:10:00", "2026-11-16 08:15:00"])
    ev.append({"hostname": "BASELINE", "site": "S", "changed_at": "2026-11-16 13:50:00", "state": "UP", "previous_state": None})
    out = detect_flapping(ev, NOW)
    assert [(f["hostname"], f["transitions"], f["last_state"]) for f in out] == [("NET2", 4, "UP")]


def test_ping_cycle_journals_transitions_and_survives_journal_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "p.db")
    db.init_db()
    db.upsert_device({"hostname": "NET2", "ip": "10.0.0.2", "site": "Bonaberi", "role": "core"})
    from naica.collect import ping_checker
    answers = {"up": True}
    monkeypatch.setattr(ping_checker, "ping_ip", lambda ip, **k: {"up": answers["up"], "latency_ms": 2.0 if answers["up"] else None})
    ping_checker.ping_all_devices()                       # first observation: baseline UP
    ping_checker.ping_all_devices()                       # no change: nothing written
    answers["up"] = False
    ping_checker.ping_all_devices()                       # UP -> DOWN
    hist = StateHistoryRepository().timeline("Bonaberi", 24)
    assert [(h["state"], h["previous_state"]) for h in hist] == [("DOWN", "UP"), ("UP", None)]
    monkeypatch.setattr(StateHistoryRepository, "record_transitions", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    answers["up"] = True
    res = ping_checker.ping_all_devices()                 # journal failure must never break the ping cycle
    assert res["online"] == 1 and db.get_device_by_hostname("NET2")["is_online"] == 1


def test_state_history_route(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "r.db")
    db.init_db()
    from api.rest import router, require_viewer
    app = FastAPI(); app.include_router(router)
    app.dependency_overrides[require_viewer] = lambda: {"username": "t", "role": "viewer"}
    client = TestClient(app)
    assert client.get("/api/v1/sites/Bonaberi/state-history").json()["state"] == "NO_DATA"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    repo = StateHistoryRepository()
    for i, st in enumerate([False, True, False, True, False]):
        repo.record_transitions([obs("NET2", st, None if i == 0 else (not st))], now=now)
    body = client.get("/api/v1/sites/Bonaberi/state-history").json()
    assert body["count"] == 5 and body["flapping"][0]["hostname"] == "NET2" and body["flapping"][0]["transitions"] == 4

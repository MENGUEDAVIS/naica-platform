"""Outbox emit: the sqlite3 path and the SQLAlchemy path write identical rows (sequence included), inside the caller's transaction."""
import os
import sqlite3
import pytest
import sqlalchemy as sa

from naica.database import db
from naica.events.envelope import build_event
from naica.events.outbox import emit_outbox_event
from naica.persistence import engine as eng
from naica.persistence.uow import Unit

PG_URL = os.environ.get("NAICA_PG_TEST_URL")
SKIP = {"id", "event_id", "recorded_at", "correlation_id"}


def events():
    out = []
    for agg, n in (("T1", 3), ("T2", 2)):
        for i in range(n):
            out.append(build_event(event_type="TicketDeliveryRequested", aggregate_type="ticket", aggregate_id=agg, site="Bonaberi" if i % 2 else None,
                                   occurred_at="2026-11-17 10:00:0%d" % i, actor="operator", actor_type="human", payload={"ticket_id": agg, "n": i, "é": "ü"}))
    return out


def rows(engine):
    t = eng.table("assurance_outbox")
    with engine.connect() as c:
        return [{k: (v.isoformat(sep=" ") if hasattr(v, "isoformat") else v) for k, v in r._mapping.items() if k not in SKIP}
                for r in c.execute(sa.select(t).order_by(t.c.aggregate_id, t.c.sequence_num))]


def test_sqlite3_path_and_sqlalchemy_path_write_identical_rows(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "a.db"); db.init_db()
    raw = sqlite3.connect(db.DB_PATH)
    for ev in events():
        emit_outbox_event(raw, ev)
    raw.commit(); raw.close()
    legacy = rows(eng.sqlite_engine(db.DB_PATH))
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "b.db"); db.init_db()
    e = eng.sqlite_engine(db.DB_PATH)
    with Unit(engine=e) as u:
        for ev in events():
            emit_outbox_event(u.sc, ev)
    new = rows(e)
    assert legacy == new and [r["sequence_num"] for r in new] == [1, 2, 3, 1, 2]


def test_emit_participates_in_the_callers_transaction_in_shared_mode(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "c.db"); db.init_db()
    raw = sqlite3.connect(db.DB_PATH)
    with Unit(raw) as u:                                              # SA writes + the legacy raw emit, ONE transaction
        emit_outbox_event(u.sc, events()[0])
        emit_outbox_event(u.target, events()[1])
    assert raw.execute("SELECT COUNT(*) FROM assurance_outbox").fetchone()[0] == 2
    assert [r[0] for r in raw.execute("SELECT sequence_num FROM assurance_outbox ORDER BY id")] == [1, 2]    # sequence sees both paths
    raw.rollback()
    assert raw.execute("SELECT COUNT(*) FROM assurance_outbox").fetchone()[0] == 0                          # the caller's rollback removed both
    raw.close()


@pytest.mark.skipif(not PG_URL, reason="NAICA_PG_TEST_URL not set")
def test_same_rows_on_postgresql(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "d.db"); db.init_db()
    le = eng.sqlite_engine(db.DB_PATH)
    with Unit(engine=le) as u:
        for ev in events():
            emit_outbox_event(u.sc, ev)
    lite = rows(le)
    pg = eng.postgres_engine(PG_URL)
    with pg.begin() as c:
        c.execute(sa.text("DROP SCHEMA public CASCADE")); c.execute(sa.text("CREATE SCHEMA public"))
    eng.metadata().create_all(pg)
    with Unit(engine=pg) as u:
        for ev in events():
            emit_outbox_event(u.sc, ev)
    assert rows(pg) == lite

"""Unit of work: SQLAlchemy code must be able to share the CALLER's sqlite3 transaction without ever ending it."""
import sqlite3
import pytest
import sqlalchemy as sa

from naica.database import db
from naica.persistence import engine as eng
from naica.persistence.uow import Unit


@pytest.fixture
def path(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "uow.db")
    db.init_db()
    return db.DB_PATH


def raw_conn(path):
    return sqlite3.connect(path)


def count(path):
    c = sqlite3.connect(path)
    try:
        return c.execute("SELECT COUNT(*) FROM operational_audit_log").fetchone()[0]
    finally:
        c.close()


def insert(sc, tag):
    t = eng.table("operational_audit_log")
    sc.execute(sa.insert(t).values(entity_type="x", entity_id=tag, action="a", actor="u", timestamp="2026-01-01 00:00:00"))


def test_shared_mode_writes_live_in_the_callers_transaction_and_follow_its_rollback(path):
    raw = raw_conn(path)
    with Unit(raw) as u:
        insert(u.sc, "r1")
    assert count(path) == 0                                            # not committed by the unit: another connection sees nothing
    assert raw.execute("SELECT COUNT(*) FROM operational_audit_log").fetchone()[0] == 1     # but visible in the caller's own transaction
    raw.rollback()
    assert raw.execute("SELECT COUNT(*) FROM operational_audit_log").fetchone()[0] == 0     # caller's rollback discards it
    raw.close()


def test_shared_mode_follows_the_callers_commit_and_mixes_with_raw_statements(path):
    raw = raw_conn(path)
    raw.execute("INSERT INTO operational_audit_log (entity_type, entity_id, action, actor, timestamp) VALUES ('x','raw','a','u','2026-01-01 00:00:00')")
    with Unit(raw) as u:
        insert(u.sc, "sa")                                             # SA insert between two raw statements, same transaction
    raw.execute("INSERT INTO operational_audit_log (entity_type, entity_id, action, actor, timestamp) VALUES ('x','raw2','a','u','2026-01-01 00:00:00')")
    assert count(path) == 0
    raw.commit()
    assert count(path) == 3
    raw.close()


def test_closing_the_unit_never_closes_commits_or_rolls_back_the_callers_connection(path):
    raw = raw_conn(path)
    raw.execute("INSERT INTO operational_audit_log (entity_type, entity_id, action, actor, timestamp) VALUES ('x','pending','a','u','2026-01-01 00:00:00')")
    with Unit(raw) as u:
        u.sc.execute(sa.text("SELECT 1")).scalar()
    for _ in range(3):                                                # repeated units on the same connection
        with Unit(raw) as u:
            insert(u.sc, "again")
    assert raw.execute("SELECT COUNT(*) FROM operational_audit_log").fetchone()[0] == 4      # pending work survived: no inert-rollback loss
    raw.commit(); raw.close()
    assert count(path) == 4


def test_an_exception_inside_a_shared_unit_does_not_roll_back_by_itself(path):
    raw = raw_conn(path)
    with pytest.raises(RuntimeError):
        with Unit(raw) as u:
            insert(u.sc, "boom")
            raise RuntimeError("x")
    assert raw.execute("SELECT COUNT(*) FROM operational_audit_log").fetchone()[0] == 1      # the owner decides, not the unit
    raw.rollback(); raw.close()


def test_unit_commit_commits_the_callers_connection_explicitly(path):
    raw = raw_conn(path)
    with Unit(raw) as u:
        insert(u.sc, "c")
        u.commit()                                                     # legacy functions committed at this point
    assert count(path) == 1
    raw.close()


def test_own_transaction_mode_commits_on_success_and_rolls_back_on_error(path):
    with Unit(engine=eng.sqlite_engine(path)) as u:
        insert(u.sc, "ok")
    assert count(path) == 1
    with pytest.raises(RuntimeError):
        with Unit(engine=eng.sqlite_engine(path)) as u:
            insert(u.sc, "bad")
            raise RuntimeError("x")
    assert count(path) == 1
    with Unit(engine=eng.sqlite_engine(path)) as u:                   # intermediate commit keeps earlier work even if a later step fails
        insert(u.sc, "step1"); u.commit()
        insert(u.sc, "step2")
    assert count(path) == 3


def test_target_is_the_raw_connection_when_shared_and_the_sa_connection_otherwise(path):
    raw = raw_conn(path)
    with Unit(raw) as u:
        assert u.target is raw
    with Unit(engine=eng.sqlite_engine(path)) as u:
        assert u.target is u.sc
    with eng.sqlite_engine(path).connect() as sc:
        with Unit(sc) as u:
            assert u.target is sc and u.sc is sc
    raw.close()

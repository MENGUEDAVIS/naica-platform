"""Device repository contract: identical behaviour on SQLite and PostgreSQL (PostgreSQL needs NAICA_PG_TEST_URL)."""
import os
import pytest
import sqlalchemy as sa

from naica.database import db
from naica.persistence import engine as eng, migrate, schema
from naica.persistence.repositories.devices import DeviceRepository

PG_URL = os.environ.get("NAICA_PG_TEST_URL")


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=pytest.mark.skipif(not PG_URL, reason="NAICA_PG_TEST_URL not set"))])
def repo(request, tmp_path, monkeypatch):
    if request.param == "sqlite":
        monkeypatch.setattr(db, "DB_PATH", tmp_path / "contract.db")
        db.init_db()
        return DeviceRepository(eng.sqlite_engine(db.DB_PATH))
    engine = eng.postgres_engine(PG_URL)
    with engine.begin() as c:
        c.execute(sa.text("DROP SCHEMA public CASCADE"))
        c.execute(sa.text("CREATE SCHEMA public"))
    eng.metadata().create_all(engine)
    return DeviceRepository(engine)


def test_upsert_returns_stable_id_and_updates_in_place(repo):
    a = repo.upsert({"hostname": "SW1", "ip": "10.0.0.1", "site": "S1", "role": "access"})
    b = repo.upsert({"hostname": "SW1", "ip": "10.0.0.9", "site": "S2"})
    assert a == b
    row = repo.get(a)
    assert (row["ip"], row["site"]) == ("10.0.0.9", "S2")  # ip/site always overwritten


def test_sticky_fields_survive_a_null_update(repo):
    i = repo.upsert({"hostname": "SW1", "ip": "1.1.1.1", "site": "S", "model": "M1", "note": "keep", "last_seen": "2026-01-01 00:00:00"})
    repo.upsert({"hostname": "SW1", "ip": "1.1.1.1", "site": "S", "model": None, "note": None, "last_seen": None})
    row = repo.get(i)
    assert (row["model"], row["note"], row["last_seen"]) == ("M1", "keep", "2026-01-01 00:00:00")
    repo.upsert({"hostname": "SW1", "ip": "1.1.1.1", "site": "S", "model": "M2"})
    assert repo.get(i)["model"] == "M2"


def test_booleans_surface_as_integers_not_bools(repo):
    i = repo.upsert({"hostname": "SW1", "ip": "1.1.1.1", "site": "S", "is_reachable": True, "is_online": False, "snmp_enabled": 1})
    row = repo.get(i)
    for col, want in (("is_reachable", 1), ("is_online", 0), ("snmp_enabled", 1)):
        assert row[col] == want and type(row[col]) is int, col
    assert row["requires_jump"] is None  # unknown stays NULL, never coerced to 0


def test_default_protocol_and_timestamps_come_from_the_schema(repo):
    i = repo.upsert({"hostname": "SW1", "ip": "1.1.1.1", "site": "S"})
    row = repo.get(i)
    assert row["protocol"] == "telnet" and row["created_at"] and len(row["created_at"]) == 19


def test_check_and_ping_results(repo):
    repo.upsert({"hostname": "SW1", "ip": "1.1.1.1", "site": "S", "model": "M1"})
    repo.set_check_result("SW1", True, model=None, ios_version="15.2", is_online=True, now="2026-02-02 10:00:00")
    row = repo.get_by_hostname("SW1")
    assert (row["is_reachable"], row["is_online"], row["model"], row["ios_version"], row["last_seen"]) == (1, 1, "M1", "15.2", "2026-02-02 10:00:00")
    repo.set_check_result("SW1", False, now="2026-02-02 11:00:00")
    assert repo.get_by_hostname("SW1")["last_seen"] is None  # legacy contract: unreachable check clears last_seen
    repo.set_ping_result("SW1", False, 12.5, now="2026-02-02 12:00:00")
    row = repo.get_by_hostname("SW1")
    assert (row["is_online"], row["ping_latency_ms"], row["last_ping"]) == (0, 12.5, "2026-02-02 12:00:00")


def test_list_filters_and_ordering(repo):
    repo.upsert({"hostname": "B", "ip": "1", "site": "S2", "is_reachable": True})
    repo.upsert({"hostname": "A", "ip": "2", "site": "S2", "is_reachable": False})
    repo.upsert({"hostname": "C", "ip": "3", "site": "S1", "is_reachable": True})
    assert [d["hostname"] for d in repo.list()] == ["C", "A", "B"]
    assert [d["hostname"] for d in repo.list(site="S2")] == ["A", "B"]
    assert [d["hostname"] for d in repo.list(reachable_only=True)] == ["C", "B"]


def test_rename_and_delete(repo):
    repo.upsert({"hostname": "JMP", "ip": "9", "site": "S"})
    repo.upsert({"hostname": "SW1", "ip": "1", "site": "S", "jump_host_hostname": "JMP"})
    out = repo.rename("JMP", "JUMP2")
    assert out["unchanged"] is False and repo.get_by_hostname("JMP") is None
    assert repo.get_by_hostname("SW1")["jump_host_hostname"] == "JUMP2"
    with pytest.raises(ValueError, match="existe déjà"):
        repo.rename("SW1", "JUMP2")
    with pytest.raises(ValueError, match="introuvable"):
        repo.rename("nope", "x")
    assert repo.delete("SW1") is True and repo.delete("SW1") is False


def test_failed_transaction_rolls_back_cleanly(repo):
    repo.upsert({"hostname": "SW1", "ip": "1", "site": "S"})
    with pytest.raises(Exception):
        with eng.transaction(repo._engine) as conn:
            conn.execute(sa.update(eng.table("devices")).values(site="CHANGED"))
            raise RuntimeError("boom")
    assert repo.get_by_hostname("SW1")["site"] == "S"

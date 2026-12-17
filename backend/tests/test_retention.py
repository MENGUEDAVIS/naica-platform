"""Retention policy: configurable, batched, isolated per table, observable. Disposable DB only."""
import sqlite3
from datetime import datetime, timedelta

import pytest

from naica import retention
from naica.database import db

NOW = datetime(2026, 11, 16, 12, 0, 0)


def ts(days=0, hours=0):
    return (NOW - timedelta(days=days, hours=hours)).strftime("%Y-%m-%d %H:%M:%S")


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "retention.db")
    db.init_db()
    c = sqlite3.connect(db.DB_PATH)
    yield c
    c.close()


def _wan(c, when, n=1):
    for _ in range(n):
        c.execute("INSERT INTO wan_probes (probed_at, site, operator) VALUES (?,?,?)", (when, "S1", "op"))
    c.commit()


def test_defaults_and_overrides():
    assert retention.load_policy({})["wan_raw_days"] == 7
    p = retention.load_policy({"retention": {"wan_raw_days": 3, "snmp_raw_days": "x", "flows_raw_hours": -1}})
    assert p["wan_raw_days"] == 3
    assert p["snmp_raw_days"] == 14 and p["flows_raw_hours"] == 72  # invalid values keep the default


def test_purges_only_expired_rows(conn):
    _wan(conn, ts(days=8), 3)
    _wan(conn, ts(days=6), 2)
    res = retention.run_retention(conn, retention.load_policy({}), now=NOW)
    assert res["tables"]["wan_probes"]["deleted"] == 3
    assert conn.execute("SELECT COUNT(*) FROM wan_probes").fetchone()[0] == 2


def test_policy_is_configurable(conn):
    _wan(conn, ts(days=2), 4)
    retention.run_retention(conn, retention.load_policy({"retention": {"wan_raw_days": 1}}), now=NOW)
    assert conn.execute("SELECT COUNT(*) FROM wan_probes").fetchone()[0] == 0


def test_batching_and_resumption(conn):
    _wan(conn, ts(days=30), 25)
    res = retention.run_retention(conn, retention.load_policy({}), now=NOW, batch=10, max_batches=2)
    assert res["tables"]["wan_probes"]["deleted"] == 20  # bounded pass
    res = retention.run_retention(conn, retention.load_policy({}), now=NOW, batch=10, max_batches=2)
    assert res["tables"]["wan_probes"]["deleted"] == 5   # resumed
    assert conn.execute("SELECT COUNT(*) FROM wan_probes").fetchone()[0] == 0


def test_dry_run_deletes_nothing_and_logs_nothing(conn):
    _wan(conn, ts(days=30), 3)
    res = retention.run_retention(conn, retention.load_policy({}), now=NOW, dry_run=True)
    assert res["tables"]["wan_probes"]["deleted"] == 3 and res["tables"]["wan_probes"]["status"] == "dry_run"
    assert conn.execute("SELECT COUNT(*) FROM wan_probes").fetchone()[0] == 3
    assert conn.execute("SELECT COUNT(*) FROM retention_runs").fetchone()[0] == 0


def test_failure_is_isolated_per_table(conn):
    _wan(conn, ts(days=30), 2)
    conn.execute("DROP TABLE snmp_metrics")           # snmp rule now targets a missing table: skipped
    conn.execute("DROP TABLE flows")
    conn.execute("CREATE TABLE flows (id INTEGER PRIMARY KEY, other TEXT)")  # wrong columns => SQL error
    conn.commit()
    res = retention.run_retention(conn, retention.load_policy({}), now=NOW)
    assert res["tables"]["flows"]["status"] == "error" and res["errors"] == 1
    assert res["tables"]["wan_probes"]["deleted"] == 2           # earlier table purged
    assert res["tables"]["config_observations"]["status"] == "ok"  # later table still processed


def test_run_is_observable(conn):
    _wan(conn, ts(days=30), 2)
    retention.run_retention(conn, retention.load_policy({}), now=NOW)
    row = conn.execute("SELECT rows_deleted, status FROM retention_runs WHERE table_name='wan_probes'").fetchone()
    assert row == (2, "ok")


def test_protected_tables_are_never_purged(conn):
    covered = {r.table for r in retention.RULES}
    # Décision R4 : compliance/outbox/ledger sont purgés AVEC garde-fous (voir RULES.guard) ; l'audit, lui, jamais.
    for protected in ("operational_audit_log", "alerts", "cve_findings", "configs", "devices", "validation_records",
                      "chat_sessions", "inventory_drift_findings"):
        assert protected not in covered
    guarded = {r.table: r.guard for r in retention.RULES}
    assert guarded["assurance_outbox"] and "processed" in guarded["assurance_outbox"]
    assert guarded["assurance_processed_events"]


def test_expired_sessions_are_purged_valid_kept(conn):
    cols = [r[1] for r in conn.execute("PRAGMA table_info(sessions)")]
    assert "expires_at" in cols
    conn.execute("INSERT INTO sessions (token, username, expires_at) VALUES ('old','u',?)", (ts(days=1),))
    conn.execute("INSERT INTO sessions (token, username, expires_at) VALUES ('new','u',?)",
                 ((NOW + timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S"),))
    conn.commit()
    retention.run_retention(conn, retention.load_policy({}), now=NOW)
    assert [r[0] for r in conn.execute("SELECT token FROM sessions")] == ["new"]


def test_migration_is_idempotent(conn):
    assert conn.execute("SELECT 1 FROM schema_migrations WHERE version='0006_retention_runs_v1'").fetchone()
    db.init_db()
    assert conn.execute("SELECT COUNT(*) FROM schema_migrations WHERE version='0006_retention_runs_v1'").fetchone()[0] == 1


def test_storage_endpoint_is_admin_only_and_read_only(conn, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from api.rest import router, require_admin, require_viewer
    from tests.purity_support import logical_db_snapshot
    conn.close()
    retention_conn = sqlite3.connect(db.DB_PATH)
    _wan(retention_conn, ts(days=30), 2)
    retention.run_retention(retention_conn, retention.load_policy({}), now=NOW)
    retention_conn.close()
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)
    assert client.get("/api/v1/system/storage").status_code == 401
    app.dependency_overrides[require_admin] = lambda: {"username": "a", "role": "admin"}
    app.dependency_overrides[require_viewer] = lambda: {"username": "a", "role": "admin"}
    before = logical_db_snapshot(db.DB_PATH)
    resp = client.get("/api/v1/system/storage")
    body = resp.json()
    assert resp.status_code == 200, body
    assert logical_db_snapshot(db.DB_PATH) == before
    assert body["db_engine"] == "sqlite" and body["db_bytes"] > 0 and "wal_bytes" in body
    assert body["retention"]["covered_tables"]["wan_probes"]["last_run"]["status"] == "ok"
    assert body["prometheus_health"] == "NOT_EVALUATED"


# ---- R4 : chat 30 jours + garde-fous outbox ----

def test_chat_30_days_keeps_recent_and_active_sessions(conn):
    conn.execute("INSERT INTO chat_sessions (id, username, title, created_at) VALUES (1,'u','old',?)", (ts(days=40),))
    conn.execute("INSERT INTO chat_sessions (id, username, title, created_at) VALUES (2,'u','active',?)", (ts(days=40),))
    conn.execute("INSERT INTO chat_sessions (id, username, title, created_at) VALUES (3,'u','new',?)", (ts(days=2),))
    for sid, when in ((1, ts(days=35)), (2, ts(days=35)), (2, ts(days=1)), (3, ts(days=2))):
        conn.execute("INSERT INTO chat_messages (session_id, role, content, created_at) VALUES (?,?,?,?)", (sid, "user", "x", when))
    conn.commit()
    retention.run_retention(conn, now=NOW)
    msgs = conn.execute("SELECT session_id FROM chat_messages ORDER BY session_id").fetchall()
    assert msgs == [(2,), (3,)]                       # le vieux message de la session 2 part, son message récent reste
    assert [r[0] for r in conn.execute("SELECT id FROM chat_sessions ORDER BY id")] == [2, 3]


def test_outbox_only_processed_is_purged(conn):
    for i, status in enumerate(("processed", "pending", "failed", "dead_letter")):
        conn.execute("INSERT INTO assurance_outbox (event_id, event_type, aggregate_type, aggregate_id, correlation_id, payload_json, "
                     "metadata_json, occurred_at, recorded_at, processing_status) VALUES (?,?,?,?,?,?,?,?,?,?)",
                     ("e%d" % i, "t", "a", "1", "c", "{}", "{}", ts(days=200), ts(days=200), status))
    conn.commit()
    retention.run_retention(conn, now=NOW)
    assert [r[0] for r in conn.execute("SELECT processing_status FROM assurance_outbox ORDER BY id")] == ["pending", "failed", "dead_letter"]

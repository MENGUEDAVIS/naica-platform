"""Unit tests for pg_compat.py and live FastAPI smoke tests against PostgreSQL."""

from __future__ import annotations

import os
import pytest
from fastapi.testclient import TestClient

from naica.database import db
from naica.database.pg_compat import PgRow, translate_sqlite_sql


# ---------------------------------------------------------------------------
# Unit tests: PgRow
# ---------------------------------------------------------------------------


def test_pgrow_sqlite_row_semantics():
    row = PgRow(["id", "hostname", "is_reachable", "site"], [42, "SW-CORE-01", True, "Douala"])
    assert row[0] == 42
    assert row[-1] == "Douala"
    assert row[1:3] == ("SW-CORE-01", 1)
    assert row["hostname"] == "SW-CORE-01"
    assert row["is_reachable"] == 1  # bool normalized to 0/1 int
    assert "hostname" in row
    assert "SW-CORE-01" in row
    assert "missing" not in row
    assert row.keys() == ("id", "hostname", "is_reachable", "site")
    assert dict(row) == {"id": 42, "hostname": "SW-CORE-01", "is_reachable": 1, "site": "Douala"}
    assert list(row) == [42, "SW-CORE-01", 1, "Douala"]
    assert len(row) == 4
    with pytest.raises(KeyError):
        _ = row["does_not_exist"]


# ---------------------------------------------------------------------------
# Unit tests: translate_sqlite_sql
# ---------------------------------------------------------------------------


def test_translate_placeholders_and_percent_escaping():
    sql = "SELECT * FROM devices WHERE hostname LIKE '%core%' AND note = 'why?' AND site = ? AND role = ?"
    out = translate_sqlite_sql(sql)
    assert "LIKE '%%core%%'" in out
    assert "note = 'why?'" in out  # ? inside string literal untouched
    assert "site = %s AND role = %s" in out


def test_translate_insert_or_ignore():
    sql = "INSERT OR IGNORE INTO wan_links (id, name) VALUES (?, ?)"
    out = translate_sqlite_sql(sql)
    assert out == "INSERT INTO wan_links (id, name) VALUES (%s, %s) ON CONFLICT DO NOTHING"


def test_translate_insert_or_replace_with_pk():
    sql = "INSERT OR REPLACE INTO sessions (token, username, role, created_at, expires_at) VALUES (?, ?, ?, ?, ?)"
    out = translate_sqlite_sql(sql)
    assert out.startswith("INSERT INTO sessions (token, username, role, created_at, expires_at) VALUES (%s, %s, %s, %s, %s)")
    assert "ON CONFLICT (token) DO UPDATE SET" in out
    assert "username = EXCLUDED.username" in out
    assert "token = EXCLUDED.token" not in out


def test_translate_pragma_table_info_and_other_pragmas():
    ti = translate_sqlite_sql("PRAGMA table_info(devices)")
    assert "information_schema.columns" in ti
    assert "table_name = 'devices'" in ti
    assert "ordinal_position - 1" in ti

    noop = translate_sqlite_sql("PRAGMA foreign_keys = ON")
    assert noop == "SELECT 1 WHERE FALSE"

    ic = translate_sqlite_sql("PRAGMA integrity_check")
    assert "'ok'" in ic


def test_translate_sqlite_master():
    sql = "SELECT name FROM sqlite_master WHERE type='table' AND name='devices'"
    out = translate_sqlite_sql(sql)
    assert "information_schema.tables" in out
    assert "table_schema = 'public'" in out


def test_translate_datetime_expressions():
    assert "TO_CHAR(NOW(), 'YYYY-MM-DD HH24:MI:SS')" in translate_sqlite_sql("SELECT datetime('now')")
    assert "TO_CHAR(NOW() - INTERVAL '7 days', 'YYYY-MM-DD HH24:MI:SS')" in translate_sqlite_sql(
        "SELECT * FROM alerts WHERE created_at >= datetime('now', '-7 days')"
    )
    assert "TO_CHAR(NOW() - INTERVAL '48 hours', 'YYYY-MM-DD HH24:MI:SS')" in translate_sqlite_sql(
        "SELECT * FROM configs WHERE collected_at >= datetime('now', '-48 hours')"
    )


def test_translate_autoincrement():
    sql = "CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT)"
    out = translate_sqlite_sql(sql)
    assert "SERIAL PRIMARY KEY" in out
    assert "AUTOINCREMENT" not in out


def test_translate_boolean_comparisons_and_operational_alerts_safety():
    q1 = translate_sqlite_sql("SELECT * FROM findings f WHERE COALESCE(f.is_resolved, 0) = 0")
    assert "COALESCE(f.is_resolved, FALSE) = FALSE" in q1

    q2 = translate_sqlite_sql("UPDATE devices SET is_reachable = 0 WHERE hostname = ?")
    assert "is_reachable = FALSE" in q2

    # alerts.notified_mail is BOOLEAN
    q3 = translate_sqlite_sql("SELECT * FROM alerts WHERE notified_mail = 0 AND is_acked = 0")
    assert "notified_mail = FALSE" in q3 and "is_acked = FALSE" in q3

    # operational_alerts.notified_mail is INTEGER — must stay 0!
    q4 = translate_sqlite_sql("SELECT * FROM operational_alerts WHERE notified_mail = 0")
    assert "notified_mail = 0" in q4


# ---------------------------------------------------------------------------
# Live PostgreSQL smoke tests against migrated persistent `naica` DB
# ---------------------------------------------------------------------------

LIVE_PG_URL = os.environ.get(
    "NAICA_PG_LIVE_SMOKE_URL",
    "postgresql+psycopg://naica:naica_pg_local@127.0.0.1:5435/naica",
)


def _pg_reachable(url: str) -> bool:
    try:
        import sqlalchemy as sa

        eng = sa.create_engine(url)
        with eng.connect() as c:
            n = c.execute(
                sa.text("SELECT count(*) FROM information_schema.tables WHERE table_schema='public'")
            ).scalar()
        eng.dispose()
        return bool(n and n > 0)
    except Exception:
        return False


@pytest.mark.skipif(not _pg_reachable(LIVE_PG_URL), reason="Migrated local PostgreSQL DB not reachable")
class TestLivePostgresEndpoints:
    @pytest.fixture(autouse=True)
    def enable_postgres(self, monkeypatch):
        monkeypatch.setenv("NAICA_DB_BACKEND", "postgres")
        monkeypatch.setenv("NAICA_ALLOW_PROD_POSTGRES", "true")
        monkeypatch.setenv("NAICA_PG_URL", LIVE_PG_URL)

    def test_pg_compat_direct_queries(self):
        assert db.is_postgres() is True
        with db.get_conn() as conn:
            cols = [r[1] for r in conn.execute("PRAGMA table_info(devices)").fetchall()]
            assert "hostname" in cols and "ip" in cols

            tbls = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            assert "devices" in tbls and "alerts" in tbls

            row = conn.execute("SELECT id, hostname, is_reachable FROM devices LIMIT 1").fetchone()
            assert row is not None
            assert row["hostname"] == row[1]
            assert row["is_reachable"] in (0, 1, None)

    def test_fastapi_endpoints_against_postgres(self, monkeypatch):
        from api.server import app
        from naica import auth as naica_auth

        monkeypatch.setattr(
            naica_auth,
            "resolve_session",
            lambda _tok: {"username": "smoke_admin", "role": "admin"},
        )
        client = TestClient(app)
        endpoints = [
            "/api/v1/health",
            "/api/v1/overview",
            "/api/v1/operations/status",
            "/api/v1/devices",
            "/api/v1/sites",
            "/api/v1/situations",
            "/api/v1/connectors",
            "/api/v1/freshness/policy",
        ]
        for ep in endpoints:
            resp = client.get(ep, headers={"Authorization": "Bearer smoke-token"})
            assert resp.status_code == 200, f"{ep} returned {resp.status_code}: {resp.text[:300]}"
            data = resp.json()
            assert data is not None

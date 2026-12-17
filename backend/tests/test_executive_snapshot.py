"""Executive daily snapshot: pure extraction, idempotent write, honest NULLs, read-only history."""
import sqlite3
from datetime import datetime

import pytest

from naica.database import db
from naica.executive.snapshot import extract_snapshot, list_snapshots, write_daily_snapshot

OVERVIEW = {
    "state": "WATCH", "generated_at": "2026-11-16T03:30:00", "freshness": "current",
    "sites": [{"executive_state": "STABLE", "wan_state": "OK"}, {"executive_state": "WATCH", "wan_state": "OK"},
              {"executive_state": "AT_RISK", "wan_state": "DEGRADED"}, {"executive_state": "CRITICAL", "wan_state": "DOWN"},
              {"executive_state": "UNKNOWN", "wan_state": "UNKNOWN"}],
    "major_incidents": [{"id": "I1"}], "decisions": [{"decision_required": True}, {"decision_required": False}],
    "cyber_exposure": {"state": "HIGH", "critical_applicable": 2, "confirmed_applicable": 5},
    "renewal": {"analyzed": 10, "to_replace": 3}, "kpis": {"compliance": {"value": 82}},
}


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "snap.db")
    db.init_db()
    c = sqlite3.connect(db.DB_PATH)
    c.row_factory = sqlite3.Row
    yield c
    c.close()


def test_extraction_values():
    r = extract_snapshot(OVERVIEW, "2026-11-16")
    assert (r["sites_total"], r["sites_stable"], r["sites_watch"], r["sites_at_risk"], r["sites_unknown"]) == (5, 1, 1, 2, 1)
    assert r["major_incidents_open"] == 1 and r["decisions_open"] == 1
    assert r["critical_exposure_count"] == 2 and r["applicable_cve_count"] == 5
    assert r["renewal_due_assets"] == 3 and r["compliance_score"] == 82
    assert '"DEGRADED": 1' in r["wan_state_summary"]


def test_unknown_is_null_never_zero():
    r = extract_snapshot({"state": "UNKNOWN", "sites": [], "cyber_exposure": {"state": "UNKNOWN", "critical_applicable": 0,
                                                                              "confirmed_applicable": 0},
                          "renewal": {"analyzed": 0, "to_replace": 0}, "kpis": {"compliance": {"value": None}}}, "2026-11-16")
    for field in ("critical_exposure_count", "applicable_cve_count", "renewal_due_assets", "compliance_score",
                  "decisions_overdue", "unsupported_assets", "knowledge_coverage"):
        assert r[field] is None, field
    assert r["overall_state"] == "UNKNOWN"


def test_write_is_idempotent_per_day(conn):
    now = datetime(2026, 11, 16, 3, 30)
    write_daily_snapshot(conn, OVERVIEW, now)
    changed = dict(OVERVIEW, state="CRITICAL")
    write_daily_snapshot(conn, changed, now)
    rows = list_snapshots(conn)
    assert len(rows) == 1 and rows[0]["overall_state"] == "CRITICAL"
    write_daily_snapshot(conn, OVERVIEW, datetime(2026, 11, 17, 3, 30))
    assert [r["snapshot_date"] for r in list_snapshots(conn)] == ["2026-11-17", "2026-11-16"]


def test_history_route_is_read_only(conn):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from api.rest import router, require_viewer
    from tests.purity_support import logical_db_snapshot
    write_daily_snapshot(conn, OVERVIEW, datetime(2026, 11, 16, 3, 30))
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[require_viewer] = lambda: {"username": "v", "role": "viewer"}
    before = logical_db_snapshot(db.DB_PATH)
    body = TestClient(app).get("/api/v1/executive/history").json()
    assert logical_db_snapshot(db.DB_PATH) == before
    assert body["state"] == "OK" and body["snapshots"][0]["wan_state_summary"]["OK"] == 2


def test_missing_table_is_no_data_not_created(tmp_path):
    c = sqlite3.connect(tmp_path / "empty.db")
    assert list_snapshots(c) == []
    assert not c.execute("SELECT 1 FROM sqlite_master WHERE name='executive_daily_snapshot'").fetchone()


def test_retention_covers_snapshots_for_five_years(conn):
    from naica import retention
    assert retention.DEFAULTS["executive_snapshots_days"] == 1825
    assert any(r.table == "executive_daily_snapshot" for r in retention.RULES)


def test_snapshot_job_end_to_end_on_empty_db_without_network(tmp_path, monkeypatch):
    """Le job lit les faits stockés (aucun réseau) et écrit un snapshot UNKNOWN, jamais 'sain' par défaut."""
    from tests.purity_support import install_network_guard
    install_network_guard(monkeypatch)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "job.db")
    db.init_db()
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    import main
    main.job_executive_snapshot()
    with db.get_conn() as c:
        rows = list_snapshots(c)
    assert len(rows) == 1
    assert rows[0]["overall_state"] == "UNKNOWN" and rows[0]["sites_stable"] == 0
    assert rows[0]["critical_exposure_count"] is None

"""Notification schema belongs to startup, not GET requests."""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from naica.database import db
from tests.purity_support import forbid_network_io, logical_db_snapshot


@pytest.fixture
def client(tmp_path, monkeypatch, forbid_network_io):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "notification.db")
    db.init_db()
    from api.rest import router, require_viewer
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[require_viewer] = lambda: {"username": "test", "role": "admin"}
    return TestClient(app)


@pytest.mark.parametrize("route", ("policies", "audit"))
def test_notification_get_is_immutable(client, route):
    before = logical_db_snapshot(db.DB_PATH)
    assert client.get("/api/v1/notifications/" + route).status_code == 200
    assert logical_db_snapshot(db.DB_PATH) == before


def test_missing_schema_is_not_created(client):
    with db.get_conn() as conn:
        conn.execute("DROP TABLE notification_policies")
    before = logical_db_snapshot(db.DB_PATH)
    response = client.get("/api/v1/notifications/policies")
    assert response.status_code == 503
    assert response.json()["detail"] == "DATABASE_SCHEMA_NOT_READY"
    assert logical_db_snapshot(db.DB_PATH) == before


def test_startup_migration_is_idempotent(client):
    with db.get_conn() as conn:
        assert conn.execute("SELECT 1 FROM schema_migrations WHERE version='0005_read_side_schema_v1'").fetchone()
        assert conn.execute("SELECT 1 FROM sqlite_master WHERE name='idx_notif_audit_entity'").fetchone()
        # 3 original defaults + the localized-outage and vantage-lost policies added by migration 0015 (found missing by the E2E test).
        assert conn.execute("SELECT COUNT(*) FROM notification_policies").fetchone()[0] == 5
        assert conn.execute("SELECT 1 FROM notification_policies WHERE id='default-localized-outage' AND active=1").fetchone()
    before = logical_db_snapshot(db.DB_PATH)
    db.init_db()
    assert logical_db_snapshot(db.DB_PATH) == before

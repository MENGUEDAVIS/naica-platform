"""Storage observability must stay an administration surface."""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from naica.database import db
from tests.purity_support import forbid_network_io, logical_db_snapshot


@pytest.mark.parametrize("role, expected", (("viewer", 403), ("operator", 403), ("admin", 200)))
def test_storage_requires_real_admin_dependency(tmp_path, monkeypatch, forbid_network_io, role, expected):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "storage.db")
    db.init_db()
    from naica import auth
    from api.rest import router
    monkeypatch.setattr(auth, "resolve_session", lambda token: {"username": "test", "role": role})
    app = FastAPI()
    app.include_router(router)
    before = logical_db_snapshot(db.DB_PATH)
    response = TestClient(app).get("/api/v1/system/storage")
    assert response.status_code == expected
    assert logical_db_snapshot(db.DB_PATH) == before

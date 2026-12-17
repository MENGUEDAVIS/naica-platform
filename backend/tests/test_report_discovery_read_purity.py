"""Disposable DB contract tests: reads neither acquire nor synchronize."""
from unittest.mock import Mock
import socket

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from naica.database import db
from naica.assurance import service, store, conflicts
from naica.reports import audiences, preview


@pytest.fixture
def forbid_network_io(monkeypatch):
    from tests.purity_support import install_network_guard
    install_network_guard(monkeypatch)
    def forbidden(*args, **kwargs):
        pytest.fail("Network I/O attempted by read")
    monkeypatch.setattr(audiences, "_default_llm", forbidden)


@pytest.fixture
def client(tmp_path, monkeypatch, forbid_network_io):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "reads.db")
    db.init_db()
    from api.rest import router, require_viewer, require_operator, require_admin
    app = FastAPI()
    app.include_router(router)
    for dep in (require_viewer, require_operator, require_admin):
        app.dependency_overrides[dep] = lambda: {"username": "tester", "role": "admin"}
    return TestClient(app)


def snapshot():
    with db.get_conn() as conn:
        return "\n".join(conn.iterdump())


@pytest.mark.parametrize("query", ("", "?include_ai=true", "?include_cached_ai=true"))
def test_report_preview_never_generates_ai(client, monkeypatch, query):
    # Isolate report projection; integration coverage is run separately.
    builder = Mock(return_value={"audience": "IT_MANAGER", "summary_lines": ["Aucun fait."],
                                "ai_summary": {"ai_generated": False}})
    monkeypatch.setattr(preview, "build_audience_report", builder)
    before = snapshot()
    response = client.get("/api/v1/reports/preview" + query)
    assert response.status_code == 200
    assert response.json()["ai_summary_status"] == ("NO_CACHED_AI_SUMMARY" if query else "NOT_REQUESTED")
    assert snapshot() == before
    assert builder.call_args.kwargs["include_ai"] is False


def test_report_cached_ai_is_read(client, monkeypatch):
    report = {"audience": "IT_MANAGER", "summary_lines": ["Aucun fait."], "ai_summary": {}}
    monkeypatch.setattr(preview, "build_audience_report", lambda *a, **k: dict(report))
    store.cache_put("report_ai_summary", preview._key(report, "weekly"), {"text": "En cache.", "ai_generated": True}, 86400)
    before = snapshot()
    body = client.get("/api/v1/reports/preview?include_ai=true").json()
    assert body["ai_summary"]["text"] == "En cache."
    assert snapshot() == before


def test_explicit_ai_action_checks_policy_and_persists(client, monkeypatch):
    from naica import llm_client
    monkeypatch.setattr(llm_client, "is_enabled", lambda: False)
    assert client.post("/api/v1/reports/preview/ai-summary").status_code == 403
    monkeypatch.setattr(llm_client, "is_enabled", lambda: True)
    monkeypatch.setattr(preview, "build_audience_report", lambda *a, **k: {
        "audience": "IT_MANAGER", "summary_lines": ["Aucun fait."], "ai_summary": {}})
    def enrich(report, enabled):
        report["ai_summary"] = {"text": "Résumé mocké.", "ai_generated": True}
    provider = Mock(side_effect=enrich)
    monkeypatch.setattr(preview, "attach_ai_summary", provider)
    assert client.post("/api/v1/reports/preview/ai-summary").json()["ai_summary_status"] == "CACHED"
    provider.assert_called_once()
    assert client.get("/api/v1/reports/preview?include_ai=true").json()["ai_summary"]["text"] == "Résumé mocké."


@pytest.mark.parametrize("route", ("discovery/coverage?site=S&fresh=true", "knowledge-gaps?site=S&registry=true", "discovery/layers?site=S"))
def test_discovery_reads_without_projection_do_not_sync(client, monkeypatch, route):
    db.upsert_device({"hostname": "purity-S", "ip": "192.0.2.1", "site": "S"})
    sync = Mock(side_effect=AssertionError("sync_gaps from GET"))
    check = Mock(side_effect=AssertionError("check_site from GET"))
    monkeypatch.setattr(store, "sync_gaps", sync)
    monkeypatch.setattr(conflicts, "check_site", check)
    before = snapshot()
    response = client.get("/api/v1/" + route)
    assert response.status_code == 200
    assert response.json()["state"] == "NO_DATA"
    assert snapshot() == before
    sync.assert_not_called()
    check.assert_not_called()


def test_stale_discovery_is_preserved(client, monkeypatch):
    payload = {"site": "S", "coverage": {"score": 42, "components": []},
               "gaps": [{"code": "old-gap"}], "gap_summary": {"total": 1}, "note": "stored"}
    store.cache_put("discovery_projection", "S", payload, 45)
    with db.get_conn() as conn:
        conn.execute("UPDATE assurance_cache SET retrieved_at='2000-01-01 00:00:00' WHERE provider='discovery_projection'")
    before = snapshot()
    body = client.get("/api/v1/knowledge-gaps?site=S").json()
    assert body["state"] == "STALE" and body["gaps"] == payload["gaps"]
    assert snapshot() == before


def test_discovery_recompute_is_explicit(client, monkeypatch):
    recompute = Mock(return_value={"state": "CURRENT", "site": "S"})
    monkeypatch.setattr(service, "recompute_site_knowledge", recompute)
    assert client.post("/api/v1/sites/S/discovery/recompute").status_code == 200
    recompute.assert_called_once_with("S")

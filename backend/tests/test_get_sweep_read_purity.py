"""Global GET sweep: every GET route, with and without legacy acquisition flags.

Each request runs against a disposable database with application networking forbidden.
The logical database (schema + all rows) must be identical before and after.
This complements the static ledger in docs/methodology/read-purity-audit.md.
"""
import re
import pytest
from fastapi.testclient import TestClient

from naica.database import db
from tests.purity_support import forbid_network_io, logical_db_snapshot

LEGACY_FLAGS = ("fresh", "refresh", "sync", "include_ai", "scan", "collect", "probe", "force")
PATH_VALUES = {
    "site": "S1", "hostname": "SW1", "asset": "SW1", "sid": "1", "session_id": "1", "alert_id": "A1",
    "incident_id": "I1", "ticket_id": "T1", "job_id": "J1", "vlan": "10", "policy_id": "P1",
    "framework_id": "F1", "decision_id": "D1", "username": "u1",
}


@pytest.fixture
def sweep_client(tmp_path, monkeypatch, forbid_network_io):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "sweep.db")
    db.init_db()
    db.upsert_device({"hostname": "SW1", "ip": "10.0.0.1", "site": "S1", "role": "access", "vendor": "cisco"})
    from naica import auth as naica_auth
    monkeypatch.setattr(naica_auth, "resolve_session",
                        lambda token: {"username": "sweep", "role": "admin"})
    from api.server import app
    return app, TestClient(app, raise_server_exceptions=True)


def _get_routes(app):
    from fastapi.routing import APIRoute
    return sorted((r for r in app.routes if isinstance(r, APIRoute) and "GET" in r.methods),
                  key=lambda r: r.path)


def _url(route, flags):
    path = route.path
    for name in re.findall(r"\{([^}:]+)(?::[^}]*)?\}", path):
        path = re.sub(r"\{" + re.escape(name) + r"(?::[^}]*)?\}", PATH_VALUES.get(name, "x"), path)
    query = {}
    for param in route.dependant.query_params:
        if param.field_info.is_required():
            query[param.name] = PATH_VALUES.get(param.name, "x")
        elif flags and param.name in LEGACY_FLAGS:
            query[param.name] = "true"
    return path, query


def test_all_get_routes_are_pure(sweep_client):
    app, client = sweep_client
    routes = _get_routes(app)
    assert len(routes) >= 80  # guards against an empty sweep
    violations, errors = [], []
    statuses = {}
    for route in routes:
        for flags in (False, True):
            path, query = _url(route, flags)
            before = logical_db_snapshot(db.DB_PATH)
            try:
                code = client.get(path, params=query).status_code
                statuses[code] = statuses.get(code, 0) + 1
            except AssertionError as exc:
                violations.append((path, query, "NETWORK", str(exc)))
            except Exception as exc:  # functional error: reported, not a purity verdict
                errors.append((path, repr(exc)[:120]))
            if logical_db_snapshot(db.DB_PATH) != before:
                violations.append((path, query, "DB_MUTATION", ""))
    assert not violations, violations
    assert statuses.get(401, 0) == 0, statuses  # auth override must really apply
    assert statuses.get(200, 0) >= 60, statuses
    print("STATUSES", statuses)
    print("NON_PURITY_ERRORS", len(errors), errors[:20])


def test_sweep_detects_canary_violations(sweep_client):
    """The sweep method itself must fail on a writing GET and on a network-opening GET."""
    import socket
    app, client = sweep_client

    @app.get("/__canary_write")
    def canary_write():
        with db.get_conn() as c:
            c.execute("UPDATE devices SET role='core'")
        return {}

    @app.get("/__canary_net")
    def canary_net():
        socket.socket().connect(("127.0.0.1", 9))

    before = logical_db_snapshot(db.DB_PATH)
    client.get("/__canary_write")
    assert logical_db_snapshot(db.DB_PATH) != before
    with pytest.raises(AssertionError, match="Network I/O"):
        client.get("/__canary_net")
    app.router.routes[:] = [r for r in app.router.routes if not getattr(r, "path", "").startswith("/__canary")]

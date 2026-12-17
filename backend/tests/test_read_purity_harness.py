"""Self-tests for the network and logical persistence read-purity harness."""
import asyncio
import socket
import sqlite3

import httpx
import pytest
import requests
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.purity_support import forbid_network_io, logical_db_snapshot


def test_application_loopback_is_blocked(forbid_network_io):
    with socket.socket() as sock:
        with pytest.raises(AssertionError, match="Network I/O"):
            sock.connect(("127.0.0.1", 9))
        with pytest.raises(AssertionError, match="Network I/O"):
            sock.connect_ex(("127.0.0.1", 9))


def test_datagrams_and_dns_are_blocked(forbid_network_io):
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        with pytest.raises(AssertionError, match="Network I/O"):
            sock.sendto(b"x", ("127.0.0.1", 9))
    with pytest.raises(AssertionError, match="Network I/O"):
        socket.getaddrinfo("example.invalid", 443)


def test_http_transports_are_blocked(forbid_network_io):
    with pytest.raises(AssertionError, match="Network I/O"):
        requests.get("http://127.0.0.1:9")
    with httpx.Client() as client:
        with pytest.raises(AssertionError, match="Network I/O"):
            client.get("http://127.0.0.1:9")
    async def attempt():
        async with httpx.AsyncClient() as client:
            with pytest.raises(AssertionError, match="Network I/O"):
                await client.get("http://127.0.0.1:9")
    asyncio.run(attempt())


def test_asyncio_bootstrap_and_asgi_transport_work(forbid_network_io):
    async def answer():
        return 42
    assert asyncio.run(answer()) == 42
    app = FastAPI()
    @app.get("/")
    def read():
        return {"ok": True}
    with TestClient(app) as client:
        assert client.get("/").json() == {"ok": True}


def test_stdlib_fallback_socketpair_only(forbid_network_io):
    fallback = getattr(socket, "_fallback_socketpair", None)
    if fallback is None:
        pytest.skip("stdlib does not expose fallback socketpair")
    first, second = fallback()
    first.close()
    second.close()
    # The exception does not permit subsequent application connections.
    with socket.socket() as sock:
        with pytest.raises(AssertionError):
            sock.connect(("127.0.0.1", 9))


def test_snapshot_detects_updates_and_schema_changes(tmp_path):
    path = tmp_path / "logical.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE evidence (id INTEGER PRIMARY KEY, value TEXT)")
        conn.execute("INSERT INTO evidence VALUES (1, 'old')")
    before = logical_db_snapshot(path)
    assert logical_db_snapshot(path) == before
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE evidence SET value='new'")
    changed = logical_db_snapshot(path)
    assert changed != before
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE INDEX evidence_value ON evidence(value)")
    assert logical_db_snapshot(path) != changed


def test_snapshot_does_not_create_missing_database(tmp_path):
    path = tmp_path / "absent.db"
    with pytest.raises(sqlite3.OperationalError):
        logical_db_snapshot(path)
    assert not path.exists()

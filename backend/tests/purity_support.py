"""Reusable read-purity guards, including Windows asyncio bootstrap support."""
import inspect
import socket
import sqlite3
from pathlib import Path

import pytest


def install_network_guard(monkeypatch):
    """Block application networking, including loopback; allow stdlib socketpair only.

    Windows implements asyncio's wake-up socketpair with a private TCP pair.
    The exception uses the exact stdlib caller code object, never an address.
    TestClient's in-process ASGI transport does not use the HTTP transports below.
    """
    fallback = getattr(socket, "_fallback_socketpair", None)
    fallback_code = getattr(fallback, "__code__", None)
    original_connect = socket.socket.connect

    def forbidden(*args, **kwargs):
        raise AssertionError("Network I/O attempted by read")

    def guarded_connect(sock, address):
        frame = inspect.currentframe()
        try:
            caller_code = frame.f_back.f_code
        finally:
            del frame
        if fallback_code is not None and caller_code is fallback_code:
            return original_connect(sock, address)
        return forbidden(sock, address)

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", forbidden)
    monkeypatch.setattr(socket.socket, "sendto", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "gethostbyname", forbidden)
    import requests
    import httpx
    monkeypatch.setattr(requests.sessions.Session, "request", forbidden)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", forbidden)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", forbidden)


@pytest.fixture
def forbid_network_io(monkeypatch):
    install_network_guard(monkeypatch)


def logical_db_snapshot(path):
    """Read schema and sorted logical rows without opening a writable connection."""
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True) as conn:
        schema = tuple(conn.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"))
        tables = [row[1] for row in schema if row[0] == "table"]
        contents = []
        for table in tables:
            quoted = '"' + table.replace('"', '""') + '"'
            rows = conn.execute("SELECT * FROM " + quoted).fetchall()
            contents.append((table, tuple(sorted(rows, key=repr))))
        return schema, tuple(contents)

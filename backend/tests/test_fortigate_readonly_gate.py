"""Garde FortiGate lecture seule (RC2 remédiation live) — aucun appel FortiGate réel.

Constat live : sans `fortigate_token`, le connecteur se repliait sur login/mot de passe (POST /logincheck, /logout),
y compris lors d'une collecte de site ou d'une sonde WAN automatiques. Le transport est entièrement simulé.
"""

import pytest
import requests

from naica.collect import fortigate_api as fa
from naica.collect.fortigate_api import FortiGateClient, FortiGateError


class _Recorder:
    """Enregistre les requêtes qui atteindraient le transport, sans jamais ouvrir de socket."""

    def __init__(self):
        self.calls = []


@pytest.fixture
def transport(monkeypatch):
    rec = _Recorder()

    def fake_request(session, method, url, *a, **k):      # fonction (liée comme méthode) : reçoit la session
        rec.calls.append((str(method).upper(), url))
        r = requests.Response()
        r.status_code = 200
        r._content = b'{"results": []}'
        return r

    monkeypatch.setattr(requests.Session, "request", fake_request)
    return rec


def _creds(**kw):
    base = {"token": "", "username": "u", "password": "p", "port": 11443, "scheme": "https", "verify": False,
            "timeout": 3, "allow_password_auth": False}
    base.update(kw)
    return base


def test_no_token_no_optin_makes_no_http_request(transport):
    c = FortiGateClient("10.0.0.1", _creds())
    with pytest.raises(FortiGateError, match=fa.TOKEN_REQUIRED):
        c.login()
    assert transport.calls == []


def test_no_token_never_falls_back_to_logincheck(transport):
    for fn in (fa.fetch_network_snapshot, fa.fetch_wan_snapshot, fa.fetch_policies):
        with pytest.raises(FortiGateError):
            fn("10.0.0.1", _creds())
    assert transport.calls == []


def test_token_mode_issues_only_get_on_allowed_paths(transport):
    c = FortiGateClient("10.0.0.1", _creds(token="tok"))
    c.login()                     # jeton : aucune session
    c.logout()
    c.fetch_network_snapshot()
    assert transport.calls and {m for m, _ in transport.calls} == {"GET"}
    assert all("/api/v2/monitor/" in u or "/api/v2/cmdb/" in u for _, u in transport.calls)


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_write_methods_rejected_before_transport_in_readonly_mode(transport, method):
    c = FortiGateClient("10.0.0.1", _creds(token="tok"))
    with pytest.raises(FortiGateError, match=fa.NON_GET_REJECTED):
        c.s.request(method, f"{c.base}/api/v2/cmdb/firewall/policy")
    with pytest.raises(FortiGateError, match=fa.NON_GET_REJECTED):
        c.s.request(method, f"{c.base}/logincheck")       # même l'authentification est refusée en mode jeton
    assert transport.calls == []


@pytest.mark.parametrize("path", ["/api/v2/monitor/system/config/backup", "/api/v2/cmdb/system/admin/adm-local",
                                  "/api/v2/cmdb/user/local", "/logincheck", "/some/other"])
def test_get_outside_allowlist_rejected(transport, path):
    c = FortiGateClient("10.0.0.1", _creds(token="tok"))
    with pytest.raises(FortiGateError, match=fa.PATH_REJECTED):
        c.s.request("GET", f"{c.base}{path}")
    assert transport.calls == []


def test_password_mode_only_with_explicit_optin_and_only_auth_posts(transport):
    c = FortiGateClient("10.0.0.1", _creds(allow_password_auth=True))
    assert c.password_mode is True
    c.s.request("POST", f"{c.base}/logincheck")           # autorisé : authentification explicite
    with pytest.raises(FortiGateError, match=fa.NON_GET_REJECTED):
        c.s.request("POST", f"{c.base}/api/v2/cmdb/firewall/policy")
    with pytest.raises(FortiGateError, match=fa.NON_GET_REJECTED):
        c.s.request("PUT", f"{c.base}/logout")
    assert [m for m, _ in transport.calls] == ["POST"]


def test_capability_gate_flags():
    assert fa.readonly_api_available(_creds(token="tok")) is True
    assert fa.readonly_api_available(_creds()) is False            # le mot de passe ne compte pas
    assert fa.collection_available(_creds()) is False
    assert fa.collection_available(_creds(allow_password_auth=True)) is True
    assert fa.allow_password_auth() is False                       # défaut : jamais implicite


def test_site_collection_skips_cleanly_and_records_unavailable(tmp_path, monkeypatch, transport):
    from naica.collect import fortigate_network as fn
    from naica.database import db
    original = db.DB_PATH
    db.DB_PATH = tmp_path / "gate.db"
    db.init_db()
    try:
        db.upsert_device({"hostname": "FGT-X", "ip": "10.9.9.9", "site": "SX", "role": "firewall"})
        monkeypatch.setattr(fa, "get_credentials", lambda: _creds())
        res = fn.collect_fortigate_networks(site="SX")
        assert res["collected"] == [] and "FGT-X" in res["failed"] and res["skipped"]
        assert transport.calls == [], "aucune requête réseau sans jeton"
        with db.get_conn() as c:
            row = c.execute("SELECT ok, errors FROM fortigate_snapshots WHERE hostname='FGT-X'").fetchone()
        assert row["ok"] == 0 and "FORTIGATE_TOKEN_REQUIRED" in row["errors"]
    finally:
        db.DB_PATH = original


def test_wan_enrichment_skipped_without_token(monkeypatch, transport):
    from naica.analyze import wan_monitor as wm
    monkeypatch.setattr(fa, "get_credentials", lambda: _creds())
    out = wm._fortigate_enrichment()
    assert out["available"] is False and "ICMP" in (out["note"] or "")
    assert transport.calls == []

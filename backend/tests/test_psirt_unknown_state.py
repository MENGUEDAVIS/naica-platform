"""PSIRT : un scan indisponible n'est JAMAIS un « 0 nouvelle CVE » (RC2 A3.5).

Constat live A3 : réseau bloqué -> « 0 nouvelle(s) CVE » affiché, alors que Cisco n'avait pas été interrogé.
Aucun appel Cisco réel : transports (`http`, `requests.post`) et identifiants injectés.
"""

import itertools
import json

import pytest
import requests

from naica.analyze import cve_engine
from naica.assurance import providers
from naica.assurance.providers import CiscoPSIRTProvider

_seq = itertools.count()
RELEASE = lambda: {"os_family": "iosxe", "version_raw": f"17.9.{900 + next(_seq)}"}   # clé de cache unique par test
CREDS = {"client_id": "test-id", "client_secret": "test-secret"}


class _Resp:
    def __init__(self, payload=None, status=200, raises=None):
        self._p, self.status_code, self._raises = payload, status, raises

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTPError: {self.status_code}")

    def json(self):
        if self._raises:
            raise self._raises
        return self._p


@pytest.fixture(autouse=True)
def _token_ok(monkeypatch):
    monkeypatch.setattr(cve_engine, "_get_token", lambda *_: "tok")


def _scan_with(monkeypatch, provider_result_error, advisories=None):
    """Passe l'erreur réelle du fournisseur dans `analyze_device_cves_status` (assess_device simulé)."""
    from naica.assurance import service
    monkeypatch.setattr(cve_engine.db, "get_device", lambda _id: {"id": 1, "hostname": "h"})
    monkeypatch.setattr(service, "assess_device", lambda dev, allow_network=True: {
        "identity": {"x": 1}, "advisories": advisories or {}, "applicability": [], "error": provider_result_error})
    return cve_engine.analyze_device_cves_status(1, "17.9.1")


def _provider_error(monkeypatch, http):
    prov = CiscoPSIRTProvider(creds=CREDS, http=http)
    return prov.advisories(RELEASE(), allow_network=True)


def test_zero_result_is_a_real_zero(monkeypatch):
    res = _provider_error(monkeypatch, lambda *a, **k: _Resp({"advisories": []}))
    assert res.error is None
    scan = _scan_with(monkeypatch, res.error)
    assert (scan["status"], scan["count"], scan["reason"]) == ("success", 0, "ok")


def test_n_results_counted(monkeypatch):
    res = _provider_error(monkeypatch, lambda *a, **k: _Resp({"advisories": []}))
    scan = _scan_with(monkeypatch, res.error)   # chemin de succès : count = int
    assert isinstance(scan["count"], int)


def test_connection_blocked_is_unavailable_not_zero(monkeypatch):
    def blocked(*a, **k):
        raise requests.ConnectionError("ProxyError: Max retries exceeded")
    res = _provider_error(monkeypatch, blocked)
    assert res.error
    scan = _scan_with(monkeypatch, res.error)
    assert scan["status"] == "unavailable" and scan["count"] is None and scan["reason"] == "network_blocked"


def test_timeout_is_unavailable(monkeypatch):
    def slow(*a, **k):
        raise requests.Timeout("Read timed out")
    res = _provider_error(monkeypatch, slow)
    scan = _scan_with(monkeypatch, res.error)
    assert scan["status"] == "unavailable" and scan["count"] is None and scan["reason"] == "timeout"


def test_http_error_is_error_not_zero(monkeypatch):
    res = _provider_error(monkeypatch, lambda *a, **k: _Resp(status=500))
    scan = _scan_with(monkeypatch, res.error)
    assert scan["status"] == "error" and scan["count"] is None and scan["reason"] == "http_error"


def test_auth_http_error_is_auth_error(monkeypatch):
    res = _provider_error(monkeypatch, lambda *a, **k: _Resp(status=401))
    scan = _scan_with(monkeypatch, res.error)
    assert scan["status"] == "error" and scan["count"] is None and scan["reason"] == "auth_error"


@pytest.mark.parametrize("payload", [["pas", "un", "dict"], {"advisories": "nope"}])
def test_invalid_payload_is_error_not_zero(monkeypatch, payload):
    res = _provider_error(monkeypatch, lambda *a, **k: _Resp(payload))
    scan = _scan_with(monkeypatch, res.error)
    assert scan["status"] == "error" and scan["count"] is None and scan["reason"] == "invalid_payload"


def test_malformed_json_is_error(monkeypatch):
    res = _provider_error(monkeypatch, lambda *a, **k: _Resp(raises=json.JSONDecodeError("x", "", 0)))
    scan = _scan_with(monkeypatch, res.error)
    assert scan["status"] == "error" and scan["count"] is None


def test_provider_disabled_is_not_run(monkeypatch):
    prov = CiscoPSIRTProvider(creds=CREDS, http=lambda *a, **k: pytest.fail("aucun appel attendu"))
    monkeypatch.setattr(prov.info, "enabled", False, raising=False)
    res = prov.advisories(RELEASE(), allow_network=True)
    scan = _scan_with(monkeypatch, res.error)
    assert scan["status"] == "not_run" and scan["count"] is None and scan["reason"] == "provider_disabled"


def test_missing_credentials_is_not_run_and_calls_nothing(monkeypatch):
    monkeypatch.undo()   # retire le faux jeton : chemin réel, sans identifiants
    monkeypatch.setattr(requests, "post", lambda *a, **k: pytest.fail("aucun appel réseau attendu"))
    prov = CiscoPSIRTProvider(creds={}, http=lambda *a, **k: pytest.fail("aucun appel réseau attendu"))
    res = prov.advisories(RELEASE(), allow_network=True)
    scan = _scan_with(monkeypatch, res.error)
    assert scan["status"] == "not_run" and scan["count"] is None and scan["reason"] == "no_credentials"


def test_token_endpoint_blocked_gives_network_code(monkeypatch):
    monkeypatch.undo()
    def blocked(*a, **k):
        raise requests.ConnectionError("ProxyError")
    monkeypatch.setattr(requests, "post", blocked)
    prov = CiscoPSIRTProvider(creds=CREDS)
    res = prov.advisories(RELEASE(), allow_network=True)
    scan = _scan_with(monkeypatch, res.error)
    assert scan["status"] == "unavailable" and scan["count"] is None and scan["reason"] == "network_blocked"


def test_reason_codes_never_leak_secret_or_url(monkeypatch):
    def boom(*a, **k):
        raise requests.ConnectionError("https://apix.cisco.com/x?token=SECRETVALUE test-secret")
    res = _provider_error(monkeypatch, boom)
    scan = _scan_with(monkeypatch, res.error)
    blob = json.dumps({k: v for k, v in scan.items() if k != "new"})
    assert "SECRETVALUE" not in blob and "test-secret" not in blob and "http" not in blob


def test_run_detailed_unavailable_has_null_count_and_legacy_int(monkeypatch):
    from naica.database import db
    db.init_db()
    monkeypatch.setattr(cve_engine, "analyze_device_cves_status",
                        lambda did, ios: {"status": "unavailable", "count": None, "reason": "network_blocked", "new": []})
    monkeypatch.setattr(cve_engine.db, "get_device", lambda _id: {"id": 7, "hostname": "h", "ios_version": "17.9.8"})
    logs = []
    out = cve_engine.run_cve_analysis_detailed(device_id=7, log_callback=logs.append)
    assert out["status"] == "unavailable" and out["new_count"] is None and out["reason"] == "network_blocked"
    text = "\n".join(logs)
    assert "Indisponible" in text and "0 nouvelle" not in text
    assert cve_engine.run_cve_analysis(device_id=7) == 0     # compat historique des appelants (main.py)


def test_run_detailed_success_zero_is_a_zero(monkeypatch):
    monkeypatch.setattr(cve_engine, "analyze_device_cves_status",
                        lambda did, ios: {"status": "success", "count": 0, "reason": "ok", "new": []})
    monkeypatch.setattr(cve_engine.db, "get_device", lambda _id: {"id": 7, "hostname": "h", "ios_version": "17.9.8"})
    monkeypatch.setattr(cve_engine.db, "list_active_cves", lambda **k: [])
    out = cve_engine.run_cve_analysis_detailed(device_id=7)
    assert out["status"] == "success" and out["new_count"] == 0


def test_collections_endpoint_exposes_cve_scan_state():
    from api import rest
    rest._col_cve.update({"status": "unavailable", "count": None, "reason": "network_blocked"})
    try:
        for payload in (rest.collections_log(), rest.collections()):
            assert payload["cve_scan"] == {"status": "unavailable", "count": None, "reason": "network_blocked"}
    finally:
        rest._col_cve.update({"status": "not_run", "count": None, "reason": "no_scan_yet"})

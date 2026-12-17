"""Tests complets des connecteurs OpenNMS et SIEM (Wazuh, Elastic SIEM, Splunk, Export Syslog CEF/RFC 5424)
ainsi que des routes API (/api/v1/connectors/*) et de la sauvegarde Vault dans /api/v1/settings."""

from __future__ import annotations

import json
from typing import Any, Dict, List

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api import connectors_routes, rest as api_rest
from naica.connectors import base as conn_base
from naica.connectors import opennms, siem, wazuh
from naica.database import db


class FakeResponse:
    def __init__(self, status_code: int = 200, json_data: Any = None, text: str = ""):
        self.status_code = status_code
        self._json = json_data
        if json_data is not None and not text:
            self.text = json.dumps(json_data)
            self.content = self.text.encode("utf-8")
        else:
            self.text = text
            self.content = text.encode("utf-8")

    def json(self):
        if self._json is not None:
            return self._json
        return json.loads(self.text)


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "siem_opennms_test.db")
    db.init_db()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO devices (hostname, ip, site, role, model) VALUES (?, ?, ?, ?, ?)",
            ("SW-CORE-01", "10.10.0.1", "Douala", "core", "C9300"),
        )
        conn.execute(
            "INSERT INTO devices (hostname, ip, site, role, model) VALUES (?, ?, ?, ?, ?)",
            ("FW-EDGE-01", "10.10.0.2", "Yaounde", "firewall", "FortiGate-100F"),
        )
        conn.commit()
    return tmp_path / "siem_opennms_test.db"


# --------------------------------------------------------------------------- OpenNMS
def test_opennms_test_and_sync(isolated_db):
    secret = "onms_super_secret_pwd_42"
    settings = {
        "opennms": {
            "enabled": True,
            "base_url": "https://opennms.corp.local:8980/opennms",
            "api_path": "/api/v2",
            "username": "naica_ro",
            "password": secret,
        }
    }
    phase = {"step": 1}

    def mock_http(url, auth=None, headers=None, params=None, timeout=15, verify=True):
        assert auth == ("naica_ro", secret)
        if url.endswith("/info"):
            return FakeResponse(404, text="not found")
        if url.endswith("/nodes") and (params or {}).get("limit") == 1:
            return FakeResponse(200, {"node": [{"id": "1", "label": "SW-CORE-01"}]})
        if url.endswith("/nodes"):
            return FakeResponse(
                200,
                {
                    "node": [
                        {"id": "1", "label": "SW-CORE-01", "ipInterfaces": [{"ipAddress": "10.10.0.1"}]},
                        {"id": "2", "label": "localhost", "ipInterfaces": [{"ipAddress": "127.0.0.1"}]},
                        {"id": "3", "label": "RTR-WAN-02", "ipInterfaces": [{"ipAddress": "10.20.0.5"}]},
                    ]
                },
            )
        if url.endswith("/alarms"):
            if phase["step"] == 1:
                return FakeResponse(
                    200,
                    {
                        "alarm": [
                            {
                                "id": 1001,
                                "nodeLabel": "SW-CORE-01",
                                "ipAddress": "10.10.0.1",
                                "severity": "CRITICAL",
                                "uei": "uei.opennms.org/nodes/nodeDown",
                                "serviceType": {"name": "ICMP"},
                                "logMessage": "<p>Node <b>SW-CORE-01</b> is down</p>",
                            },
                            {
                                "id": 1002,
                                "nodeLabel": "localhost",
                                "ipAddress": "127.0.0.1",
                                "severity": "MINOR",
                                "serviceType": {"name": "OpenNMS-JVM"},
                            },
                        ]
                    },
                )
            return FakeResponse(200, {"alarm": []})
        if url.endswith("/outages"):
            return FakeResponse(
                200,
                {
                    "outage": [
                        {
                            "id": 2001,
                            "nodeLabel": "FW-EDGE-01",
                            "ipAddress": "10.10.0.2",
                            "monitoredService": {"serviceName": "HTTPS"},
                            "ifLostService": 1733126400000,
                        },
                        {
                            "id": 2002,
                            "nodeLabel": "SW-CORE-01",
                            "ipAddress": "10.10.0.1",
                            "monitoredService": {"serviceName": "SNMP"},
                            "ifLostService": 1733120000000,
                            "ifRegainedService": 1733123000000,
                        },
                    ]
                },
            )
        return FakeResponse(404, text="unknown")

    t_res = opennms.test_opennms(settings=settings, http=mock_http)
    assert t_res["ok"] is True
    assert t_res["latency_ms"] is not None

    s1 = opennms.sync_opennms(settings=settings, http=mock_http, actor="admin")
    assert s1["ok"] is True
    assert s1["nodes"] == 2  # localhost filtré
    assert s1["alarms"] == 1  # localhost/OpenNMS-JVM filtré
    assert s1["outages"] == 1  # outage 2002 déjà rétabli filtré

    with db.get_conn() as conn:
        inv = conn.execute(
            "SELECT external_id, name, matched_device_id FROM external_inventory_items WHERE source='opennms' ORDER BY external_id"
        ).fetchall()
        assert len(inv) == 2
        assert inv[0][1] == "SW-CORE-01" and inv[0][2] is not None
        alerts = {
            r[0]: (r[1], r[2], r[3])
            for r in conn.execute("SELECT external_id, severity, status, matched_device_id FROM external_alerts WHERE source='opennms'")
        }
        assert alerts["alarm:1001"][0] == "CRITIQUE"
        assert alerts["alarm:1001"][1] == "OPEN"
        assert alerts["alarm:1001"][2] is not None
        assert alerts["outage:2001"][0] == "CRITIQUE"
        assert alerts["outage:2001"][2] is not None
        runs = conn_base.get_last_runs(conn)
        assert runs["opennms"]["status"] == "OK"

    # Phase 2 : alarme 1001 disparue -> passe RESOLVED
    phase["step"] = 2
    s2 = opennms.sync_opennms(settings=settings, http=mock_http, actor="admin")
    assert s2["ok"] is True
    assert s2["resolved"] == 1


def test_opennms_redacts_secret_and_blocks_network(isolated_db):
    secret = "onms_secret_leak_999"
    settings = {"opennms": {"base_url": "https://onms.local", "username": "ro", "password": secret}}

    blocked = opennms.test_opennms(settings=settings)
    assert blocked["ok"] is False
    assert "interdit" in blocked["message"].lower()

    def failing_http(url, **kwargs):
        raise RuntimeError(f"Auth failed with password={secret}")

    err = opennms.test_opennms(settings=settings, http=failing_http)
    assert err["ok"] is False
    assert secret not in err["message"]
    assert "[REDACTED]" in err["message"]


# --------------------------------------------------------------------------- Wazuh
def test_wazuh_jwt_auth_and_sync(isolated_db):
    pwd = "wazuh_secret_password_77"
    jwt_tok = "eyJhbGciOiJIUzI1NiJ9.wazuh_jwt_secret_token"
    settings = {
        "connectors": {
            "wazuh": {
                "enabled": True,
                "url": "https://wazuh.corp.local:55000",
                "username": "wazuh-wui",
                "password": pwd,
            }
        }
    }
    phase = {"step": 1}

    def mock_http(url, method="GET", headers=None, auth=None, params=None, timeout=15, verify=True):
        if url.endswith("/security/user/authenticate"):
            assert method == "POST"
            assert auth == ("wazuh-wui", pwd)
            return FakeResponse(200, {"data": {"token": jwt_tok}})
        assert headers["Authorization"] == f"Bearer {jwt_tok}"
        if url.endswith("/"):
            return FakeResponse(200, {"data": {"title": "Wazuh API REST", "api_version": "4.9.1"}})
        if url.endswith("/agents"):
            ag_status = "disconnected" if phase["step"] == 1 else "active"
            return FakeResponse(
                200,
                {
                    "data": {
                        "affected_items": [
                            {"id": "000", "name": "wazuh-manager", "ip": "127.0.0.1", "status": "active"},
                            {"id": "001", "name": "SW-CORE-01", "ip": "10.10.0.1", "status": ag_status, "group": ["core"]},
                            {"id": "002", "name": "SRV-APP-01", "ip": "10.50.0.10", "status": "never_connected"},
                        ]
                    }
                },
            )
        return FakeResponse(404, text="not found")

    t_res = wazuh.test_wazuh(settings=settings, http=mock_http)
    assert t_res["ok"] is True
    assert t_res["version"] == "4.9.1"

    s1 = wazuh.sync_wazuh(settings=settings, http=mock_http, actor="admin")
    assert s1["ok"] is True
    assert s1["agents"] == 3
    assert s1["alerts"] == 2
    assert s1["matched"] == 1

    with db.get_conn() as conn:
        alerts = {
            r[0]: (r[1], r[2], r[3])
            for r in conn.execute("SELECT external_id, severity, status, matched_device_id FROM external_alerts WHERE source='wazuh'")
        }
        assert alerts["agent-status:001"][0] == "HAUTE"
        assert alerts["agent-status:001"][2] is not None
        assert alerts["agent-status:002"][0] == "MOYENNE"
        inv_cnt = conn.execute("SELECT COUNT(*) FROM external_inventory_items WHERE source='wazuh'").fetchone()[0]
        assert inv_cnt == 3

    # Agent 001 reconnecté -> alerte résolue
    phase["step"] = 2
    s2 = wazuh.sync_wazuh(settings=settings, http=mock_http, actor="admin")
    assert s2["ok"] is True
    assert s2["resolved"] == 1


def test_wazuh_redacts_secrets_and_blocks_network(isolated_db):
    pwd = "wazuh_ultra_secret_pwd"
    settings = {"connectors": {"wazuh": {"url": "https://wazuh.local:55000", "username": "u", "password": pwd}}}

    assert wazuh.test_wazuh(settings=settings)["ok"] is False

    def failing_http(url, **kwargs):
        raise RuntimeError(f"Failed login password={pwd}")

    err = wazuh.test_wazuh(settings=settings, http=failing_http)
    assert err["ok"] is False
    assert pwd not in err["message"]


# --------------------------------------------------------------------------- Elastic SIEM
def test_elastic_siem_test_sync_and_redaction(isolated_db):
    api_key = "ZWxhc3RpY19zZWNyZXRfYXBpX2tleV8xMjM="
    settings = {
        "connectors": {
            "elastic_siem": {
                "enabled": True,
                "url": "https://elastic.corp.local:9200",
                "index": ".alerts-security.alerts-*",
                "api_key": api_key,
            }
        }
    }

    def mock_http(url, method="GET", headers=None, json=None, timeout=15, verify=True):
        assert headers["Authorization"] == f"ApiKey {api_key}"
        if method == "GET" and url.endswith("/"):
            return FakeResponse(200, {"cluster_name": "soc-prod", "version": {"number": "8.15.0"}})
        if method == "POST" and "/_search" in url:
            assert json["size"] == 200
            return FakeResponse(
                200,
                {
                    "hits": {
                        "hits": [
                            {
                                "_id": "es-alert-1",
                                "_source": {
                                    "@timestamp": "2026-12-02T09:00:00Z",
                                    "kibana.alert.severity": "critical",
                                    "kibana.alert.rule.name": "Brute Force SSH Detected",
                                    "host": {"name": "FW-EDGE-01", "ip": ["10.10.0.2"]},
                                },
                            },
                            {
                                "_id": "es-alert-2",
                                "_source": {
                                    "@timestamp": "2026-12-02T09:10:00Z",
                                    "signal": {"rule": {"severity": "medium", "name": "Unusual DNS Query"}},
                                    "source": {"ip": "192.168.50.10"},
                                },
                            },
                        ]
                    }
                },
            )
        return FakeResponse(404, text="not found")

    t_res = siem.test_elastic_siem(settings=settings, http=mock_http)
    assert t_res["ok"] is True
    assert t_res["version"] == "8.15.0"

    s_res = siem.sync_elastic_siem(settings=settings, http=mock_http, actor="admin")
    assert s_res["ok"] is True
    assert s_res["fetched"] == 2
    assert s_res["matched"] == 1

    with db.get_conn() as conn:
        row = conn.execute(
            "SELECT severity, title, matched_device_id FROM external_alerts WHERE source='elastic_siem' AND external_id='es-alert-1'"
        ).fetchone()
        assert row[0] == "CRITIQUE"
        assert "Brute Force SSH" in row[1]
        assert row[2] is not None

    # Redaction + network block
    assert siem.test_elastic_siem(settings=settings)["ok"] is False

    def failing_http(url, **kwargs):
        raise RuntimeError(f"Forbidden ApiKey {api_key}")

    err = siem.test_elastic_siem(settings=settings, http=failing_http)
    assert err["ok"] is False
    assert api_key not in err["message"]


# --------------------------------------------------------------------------- Splunk
def test_splunk_test_sync_and_redaction(isolated_db):
    token = "splunk_bearer_secret_token_xyz123"
    settings = {
        "connectors": {
            "splunk": {
                "enabled": True,
                "url": "https://splunk.corp.local:8089",
                "token": token,
            }
        }
    }

    def mock_http(url, method="GET", headers=None, params=None, timeout=15, verify=True):
        assert headers["Authorization"] == f"Bearer {token}"
        assert (params or {}).get("output_mode") == "json"
        if "/services/server/info" in url:
            return FakeResponse(200, {"entry": [{"content": {"version": "9.3.1", "serverName": "splunk-sh1"}}]})
        if "/services/alerts/fired_alerts" in url:
            return FakeResponse(
                200,
                {
                    "entry": [
                        {
                            "name": "BGP Flap Alert",
                            "id": "https://splunk/fired/1",
                            "updated": "2026-12-02T09:15:00Z",
                            "content": {
                                "sid": "scheduler__admin_bgp_1",
                                "savedsearch_name": "BGP Flap Alert",
                                "severity": 5,
                                "triggered_alert_count": 3,
                                "host": "SW-CORE-01",
                                "src_ip": "10.10.0.1",
                            },
                        }
                    ]
                },
            )
        return FakeResponse(404, text="not found")

    t_res = siem.test_splunk(settings=settings, http=mock_http)
    assert t_res["ok"] is True
    assert t_res["version"] == "9.3.1"

    s_res = siem.sync_splunk(settings=settings, http=mock_http, actor="admin")
    assert s_res["ok"] is True
    assert s_res["fetched"] == 1
    assert s_res["matched"] == 1

    with db.get_conn() as conn:
        row = conn.execute(
            "SELECT severity, title, matched_device_id FROM external_alerts WHERE source='splunk'"
        ).fetchone()
        assert row[0] == "CRITIQUE"
        assert "BGP Flap Alert" in row[1]
        assert row[2] is not None

    assert siem.test_splunk(settings=settings)["ok"] is False

    def failing_http(url, **kwargs):
        raise RuntimeError(f"Unauthorized Bearer {token}")

    err = siem.test_splunk(settings=settings, http=failing_http)
    assert err["ok"] is False
    assert token not in err["message"]


# --------------------------------------------------------------------------- Syslog CEF / RFC 5424
def test_cef_escaping_and_syslog_test_and_sync(isolated_db):
    cef = siem.format_cef_event(
        "CRITIQUE",
        "NAICA|SIG\\1",
        "Port|Down\\Alert\nLine2",
        {"msg": "key=val\\path\nnext", "dhost": "SW-CORE-01"},
    )
    assert cef.startswith("CEF:0|NAICA|NAICA|2.0|")
    assert r"NAICA\|SIG\\1" in cef
    assert r"Port\|Down\\Alert Line2" in cef
    assert "|10|" in cef
    assert r"msg=key\=val\\path\nnext" in cef
    assert "dhost=SW-CORE-01" in cef

    settings = {
        "connectors": {
            "syslog_cef": {
                "enabled": True,
                "host": "siem.corp.local",
                "port": 514,
                "protocol": "tcp",
                "min_severity": "HAUTE",
            }
        }
    }

    # Blocage réseau sous pytest sans sender
    assert siem.test_syslog_cef(settings=settings)["ok"] is False

    sent: List[Dict[str, Any]] = []

    def mock_sender(host, port, protocol, message):
        sent.append({"host": host, "port": port, "protocol": protocol, "message": message})

    t_res = siem.test_syslog_cef(settings=settings, sender=mock_sender)
    assert t_res["ok"] is True
    assert "NAICA-TEST-001" in t_res["sample_cef"]
    assert len(sent) == 1
    assert sent[0]["protocol"] == "tcp"
    assert "CEF:0|NAICA|NAICA|2.0|NAICA-TEST-001|" in sent[0]["message"]

    # Insérer 2 alertes NAICA (1 CRITIQUE, 1 MOYENNE) -> seule CRITIQUE doit être exportée (min_severity=HAUTE)
    with db.get_conn() as conn:
        dev_id = conn.execute("SELECT id FROM devices WHERE hostname='SW-CORE-01'").fetchone()[0]
    db.insert_alert(dev_id, "bgp_down", "CRITIQUE", "BGP peer down", "Session BGP perdue sur SW-CORE-01")
    db.insert_alert(dev_id, "cpu_warn", "MOYENNE", "CPU 75%", "Charge CPU modérée")

    sent.clear()
    s_res = siem.sync_syslog_cef(settings=settings, sender=mock_sender, actor="admin")
    assert s_res["ok"] is True
    assert s_res["exported"] == 1
    assert len(sent) == 1
    assert "BGP peer down" in sent[0]["message"]
    assert "SW-CORE-01" in sent[0]["message"]

    with db.get_conn() as conn:
        runs = conn_base.get_last_runs(conn)
        assert runs["syslog_cef"]["status"] == "OK"
        assert runs["syslog_cef"]["items_matched"] == 1


# --------------------------------------------------------------------------- API Routes & Settings
def test_api_connectors_and_settings_vault_wiring(isolated_db, monkeypatch, tmp_path):
    app = FastAPI()
    app.include_router(connectors_routes.router)
    app.include_router(api_rest.router)
    app.dependency_overrides[api_rest.require_admin] = lambda: {"username": "admin", "role": "admin"}
    app.dependency_overrides[api_rest.require_viewer] = lambda: {"username": "viewer", "role": "viewer"}
    client = TestClient(app)

    # 1. GET /api/v1/connectors inclut les 5 nouveaux connecteurs
    r_list = client.get("/api/v1/connectors")
    assert r_list.status_code == 200
    names = {c["name"] for c in r_list.json()["connectors"]}
    for expected in ("opennms", "wazuh", "elastic_siem", "splunk", "syslog_cef"):
        assert expected in names

    # 2. POST /api/v1/connectors/{name}/test et /sync routent correctement
    monkeypatch.setattr(connectors_routes, "test_opennms", lambda: {"ok": True, "message": "onms ok"})
    monkeypatch.setattr(connectors_routes, "sync_opennms", lambda actor="admin": {"ok": True, "message": "onms sync"})
    monkeypatch.setattr(connectors_routes, "test_wazuh", lambda: {"ok": True, "message": "wazuh ok"})
    monkeypatch.setattr(connectors_routes, "sync_wazuh", lambda actor="admin": {"ok": True, "message": "wazuh sync"})
    monkeypatch.setattr(connectors_routes, "test_elastic_siem", lambda: {"ok": True, "message": "es ok"})
    monkeypatch.setattr(connectors_routes, "sync_elastic_siem", lambda actor="admin": {"ok": True, "message": "es sync"})
    monkeypatch.setattr(connectors_routes, "test_splunk", lambda: {"ok": True, "message": "splunk ok"})
    monkeypatch.setattr(connectors_routes, "sync_splunk", lambda actor="admin": {"ok": True, "message": "splunk sync"})
    monkeypatch.setattr(connectors_routes, "test_syslog_cef", lambda: {"ok": True, "message": "cef ok"})
    monkeypatch.setattr(connectors_routes, "sync_syslog_cef", lambda actor="admin": {"ok": True, "message": "cef sync"})

    for cname in ("opennms", "wazuh", "elastic_siem", "splunk", "syslog_cef"):
        rt = client.post(f"/api/v1/connectors/{cname}/test")
        assert rt.status_code == 200 and rt.json()["ok"] is True
        rs = client.post(f"/api/v1/connectors/{cname}/sync")
        assert rs.status_code == 200 and rs.json()["ok"] is True

    # 3. POST /api/v1/settings câble automatiquement les références VAULT
    saved_settings: Dict[str, Any] = {}
    saved_vault: Dict[str, str] = {}

    class DummySettings:
        def raw(self):
            return dict(saved_settings)

    class DummyVault:
        def load_encrypted_vault(self):
            return dict(saved_vault)

        def save_vault(self, data):
            saved_vault.clear()
            saved_vault.update(data)

    import config.loader as cfg_loader
    import config.vault as cfg_vault

    monkeypatch.setattr(cfg_loader, "load_settings", lambda: DummySettings())
    monkeypatch.setattr(cfg_loader, "save_settings", lambda d: saved_settings.update(d))
    monkeypatch.setattr(cfg_vault, "Vault", DummyVault)

    payload = {
        "opennms": {
            "enabled": True,
            "base_url": "https://onms.corp.local/opennms",
            "api_path": "/api/v2",
            "username": "naica_ro",
        },
        "connectors": {
            "wazuh": {"enabled": True, "url": "https://wazuh.corp.local:55000", "username": "wazuh-ro"},
            "elastic_siem": {"enabled": True, "url": "https://elastic.corp.local:9200", "index": ".alerts-security.alerts-*"},
            "splunk": {"enabled": True, "url": "https://splunk.corp.local:8089"},
            "syslog_cef": {"enabled": True, "host": "siem.corp.local", "port": 514, "protocol": "tcp", "min_severity": "HAUTE"},
        },
        "secrets": {
            "opennms_pass": "secret_onms_1",
            "wazuh_password": "secret_wazuh_2",
            "elastic_api_key": "secret_elastic_3",
            "splunk_token": "secret_splunk_4",
        },
    }
    r_save = client.post("/api/v1/settings", json=payload)
    assert r_save.status_code == 200
    assert r_save.json()["ok"] is True

    assert saved_settings["opennms"]["password"] == "VAULT:opennms_pass"
    assert saved_settings["connectors"]["wazuh"]["password"] == "VAULT:wazuh_password"
    assert saved_settings["connectors"]["elastic_siem"]["api_key"] == "VAULT:elastic_api_key"
    assert saved_settings["connectors"]["splunk"]["token"] == "VAULT:splunk_token"
    assert saved_settings["connectors"]["syslog_cef"]["host"] == "siem.corp.local"
    assert saved_vault["opennms_pass"] == "secret_onms_1"
    assert saved_vault["wazuh_password"] == "secret_wazuh_2"
    assert saved_vault["elastic_api_key"] == "secret_elastic_3"
    assert saved_vault["splunk_token"] == "secret_splunk_4"

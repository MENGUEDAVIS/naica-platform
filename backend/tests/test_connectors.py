"""Tests complets des connecteurs externes NAICA, NVD API v2.0, GLPI bidirectionnel,
flux d'annonces opérateurs, redaction des secrets et RBAC API (/api/v1/connectors/*)."""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, List

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api import connectors_routes
from naica import auth as naica_auth
from naica import commissioning
from naica.connectors import base as conn_base
from naica.connectors import netbox, operator_feeds, prtg, zabbix
from naica.database import db
from naica.operational import glpi_client
from naica.watch import parsers, scheduler, service as watch_service


class FakeResponse:
    def __init__(self, status_code: int = 200, json_data: Any = None, text: str = "", content: bytes = b""):
        self.status_code = status_code
        self._json = json_data
        if json_data is not None and not text:
            self.text = json.dumps(json_data)
            self.content = self.text.encode("utf-8")
        else:
            self.text = text
            self.content = content or text.encode("utf-8")

    def json(self):
        if self._json is not None:
            return self._json
        return json.loads(self.text)

    def iter_content(self, chunk_size: int = 65536):
        yield self.content


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "connectors_test.db")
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
    return tmp_path / "connectors_test.db"


# --------------------------------------------------------------------------- NetBox
def test_netbox_test_sync_diff_and_readonly_devices(isolated_db):
    secret = "nb_super_secret_token_98765"
    settings = {
        "connectors": {
            "netbox": {
                "enabled": True,
                "url": "https://netbox.corp.local",
                "token": secret,
            }
        }
    }

    def mock_http(url, headers=None, timeout=15, verify=True):
        assert headers["Authorization"] == f"Token {secret}"
        if "/api/status/" in url:
            return FakeResponse(200, {"netbox-version": "4.1.2"})
        if "/api/dcim/sites/" in url:
            return FakeResponse(200, {
                "results": [{"id": 1, "name": "Douala", "status": {"value": "active"}}],
                "next": None,
            })
        if "/api/dcim/devices/" in url and "page=2" not in url:
            return FakeResponse(200, {
                "results": [
                    {
                        "id": 101,
                        "name": "sw-core-01",
                        "primary_ip4": {"address": "10.10.0.1/24"},
                        "site": {"name": "Douala"},
                        "role": {"name": "Core Switch"},
                        "status": {"value": "active"},
                    },
                    {
                        "id": 102,
                        "name": "FW-EDGE-01",
                        "primary_ip4": {"address": "10.10.0.2/24"},
                        "site": {"name": "Douala"},  # Site mismatch vs Yaounde in NAICA
                        "role": {"name": "Firewall"},
                        "status": {"value": "active"},
                    },
                ],
                "next": "https://netbox.corp.local/api/dcim/devices/?page=2",
            })
        if "/api/dcim/devices/" in url and "page=2" in url:
            return FakeResponse(200, {
                "results": [
                    {
                        "id": 103,
                        "name": "SW-NEW-99",
                        "primary_ip4": {"address": "10.20.0.99/24"},
                        "site": {"name": "Bafoussam"},
                        "role": {"name": "Access"},
                        "status": {"value": "planned"},
                    }
                ],
                "next": None,
            })
        if "/api/ipam/prefixes/" in url:
            return FakeResponse(200, {
                "results": [{"id": 50, "prefix": "10.10.0.0/24", "site": {"name": "Douala"}, "status": {"value": "active"}}],
                "next": None,
            })
        return FakeResponse(404, text="not found")

    res_test = netbox.test_netbox(settings=settings, http=mock_http)
    assert res_test["ok"] is True
    assert res_test["version"] == "4.1.2"
    assert res_test["latency_ms"] is not None

    res_sync = netbox.sync_netbox(settings=settings, http=mock_http, actor="admin")
    assert res_sync["ok"] is True
    assert res_sync["sites"] == 1
    assert res_sync["devices"] == 3
    assert res_sync["prefixes"] == 1
    assert res_sync["matched"] == 2

    # Diff : 2 matched, 1 only_in_netbox, 0 only_in_naica, 1 site_mismatch (FW-EDGE-01)
    diff = netbox.get_netbox_diff()
    assert diff["summary"]["matched_count"] == 2
    assert diff["summary"]["only_in_netbox_count"] == 1
    assert diff["only_in_netbox"][0]["name"] == "SW-NEW-99"
    assert diff["summary"]["only_in_naica_count"] == 0
    assert diff["summary"]["site_mismatches_count"] == 1
    assert diff["site_mismatches"][0]["hostname"] == "FW-EDGE-01"

    # Vérifier que NAICA `devices` n'a JAMAIS été écrasé par NetBox
    with db.get_conn() as conn:
        row = conn.execute("SELECT site, role FROM devices WHERE hostname='FW-EDGE-01'").fetchone()
        assert tuple(row) == ("Yaounde", "firewall")
        count_dev = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        assert count_dev == 2
        runs = conn_base.get_last_runs(conn)
        assert runs["netbox"]["status"] == "OK"


def test_netbox_redacts_secret_in_errors(isolated_db):
    secret = "nb_ultra_secret_token_xyz"
    settings = {"connectors": {"netbox": {"url": "https://nb.local", "token": secret}}}

    def failing_http(url, **kwargs):
        raise RuntimeError(f"Connection failed with Authorization: Token {secret}")

    res = netbox.test_netbox(settings=settings, http=failing_http)
    assert res["ok"] is False
    assert secret not in res["message"]
    assert "[REDACTED]" in res["message"]


# --------------------------------------------------------------------------- Zabbix
def test_zabbix_bearer_and_login_and_sync_resolution(isolated_db):
    # 1. Test Bearer token
    settings_bearer = {
        "connectors": {
            "zabbix": {
                "enabled": True,
                "url": "https://zabbix.corp.local",
                "token": "zbx_bearer_secret_1234",
            }
        }
    }
    phase = {"step": 1}

    def mock_rpc(url, json=None, headers=None, timeout=15, verify=True):
        assert url.endswith("/api_jsonrpc.php")
        method = json["method"]
        if method == "apiinfo.version":
            return FakeResponse(200, {"jsonrpc": "2.0", "result": "7.0.3", "id": 1})
        if method == "user.login":
            return FakeResponse(200, {"jsonrpc": "2.0", "result": "session_tok_99999", "id": 2})
        if method == "host.get":
            return FakeResponse(200, {
                "jsonrpc": "2.0",
                "result": [
                    {"hostid": "10", "host": "SW-CORE-01", "interfaces": [{"ip": "10.10.0.1", "main": "1"}]},
                    {"hostid": "11", "host": "EXT-HOST", "interfaces": [{"ip": "10.99.0.1", "main": "1"}]},
                ],
                "id": 10,
            })
        if method == "problem.get":
            if phase["step"] == 1:
                return FakeResponse(200, {
                    "jsonrpc": "2.0",
                    "result": [
                        {"eventid": "5001", "name": "Interface Gi0/1 down", "severity": "5", "hostid": "10", "clock": "1733126400"},
                        {"eventid": "5002", "name": "High CPU", "severity": "3", "hostid": "11", "clock": "1733126400"},
                    ],
                    "id": 11,
                })
            # Phase 2 : problème 5001 disparu -> doit passer RESOLVED
            return FakeResponse(200, {
                "jsonrpc": "2.0",
                "result": [
                    {"eventid": "5002", "name": "High CPU", "severity": "2", "hostid": "11", "clock": "1733126400"},
                ],
                "id": 11,
            })
        return FakeResponse(400, text="unknown")

    t_bearer = zabbix.test_zabbix(settings=settings_bearer, http=mock_rpc)
    assert t_bearer["ok"] is True
    assert t_bearer["version"] == "7.0.3"
    assert t_bearer["auth_mode"] == "bearer_token"

    # 2. Test user.login
    settings_login = {
        "connectors": {
            "zabbix": {
                "url": "https://zabbix.corp.local/api_jsonrpc.php",
                "username": "naica_ro",
                "password": "zbx_password_secret",
            }
        }
    }
    t_login = zabbix.test_zabbix(settings=settings_login, http=mock_rpc)
    assert t_login["ok"] is True
    assert t_login["auth_mode"] == "user_login"

    # 3. Sync phase 1
    s1 = zabbix.sync_zabbix(settings=settings_bearer, http=mock_rpc, actor="admin")
    assert s1["ok"] is True
    assert s1["fetched"] == 2
    assert s1["matched"] == 1
    assert s1["resolved"] == 0

    with db.get_conn() as conn:
        rows = {
            r[0]: (r[1], r[2], r[3])
            for r in conn.execute("SELECT external_id, severity, status, matched_device_id FROM external_alerts WHERE source='zabbix'")
        }
        assert rows["5001"][0] == "CRITIQUE" and rows["5001"][1] == "OPEN" and rows["5001"][2] is not None
        assert rows["5002"][0] == "MOYENNE" and rows["5002"][1] == "OPEN" and rows["5002"][2] is None

    # 4. Sync phase 2 -> 5001 devient RESOLVED, 5002 passe en BASSE
    phase["step"] = 2
    s2 = zabbix.sync_zabbix(settings=settings_bearer, http=mock_rpc, actor="admin")
    assert s2["ok"] is True
    assert s2["resolved"] == 1

    with db.get_conn() as conn:
        r5001 = conn.execute("SELECT status FROM external_alerts WHERE source='zabbix' AND external_id='5001'").fetchone()
        r5002 = conn.execute("SELECT severity, status FROM external_alerts WHERE source='zabbix' AND external_id='5002'").fetchone()
        assert r5001[0] == "RESOLVED"
        assert tuple(r5002) == ("BASSE", "OPEN")


# --------------------------------------------------------------------------- PRTG
def test_prtg_test_sync_and_resolution(isolated_db):
    settings = {
        "connectors": {
            "prtg": {
                "enabled": True,
                "url": "https://prtg.corp.local",
                "apitoken": "prtg_secret_token_555",
            }
        }
    }
    phase = {"step": 1}

    def mock_http(url, params=None, timeout=15, verify=True):
        if "/api/status.json" in url:
            return FakeResponse(200, {"Version": "24.3.99"})
        if "/api/table.json" in url:
            if phase["step"] == 1:
                return FakeResponse(200, {
                    "sensors": [
                        {
                            "objid": 2001,
                            "device": "SW-CORE-01",
                            "sensor": "Ping",
                            "status": "Down",
                            "status_raw": 5,
                            "message": "Request timed out",
                            "host": "10.10.0.1",
                        },
                        {
                            "objid": 2002,
                            "device": "SRV-APP-01",
                            "sensor": "Disk C:",
                            "status": "Warning",
                            "status_raw": 4,
                            "message": "85% full",
                            "host": "10.50.0.5",
                        },
                    ]
                })
            return FakeResponse(200, {"sensors": []})
        return FakeResponse(404)

    res_test = prtg.test_prtg(settings=settings, http=mock_http)
    assert res_test["ok"] is True
    assert res_test["version"] == "24.3.99"

    s1 = prtg.sync_prtg(settings=settings, http=mock_http, actor="admin")
    assert s1["ok"] is True
    assert s1["fetched"] == 2
    assert s1["matched"] == 1

    phase["step"] = 2
    s2 = prtg.sync_prtg(settings=settings, http=mock_http, actor="admin")
    assert s2["ok"] is True
    assert s2["fetched"] == 0
    assert s2["resolved"] == 2


# --------------------------------------------------------------------------- GLPI bidirectionnel
def test_glpi_test_connection_and_inbound_sync(isolated_db):
    settings = {
        "notifications": {
            "glpi": {
                "enabled": True,
                "api_url": "https://glpi.corp.local/apirest.php",
                "app_token": "glpi_app_secret_123",
                "user_token": "glpi_user_secret_456",
            }
        }
    }

    class FakeSession:
        def __init__(self, _st=None):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def get(self, endpoint, params=None):
            if endpoint == "getMyProfiles":
                return {"myprofiles": [{"id": 1, "name": "Super-Admin"}, {"id": 2, "name": "Technician"}]}
            if endpoint == "Ticket/42":
                return {"id": 42, "status": 5, "name": "Incident WAN"}
            if endpoint == "Ticket/42/ITILFollowup":
                return [{"id": 1, "content": "Lien rétabli"}]
            raise RuntimeError("unknown endpoint")

    t_res = glpi_client.test_glpi_connection(settings=settings, session_factory=FakeSession)
    assert t_res["ok"] is True
    assert t_res["profiles_count"] == 2

    ok_t, ticket_data, err_t = glpi_client.get_glpi_ticket("42", settings=settings, session_factory=FakeSession)
    assert ok_t is True and ticket_data["status"] == 5 and err_t is None

    ok_f, followups, err_f = glpi_client.get_glpi_ticket_followups("42", settings=settings, session_factory=FakeSession)
    assert ok_f is True and len(followups) == 1 and err_f is None

    # Insérer 2 tickets ouverts dans operational_tickets avec external_reference GLPI
    with db.get_conn() as conn:
        conn.execute(
            """INSERT INTO operational_tickets
               (id, incident_id, ticket_type, site, target, title, severity, recipient_email, subject,
                body_preview, status, created_by, created_at, delivery_state, delivery_mode,
                external_reference, updated_at)
               VALUES ('T-1', NULL, 'wan_incident', 'Douala', 'WAN-1', 'WAN down', 'CRITIQUE',
                       'glpi@corp.local', '[WAN] Down', 'Aperçu', 'OPEN', 'admin',
                       '2026-12-01 08:00:00', 'SENT', 'api_rest', '42', '2026-12-01 08:00:00')"""
        )
        conn.execute(
            """INSERT INTO operational_tickets
               (id, incident_id, ticket_type, site, target, title, severity, recipient_email, subject,
                body_preview, status, created_by, created_at, delivery_state, delivery_mode,
                external_reference, updated_at)
               VALUES ('T-2', NULL, 'device_down', 'Yaounde', 'SW-1', 'Switch down', 'HAUTE',
                       'glpi@corp.local', '[SW] Down', 'Aperçu', 'OPEN', 'admin',
                       '2026-12-01 09:00:00', 'SENT', 'api_rest', '43', '2026-12-01 09:00:00')"""
        )
        conn.commit()

    def fake_fetch(glpi_id: str):
        if glpi_id == "42":
            return True, {"id": 42, "status": 5}, None  # Résolu -> RESOLVED
        if glpi_id == "43":
            return True, {"id": 43, "status": 6}, None  # Clos -> CLOSED
        return False, None, "inconnu"

    sync_res = glpi_client.sync_glpi_tickets_inbound(settings=settings, http_fetch=fake_fetch, actor="admin")
    assert sync_res["ok"] is True
    assert sync_res["checked"] == 2
    assert sync_res["updated"] == 2
    assert sync_res["errors"] == []

    with db.get_conn() as conn:
        st_map = dict(conn.execute("SELECT id, status FROM operational_tickets").fetchall())
        assert st_map == {"T-1": "RESOLVED", "T-2": "CLOSED"}
        runs = conn_base.get_last_runs(conn)
        assert runs["glpi"]["status"] == "OK"


# --------------------------------------------------------------------------- Flux opérateurs
def test_operator_feeds_rss_atom_statuspage_and_idempotency(isolated_db):
    rss_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><title>Orange Status</title>
      <item>
        <title>Maintenance fibre Douala</title>
        <description>Coupure planifiée 30 min</description>
        <guid>orange-maint-001</guid>
        <pubDate>Tue, 02 Dec 2026 08:00:00 GMT</pubDate>
      </item>
    </channel></rss>"""

    atom_xml = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title>MTN Network Notices</title>
      <entry>
        <id>mtn-entry-002</id>
        <title>Travaux backbone Yaoundé</title>
        <updated>2026-12-03T10:00:00Z</updated>
        <summary>Maintenance préventive</summary>
      </entry>
    </feed>"""

    statuspage_json = {
        "scheduled_maintenances": [
            {
                "id": "sp-maint-003",
                "name": "Upgrade BGP Cloudflare",
                "scheduled_for": "2026-12-04T02:00:00Z",
                "scheduled_until": "2026-12-04T04:00:00Z",
                "incident_updates": [{"body": "Maintenance routage POP"}],
            }
        ],
        "incidents": [
            {
                "id": "sp-inc-004",
                "name": "Latence élevée lien international",
                "created_at": "2026-12-02T07:00:00Z",
            }
        ],
    }

    settings = {
        "connectors": {
            "operator_feeds": {
                "enabled": True,
                "feeds": [
                    {"name": "Orange RSS", "operator": "Orange", "url": "https://status.orange.test/rss.xml", "format": "rss", "enabled": True},
                    {"name": "MTN Atom", "operator": "MTN", "url": "https://status.mtn.test/atom.xml", "format": "atom", "enabled": True},
                    {"name": "Cloudflare Status", "operator": "Cloudflare", "url": "https://status.cf.test/api/v2/summary.json", "format": "json", "enabled": True},
                ],
            }
        }
    }

    def mock_http(url, headers=None, timeout=15, verify=True):
        if "orange" in url:
            return FakeResponse(200, text=rss_xml)
        if "mtn" in url:
            return FakeResponse(200, text=atom_xml)
        if "cf.test" in url:
            return FakeResponse(200, json_data=statuspage_json)
        return FakeResponse(404)

    t_res = operator_feeds.test_operator_feeds(settings=settings, http=mock_http)
    assert t_res["ok"] is True
    assert len(t_res["results"]) == 3

    # Première synchro -> 4 maintenances insérées
    s1 = operator_feeds.sync_operator_feeds(settings=settings, http=mock_http, actor="admin")
    assert s1["ok"] is True
    assert s1["inserted"] == 4
    assert s1["skipped"] == 0

    # Deuxième synchro -> idempotente (0 insérée, 4 ignorées)
    s2 = operator_feeds.sync_operator_feeds(settings=settings, http=mock_http, actor="admin")
    assert s2["ok"] is True
    assert s2["inserted"] == 0
    assert s2["skipped"] == 4

    maintenances = commissioning.list_maintenances()
    assert len(maintenances) == 4

    # Rejet XXE / DOCTYPE
    with pytest.raises(ValueError):
        operator_feeds.parse_feed_payload("<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><rss/>", "rss", "Test")


# --------------------------------------------------------------------------- NVD API v2.0 + Scheduler
def test_nvd_fetch_rate_limit_parse_and_scheduler(isolated_db):
    nvd_payload_1 = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-99991",
                    "published": "2026-11-20T10:00:00.000",
                    "lastModified": "2026-11-21T10:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Critical RCE in network appliance."}],
                    "metrics": {
                        "cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}],
                    },
                }
            }
        ]
    }
    nvd_payload_2 = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-99992",
                    "published": "2026-11-22T10:00:00.000",
                    "lastModified": "2026-11-22T12:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Medium DoS issue."}],
                    "metrics": {
                        "cvssMetricV31": [{"cvssData": {"baseScore": 5.3}}],
                    },
                }
            }
        ]
    }

    seen_headers: List[Dict[str, str]] = []

    def mock_nvd_http(url, timeout=30, allow_redirects=False, stream=True, headers=None):
        seen_headers.append(dict(headers or {}))
        if "CVE-2024-99991" in url:
            return FakeResponse(200, json_data=nvd_payload_1)
        return FakeResponse(200, json_data=nvd_payload_2)

    # 1. Avec clé API -> pause 0.7s et en-tête apiKey
    sleeps_with_key: List[float] = []
    merged = watch_service.fetch_nvd_cves(
        cves=["CVE-2024-99991", "CVE-2024-99992"],
        api_key="nvd_key_secret_abc",
        http=mock_nvd_http,
        sleep_fn=sleeps_with_key.append,
    )
    assert len(merged["vulnerabilities"]) == 2
    assert sleeps_with_key == [0.7]
    assert seen_headers[0]["apiKey"] == "nvd_key_secret_abc"

    # 2. Sans clé API -> pause 6.0s et pas d'en-tête apiKey
    sleeps_no_key: List[float] = []
    seen_headers.clear()
    watch_service.fetch_nvd_cves(
        cves=["CVE-2024-99991", "CVE-2024-99992"],
        api_key="",
        http=mock_nvd_http,
        sleep_fn=sleeps_no_key.append,
    )
    assert sleeps_no_key == [6.0]
    assert "apiKey" not in seen_headers[0]

    # 3. Parsing NVD
    parsed = parsers.parse("nvd", merged)
    assert len(parsed) == 2
    by_id = {p["external_id"]: p for p in parsed}
    assert by_id["CVE-2024-99991"]["factors"]["cvss"] == 9.8
    assert "Critical RCE" in by_id["CVE-2024-99991"]["summary"]

    # 4. Enregistrement dans scheduler.JOBS et exécution de watch_nvd
    assert "watch_nvd" in scheduler.JOBS
    assert scheduler.JOBS["watch_nvd"]["cadence"] == "daily 05:40"
    assert "nvd" not in scheduler.NOT_SCHEDULABLE

    with db.get_conn() as conn:
        watch_service.set_source_enabled(conn, "nvd", True)
    out = scheduler.run_job("watch_nvd", http=mock_nvd_http, sleep=lambda _: None)
    assert out["status"] == "OK"
    assert out["result"]["status"] == "OK"
    assert out["result"]["new"] >= 1


# --------------------------------------------------------------------------- Garde réseau pytest
def test_live_network_blocked_under_pytest(isolated_db, monkeypatch):
    monkeypatch.delenv("NAICA_ALLOW_TEST_NETWORK", raising=False)
    res_nb = netbox.test_netbox(settings={"connectors": {"netbox": {"url": "https://nb.test", "token": "tok_12345"}}})
    assert res_nb["ok"] is False and "interdit" in res_nb["message"].lower()

    res_zb = zabbix.test_zabbix(settings={"connectors": {"zabbix": {"url": "https://zb.test", "token": "tok_12345"}}})
    assert res_zb["ok"] is False and "interdit" in res_zb["message"].lower()

    res_prtg = prtg.test_prtg(settings={"connectors": {"prtg": {"url": "https://prtg.test", "apitoken": "tok_12345"}}})
    assert res_prtg["ok"] is False and "interdit" in res_prtg["message"].lower()

    with pytest.raises(watch_service.WatchError) as exc_info:
        watch_service.fetch_nvd_cves(cves=["CVE-2024-12345"])
    assert exc_info.value.code == "network_forbidden_in_test"


# --------------------------------------------------------------------------- RBAC API /api/v1/connectors/*
def test_connectors_api_rbac_and_endpoints(isolated_db, monkeypatch):
    app = FastAPI()
    app.include_router(connectors_routes.router)
    client = TestClient(app)

    admin_token = naica_auth.open_session("admin_test", "admin")
    viewer_token = naica_auth.open_session("viewer_test", "viewer")

    # 1. Non authentifié -> 401
    assert client.get("/api/v1/connectors").status_code == 401
    assert client.get("/api/v1/connectors/external-alerts").status_code == 401

    # 2. Viewer -> 403 sur les endpoints admin, 200 sur les vues lecture seule
    vh = {"Authorization": f"Bearer {viewer_token}"}
    assert client.get("/api/v1/connectors", headers=vh).status_code == 403
    assert client.post("/api/v1/connectors/netbox/test", headers=vh).status_code == 403
    assert client.post("/api/v1/connectors/netbox/sync", headers=vh).status_code == 403
    assert client.post("/api/v1/connectors/ollama/test", headers=vh).status_code == 403
    assert client.get("/api/v1/connectors/external-alerts", headers=vh).status_code == 200
    assert client.get("/api/v1/connectors/netbox-diff", headers=vh).status_code == 200

    # 3. Admin -> 200 sur GET /api/v1/connectors (6 connecteurs, aucun secret)
    ah = {"Authorization": f"Bearer {admin_token}"}
    resp = client.get("/api/v1/connectors", headers=ah)
    assert resp.status_code == 200
    names = [c["name"] for c in resp.json()["connectors"]]
    assert set(names) == {
        "netbox", "zabbix", "prtg", "opennms", "unifi",
        "cloud_aws", "cloud_azure", "cloud_gcp",
        "glpi", "nvd", "operator_feeds",
        "wazuh", "elastic_siem", "splunk", "syslog_cef",
    }
    assert client.get("/api/v1/connectors/cloud/summary", headers=vh).status_code == 200

    # 4. Connecteur inconnu -> 404
    assert client.post("/api/v1/connectors/inconnu/test", headers=ah).status_code == 404
    assert client.post("/api/v1/connectors/inconnu/sync", headers=ah).status_code == 404

    # 5. Ollama test via helper mocké
    ollama_res = connectors_routes.test_ollama_connectivity(
        settings={"ollama": {"base_url": "http://localhost:11434", "model": "qwen2.5-coder:7b"}},
        http=lambda url, **kw: FakeResponse(200, {"models": [{"name": "qwen2.5-coder:7b"}, {"name": "llama3:8b"}]}),
    )
    assert ollama_res["ok"] is True
    assert ollama_res["mode"] == "local"
    assert ollama_res["model_present"] is True
    assert "qwen2.5-coder:7b" in ollama_res["available_models"]

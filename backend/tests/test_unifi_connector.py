"""Tests complets du connecteur Ubiquiti UniFi Network API v11.1.61 et du contournement Syslog brut."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

import pytest

from naica.connectors import base as conn_base
from naica.connectors import unifi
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
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "unifi_test.db")
    db.init_db()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO devices (hostname, ip, site, role, model) VALUES (?, ?, ?, ?, ?)",
            ("USW-CORE-01", "10.50.0.10", "Siege-Paris", "switch", "USW-Pro-48-PoE"),
        )
        conn.execute(
            "INSERT INTO devices (hostname, ip, site, role, model) VALUES (?, ?, ?, ?, ?)",
            ("UDM-PRO-GW", "10.50.0.1", "Siege-Paris", "gateway", "UDM-Pro"),
        )
        conn.execute(
            "INSERT INTO devices (hostname, ip, site, role, model) VALUES (?, ?, ?, ?, ?)",
            ("U6-PRO-ETAGE2", "10.50.0.22", "Siege-Paris", "ap", "U6-Pro"),
        )
        conn.commit()
    return tmp_path / "unifi_test.db"


@pytest.fixture(autouse=True)
def _clean_unifi_env(monkeypatch):
    for var in (
        "NAICA_UNIFI_URL",
        "NAICA_UNIFI_API_KEY",
        "NAICA_UNIFI_CONSOLE_ID",
        "NAICA_UNIFI_MODE",
    ):
        monkeypatch.delenv(var, raising=False)


# --------------------------------------------------------------------------- Configuration
def test_load_config_local_and_no_double_prefix():
    settings = {
        "connectors": {
            "unifi": {
                "enabled": True,
                "url": "https://10.50.0.1/",
                "api_key": "ui_local_secret_12345",
                "verify_tls": False,
                "timeout": 12,
                "max_pages": 5,
            }
        }
    }
    cfg = unifi.load_unifi_config(settings)
    assert cfg["mode"] == "local"
    assert cfg["base_url"] == "https://10.50.0.1/proxy/network/integration/v1"
    assert cfg["verify_tls"] is False
    assert cfg["timeout"] == 12
    assert cfg["max_pages"] == 5
    assert cfg["include_clients"] is True
    assert cfg["include_stats"] is True
    assert cfg["syslog_fallback_enabled"] is True
    assert unifi.is_configured(cfg) is True

    # URL contenant déjà /integration/v1 : ne doit pas être doublée
    settings_already = {
        "connectors": {
            "unifi": {
                "url": "https://10.50.0.1/proxy/network/integration/v1/",
                "api_key": "ui_local_secret_12345",
            }
        }
    }
    cfg2 = unifi.load_unifi_config(settings_already)
    assert cfg2["base_url"] == "https://10.50.0.1/proxy/network/integration/v1"


def test_load_config_cloud_proxy_and_env_fallback(monkeypatch):
    # Mode cloud inféré via console_id + https://api.ui.com
    settings_cloud = {
        "connectors": {
            "unifi": {
                "url": "https://api.ui.com",
                "console_id": "console-abc-999",
                "api_key": "ui_cloud_secret_98765",
            }
        }
    }
    cfg = unifi.load_unifi_config(settings_cloud)
    assert cfg["mode"] == "cloud"
    assert (
        cfg["base_url"]
        == "https://api.ui.com/v1/connector/consoles/console-abc-999/proxy/network/integration/v1"
    )
    assert unifi.is_configured(cfg) is True

    # Mode cloud explicite via variables d'environnement sans URL explicite
    monkeypatch.setenv("NAICA_UNIFI_MODE", "cloud")
    monkeypatch.setenv("NAICA_UNIFI_CONSOLE_ID", "env-console-42")
    monkeypatch.setenv("NAICA_UNIFI_API_KEY", "env_secret_key_777")
    cfg_env = unifi.load_unifi_config({})
    assert cfg_env["mode"] == "cloud"
    assert (
        cfg_env["base_url"]
        == "https://api.ui.com/v1/connector/consoles/env-console-42/proxy/network/integration/v1"
    )
    assert unifi.is_configured(cfg_env) is True

    # Mode cloud sans console_id → non configuré
    monkeypatch.delenv("NAICA_UNIFI_CONSOLE_ID", raising=False)
    cfg_incomplete = unifi.load_unifi_config({})
    assert unifi.is_configured(cfg_incomplete) is False


# --------------------------------------------------------------------------- test_connection
def test_connection_local_and_cloud_and_redaction():
    api_key = "unifi_super_secret_token_XYZ987"
    seen_calls: List[Dict[str, Any]] = []

    def mock_http(url, headers=None, timeout=10, verify=True):
        seen_calls.append({"url": url, "headers": headers, "timeout": timeout, "verify": verify})
        assert headers["X-API-Key"] == api_key
        assert headers["Accept"] == "application/json"
        return FakeResponse(
            200,
            {
                "offset": 0,
                "limit": 25,
                "count": 2,
                "totalCount": 2,
                "data": [
                    {"id": "site-1", "internalReference": "default", "name": "Siege-Paris"},
                    {"id": "site-2", "internalReference": "lyon", "name": "Agence-Lyon"},
                ],
            },
        )

    local_settings = {
        "connectors": {
            "unifi": {
                "mode": "local",
                "url": "https://10.50.0.1",
                "api_key": api_key,
                "verify_tls": False,
            }
        }
    }
    res_local = unifi.test_connection(settings=local_settings, http=mock_http)
    assert res_local["ok"] is True
    assert res_local["status"] == "ok"
    assert res_local["mode"] == "local"
    assert res_local["api_version"] == "v11.1.61"
    assert res_local["sites_count"] == 2
    assert len(res_local["sites"]) == 2
    assert seen_calls[-1]["url"] == "https://10.50.0.1/proxy/network/integration/v1/sites?offset=0&limit=25"
    assert seen_calls[-1]["verify"] is False

    cloud_settings = {
        "connectors": {
            "unifi": {
                "mode": "cloud",
                "console_id": "cons-001",
                "api_key": api_key,
            }
        }
    }
    res_cloud = unifi.test_connection(settings=cloud_settings, http=mock_http)
    assert res_cloud["ok"] is True
    assert res_cloud["mode"] == "cloud"
    assert (
        seen_calls[-1]["url"]
        == "https://api.ui.com/v1/connector/consoles/cons-001/proxy/network/integration/v1/sites?offset=0&limit=25"
    )

    # Non configuré
    res_nc = unifi.test_connection(settings={"connectors": {"unifi": {}}}, http=mock_http)
    assert res_nc["ok"] is False
    assert res_nc["status"] == "not_configured"

    # Erreur HTTP exposant X-API-Key dans le corps : doit être expurgée
    def mock_error(url, headers=None, timeout=10, verify=True):
        return FakeResponse(401, text=f"Invalid header X-API-Key: {api_key} rejected")

    res_err = unifi.test_connection(settings=local_settings, http=mock_error)
    assert res_err["ok"] is False
    assert res_err["status"] == "error"
    assert api_key not in res_err["message"]
    assert "[REDACTED]" in res_err["message"]

    # Exception exposant X-API-Key : doit être expurgée
    def mock_exc(url, headers=None, timeout=10, verify=True):
        raise ConnectionError(f"Auth failed X-API-Key={api_key}")

    res_exc = unifi.test_connection(settings=local_settings, http=mock_exc)
    assert res_exc["ok"] is False
    assert res_exc["status"] == "error"
    assert api_key not in res_exc["message"]
    assert "[REDACTED]" in res_exc["message"]


# --------------------------------------------------------------------------- Garde-fou réseau pytest
def test_network_guard_blocks_live_calls_under_pytest(isolated_db):
    settings = {
        "connectors": {
            "unifi": {
                "url": "https://10.50.0.1",
                "api_key": "valid_test_key_12345",
            }
        }
    }
    t_res = unifi.test_connection(settings=settings)
    assert t_res["ok"] is False
    assert t_res["status"] == "error"
    assert "interdit" in t_res["message"].lower()

    s_res = unifi.sync_unifi(settings=settings, actor="pytest")
    assert s_res["ok"] is False
    assert s_res["status"] == "error"
    assert "interdit" in s_res["message"].lower()

    with db.get_conn() as conn:
        runs = conn_base.get_last_runs(conn)
        assert "unifi" in runs
        assert runs["unifi"]["status"] == "ERROR"


# --------------------------------------------------------------------------- Sync complet + pagination + alertes + résolution
def test_sync_pagination_stats_alerts_and_auto_resolution(isolated_db):
    api_key = "unifi_sync_key_999999"
    settings = {
        "connectors": {
            "unifi": {
                "url": "https://10.50.0.1",
                "api_key": api_key,
                "include_clients": True,
                "include_stats": True,
                "max_pages": 10,
            }
        }
    }

    now_utc = datetime.now(timezone.utc)
    fresh_hb = (now_utc - timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
    stale_hb = (now_utc - timedelta(minutes=35)).isoformat().replace("+00:00", "Z")

    phase = {"step": 1}

    def mock_http(url, headers=None, timeout=10, verify=True):
        assert headers["X-API-Key"] == api_key
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        offset = int(qs.get("offset", ["0"])[0])
        path = parsed.path

        # Pagination sites (2 pages : 1 site par page, totalCount=2)
        if path.endswith("/sites"):
            if offset == 0:
                return FakeResponse(
                    200,
                    {
                        "offset": 0,
                        "limit": 100,
                        "count": 1,
                        "totalCount": 2,
                        "data": [{"id": "site-paris", "name": "Siege-Paris", "internalReference": "default"}],
                    },
                )
            return FakeResponse(
                200,
                {
                    "offset": 1,
                    "limit": 100,
                    "count": 1,
                    "totalCount": 2,
                    "data": [{"id": "site-lyon", "name": "Agence-Lyon", "internalReference": "lyon"}],
                },
            )

        # Pagination devices sur site-paris (2 pages)
        if path.endswith("/sites/site-paris/devices"):
            if offset == 0:
                return FakeResponse(
                    200,
                    {
                        "offset": 0,
                        "limit": 100,
                        "count": 2,
                        "totalCount": 3,
                        "data": [
                            {
                                "id": "dev-gw-1",
                                "name": "UDM-PRO-GW",
                                "ipAddress": "10.50.0.1",
                                "model": "UDM-Pro",
                                "firmwareVersion": "4.1.13",
                                "macAddress": "aa:bb:cc:00:00:01",
                                "state": "ONLINE",
                                "features": {"gateway": {}, "switching": {}},
                                "interfaces": {"ports": [{"idx": 1, "state": "UP"}]},
                            },
                            {
                                "id": "dev-sw-1",
                                "name": "USW-CORE-01",
                                "ipAddress": "10.50.0.10",
                                "model": "USW-Pro-48-PoE",
                                "firmwareVersion": "7.1.26",
                                "macAddress": "aa:bb:cc:00:00:10",
                                "state": "OFFLINE" if phase["step"] == 1 else "ONLINE",
                                "features": ["switching"],
                            },
                        ],
                    },
                )
            return FakeResponse(
                200,
                {
                    "offset": 2,
                    "limit": 100,
                    "count": 1,
                    "totalCount": 3,
                    "data": [
                        {
                            "id": "dev-ap-1",
                            "name": "U6-PRO-ETAGE2",
                            "ipAddress": "10.50.0.22",
                            "model": "U6-Pro",
                            "firmwareVersion": "6.6.77",
                            "macAddress": "aa:bb:cc:00:00:22",
                            "state": "DISCONNECTED" if phase["step"] == 1 else "ONLINE",
                            "features": ["accessPoint"],
                        }
                    ],
                },
            )

        if path.endswith("/sites/site-lyon/devices"):
            return FakeResponse(
                200,
                {
                    "offset": 0,
                    "limit": 100,
                    "count": 1,
                    "totalCount": 1,
                    "data": [
                        {
                            "id": "dev-lyon-sw",
                            "name": "USW-LYON-01",
                            "ipAddress": "10.60.0.5",
                            "model": "USW-24-PoE",
                            "state": "ONLINE",
                        }
                    ],
                },
            )

        # Statistics latest
        if path.endswith("/dev-gw-1/statistics/latest"):
            return FakeResponse(
                200,
                {
                    "cpuUtilizationPct": 93.5 if phase["step"] == 1 else 22.0,
                    "memoryUtilizationPct": 84.0 if phase["step"] == 1 else 45.0,
                    "uptimeSec": 86400,
                    "lastHeartbeatAt": stale_hb if phase["step"] == 1 else fresh_hb,
                    "uplink": {"txRateBps": 1200000, "rxRateBps": 5400000},
                },
            )
        if path.endswith("/dev-sw-1/statistics/latest"):
            return FakeResponse(404, text="offline")
        if path.endswith("/dev-ap-1/statistics/latest"):
            return FakeResponse(
                200,
                {
                    "cpuUtilizationPct": 15.0,
                    "memoryUtilizationPct": 30.0,
                    "uptimeSec": 1200,
                    "lastHeartbeatAt": fresh_hb,
                },
            )
        if path.endswith("/dev-lyon-sw/statistics/latest"):
            return FakeResponse(
                200,
                {
                    "cpuUtilizationPct": 12.0,
                    "memoryUtilizationPct": 91.2 if phase["step"] == 1 else 40.0,
                    "uptimeSec": 50000,
                    "lastHeartbeatAt": fresh_hb,
                },
            )

        # Pagination clients sur site-paris (2 pages)
        if path.endswith("/sites/site-paris/clients"):
            if offset == 0:
                return FakeResponse(
                    200,
                    {
                        "offset": 0,
                        "limit": 100,
                        "count": 1,
                        "totalCount": 2,
                        "data": [{"id": "cli-1", "name": "laptop-alex", "ipAddress": "10.50.10.42", "type": "WIRELESS"}],
                    },
                )
            return FakeResponse(
                200,
                {
                    "offset": 1,
                    "limit": 100,
                    "count": 1,
                    "totalCount": 2,
                    "data": [{"id": "cli-2", "name": "printer-rdc", "ipAddress": "10.50.10.99", "type": "WIRED"}],
                },
            )
        if path.endswith("/sites/site-lyon/clients"):
            return FakeResponse(200, {"offset": 0, "limit": 100, "count": 0, "totalCount": 0, "data": []})

        return FakeResponse(404, text="not found")

    # On injecte aussi une alerte unifi_syslog préalable pour vérifier qu'elle n'est pas écrasée/résolue par l'API sync
    unifi.ingest_unifi_syslog_lines(
        ["<134>Dec 17 13:34:11 USW-CORE-01 switch: Port 24 link down on 10.50.0.10"],
        actor="syslog",
    )

    # Phase 1 : collecte complète avec incidents actifs
    res1 = unifi.sync_unifi(settings=settings, actor="beta-op", http=mock_http)
    assert res1["ok"] is True
    assert res1["sites"] == 2
    assert res1["devices"] == 4
    assert res1["clients"] == 2
    assert res1["matched"] == 3  # UDM-PRO-GW, USW-CORE-01, U6-PRO-ETAGE2
    assert res1["stats_collected"] == 3  # dev-sw-1 renvoie 404 sans casser la sync
    assert res1["alerts_open"] == 6
    assert res1["alerts_resolved"] == 0

    with db.get_conn() as conn:
        inv_rows = conn.execute(
            """SELECT external_id, kind, name, ip, site, status, matched_device_id, raw_json
               FROM external_inventory_items
               WHERE source = 'unifi'"""
        ).fetchall()
        by_id = {r[0]: r for r in inv_rows}
        assert len(by_id) == 6  # 4 devices + 2 clients
        assert by_id["dev-gw-1"][1] == "gateway" and by_id["dev-gw-1"][6] is not None
        assert by_id["dev-sw-1"][1] == "switch" and by_id["dev-sw-1"][5] == "OFFLINE"
        assert by_id["dev-ap-1"][1] == "access_point" and by_id["dev-ap-1"][5] == "DISCONNECTED"
        assert by_id["dev-lyon-sw"][1] == "switch" and by_id["dev-lyon-sw"][6] is None
        assert by_id["cli-1"][1] == "client" and by_id["cli-2"][1] == "client"

        gw_raw = json.loads(by_id["dev-gw-1"][7])
        assert gw_raw["model"] == "UDM-Pro"
        assert gw_raw["firmwareVersion"] == "4.1.13"
        assert gw_raw["macAddress"] == "aa:bb:cc:00:00:01"
        assert gw_raw["statistics"]["cpuUtilizationPct"] == 93.5
        assert gw_raw["statistics"]["uplink"]["rxRateBps"] == 5400000

        alerts = {
            r[0]: (r[1], r[2], r[3])
            for r in conn.execute(
                "SELECT external_id, severity, status, matched_device_id FROM external_alerts WHERE source = 'unifi'"
            ).fetchall()
        }
        # Switch OFFLINE → CRITIQUE ; AP DISCONNECTED → HAUTE
        assert alerts["unifi:site-paris:dev-sw-1:state"][0] == "CRITIQUE"
        assert alerts["unifi:site-paris:dev-sw-1:state"][1] == "OPEN"
        assert alerts["unifi:site-paris:dev-ap-1:state"][0] == "HAUTE"
        # CPU >= 90 → HAUTE ; RAM >= 80 (<90) → MOYENNE ; Heartbeat > 15 min → HAUTE
        assert alerts["unifi:site-paris:dev-gw-1:cpu"][0] == "HAUTE"
        assert alerts["unifi:site-paris:dev-gw-1:memory"][0] == "MOYENNE"
        assert alerts["unifi:site-paris:dev-gw-1:heartbeat"][0] == "HAUTE"
        # RAM >= 90 sur Lyon → HAUTE
        assert alerts["unifi:site-lyon:dev-lyon-sw:memory"][0] == "HAUTE"

        runs = conn_base.get_last_runs(conn)
        assert runs["unifi"]["status"] == "OK"
        assert runs["unifi"]["items_fetched"] == 6
        assert runs["unifi"]["items_matched"] == 3

    # Phase 2 : tout revient à la normale → toutes les alertes API 'unifi' passent RESOLVED
    phase["step"] = 2
    res2 = unifi.sync_unifi(settings=settings, actor="beta-op", http=mock_http)
    assert res2["ok"] is True
    assert res2["alerts_open"] == 0
    assert res2["alerts_resolved"] == 6

    with db.get_conn() as conn:
        open_api = conn.execute(
            "SELECT COUNT(*) FROM external_alerts WHERE source = 'unifi' AND status = 'OPEN'"
        ).fetchone()[0]
        resolved_api = conn.execute(
            "SELECT COUNT(*) FROM external_alerts WHERE source = 'unifi' AND status = 'RESOLVED'"
        ).fetchone()[0]
        open_syslog = conn.execute(
            "SELECT COUNT(*) FROM external_alerts WHERE source = 'unifi_syslog' AND status = 'OPEN'"
        ).fetchone()[0]
        assert open_api == 0
        assert resolved_api == 6
        assert open_syslog == 1  # L'alerte syslog n'a pas été touchée par le sync API


# --------------------------------------------------------------------------- Contournement Syslog brut résilient
def test_parse_unifi_raw_syslog_lines_all_event_types_and_broken_cef():
    # 1. Link down (RFC 3164)
    ev_down = unifi.parse_unifi_raw_syslog_line(
        "<131>Dec 17 13:10:02 USW-CORE-01 switchd[412]: Port 48 SFP+ uplink link down on 10.50.0.10"
    )
    assert ev_down is not None
    assert ev_down["event_type"] == "link_down"
    assert ev_down["severity"] == "CRITIQUE"  # uplink/SFP+
    assert ev_down["host"] == "USW-CORE-01"
    assert ev_down["ip"] == "10.50.0.10"
    assert ev_down["cef_malformed"] is False

    # 2. Link up (RFC 3164)
    ev_up = unifi.parse_unifi_raw_syslog_line(
        "<134>Dec 17 13:12:00 USW-CORE-01 switchd[412]: Port 12 link up 1000Mbps"
    )
    assert ev_up is not None
    assert ev_up["event_type"] == "link_up"
    assert ev_up["severity"] == "INFO"

    # 3. WAN failover (RFC 5424)
    ev_wan = unifi.parse_unifi_raw_syslog_line(
        "<130>1 2026-12-17T13:15:00Z UDM-PRO-GW ubios-udapi-server 1042 - - EVT_GW_WANTransition WAN1 down, failover to WAN2 active (10.50.0.1)"
    )
    assert ev_wan is not None
    assert ev_wan["event_type"] == "wan_failover"
    assert ev_wan["severity"] == "CRITIQUE"
    assert ev_wan["host"] == "UDM-PRO-GW"
    assert ev_wan["ip"] == "10.50.0.1"
    assert ev_wan["timestamp"] == "2026-12-17 13:15:00"

    # 4. AP disconnected
    ev_ap = unifi.parse_unifi_raw_syslog_line(
        "<131>Dec 17 13:20:00 U6-PRO-ETAGE2 mcad: EVT_AP_Lost_Contact Access Point disconnected (10.50.0.22)"
    )
    assert ev_ap is not None
    assert ev_ap["event_type"] == "ap_disconnected"
    assert ev_ap["severity"] == "HAUTE"
    assert ev_ap["ip"] == "10.50.0.22"

    # 5. IDS/IPS alert avec CEF Ubiquiti cassé (clés invalides / espaces / UNIFIcategory)
    broken_cef_line = (
        "<129>Dec 17 13:25:44 UDM-PRO-GW CEF:0|Ubiquiti|UniFi Network|11.1.61|EVT_IPS_IpsAlert|"
        "ET MALWARE CobaltStrike Beacon|9|UNIFIcategory=Security bad key=broken==val dvc=10.50.0.1 src=192.168.10.55"
    )
    ev_ips = unifi.parse_unifi_raw_syslog_line(broken_cef_line)
    assert ev_ips is not None
    assert ev_ips["event_type"] == "ids_ips_alert"
    assert ev_ips["severity"] == "CRITIQUE"
    assert ev_ips["cef_malformed"] is True
    assert ev_ips["host"] == "UDM-PRO-GW"
    assert ev_ips["ip"] == "10.50.0.1"

    # 6. Rogue AP sur CEF tronqué (< 7 champs)
    ev_rogue = unifi.parse_unifi_raw_syslog_line(
        "CEF:0|Ubiquiti|UniFi|11.1.61|EVT_AP_DetectRogueAP|Rogue AP detected SSID=Corp_Fake 10.50.0.22"
    )
    assert ev_rogue is not None
    assert ev_rogue["event_type"] == "rogue_ap"
    assert ev_rogue["severity"] == "HAUTE"
    assert ev_rogue["cef_malformed"] is True
    assert ev_rogue["ip"] == "10.50.0.22"

    # 7. Auth failure
    ev_auth = unifi.parse_unifi_raw_syslog_line(
        "<132>Dec 17 13:30:01 U6-PRO-ETAGE2 hostapd: EVT_WU_AuthFailure 802.1X fail RADIUS reject for user bob"
    )
    assert ev_auth is not None
    assert ev_auth["event_type"] == "auth_failure"
    assert ev_auth["severity"] == "MOYENNE"

    # 8. Ligne vide ignorée
    assert unifi.parse_unifi_raw_syslog_line("   ") is None


def test_ingest_unifi_syslog_lines_persists_correlates_and_is_idempotent(isolated_db):
    lines = [
        "",
        "<130>1 2026-12-17T13:15:00Z UDM-PRO-GW ubios - - - WAN failover triggered on 10.50.0.1",
        "<131>Dec 17 13:20:00 U6-PRO-ETAGE2 mcad: AP disconnected 10.50.0.22",
        "<129>Dec 17 13:25:44 UDM-PRO-GW CEF:0|Ubiquiti|UniFi Network|11.1.61|EVT_IPS_IpsAlert|ET SCAN Nmap|8|UNIFIbad key=1==2 dvc=10.50.0.1",
    ]
    res1 = unifi.ingest_unifi_syslog_lines(lines, actor="syslog-collector")
    assert res1["ok"] is True
    assert res1["processed"] == 4
    assert res1["ingested"] == 3
    assert res1["ignored"] == 1
    assert res1["matched"] == 3
    assert res1["malformed_cef_bypassed"] == 1

    # Ré-ingestion identique : idempotente (toujours 3 lignes dans external_alerts)
    res2 = unifi.ingest_unifi_syslog_lines(lines, actor="syslog-collector")
    assert res2["ok"] is True
    assert res2["ingested"] == 3

    with db.get_conn() as conn:
        rows = conn.execute(
            "SELECT external_id, severity, host, ip, site, status, matched_device_id FROM external_alerts WHERE source = 'unifi_syslog'"
        ).fetchall()
        assert len(rows) == 3
        for r in rows:
            assert r[4] == "Siege-Paris"  # site résolu depuis devices NAICA
            assert r[5] == "OPEN"
            assert r[6] is not None
        runs = conn_base.get_last_runs(conn)
        assert runs["unifi_syslog"]["status"] == "OK"
        assert runs["unifi_syslog"]["items_fetched"] == 3


def test_sync_max_pages_cap_optional_flags_and_error_redaction(isolated_db):
    api_key = "unifi_cap_secret_key_8888"
    called_urls: List[str] = []

    def mock_http(url, headers=None, timeout=10, verify=True):
        called_urls.append(url)
        if "/sites?" in url:
            return FakeResponse(
                200,
                {
                    "offset": 0,
                    "limit": 100,
                    "count": 1,
                    "totalCount": 500,  # Beaucoup plus que max_pages=2
                    "data": [{"id": f"site-{len(called_urls)}", "name": f"Site-{len(called_urls)}"}],
                },
            )
        if "/devices?" in url:
            return FakeResponse(
                200,
                {
                    "offset": 0,
                    "limit": 100,
                    "count": 1,
                    "totalCount": 1,
                    "data": [
                        {
                            "id": f"dev-{len(called_urls)}",
                            "name": "SW-ADOPT",
                            "ipAddress": "10.99.0.5",
                            "model": "USW-24",
                            "state": "ADOPTION_FAILED",
                        }
                    ],
                },
            )
        return FakeResponse(404, text="unexpected")

    settings = {
        "connectors": {
            "unifi": {
                "url": "https://10.50.0.1",
                "api_key": api_key,
                "max_pages": 2,
                "include_clients": False,
                "include_stats": False,
            }
        }
    }
    res = unifi.sync_unifi(settings=settings, actor="admin", http=mock_http)
    assert res["ok"] is True
    assert res["sites"] == 2  # Plafonné par max_pages=2
    assert res["clients"] == 0
    assert res["stats_collected"] == 0
    assert all("/clients" not in u and "/statistics/latest" not in u for u in called_urls)

    with db.get_conn() as conn:
        sevs = [
            r[0]
            for r in conn.execute(
                "SELECT severity FROM external_alerts WHERE source = 'unifi' AND status = 'OPEN'"
            ).fetchall()
        ]
        assert sevs and all(s == "CRITIQUE" for s in sevs)

    # Vérifie que le secret est expurgé en base (connector_sync_runs.error) en cas d'erreur HTTP
    def mock_http_fail(url, headers=None, timeout=10, verify=True):
        return FakeResponse(500, text=f"Upstream crash with X-API-Key: {api_key}")

    res_fail = unifi.sync_unifi(settings=settings, actor="admin", http=mock_http_fail)
    assert res_fail["ok"] is False
    assert api_key not in res_fail["message"]
    assert "[REDACTED]" in res_fail["message"]
    with db.get_conn() as conn:
        last = conn_base.get_last_runs(conn)["unifi"]
        assert last["status"] == "ERROR"
        assert api_key not in (last.get("error") or "")
        assert "[REDACTED]" in (last.get("error") or "")


def test_generic_syslog_event_and_vault_graceful_fallback():
    ev_generic = unifi.parse_unifi_raw_syslog_line(
        "<131>Dec 17 14:00:00 USW-CORE-01 daemon: Unexpected firmware watchdog notice"
    )
    assert ev_generic is not None
    assert ev_generic["event_type"] == "generic_event"
    assert ev_generic["severity"] == "HAUTE"  # PRI 131 % 8 == 3 (err -> HAUTE)

    # Référence VAULT manquante : ne lève jamais d'exception et retourne non configuré
    cfg = unifi.load_unifi_config(
        {"connectors": {"unifi": {"url": "https://10.50.0.1", "api_key": "VAULT:missing_key_xyz"}}}
    )
    assert cfg["api_key"] == ""
    assert unifi.is_configured(cfg) is False


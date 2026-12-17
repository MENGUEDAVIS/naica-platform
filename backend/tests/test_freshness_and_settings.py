"""Tests for multi-source freshness, extended admin settings API, access mapping, and 0020-0022 PG parity."""

from datetime import datetime, timedelta
import json
import yaml
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateTable

from naica import access, status
from naica.database import db
from naica.persistence import schema as pschema
from naica.security.redaction import REDACTED_PLACEHOLDER


# ---------------------------------------------------------------------------
# 1. Multi-source freshness
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source,expected_default",
    [
        ("ping", 600),
        ("snmp", 1800),
        ("config", 86400),
        ("fortigate_api", 3600),
        ("watch", 172800),
        ("connectors", 3600),
    ],
)
def test_evaluate_freshness_all_six_sources(source, expected_default, monkeypatch):
    monkeypatch.delenv("NAICA_REACHABILITY_STALE_HOURS", raising=False)
    now = datetime(2026, 6, 1, 12, 0, 0)

    # Fresh: well inside threshold
    fresh_ts = (now - timedelta(seconds=expected_default - 10)).strftime("%Y-%m-%d %H:%M:%S")
    res_fresh = status.evaluate_freshness(source, fresh_ts, now=now, settings={})
    assert res_fresh["source"] == source
    assert res_fresh["freshness"] == status.FRESHNESS_FRESH
    assert res_fresh["age_seconds"] == expected_default - 10
    assert res_fresh["threshold_seconds"] == expected_default
    assert res_fresh["measured_at"] == fresh_ts

    # Stale: strictly past threshold
    stale_ts = (now - timedelta(seconds=expected_default + 1)).strftime("%Y-%m-%d %H:%M:%S")
    res_stale = status.evaluate_freshness(source, stale_ts, now=now, settings={})
    assert res_stale["freshness"] == status.FRESHNESS_STALE
    assert res_stale["age_seconds"] == expected_default + 1

    # Unknown: missing / empty / unparseable timestamp -> NEVER fresh
    for bad in (None, "", "not-a-timestamp"):
        res_unk = status.evaluate_freshness(source, bad, now=now, settings={})
        assert res_unk["freshness"] == status.FRESHNESS_UNKNOWN
        assert res_unk["age_seconds"] is None
        assert res_unk["measured_at"] is None
        assert res_unk["threshold_seconds"] == expected_default


def test_freshness_custom_settings_and_env_override(monkeypatch):
    monkeypatch.delenv("NAICA_REACHABILITY_STALE_HOURS", raising=False)
    now = datetime(2026, 6, 1, 12, 0, 0)
    custom = {"freshness": {"snmp": 120, "connectors": 300, "invalid": -5, "flag": True}}

    policy = status.freshness_policy(custom)
    assert policy["snmp"] == 120
    assert policy["connectors"] == 300
    assert "invalid" not in policy and "flag" not in policy

    ts_180s = (now - timedelta(seconds=180)).strftime("%Y-%m-%d %H:%M:%S")
    assert status.evaluate_freshness("snmp", ts_180s, now=now, settings=custom)["freshness"] == status.FRESHNESS_STALE
    assert status.evaluate_freshness("connectors", ts_180s, now=now, settings=custom)["freshness"] == status.FRESHNESS_FRESH

    # NAICA_REACHABILITY_STALE_HOURS overrides ping threshold and keeps stale_after_seconds compatible
    monkeypatch.setenv("NAICA_REACHABILITY_STALE_HOURS", "0.5")
    assert status.LIVE_MEASURE_SECONDS == 600
    assert status.stale_after_seconds() == 1800.0
    policy_env = status.freshness_policy(custom)
    assert policy_env["ping"] == 1800
    ts_1000s = (now - timedelta(seconds=1000)).strftime("%Y-%m-%d %H:%M:%S")
    assert status.evaluate_freshness("ping", ts_1000s, now=now, settings=custom)["freshness"] == status.FRESHNESS_FRESH


# ---------------------------------------------------------------------------
# 2. Extended Admin Settings API + Vault + Redaction + Freshness Policy API
# ---------------------------------------------------------------------------


@pytest.fixture
def isolated_api(tmp_path, monkeypatch):
    # Isolated SQLite DB
    db_path = tmp_path / "naica_test.db"
    monkeypatch.setattr(db, "DB_PATH", db_path)
    db.init_db()

    # Isolated config dir with settings.yaml and Vault
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    settings_file = cfg_dir / "settings.yaml"
    settings_file.write_text(
        yaml.safe_dump(
            {
                "naica": {"version": "2.0"},
                "ollama": {"base_url": "http://localhost:11434", "model": "qwen2.5-coder:7b", "enabled": True},
                "notifications": {"glpi": {"enabled": False}},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    from config import loader, paths, vault
    monkeypatch.setattr(paths, "get_config_dir", lambda: cfg_dir)
    monkeypatch.setattr(loader, "get_config_dir", lambda: cfg_dir)
    monkeypatch.setattr(vault, "get_config_dir", lambda: cfg_dir)
    loader.Settings._instance = None
    loader.Settings._data = {}

    from naica import auth
    from api.rest import router

    state = {"user": {"username": "admin1", "role": "admin"}}
    monkeypatch.setattr(auth, "resolve_session", lambda token: state["user"])
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)

    yield client, state, settings_file, cfg_dir

    loader.Settings._instance = None
    loader.Settings._data = {}


def test_settings_connectors_watch_freshness_glpi_and_vault_redaction(isolated_api):
    client, state, settings_file, _cfg_dir = isolated_api
    from config.vault import Vault

    # Ensure there is a watch_source row we can toggle
    with db.get_conn() as conn:
        first_src = conn.execute("SELECT id FROM watch_sources LIMIT 1").fetchone()
        assert first_src is not None
        src_id = first_src[0]

    secret_values = {
        "netbox_token": "NB_SUPER_SECRET_111",
        "zabbix_token": "ZBX_SUPER_SECRET_222",
        "zabbix_password": "ZBX_PASS_SECRET_333",
        "prtg_token": "PRTG_TOKEN_SECRET_444",
        "prtg_passhash": "PRTG_HASH_SECRET_555",
        "nvd_api_key": "NVD_KEY_SECRET_666",
        "glpi_app_token": "GLPI_APP_SECRET_777",
        "glpi_user_token": "GLPI_USER_SECRET_888",
    }

    payload = {
        "connectors": {
            "netbox": {"enabled": True, "url": "https://netbox.local", "verify_tls": True, "timeout_seconds": 20},
            "zabbix": {"enabled": True, "url": "https://zabbix.local", "username": "naica-ro"},
            "prtg": {"enabled": True, "url": "https://prtg.local", "username": "prtg-ro"},
            "nvd": {"enabled": True},
            "operator_feeds": {"enabled": True, "feeds": [{"name": "Orange", "url": "https://status.orange.cm"}]},
        },
        "watch": {
            "scheduler": {"enabled": True, "jobs": {"daily": "06:30"}},
            "sources": {src_id: True},
        },
        "freshness": {
            "ping": 900,
            "snmp": 2400,
            "connectors": 1800,
        },
        "notifications": {
            "glpi": {
                "enabled": True,
                "api_url": "https://glpi.local/apirest.php",
                "bidirectional": True,
                "verify_tls": True,
                "timeout_seconds": 15,
            }
        },
        "secrets": secret_values,
    }

    resp = client.post("/api/v1/settings", json=payload)
    assert resp.status_code == 200 and resp.json() == {"ok": True}

    # 1. Disk settings.yaml stores VAULT: references, NEVER plaintext secrets
    raw_yaml = settings_file.read_text(encoding="utf-8")
    for sv in secret_values.values():
        assert sv not in raw_yaml
    saved = yaml.safe_load(raw_yaml)
    assert saved["connectors"]["netbox"]["token"] == "VAULT:netbox_token"
    assert saved["connectors"]["zabbix"]["token"] == "VAULT:zabbix_token"
    assert saved["connectors"]["zabbix"]["password"] == "VAULT:zabbix_password"
    assert saved["connectors"]["prtg"]["token"] == "VAULT:prtg_token"
    assert saved["connectors"]["prtg"]["passhash"] == "VAULT:prtg_passhash"
    assert saved["connectors"]["nvd"]["api_key"] == "VAULT:nvd_api_key"
    assert saved["notifications"]["glpi"]["app_token"] == "VAULT:glpi_app_token"
    assert saved["notifications"]["glpi"]["user_token"] == "VAULT:glpi_user_token"
    assert saved["notifications"]["glpi"]["bidirectional"] is True
    assert saved["notifications"]["glpi"]["timeout_seconds"] == 15
    assert saved["freshness"] == {"ping": 900, "snmp": 2400, "connectors": 1800}
    assert saved["watch"]["scheduler"]["enabled"] is True

    # 2. Vault actually holds the encrypted secrets
    v = Vault(read_only=True)
    for skey, sval in secret_values.items():
        assert v.resolve(f"VAULT:{skey}") == sval

    # 3. watch_sources.enabled updated in DB
    with db.get_conn() as conn:
        row = conn.execute("SELECT enabled FROM watch_sources WHERE id = ?", (src_id,)).fetchone()
        assert row[0] == 1

    # 4. GET /api/v1/settings redacts all secrets & VAULT refs
    get_resp = client.get("/api/v1/settings")
    assert get_resp.status_code == 200
    body_text = json.dumps(get_resp.json())
    for sv in secret_values.values():
        assert sv not in body_text
    assert "VAULT:" not in body_text
    got = get_resp.json()
    assert got["connectors"]["netbox"]["token"] == REDACTED_PLACEHOLDER
    assert got["connectors"]["prtg"]["passhash"] == REDACTED_PLACEHOLDER
    assert got["connectors"]["nvd"]["api_key"] == REDACTED_PLACEHOLDER
    assert got["notifications"]["glpi"]["app_token"] == REDACTED_PLACEHOLDER
    assert got["notifications"]["glpi"]["user_token"] == REDACTED_PLACEHOLDER

    # 5. GET /api/v1/freshness/policy accessible to authenticated viewer (even restricted DSI)
    db.create_user("dsi_viewer", "x", "viewer", "dsi")
    state["user"] = {"username": "dsi_viewer", "role": "viewer"}
    fp_resp = client.get("/api/v1/freshness/policy")
    assert fp_resp.status_code == 200
    fp = fp_resp.json()
    assert fp["ping"] == 900
    assert fp["snmp"] == 2400
    assert fp["connectors"] == 1800
    assert fp["config"] == 86400

    # 6. Validation rejects invalid freshness values
    state["user"] = {"username": "admin1", "role": "admin"}
    assert client.post("/api/v1/settings", json={"freshness": {"ping": 0}}).status_code == 422
    assert client.post("/api/v1/settings", json={"freshness": {"ping": -10}}).status_code == 422
    assert client.post("/api/v1/settings", json={"freshness": {"ping": True}}).status_code == 422


def test_connectors_and_freshness_access_mapping():
    op = access.effective_access("network_operator", {}, "operator")
    aud = access.effective_access("security_auditor", {}, "viewer")
    dsi = access.effective_access("dsi", {}, "viewer")
    itm = access.effective_access("it_manager", {}, "operator")

    # Freshness policy is shared across all authenticated accounts
    for a in (op, aud, dsi, itm):
        assert access.decide("GET", "/api/v1/freshness/policy", a)[0] is True

    # Connectors admin routes require parametres
    assert access.decide("GET", "/api/v1/connectors/status", op)[0] is False
    assert access.decide("POST", "/api/v1/connectors/netbox/sync", op)[0] is False
    assert access.decide("GET", "/api/v1/connectors/status", itm)[0] is True
    assert access.decide("POST", "/api/v1/connectors/netbox/sync", itm)[0] is False

    # External alerts and netbox diff are readable by operators; external alerts readable by auditor
    assert access.decide("GET", "/api/v1/connectors/external-alerts", op)[0] is True
    assert access.decide("GET", "/api/v1/connectors/netbox-diff", op)[0] is True
    assert access.decide("GET", "/api/v1/connectors/external-alerts", aud)[0] is True
    assert access.decide("POST", "/api/v1/connectors/external-alerts", aud)[0] is False
    assert access.decide("GET", "/api/v1/connectors/external-alerts", dsi)[0] is False


# ---------------------------------------------------------------------------
# 3. Migration 0020, 0021, 0022 + PostgreSQL Schema Manifest & DDL Parity
# ---------------------------------------------------------------------------


def test_migrations_0020_0021_0022_and_postgres_ddl_parity(tmp_path, monkeypatch):
    fresh = tmp_path / "parity.db"
    monkeypatch.setattr(db, "DB_PATH", fresh)
    db.init_db()

    mig = db.get_migration_status()
    assert mig["up_to_date"] is True
    applied = {m["version"] for m in mig["applied_versions"]}
    for expected in ("0020_commissioning_v1", "0021_change_execution_v1", "0022_connectors_v1"):
        assert expected in applied

    manifest = pschema.load_manifest()
    assert pschema.introspect(fresh) == manifest

    md, fks, findings = pschema.build_metadata(manifest)
    assert findings == []
    for tbl_name in ("connector_sync_runs", "external_inventory_items", "external_alerts"):
        assert tbl_name in md.tables
    assert "change_id" in md.tables["edit_jobs"].c
    assert "rollback_state" in md.tables["edit_jobs"].c

    # Compile every table to PostgreSQL DDL without error
    pg_dialect = postgresql.dialect()
    for tbl in md.sorted_tables:
        ddl = str(CreateTable(tbl).compile(dialect=pg_dialect))
        assert f"CREATE TABLE {tbl.name}" in ddl or f'CREATE TABLE "{tbl.name}"' in ddl

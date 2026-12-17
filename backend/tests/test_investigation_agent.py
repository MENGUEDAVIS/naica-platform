"""Tests de l'agent d'investigation déterministe en lecture seule (NAICA).

Couvre :
  1. Investigation équipement (hors ligne, ping périmé -> unknowns, alertes, dérives, CIS, CVE).
  2. Investigation panne de site (outage_rca -> cause racine en hypothèse, aval collatéral,
     nœud UNKNOWN périmé et alive_despite_cut en zone d'inconnu).
  3. Isolation RBAC par vue (RESTRICTED_BY_RBAC + zéro fuite de données restreintes).
  4. Cible inconnue (aucune invention de fait ni d'hypothèse).
  5. Garantie stricte 100 % lecture seule (zéro écriture SQLite).
  6. Routes FastAPI GET /api/v1/investigate/tools et POST /api/v1/investigate.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api import investigate_routes, rest as api_rest
from naica import access as naica_access
from naica import llm_client, site_intel
from naica.database import db
from naica.investigate import (
    TOOL_REGISTRY,
    extract_target_from_question,
    inspect_fleet_hotspots,
    list_tools_metadata,
    ollama_tool_schemas,
    run_investigation,
)

NOW = datetime(2026, 11, 16, 14, 0, 0)
FRESH_TS = "2026-11-16 13:59:00"
STALE_TS = "2026-11-16 09:00:00"


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    """Initialise une base SQLite temporaire isolée pour chaque test."""
    db_file = tmp_path / "investigate_test.db"
    monkeypatch.setattr(db, "DB_PATH", db_file)
    monkeypatch.delenv("NAICA_DB_BACKEND", raising=False)
    monkeypatch.delenv("NAICA_PG_URL", raising=False)
    db.init_db()
    return db_file


def _insert_device(
    hostname: str,
    ip: str,
    site: str,
    role: str = "access",
    *,
    is_online: Any = 1,
    is_reachable: Any = 1,
    last_ping: Any = FRESH_TS,
    last_seen: Any = FRESH_TS,
    ping_latency_ms: Any = 2.5,
    model: str = "WS-C2960X-48FPS",
    ios_version: str = "15.2(7)E",
) -> int:
    with db.get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO devices (
                hostname, ip, site, role, model, ios_version,
                is_online, is_reachable, ping_latency_ms, last_ping, last_seen
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                hostname, ip, site, role, model, ios_version,
                is_online, is_reachable, ping_latency_ms, last_ping, last_seen,
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def _seed_device_scenario() -> int:
    """Crée un équipement hors ligne avec ping périmé, alerte, maintenance, dérive, CIS et CVE."""
    dev_id = _insert_device(
        "SW-BONABERI-ACC01",
        "10.68.10.11",
        "Bonaberi",
        role="access",
        is_online=0,
        is_reachable=0,
        last_ping=STALE_TS,
        last_seen=STALE_TS,
        ping_latency_ms=None,
    )
    with db.get_conn() as conn:
        # Transition d'état récente
        conn.execute(
            """
            INSERT INTO device_state_events (device_id, hostname, site, state, previous_state, changed_at, latency_ms, source)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (dev_id, "SW-BONABERI-ACC01", "Bonaberi", "DOWN", "UP", "2026-11-16 13:50:00", None, "icmp"),
        )
        # Alerte NAICA ouverte
        conn.execute(
            """
            INSERT INTO alerts (created_at, device_id, alert_type, severity, title, description, is_acked)
            VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (FRESH_TS, dev_id, "device_down", "CRITIQUE", "SW-BONABERI-ACC01 injoignable", "Ping ICMP KO",),
        )
        # Alerte externe corrélée
        conn.execute(
            """
            INSERT INTO external_alerts (source, external_id, severity, title, host, ip, site, status, matched_device_id, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?)
            """,
            ("zabbix", "zbx-901", "HIGH", "Interface Gi1/0/48 down", "SW-BONABERI-ACC01", "10.68.10.11", "Bonaberi", dev_id, FRESH_TS, FRESH_TS),
        )
        # Maintenance opérateur déclarée en cours
        conn.execute(
            """
            INSERT INTO operator_maintenances (operator, site, starts_at, ends_at, description, reference, declared_by, declared_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("Orange Cameroun", "Bonaberi", "2026-11-16 13:00", "2026-11-16 16:00", "Travaux fibre optique", "CHG-442", "admin", "2026-11-16 10:00"),
        )
        # Snapshot config + dérive
        cur = conn.execute(
            "INSERT INTO configs (device_id, collected_at, running_config, checksum) VALUES (?, ?, ?, ?)",
            (dev_id, STALE_TS, "hostname SW-BONABERI-ACC01\n", "chk-1"),
        )
        cfg_id = int(cur.lastrowid)
        conn.execute(
            """
            INSERT INTO config_diffs (device_id, detected_at, prev_config_id, curr_config_id, diff_text, affected_sections, severity)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (dev_id, "2026-11-16 13:30:00", cfg_id, cfg_id, "- spanning-tree", json.dumps(["vlan", "stp"]), "HAUTE"),
        )
        # Non-conformité CIS critique
        conn.execute(
            """
            INSERT INTO findings (device_id, config_id, detected_at, rule_id, rule_name, description, severity, is_resolved)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (dev_id, cfg_id, FRESH_TS, "CIS-1.5.2", "Telnet activé sur VTY", "Transport input telnet détecté", "CRITIQUE"),
        )
        # CVE critique non résolue
        conn.execute(
            """
            INSERT INTO cve_findings (device_id, cve_id, cvss_score, description, ios_version, detected_at, is_resolved)
            VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (dev_id, "CVE-2023-20198", 10.0, "Cisco IOS XE Web UI Privilege Escalation", "15.2(7)E", FRESH_TS),
        )
        conn.commit()
    return dev_id


def test_device_investigation_stale_ping_alerts_drifts_and_cves(isolated_db):
    _seed_device_scenario()
    report = run_investigation("SW-BONABERI-ACC01", "Pourquoi ce switch ne répond plus ?", allowed=None, now=NOW)

    assert report["read_only"] is True
    assert report["resolved_kind"] == "device"
    assert report["resolved_name"] == "SW-BONABERI-ACC01"
    assert report["site"] == "Bonaberi"
    assert report["llm_synthesis"] is None
    assert len(report["steps"]) == 6

    # Ping périmé -> jamais présenté comme mesure fraîche, signalé dans unknowns
    assert any(u["reason"] == "STALE_MEASUREMENT" for u in report["unknowns"])

    # Alertes, maintenance déclarée, dérive, CIS et CVE présents dans facts avec leurs états de preuve
    fact_texts = " ".join(f["text"] for f in report["facts"])
    assert "alerte(s) NAICA" in fact_texts
    assert "alerte(s) externe(s)" in fact_texts
    assert "Maintenance opérateur DÉCLARÉE" in fact_texts
    assert "dérive(s) de configuration" in fact_texts
    assert "non-conformité(s) CIS" in fact_texts
    assert "CVE-2023-20198" in fact_texts

    # La maintenance déclarée porte proof_state == DECLARED
    maint_facts = [f for f in report["facts"] if "Maintenance opérateur" in f["text"]]
    assert maint_facts and maint_facts[0]["proof_state"] == "DECLARED"

    # Au moins une vérification recommandée (ping frais / CVE / diff)
    assert len(report["recommended_checks"]) >= 2
    assert "Bonaberi" in report["executive_summary"] or "SW-BONABERI-ACC01" in report["executive_summary"]


def test_site_outage_investigation_runs_outage_rca_honestly(isolated_db, monkeypatch):
    _insert_device("FW-BON", "10.68.0.1", "Bonaberi", role="firewall")
    _insert_device("CORE-1", "10.68.0.2", "Bonaberi", role="core", is_online=0, is_reachable=0)
    _insert_device("ACC-1", "10.68.0.3", "Bonaberi", role="access", is_online=0, is_reachable=0)
    _insert_device("ACC-STALE", "10.68.0.4", "Bonaberi", role="access", is_online=1, last_ping=STALE_TS)
    _insert_device("ACC-ALIVE", "10.68.0.5", "Bonaberi", role="access", is_online=1, last_ping=FRESH_TS)

    fake_topo = {
        "site": "Bonaberi",
        "wan": {"state": "up"},
        "nodes": [
            {"id": "FW-BON", "tier": 0, "kind": "firewall", "ip": "10.68.0.1", "is_online": True, "last_ping": FRESH_TS},
            {"id": "CORE-1", "tier": 2, "kind": "core", "ip": "10.68.0.2", "is_online": False, "last_ping": FRESH_TS},
            {"id": "ACC-1", "tier": 4, "kind": "access", "ip": "10.68.0.3", "is_online": False, "last_ping": FRESH_TS},
            {"id": "ACC-STALE", "tier": 4, "kind": "access", "ip": "10.68.0.4", "is_online": True, "last_ping": STALE_TS},
            {"id": "ACC-ALIVE", "tier": 4, "kind": "access", "ip": "10.68.0.5", "is_online": True, "last_ping": FRESH_TS},
        ],
        "links": [
            {"from": "FW-BON", "to": "CORE-1", "evidence": {"state": "confirmed", "stale": False}},
            {"from": "CORE-1", "to": "ACC-1", "evidence": {"state": "confirmed", "stale": False}},
            {"from": "CORE-1", "to": "ACC-STALE", "evidence": {"state": "confirmed", "stale": False}},
            {"from": "CORE-1", "to": "ACC-ALIVE", "evidence": {"state": "confirmed", "stale": False}},
        ],
    }
    monkeypatch.setattr(site_intel, "build_site_topology", lambda site, fresh=False: fake_topo)

    report = run_investigation("Bonaberi", allowed=None, now=NOW)
    assert report["resolved_kind"] == "site"
    assert report["resolved_name"] == "Bonaberi"

    # Cause probable en HYPOTHÈSE (jamais certitude) avec confiance HIGH et ACC-1 en aval isolé
    assert any(
        "CORE-1" in h["text"] and "ACC-1" in h["text"] and h["confidence"] == "HIGH"
        for h in report["hypotheses"]
    )
    # Nœud périmé ACC-STALE signalé dans unknowns (ISOLATED_UNVERIFIED / UNVERIFIED_SITE_NODES)
    assert any("ACC-STALE" in u["text"] for u in report["unknowns"])
    # Nœud ACC-ALIVE répondant au ping derrière CORE-1 signalé comme lacune de preuve ALIVE_DESPITE_CUT
    assert any(u["reason"] == "ALIVE_DESPITE_CUT" and "ACC-ALIVE" in u["text"] for u in report["unknowns"])
    # Vérification recommandée sur CORE-1 et sur l'amont vivant FW-BON
    check_targets = {c["target"] for c in report["recommended_checks"]}
    assert "CORE-1" in check_targets
    assert "FW-BON" in check_targets


def test_rbac_isolation_blocks_forbidden_views_without_data_leak(isolated_db):
    _seed_device_scenario()

    # Profil restreint à "parc" uniquement : pas d'accès à pannes, cartographie, alertes, maintenances, conformite, vulnerabilites
    parc_only = frozenset({"parc"})
    report = run_investigation("SW-BONABERI-ACC01", allowed=parc_only, now=NOW)

    assert report["resolved_kind"] == "device"
    steps_by_tool = {s["tool"]: s for s in report["steps"]}
    assert steps_by_tool["resolve_target"]["status"] == "OK"
    assert steps_by_tool["inspect_device_reachability"]["status"] == "OK"
    assert steps_by_tool["inspect_topology_context"]["status"] == "RESTRICTED_BY_RBAC"
    assert steps_by_tool["inspect_site_outage_rca"]["status"] == "RESTRICTED_BY_RBAC"
    assert steps_by_tool["inspect_alerts_and_maintenances"]["status"] == "RESTRICTED_BY_RBAC"
    assert steps_by_tool["inspect_drifts_and_exposure"]["status"] == "RESTRICTED_BY_RBAC"

    # Zéro fuite de CVE, CIS, alerte, maintenance ou dérive dans tout le rapport JSON
    serialized = json.dumps(report, ensure_ascii=False)
    for secret_marker in ("CVE-2023-20198", "CIS-1.5.2", "Telnet activé", "Orange Cameroun", "zbx-901", "spanning-tree"):
        assert secret_marker not in serialized

    # Profil direction uniquement (sans parc ni cartographie) : même la résolution de cible est bloquée par RBAC
    dir_report = run_investigation("SW-BONABERI-ACC01", allowed=frozenset({"direction"}), now=NOW)
    assert dir_report["resolved_kind"] == "unknown"
    assert dir_report["steps"][0]["status"] == "RESTRICTED_BY_RBAC"
    assert "SW-BONABERI-ACC01" not in json.dumps(dir_report["facts"])

    # Profil DSI (cartographie en lecture mais sans vue parc) : aucune fuite de l'équipement
    dsi_allowed = naica_access.readable_views(naica_access.effective_access("dsi", {}, "viewer"))
    dsi_report = run_investigation("SW-BONABERI-ACC01", allowed=dsi_allowed, now=NOW)
    assert dsi_report["resolved_kind"] == "unknown"
    assert "SW-BONABERI-ACC01" not in json.dumps(dsi_report["facts"])


def test_unknown_target_never_invents_data(isolated_db):
    _insert_device("SW-REAL-01", "10.0.0.10", "Douala")
    report = run_investigation("NON-EXISTENT-HOST-999", allowed=None, now=NOW)

    assert report["resolved_kind"] == "unknown"
    assert report["resolved_name"] is None
    assert report["facts"] == []
    assert report["hypotheses"] == []
    assert any(u["reason"] == "TARGET_NOT_FOUND" for u in report["unknowns"])
    assert len(report["recommended_checks"]) >= 1


def test_read_only_guarantee_zero_database_writes(isolated_db):
    _seed_device_scenario()

    def _snapshot_counts() -> Dict[str, int]:
        tables = [
            "devices", "configs", "config_diffs", "findings", "cve_findings",
            "alerts", "external_alerts", "operator_maintenances", "device_state_events",
        ]
        out: Dict[str, int] = {}
        with db.get_conn() as conn:
            for t in tables:
                out[t] = int(conn.execute(f"SELECT COUNT(*) AS c FROM {t}").fetchone()["c"])
        return out

    with db.get_conn() as conn:
        version_before = conn.execute("PRAGMA data_version").fetchone()[0]
    counts_before = _snapshot_counts()

    report = run_investigation("SW-BONABERI-ACC01", allowed=None, now=NOW)
    assert report["read_only"] is True

    counts_after = _snapshot_counts()
    with db.get_conn() as conn:
        version_after = conn.execute("PRAGMA data_version").fetchone()[0]

    assert counts_before == counts_after
    assert version_before == version_after


def test_api_routes_tools_and_post_investigation(isolated_db):
    _seed_device_scenario()

    app = FastAPI()
    app.include_router(investigate_routes.router)
    app.dependency_overrides[api_rest.require_viewer] = lambda: {"username": "tester", "role": "viewer"}

    client = TestClient(app)

    r_tools = client.get("/api/v1/investigate/tools")
    assert r_tools.status_code == 200
    payload_tools = r_tools.json()
    assert payload_tools["read_only"] is True
    assert len(payload_tools["tools"]) == 7
    assert len(TOOL_REGISTRY) == 7
    assert [t["name"] for t in payload_tools["tools"]] == [t["name"] for t in list_tools_metadata()]

    # 422 uniquement si target ET question sont vides
    r_empty = client.post("/api/v1/investigate", json={"target": "", "question": "   "})
    assert r_empty.status_code == 422

    # Investigation ciblée classique
    r_inv = client.post("/api/v1/investigate", json={"target": "SW-BONABERI-ACC01", "question": "Diagnostic"})
    assert r_inv.status_code == 200
    body = r_inv.json()
    assert body["read_only"] is True
    assert body["orchestration_mode"] == "deterministic"
    assert body["resolved_kind"] == "device"
    assert body["resolved_name"] == "SW-BONABERI-ACC01"
    assert len(body["steps"]) == 6

    # Investigation ouverte sans cible (parc complet)
    r_fleet = client.post("/api/v1/investigate", json={"target": "", "question": "Où sont les problèmes ?"})
    assert r_fleet.status_code == 200
    fleet_body = r_fleet.json()
    assert fleet_body["resolved_kind"] == "fleet"
    assert fleet_body["resolved_name"] == "Parc complet"
    assert fleet_body["steps"][0]["tool"] == "inspect_fleet_hotspots"


def test_target_free_fleet_hotspots_and_rbac_filtering(isolated_db):
    dev_id = _seed_device_scenario()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO compliance_scores (device_id, site, score, scored_at) VALUES (?, ?, ?, ?)",
            (dev_id, "Bonaberi", 42, FRESH_TS),
        )
        conn.commit()

    report = run_investigation("", "Où sont les problèmes en ce moment ?", allowed=None, now=NOW)
    assert report["read_only"] is True
    assert report["orchestration_mode"] == "deterministic"
    assert report["resolved_kind"] == "fleet"
    assert report["resolved_name"] == "Parc complet"
    assert report["site"] == "Bonaberi"

    step_tools = [s["tool"] for s in report["steps"]]
    assert step_tools[0] == "inspect_fleet_hotspots"
    assert "inspect_site_outage_rca" in step_tools
    assert "inspect_alerts_and_maintenances" in step_tools
    assert "inspect_device_reachability" in step_tools

    facts_text = " ".join(f["text"] for f in report["facts"])
    assert "Bonaberi" in facts_text
    assert "SW-BONABERI-ACC01" in facts_text
    assert "42/100" in facts_text

    # RBAC : si seul `parc` est autorisé, alertes / conformite / vulnerabilites sont dans restricted_sources
    step_parc_only = inspect_fleet_hotspots(allowed=frozenset({"parc"}), now=NOW)
    assert step_parc_only["status"] == "OK"
    assert set(step_parc_only["data"]["restricted_sources"]) == {"alertes", "conformite", "vulnerabilites"}
    assert step_parc_only["data"]["top_alert_sites"] == []
    assert step_parc_only["data"]["critical_cve_devices"] == []
    assert step_parc_only["data"]["worst_compliance"] == []
    assert len(step_parc_only["data"]["offline_devices"]) == 1


def test_natural_language_target_extraction(isolated_db):
    _seed_device_scenario()
    _insert_device("CMASODLANET1", "10.68.30.252", "Douala", role="core")

    # Extraction site
    assert extract_target_from_question("Vérifie le site Bonaberi stp", allowed=None) == "Bonaberi"
    rep_site = run_investigation("", "Pourquoi Bonaberi a des alertes ?", allowed=None, now=NOW)
    assert rep_site["resolved_kind"] == "site"
    assert rep_site["resolved_name"] == "Bonaberi"

    # Extraction hostname
    assert extract_target_from_question("Vérifie CMASODLANET1", allowed=None) == "CMASODLANET1"
    rep_dev = run_investigation("", "Vérifie CMASODLANET1", allowed=None, now=NOW)
    assert rep_dev["resolved_kind"] == "device"
    assert rep_dev["resolved_name"] == "CMASODLANET1"

    # Extraction IPv4
    assert extract_target_from_question("Ping 10.68.30.252", allowed=None) == "10.68.30.252"
    rep_ip = run_investigation("", "Ping 10.68.30.252", allowed=None, now=NOW)
    assert rep_ip["resolved_kind"] == "device"
    assert rep_ip["resolved_name"] == "CMASODLANET1"

    # Aucune cible dans la question -> None
    assert extract_target_from_question("Où y a-t-il des problèmes en ce moment ?", allowed=None) is None


def test_llm_tool_calling_loop_rbac_turn_cap_and_fallback(isolated_db, monkeypatch):
    _seed_device_scenario()

    # 1) Schémas filtrés par RBAC
    full_schemas = ollama_tool_schemas(allowed=None)
    assert len(full_schemas) == 7
    parc_schemas = ollama_tool_schemas(allowed=frozenset({"parc"}))
    parc_names = {s["function"]["name"] for s in parc_schemas}
    assert "inspect_fleet_hotspots" in parc_names
    assert "resolve_target" in parc_names
    assert "inspect_device_reachability" in parc_names
    assert "inspect_drifts_and_exposure" not in parc_names
    assert "inspect_alerts_and_maintenances" not in parc_names

    # 2) Boucle Ollama simulée : appelle inspect_fleet_hotspots puis tente un outil interdit (rejeté par RBAC), puis répond
    class FakeOllamaClient:
        def __init__(self):
            self.calls = 0

        def chat(self, model, messages, tools=None):
            self.calls += 1
            if self.calls == 1:
                return {
                    "message": {
                        "content": "",
                        "tool_calls": [
                            {"function": {"name": "inspect_fleet_hotspots", "arguments": {}}},
                            # Tentative d'appel d'un outil non autorisé pour parc_only
                            {"function": {"name": "inspect_drifts_and_exposure", "arguments": {"device_id": 1}}},
                        ],
                    }
                }
            return {
                "message": {
                    "content": "Fait mesuré : SW-BONABERI-ACC01 (site Bonaberi) est hors ligne. Vérifiez le ping.",
                }
            }

    monkeypatch.setattr(llm_client, "is_enabled", lambda: True)
    monkeypatch.setattr(llm_client, "get_model", lambda: "qwen3.5:4b")
    monkeypatch.setattr(llm_client, "provider_info", lambda: {"provider_mode": "local"})
    monkeypatch.setattr(llm_client, "get_client", lambda timeout=45: FakeOllamaClient())

    rep_llm = run_investigation(
        "",
        "Où sont les problèmes ?",
        allowed=frozenset({"parc"}),
        use_llm=True,
        now=NOW,
    )
    assert rep_llm["orchestration_mode"] == "llm_tools"
    assert rep_llm["llm_synthesis"] is not None
    assert rep_llm["llm_synthesis"]["model"] == "qwen3.5:4b"
    assert "SW-BONABERI-ACC01" in rep_llm["llm_synthesis"]["text"]
    # Seul l'outil autorisé a été exécuté (inspect_drifts_and_exposure bloqué par whitelist RBAC)
    assert [s["tool"] for s in rep_llm["steps"]] == ["inspect_fleet_hotspots"]
    assert "CVE-2023-20198" not in json.dumps(rep_llm, ensure_ascii=False)

    # 3) Plafond max 4 tours respecté même si le modèle boucle à l'infini
    class LoopingOllamaClient:
        def __init__(self):
            self.tool_turns = 0
            self.total_calls = 0

        def chat(self, model, messages, tools=None):
            self.total_calls += 1
            if tools is not None:
                self.tool_turns += 1
                return {
                    "message": {
                        "content": "",
                        "tool_calls": [
                            {"function": {"name": "inspect_fleet_hotspots", "arguments": {}}},
                        ],
                    }
                }
            return {"message": {"content": "Synthèse finale après plafond de 4 tours."}}

    loop_client = LoopingOllamaClient()
    monkeypatch.setattr(llm_client, "get_client", lambda timeout=45: loop_client)

    rep_capped = run_investigation("", "Scan parc", allowed=None, use_llm=True, now=NOW)
    assert rep_capped["orchestration_mode"] == "llm_tools"
    assert loop_client.tool_turns == 4
    assert len(rep_capped["steps"]) == 4
    assert rep_capped["llm_synthesis"]["text"] == "Synthèse finale après plafond de 4 tours."

    # 4) Repli déterministe automatique si Ollama échoue ou renvoie 0 outil
    class BrokenOllamaClient:
        def chat(self, model, messages, tools=None):
            raise TimeoutError("Ollama unreachable")

    monkeypatch.setattr(llm_client, "get_client", lambda timeout=45: BrokenOllamaClient())
    rep_fb = run_investigation("", "Où sont les problèmes ?", allowed=None, use_llm=True, now=NOW)
    assert rep_fb["orchestration_mode"] == "deterministic_fallback"
    assert rep_fb["resolved_kind"] == "fleet"
    assert rep_fb["steps"][0]["tool"] == "inspect_fleet_hotspots"

    class ZeroToolOllamaClient:
        def chat(self, model, messages, tools=None):
            return {"message": {"content": "Je pense qu'il y a une panne sans vérifier."}}

    monkeypatch.setattr(llm_client, "get_client", lambda timeout=45: ZeroToolOllamaClient())
    rep_zero = run_investigation("SW-BONABERI-ACC01", "Diagnostic", allowed=None, use_llm=True, now=NOW)
    assert rep_zero["orchestration_mode"] == "deterministic_fallback"
    assert rep_zero["resolved_kind"] == "device"
    assert len(rep_zero["steps"]) == 6

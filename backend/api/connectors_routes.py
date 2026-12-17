"""Routes API REST des connecteurs externes NAICA (/api/v1/connectors/*).

Sécurité et RBAC :
  - Tous les endpoints de statut détaillé, test et synchronisation exigent `require_admin`.
  - Les vues de lecture `external-alerts` et `netbox-diff` exigent `require_viewer`.
  - Aucun secret, jeton ou mot de passe n'est jamais renvoyé dans une réponse API.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from typing import Any, Callable, Dict, List, Optional

import requests
from fastapi import APIRouter, Depends, HTTPException, Query

from api.rest import require_admin, require_viewer
from naica.connectors.base import (
    ensure_connector_tables,
    get_connector_config,
    get_last_runs,
    is_network_blocked,
    now_ts,
    record_sync_run,
    sanitize_text,
)
from naica.connectors.netbox import get_netbox_diff, is_netbox_configured, sync_netbox, test_netbox
from naica.connectors.opennms import is_opennms_configured, sync_opennms, test_opennms
from naica.connectors.operator_feeds import (
    is_operator_feeds_configured,
    sync_operator_feeds,
    test_operator_feeds,
)
from naica.connectors.prtg import is_prtg_configured, sync_prtg, test_prtg
from naica.connectors.siem import (
    is_elastic_siem_configured,
    is_splunk_configured,
    is_syslog_cef_configured,
    sync_elastic_siem,
    sync_splunk,
    sync_syslog_cef,
    test_elastic_siem,
    test_splunk,
    test_syslog_cef,
)
from naica.connectors.wazuh import is_wazuh_configured, sync_wazuh, test_wazuh
from naica.connectors.zabbix import is_zabbix_configured, sync_zabbix, test_zabbix
from naica.connectors.unifi import (
    ingest_unifi_syslog_lines,
    is_unifi_configured,
    sync_unifi,
    test_unifi,
)
from naica.connectors.cloud import (
    build_hybrid_cloud_summary,
    is_provider_configured as is_cloud_configured,
    sync_aws,
    sync_azure,
    sync_gcp,
    test_connection as test_cloud_connection,
)
from naica.database import db
from naica.operational import glpi_client
from naica.watch import service as watch_service

router = APIRouter(prefix="/api/v1/connectors", tags=["connectors"])

SUPPORTED_CONNECTORS = (
    "netbox",
    "zabbix",
    "prtg",
    "opennms",
    "unifi",
    "cloud_aws",
    "cloud_azure",
    "cloud_gcp",
    "wazuh",
    "elastic_siem",
    "splunk",
    "syslog_cef",
    "glpi",
    "nvd",
    "operator_feeds",
)


def _load_settings_raw() -> Dict[str, Any]:
    try:
        from config.loader import load_settings
        return load_settings().raw() or {}
    except Exception:
        return {}


def _safe_scalar(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> int:
    try:
        row = conn.execute(sql, params).fetchone()
        return int(row[0]) if row and row[0] is not None else 0
    except sqlite3.OperationalError:
        return 0


def _test_nvd(settings: Optional[Dict[str, Any]] = None, http: Optional[Callable[..., Any]] = None) -> Dict[str, Any]:
    api_key = watch_service._resolve_nvd_api_key()
    secrets = [api_key] if api_key else []
    if is_network_blocked(http=http):
        return {
            "ok": False,
            "api_key_configured": bool(api_key),
            "latency_ms": None,
            "message": "Appel réseau NVD interdit en environnement de test.",
        }
    url = f"{watch_service.NVD_API_URL}?resultsPerPage=1"
    headers = {"User-Agent": "NAICA-watch/1 (read-only)"}
    if api_key:
        headers["apiKey"] = api_key
    t0 = time.monotonic()
    try:
        resp = (
            http(url, headers=headers, timeout=15)
            if http is not None
            else requests.get(url, headers=headers, timeout=15)
        )
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            return {
                "ok": False,
                "api_key_configured": bool(api_key),
                "latency_ms": latency_ms,
                "message": f"Échec connexion NVD API v2.0 (HTTP {resp.status_code}) : {body}",
            }
        data = resp.json() if hasattr(resp, "json") else {}
        total = data.get("totalResults")
        key_txt = "avec clé API" if api_key else "sans clé API (rate-limit 6 s)"
        return {
            "ok": True,
            "api_key_configured": bool(api_key),
            "total_results": total,
            "latency_ms": latency_ms,
            "message": f"Connexion NVD API v2.0 réussie ({key_txt}).",
        }
    except Exception as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "api_key_configured": bool(api_key),
            "latency_ms": latency_ms,
            "message": f"Erreur connexion NVD : {sanitize_text(str(exc), secrets)}",
        }


def _sync_nvd(actor: str = "admin", http: Optional[Callable[..., Any]] = None) -> Dict[str, Any]:
    started = now_ts()
    try:
        with db.get_conn() as conn:
            ensure_connector_tables(conn)
            cves = []
            try:
                cves = [
                    r[0]
                    for r in conn.execute("SELECT DISTINCT cve_id FROM cve_findings WHERE COALESCE(is_resolved,0)=0")
                    if r and r[0]
                ]
            except sqlite3.OperationalError:
                cves = []
        payload = watch_service.fetch_nvd_cves(cves=cves or None, http=http)
        with db.get_conn() as conn:
            ensure_connector_tables(conn)
            res = watch_service.ingest(conn, "nvd", payload, mode="EXPLICIT_FETCH", actor=actor)
            ok = res.get("status") == "OK"
            record_sync_run(
                conn,
                "nvd",
                "sync",
                "OK" if ok else "ERROR",
                started_at=started,
                finished_at=now_ts(),
                items_fetched=int(res.get("items", 0)),
                items_matched=int(res.get("new", 0)) + int(res.get("changed", 0)),
                details=res,
                error=res.get("error_code"),
                actor=actor,
            )
        return {
            "ok": ok,
            "message": f"Synchronisation NVD terminée : {res.get('items', 0)} CVE traité(s) ({res.get('new', 0)} nouveau(x))."
            if ok
            else f"Échec ingestion NVD : {res.get('error_code')}",
            "result": res,
        }
    except Exception as exc:
        clean_err = sanitize_text(str(exc))
        with db.get_conn() as conn:
            record_sync_run(conn, "nvd", "sync", "ERROR", started_at=started, error=clean_err, actor=actor)
        return {"ok": False, "message": f"Échec synchronisation NVD : {clean_err}"}


def test_ollama_connectivity(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Teste la connectivité Ollama (`GET {base_url}/api/tags`) sans exposer la clé API."""
    from naica import llm_client

    st = settings if settings is not None else _load_settings_raw()
    cfg = dict(st.get("ollama") or {})
    base_url = (cfg.get("base_url") or "http://localhost:11434").strip().rstrip("/")
    configured_model = (cfg.get("model") or "qwen2.5-coder:7b").strip()
    api_key = ""
    if cfg.get("api_key"):
        from naica.connectors.base import resolve_secret
        api_key = resolve_secret(cfg.get("api_key"), fallback_vault_key="ollama_api_key")
    else:
        api_key = llm_client.get_api_key()

    from urllib.parse import urlparse
    host = urlparse(base_url if "://" in base_url else f"http://{base_url}").hostname or ""
    mode = "local" if llm_client._is_local_host(host) else "remote"

    if is_network_blocked(http=http):
        return {
            "ok": False,
            "mode": mode,
            "base_url": base_url,
            "configured_model": configured_model,
            "available_models": [],
            "model_present": False,
            "message": "Appel réseau Ollama interdit en environnement de test.",
        }

    headers = {"Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    secrets = [api_key] if api_key else []
    url = f"{base_url}/api/tags"
    try:
        resp = (
            http(url, headers=headers, timeout=10)
            if http is not None
            else requests.get(url, headers=headers, timeout=10)
        )
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            return {
                "ok": False,
                "mode": mode,
                "base_url": base_url,
                "configured_model": configured_model,
                "available_models": [],
                "model_present": False,
                "message": f"Échec connexion Ollama (HTTP {resp.status_code}) : {body}",
            }
        data = resp.json() if hasattr(resp, "json") else {}
        models_raw = data.get("models") if isinstance(data, dict) else []
        available = [
            str(m.get("name"))
            for m in (models_raw or [])
            if isinstance(m, dict) and m.get("name")
        ]
        model_present = any(
            m == configured_model or m.split(":", 1)[0] == configured_model.split(":", 1)[0]
            for m in available
        )
        return {
            "ok": True,
            "mode": mode,
            "base_url": base_url,
            "configured_model": configured_model,
            "available_models": available,
            "model_present": model_present,
            "message": (
                f"Ollama joignable ({len(available)} modèle(s) disponible(s), modèle configuré présent)."
                if model_present
                else f"Ollama joignable ({len(available)} modèle(s)), mais le modèle « {configured_model} » n'est pas installé."
            ),
        }
    except Exception as exc:
        return {
            "ok": False,
            "mode": mode,
            "base_url": base_url,
            "configured_model": configured_model,
            "available_models": [],
            "model_present": False,
            "message": f"Erreur connexion Ollama : {sanitize_text(str(exc), secrets)}",
        }


@router.get("")
def list_connectors(_admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    """Statut structuré de tous les connecteurs externes (aucun secret renvoyé)."""
    st = _load_settings_raw()
    with db.get_conn() as conn:
        ensure_connector_tables(conn)
        last_runs = get_last_runs(conn)
        counts = {
            "netbox": {
                "inventory_items": _safe_scalar(conn, "SELECT COUNT(*) FROM external_inventory_items WHERE source='netbox'"),
                "devices": _safe_scalar(conn, "SELECT COUNT(*) FROM external_inventory_items WHERE source='netbox' AND kind='device'"),
                "matched": _safe_scalar(conn, "SELECT COUNT(*) FROM external_inventory_items WHERE source='netbox' AND kind='device' AND matched_device_id IS NOT NULL"),
            },
            "zabbix": {
                "open_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='zabbix' AND status='OPEN'"),
                "total_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='zabbix'"),
            },
            "prtg": {
                "open_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='prtg' AND status='OPEN'"),
                "total_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='prtg'"),
            },
            "opennms": {
                "open_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='opennms' AND status='OPEN'"),
                "total_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='opennms'"),
                "nodes": _safe_scalar(conn, "SELECT COUNT(*) FROM external_inventory_items WHERE source='opennms' AND kind='node'"),
                "matched": _safe_scalar(conn, "SELECT COUNT(*) FROM external_inventory_items WHERE source='opennms' AND kind='node' AND matched_device_id IS NOT NULL"),
            },
            "wazuh": {
                "open_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='wazuh' AND status='OPEN'"),
                "total_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='wazuh'"),
                "agents": _safe_scalar(conn, "SELECT COUNT(*) FROM external_inventory_items WHERE source='wazuh' AND kind='agent'"),
                "matched": _safe_scalar(conn, "SELECT COUNT(*) FROM external_inventory_items WHERE source='wazuh' AND kind='agent' AND matched_device_id IS NOT NULL"),
            },
            "elastic_siem": {
                "open_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='elastic_siem' AND status='OPEN'"),
                "total_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='elastic_siem'"),
            },
            "splunk": {
                "open_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='splunk' AND status='OPEN'"),
                "total_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='splunk'"),
            },
            "syslog_cef": {
                "last_exported": int((last_runs.get("syslog_cef") or {}).get("items_matched") or 0),
            },
            "glpi": {
                "linked_open_tickets": _safe_scalar(
                    conn,
                    "SELECT COUNT(*) FROM operational_tickets WHERE external_reference IS NOT NULL AND TRIM(external_reference) != '' AND UPPER(COALESCE(status,'OPEN')) NOT IN ('RESOLVED','CLOSED','RESOLVED_LOCALLY')",
                ),
            },
            "nvd": {
                "watch_items": _safe_scalar(conn, "SELECT COUNT(*) FROM watch_items WHERE source_id='nvd'"),
                "source_enabled": bool(_safe_scalar(conn, "SELECT enabled FROM watch_sources WHERE id='nvd'")),
            },
            "operator_feeds": {
                "maintenances": _safe_scalar(conn, "SELECT COUNT(*) FROM operator_maintenances"),
                "feeds_configured": len((get_connector_config("operator_feeds", st).get("feeds") or [])),
            },
            "unifi": {
                "devices": _safe_scalar(conn, "SELECT COUNT(*) FROM external_inventory_items WHERE source='unifi' AND kind != 'client'"),
                "clients": _safe_scalar(conn, "SELECT COUNT(*) FROM external_inventory_items WHERE source='unifi' AND kind = 'client'"),
                "open_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source IN ('unifi','unifi_syslog') AND status='OPEN'"),
            },
            "cloud_aws": {
                "assets": _safe_scalar(conn, "SELECT COUNT(*) FROM external_inventory_items WHERE source='cloud_aws'"),
                "open_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='cloud_aws' AND status='OPEN'"),
            },
            "cloud_azure": {
                "assets": _safe_scalar(conn, "SELECT COUNT(*) FROM external_inventory_items WHERE source='cloud_azure'"),
                "open_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='cloud_azure' AND status='OPEN'"),
            },
            "cloud_gcp": {
                "assets": _safe_scalar(conn, "SELECT COUNT(*) FROM external_inventory_items WHERE source='cloud_gcp'"),
                "open_alerts": _safe_scalar(conn, "SELECT COUNT(*) FROM external_alerts WHERE source='cloud_gcp' AND status='OPEN'"),
            },
        }

    nb_cfg = get_connector_config("netbox", st)
    zb_cfg = get_connector_config("zabbix", st)
    prtg_cfg = get_connector_config("prtg", st)
    onms_cfg = {**get_connector_config("opennms", st), **(st.get("opennms") or {})}
    unifi_cfg = get_connector_config("unifi", st)
    aws_cfg = get_connector_config("cloud_aws", st)
    azure_cfg = get_connector_config("cloud_azure", st)
    gcp_cfg = get_connector_config("cloud_gcp", st)
    wazuh_cfg = get_connector_config("wazuh", st)
    elastic_cfg = get_connector_config("elastic_siem", st)
    splunk_cfg = get_connector_config("splunk", st)
    syslog_cfg = get_connector_config("syslog_cef", st)
    glpi_cfg = get_connector_config("glpi", st)
    nvd_cfg = get_connector_config("nvd", st)
    op_cfg = get_connector_config("operator_feeds", st)

    connectors = [
        {
            "name": "netbox",
            "label": "NetBox (DCIM / IPAM)",
            "enabled": bool(nb_cfg.get("enabled", False)),
            "configured": is_netbox_configured(st),
            "last_run": last_runs.get("netbox"),
            "counts": counts["netbox"],
        },
        {
            "name": "zabbix",
            "label": "Zabbix (Supervision)",
            "enabled": bool(zb_cfg.get("enabled", False)),
            "configured": is_zabbix_configured(st),
            "last_run": last_runs.get("zabbix"),
            "counts": counts["zabbix"],
        },
        {
            "name": "prtg",
            "label": "PRTG Network Monitor",
            "enabled": bool(prtg_cfg.get("enabled", False)),
            "configured": is_prtg_configured(st),
            "last_run": last_runs.get("prtg"),
            "counts": counts["prtg"],
        },
        {
            "name": "opennms",
            "label": "OpenNMS (Supervision)",
            "enabled": bool(onms_cfg.get("enabled", False)),
            "configured": is_opennms_configured(st),
            "last_run": last_runs.get("opennms"),
            "counts": counts["opennms"],
        },
        {
            "name": "wazuh",
            "label": "Wazuh (SIEM / XDR)",
            "enabled": bool(wazuh_cfg.get("enabled", False)),
            "configured": is_wazuh_configured(st),
            "last_run": last_runs.get("wazuh"),
            "counts": counts["wazuh"],
        },
        {
            "name": "elastic_siem",
            "label": "Elastic SIEM",
            "enabled": bool(elastic_cfg.get("enabled", False)),
            "configured": is_elastic_siem_configured(st),
            "last_run": last_runs.get("elastic_siem"),
            "counts": counts["elastic_siem"],
        },
        {
            "name": "splunk",
            "label": "Splunk (SIEM)",
            "enabled": bool(splunk_cfg.get("enabled", False)),
            "configured": is_splunk_configured(st),
            "last_run": last_runs.get("splunk"),
            "counts": counts["splunk"],
        },
        {
            "name": "syslog_cef",
            "label": "Export SIEM Syslog / CEF",
            "enabled": bool(syslog_cfg.get("enabled", False)),
            "configured": is_syslog_cef_configured(st),
            "last_run": last_runs.get("syslog_cef"),
            "counts": counts["syslog_cef"],
        },
        {
            "name": "glpi",
            "label": "GLPI (Ticketing bidirectionnel)",
            "enabled": bool(glpi_cfg.get("enabled", True)),
            "configured": glpi_client.is_glpi_api_configured(st),
            "last_run": last_runs.get("glpi"),
            "counts": counts["glpi"],
        },
        {
            "name": "nvd",
            "label": "NVD API v2.0 (Veille CVE)",
            "enabled": bool(nvd_cfg.get("enabled", counts["nvd"]["source_enabled"])),
            "configured": True,
            "api_key_configured": bool(watch_service._resolve_nvd_api_key()),
            "last_run": last_runs.get("nvd"),
            "counts": counts["nvd"],
        },
        {
            "name": "operator_feeds",
            "label": "Flux d'annonces opérateurs (RSS / Atom / Statuspage)",
            "enabled": bool(op_cfg.get("enabled", is_operator_feeds_configured(st))),
            "configured": is_operator_feeds_configured(st),
            "last_run": last_runs.get("operator_feeds"),
            "counts": counts["operator_feeds"],
        },
        {
            "name": "unifi",
            "label": "Ubiquiti UniFi Network (API v11.1.61)",
            "enabled": bool(unifi_cfg.get("enabled", False)),
            "configured": is_unifi_configured(st),
            "last_run": last_runs.get("unifi"),
            "counts": counts["unifi"],
        },
        {
            "name": "cloud_aws",
            "label": "AWS (VPC, VPN, Security Groups, EC2)",
            "enabled": bool(aws_cfg.get("enabled", False)),
            "configured": is_cloud_configured("aws", st),
            "last_run": last_runs.get("cloud_aws"),
            "counts": counts["cloud_aws"],
        },
        {
            "name": "cloud_azure",
            "label": "Microsoft Azure (VNets, VPN, NSGs, VMs)",
            "enabled": bool(azure_cfg.get("enabled", False)),
            "configured": is_cloud_configured("azure", st),
            "last_run": last_runs.get("cloud_azure"),
            "counts": counts["cloud_azure"],
        },
        {
            "name": "cloud_gcp",
            "label": "Google Cloud (VPC, VPN Tunnels, Firewalls, Compute)",
            "enabled": bool(gcp_cfg.get("enabled", False)),
            "configured": is_cloud_configured("gcp", st),
            "last_run": last_runs.get("cloud_gcp"),
            "counts": counts["cloud_gcp"],
        },
    ]
    return {"connectors": connectors}


@router.post("/{name}/test")
def test_connector(name: str, _admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    """Exécute un test de connexion en direct pour le connecteur demandé."""
    key = name.strip().lower()
    if key == "netbox":
        return test_netbox()
    if key == "zabbix":
        return test_zabbix()
    if key == "prtg":
        return test_prtg()
    if key == "opennms":
        return test_opennms()
    if key == "unifi":
        return test_unifi()
    if key == "cloud_aws":
        return test_cloud_connection("aws")
    if key == "cloud_azure":
        return test_cloud_connection("azure")
    if key == "cloud_gcp":
        return test_cloud_connection("gcp")
    if key == "wazuh":
        return test_wazuh()
    if key == "elastic_siem":
        return test_elastic_siem()
    if key == "splunk":
        return test_splunk()
    if key == "syslog_cef":
        return test_syslog_cef()
    if key == "glpi":
        return glpi_client.test_glpi_connection()
    if key == "nvd":
        return _test_nvd()
    if key == "operator_feeds":
        return test_operator_feeds()
    raise HTTPException(404, f"Connecteur inconnu : {name}")


@router.post("/{name}/sync")
def sync_connector(name: str, admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    """Déclenche une synchronisation manuelle du connecteur demandé."""
    actor = admin.get("username") or "admin"
    key = name.strip().lower()
    if key == "netbox":
        return sync_netbox(actor=actor)
    if key == "zabbix":
        return sync_zabbix(actor=actor)
    if key == "prtg":
        return sync_prtg(actor=actor)
    if key == "opennms":
        return sync_opennms(actor=actor)
    if key == "unifi":
        return sync_unifi(actor=actor)
    if key == "cloud_aws":
        return sync_aws(actor=actor)
    if key == "cloud_azure":
        return sync_azure(actor=actor)
    if key == "cloud_gcp":
        return sync_gcp(actor=actor)
    if key == "wazuh":
        return sync_wazuh(actor=actor)
    if key == "elastic_siem":
        return sync_elastic_siem(actor=actor)
    if key == "splunk":
        return sync_splunk(actor=actor)
    if key == "syslog_cef":
        return sync_syslog_cef(actor=actor)
    if key == "glpi":
        return glpi_client.sync_glpi_tickets_inbound(actor=actor)
    if key == "nvd":
        return _sync_nvd(actor=actor)
    if key == "operator_feeds":
        return sync_operator_feeds(actor=actor)
    raise HTTPException(404, f"Connecteur inconnu : {name}")


@router.get("/cloud/summary")
def cloud_hybrid_summary(_viewer: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Synthèse multi-cloud (AWS / Azure / GCP) et corrélations hybrides on-prem ↔ cloud."""
    return build_hybrid_cloud_summary()


@router.post("/unifi/syslog-ingest")
def unifi_syslog_ingest(
    payload: Dict[str, Any],
    admin: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    """Ingestion manuelle/webhook de lignes syslog brutes UniFi (contournement CEF cassé)."""
    lines = payload.get("lines")
    if isinstance(lines, str):
        lines = lines.splitlines()
    if not isinstance(lines, list):
        raise HTTPException(400, "Champ 'lines' (liste ou texte multi-lignes) obligatoire.")
    return ingest_unifi_syslog_lines(
        [str(x) for x in lines[:500]],
        actor=admin.get("username") or "admin",
    )


@router.get("/external-alerts")
def list_external_alerts(
    source: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    _viewer: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """Liste les alertes externes synchronisées (Zabbix, PRTG)."""
    with db.get_conn() as conn:
        ensure_connector_tables(conn)
        clauses: List[str] = []
        params: List[Any] = []
        if source:
            clauses.append("source = ?")
            params.append(source.strip().lower())
        if status:
            clauses.append("UPPER(status) = ?")
            params.append(status.strip().upper())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        cur = conn.execute(
            f"""SELECT id, source, external_id, severity, title, host, ip, site, status,
                       matched_device_id, first_seen, last_seen
                FROM external_alerts
                {where}
                ORDER BY CASE UPPER(status) WHEN 'OPEN' THEN 0 ELSE 1 END, last_seen DESC
                LIMIT ?""",
            [*params, limit],
        )
        cols = [c[0] for c in cur.description]
        items = [dict(zip(cols, r)) for r in cur.fetchall()]
    return {"alerts": items, "count": len(items)}


@router.get("/netbox-diff")
def netbox_diff(_viewer: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Compare l'inventaire NetBox synchronisé avec les équipements mesurés NAICA."""
    return get_netbox_diff()


@router.post("/ollama/test")
def test_ollama(_admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    """Teste la connectivité au serveur Ollama (local ou distant) et la présence du modèle configuré."""
    return test_ollama_connectivity()

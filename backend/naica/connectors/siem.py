"""Connecteurs SIEM pour NAICA :
  1. Elastic SIEM (lecture seule — API Elasticsearch `_search` avec `Authorization: ApiKey ...`)
  2. Splunk (lecture seule — API REST Splunk avec `Authorization: Bearer ...`)
  3. Export SIEM Syslog CEF / RFC 5424 (UDP ou TCP — QRadar, FortiSIEM, Graylog, Sentinel)

Règles de sécurité :
  - Tous les secrets proviennent du Vault (`VAULT:...`) et sont masqués dans toute erreur.
  - Aucun appel réseau réel sous pytest sauf mock (`http` / `sender`) ou `NAICA_ALLOW_TEST_NETWORK=1`.
  - Les connecteurs entrants stockent uniquement dans `external_alerts` sans jamais modifier `devices`.
"""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

import requests

from naica.connectors.base import (
    ensure_connector_tables,
    get_connector_config,
    is_network_blocked,
    match_device_id,
    now_ts,
    record_sync_run,
    resolve_secret,
    sanitize_text,
    strip_cidr,
)
from naica.database import db

# ---------------------------------------------------------------------------
# Helpers communs
# ---------------------------------------------------------------------------

_SEVERITY_RANK = {
    "INFO": 1,
    "BASSE": 2,
    "MOYENNE": 3,
    "HAUTE": 4,
    "CRITIQUE": 5,
}

_CEF_SEVERITY_MAP = {
    "INFO": 1,
    "LOW": 3,
    "BASSE": 3,
    "MEDIUM": 5,
    "MOYENNE": 5,
    "HIGH": 8,
    "HAUTE": 8,
    "CRITICAL": 10,
    "CRITIQUE": 10,
}

_SYSLOG_SEVERITY_MAP = {
    "CRITIQUE": 2,  # Critical
    "CRITICAL": 2,
    "HAUTE": 3,     # Error
    "HIGH": 3,
    "MOYENNE": 4,   # Warning
    "MEDIUM": 4,
    "BASSE": 5,     # Notice
    "LOW": 5,
    "INFO": 6,      # Informational
}


def _normalize_severity(raw: Any) -> str:
    if raw is None:
        return "MOYENNE"
    s = str(raw).strip().upper()
    if s in ("CRITIQUE", "CRITICAL", "CRIT", "5", "6", "EMERGENCY", "ALERT"):
        return "CRITIQUE"
    if s in ("HAUTE", "HIGH", "ERROR", "4", "MAJOR"):
        return "HAUTE"
    if s in ("MOYENNE", "MEDIUM", "WARN", "WARNING", "3", "MINOR"):
        return "MOYENNE"
    if s in ("BASSE", "LOW", "2"):
        return "BASSE"
    if s in ("INFO", "INFORMATIONAL", "DEBUG", "1", "0"):
        return "INFO"
    try:
        num = int(float(s))
        if num >= 80 or num >= 5:
            return "CRITIQUE"
        if num >= 60 or num == 4:
            return "HAUTE"
        if num >= 40 or num == 3:
            return "MOYENNE"
        if num >= 20 or num == 2:
            return "BASSE"
        return "INFO"
    except Exception:
        return "MOYENNE"


def _parse_iso_ts(val: Any, fallback: str) -> str:
    if val is None or val == "":
        return fallback
    if isinstance(val, (int, float)):
        ts = float(val)
        if ts > 1e12:
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            return fallback
    raw = str(val).strip()
    if raw.isdigit():
        return _parse_iso_ts(int(raw), fallback)
    try:
        iso = raw.replace("Z", "+00:00")
        return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return fallback


def _nested_get(d: Dict[str, Any], *paths: str) -> Any:
    """Lit une clé imbriquée en notation pointée (`a.b.c`) ou plate (`a.b.c`)."""
    for path in paths:
        if path in d and d[path] is not None:
            return d[path]
        cur: Any = d
        found = True
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur and cur[part] is not None:
                cur = cur[part]
            else:
                found = False
                break
        if found and cur is not None:
            return cur
    return None


def _do_http(
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, Any]] = None,
    json_body: Any = None,
    timeout: int = 15,
    verify_tls: Any = True,
    http: Optional[Callable[..., Any]] = None,
) -> Any:
    if http is not None:
        kwargs: Dict[str, Any] = {
            "method": method,
            "headers": headers or {},
            "timeout": timeout,
            "verify": verify_tls,
        }
        if params is not None:
            kwargs["params"] = params
        if json_body is not None:
            kwargs["json"] = json_body
        return http(url, **kwargs)
    if method.upper() == "POST":
        return requests.post(
            url,
            headers=headers or {},
            params=params,
            json=json_body,
            timeout=timeout,
            verify=verify_tls,
        )
    return requests.get(
        url,
        headers=headers or {},
        params=params,
        timeout=timeout,
        verify=verify_tls,
    )


# ---------------------------------------------------------------------------
# 1. Elastic SIEM (lecture seule)
# ---------------------------------------------------------------------------

def _elastic_settings(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = get_connector_config("elastic_siem", settings)
    url = (os.environ.get("NAICA_ELASTIC_URL") or cfg.get("url") or "").strip().rstrip("/")
    index = (cfg.get("index") or ".alerts-security.alerts-*").strip() or ".alerts-security.alerts-*"
    key_ref = os.environ.get("NAICA_ELASTIC_API_KEY") or cfg.get("api_key") or ""
    api_key = resolve_secret(key_ref, fallback_vault_key="elastic_api_key")
    verify_tls = True if cfg.get("verify_tls") is None else bool(cfg.get("verify_tls"))
    timeout = int(cfg.get("timeout_seconds", 15))
    return {
        "enabled": bool(cfg.get("enabled", False)),
        "url": url,
        "index": index,
        "api_key": api_key,
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def is_elastic_siem_configured(settings: Optional[Dict[str, Any]] = None) -> bool:
    cfg = _elastic_settings(settings)
    return bool(cfg["url"] and cfg["api_key"])


def test_elastic_siem(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Teste la connectivité Elastic SIEM via `GET {url}/` (`Authorization: ApiKey ...`)."""
    cfg = _elastic_settings(settings)
    secrets = [cfg["api_key"]]

    if not is_elastic_siem_configured(settings):
        return {
            "ok": False,
            "version": None,
            "message": "Elastic SIEM non configuré (URL ou clé API manquante).",
            "latency_ms": None,
        }
    if is_network_blocked(http=http):
        return {
            "ok": False,
            "version": None,
            "message": "Appel réseau Elastic SIEM interdit en environnement de test.",
            "latency_ms": None,
        }

    headers = {
        "Authorization": f"ApiKey {cfg['api_key']}",
        "Accept": "application/json",
    }
    t0 = time.monotonic()
    try:
        resp = _do_http(
            "GET",
            f"{cfg['url']}/",
            headers=headers,
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            http=http,
        )
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            return {
                "ok": False,
                "version": None,
                "message": f"Échec connexion Elastic SIEM (HTTP {resp.status_code}) : {body}",
                "latency_ms": latency_ms,
            }
        data = resp.json() if hasattr(resp, "json") else {}
        ver_obj = data.get("version") if isinstance(data, dict) else None
        version = ver_obj.get("number") if isinstance(ver_obj, dict) else (str(ver_obj) if ver_obj else None)
        cluster = data.get("cluster_name") if isinstance(data, dict) else None
        extra = f" (version {version}" + (f", cluster {cluster}" if cluster else "") + ")" if version else ""
        return {
            "ok": True,
            "version": str(version) if version else None,
            "message": f"Connexion Elastic SIEM réussie{extra}.",
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "version": None,
            "message": f"Erreur connexion Elastic SIEM : {sanitize_text(str(exc), secrets)}",
            "latency_ms": latency_ms,
        }


def sync_elastic_siem(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
    actor: str = "admin",
) -> Dict[str, Any]:
    """Synchronise les alertes sécurité ouvertes Elastic SIEM (`POST {url}/{index}/_search`)."""
    started = now_ts()
    cfg = _elastic_settings(settings)
    secrets = [cfg["api_key"]]

    if not is_elastic_siem_configured(settings):
        msg = "Elastic SIEM non configuré (URL ou clé API manquante)."
        with db.get_conn() as conn:
            record_sync_run(conn, "elastic_siem", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "fetched": 0, "matched": 0, "resolved": 0}

    if is_network_blocked(http=http):
        msg = "Appel réseau Elastic SIEM interdit en environnement de test."
        with db.get_conn() as conn:
            record_sync_run(conn, "elastic_siem", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "fetched": 0, "matched": 0, "resolved": 0}

    headers = {
        "Authorization": f"ApiKey {cfg['api_key']}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    query_body = {
        "size": 200,
        "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
        "query": {
            "bool": {
                "must_not": [
                    {"terms": {"kibana.alert.workflow_status": ["closed", "resolved"]}},
                    {"terms": {"signal.status": ["closed", "resolved"]}},
                ]
            }
        },
    }
    search_url = f"{cfg['url']}/{cfg['index'].lstrip('/')}/_search"

    try:
        resp = _do_http(
            "POST",
            search_url,
            headers=headers,
            json_body=query_body,
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            http=http,
        )
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            raise RuntimeError(f"Elastic SIEM _search HTTP {resp.status_code} : {body}")
        payload = resp.json() if hasattr(resp, "json") else {}
        hits_block = payload.get("hits") if isinstance(payload, dict) else {}
        hits = hits_block.get("hits") if isinstance(hits_block, dict) else []
        if not isinstance(hits, list):
            hits = []
    except Exception as exc:
        clean_err = sanitize_text(str(exc), secrets)
        with db.get_conn() as conn:
            record_sync_run(conn, "elastic_siem", "sync", "ERROR", started_at=started, error=clean_err, actor=actor)
        return {"ok": False, "message": f"Échec synchronisation Elastic SIEM : {clean_err}", "fetched": 0, "matched": 0, "resolved": 0}

    now = now_ts()
    active_ids: List[str] = []
    matched = 0

    with db.get_conn() as conn:
        ensure_connector_tables(conn)
        for hit in hits:
            if not isinstance(hit, dict):
                continue
            ext_id = str(hit.get("_id") or "").strip()
            src = hit.get("_source") if isinstance(hit.get("_source"), dict) else {}
            if not ext_id:
                continue
            active_ids.append(ext_id)

            raw_sev = _nested_get(
                src,
                "kibana.alert.severity",
                "signal.rule.severity",
                "event.severity",
                "severity",
            )
            sev = _normalize_severity(raw_sev)
            title = str(
                _nested_get(
                    src,
                    "kibana.alert.rule.name",
                    "signal.rule.name",
                    "rule.name",
                    "kibana.alert.reason",
                    "message",
                )
                or f"Alerte Elastic SIEM #{ext_id}"
            )[:500]
            host_name = _nested_get(src, "host.name", "host.hostname", "agent.name")
            host_name = str(host_name).strip() if host_name else None

            raw_ip = _nested_get(src, "host.ip", "source.ip", "destination.ip")
            if isinstance(raw_ip, list) and raw_ip:
                raw_ip = raw_ip[0]
            ip = strip_cidr(str(raw_ip)) if raw_ip else None

            site = _nested_get(src, "observer.geo.city_name", "host.site")
            site = str(site).strip() if site else None

            first_seen = _parse_iso_ts(
                _nested_get(src, "kibana.alert.start", "@timestamp", "event.created"),
                now,
            )

            dev_id = match_device_id(conn, ip=ip, hostname=host_name)
            if dev_id is not None:
                matched += 1
                if not site:
                    row = conn.execute("SELECT site FROM devices WHERE id = ?", (dev_id,)).fetchone()
                    if row and row[0]:
                        site = str(row[0])

            conn.execute(
                """INSERT INTO external_alerts
                   (source, external_id, severity, title, host, ip, site, status, matched_device_id, first_seen, last_seen, raw_json)
                   VALUES ('elastic_siem', ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?)
                   ON CONFLICT(source, external_id) DO UPDATE SET
                       severity=excluded.severity,
                       title=excluded.title,
                       host=COALESCE(excluded.host, external_alerts.host),
                       ip=COALESCE(excluded.ip, external_alerts.ip),
                       site=COALESCE(excluded.site, external_alerts.site),
                       status='OPEN',
                       matched_device_id=excluded.matched_device_id,
                       last_seen=excluded.last_seen,
                       raw_json=excluded.raw_json""",
                (
                    ext_id,
                    sev,
                    title,
                    host_name,
                    ip,
                    site,
                    dev_id,
                    first_seen,
                    now,
                    json.dumps(hit, ensure_ascii=False, default=str),
                ),
            )

        if active_ids:
            placeholders = ",".join("?" for _ in active_ids)
            cur = conn.execute(
                f"""UPDATE external_alerts
                    SET status = 'RESOLVED', last_seen = ?
                    WHERE source = 'elastic_siem' AND status = 'OPEN' AND external_id NOT IN ({placeholders})""",
                [now, *active_ids],
            )
            resolved_count = cur.rowcount
        else:
            cur = conn.execute(
                """UPDATE external_alerts
                   SET status = 'RESOLVED', last_seen = ?
                   WHERE source = 'elastic_siem' AND status = 'OPEN'""",
                (now,),
            )
            resolved_count = cur.rowcount

        conn.commit()
        record_sync_run(
            conn,
            "elastic_siem",
            "sync",
            "OK",
            started_at=started,
            finished_at=now,
            items_fetched=len(active_ids),
            items_matched=matched,
            details={"index": cfg["index"], "alerts": len(active_ids), "matched": matched, "resolved": resolved_count},
            actor=actor,
        )

    return {
        "ok": True,
        "message": (
            f"Synchronisation Elastic SIEM terminée : {len(active_ids)} alerte(s) active(s) "
            f"({matched} corrélée(s)), {resolved_count} résolue(s)."
        ),
        "fetched": len(active_ids),
        "matched": matched,
        "resolved": resolved_count,
    }


# ---------------------------------------------------------------------------
# 2. Splunk (lecture seule)
# ---------------------------------------------------------------------------

def _splunk_settings(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = get_connector_config("splunk", settings)
    url = (os.environ.get("NAICA_SPLUNK_URL") or cfg.get("url") or "").strip().rstrip("/")
    token_ref = os.environ.get("NAICA_SPLUNK_TOKEN") or cfg.get("token") or ""
    token = resolve_secret(token_ref, fallback_vault_key="splunk_token")
    search_query = (cfg.get("search_query") or "").strip()
    verify_tls = True if cfg.get("verify_tls") is None else bool(cfg.get("verify_tls"))
    timeout = int(cfg.get("timeout_seconds", 15))
    return {
        "enabled": bool(cfg.get("enabled", False)),
        "url": url,
        "token": token,
        "search_query": search_query,
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def is_splunk_configured(settings: Optional[Dict[str, Any]] = None) -> bool:
    cfg = _splunk_settings(settings)
    return bool(cfg["url"] and cfg["token"])


def test_splunk(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Teste la connectivité Splunk via `GET {url}/services/server/info?output_mode=json`."""
    cfg = _splunk_settings(settings)
    secrets = [cfg["token"]]

    if not is_splunk_configured(settings):
        return {
            "ok": False,
            "version": None,
            "message": "Splunk non configuré (URL ou jeton Bearer manquant).",
            "latency_ms": None,
        }
    if is_network_blocked(http=http):
        return {
            "ok": False,
            "version": None,
            "message": "Appel réseau Splunk interdit en environnement de test.",
            "latency_ms": None,
        }

    headers = {
        "Authorization": f"Bearer {cfg['token']}",
        "Accept": "application/json",
    }
    url = f"{cfg['url']}/services/server/info"
    t0 = time.monotonic()
    try:
        resp = _do_http(
            "GET",
            url,
            headers=headers,
            params={"output_mode": "json"},
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            http=http,
        )
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            return {
                "ok": False,
                "version": None,
                "message": f"Échec connexion Splunk (HTTP {resp.status_code}) : {body}",
                "latency_ms": latency_ms,
            }
        data = resp.json() if hasattr(resp, "json") else {}
        version = None
        server_name = None
        entries = data.get("entry") if isinstance(data, dict) else None
        if isinstance(entries, list) and entries and isinstance(entries[0], dict):
            content = entries[0].get("content") or {}
            if isinstance(content, dict):
                version = content.get("version")
                server_name = content.get("serverName")
        extra = f" (version {version}" + (f", {server_name}" if server_name else "") + ")" if version else ""
        return {
            "ok": True,
            "version": str(version) if version else None,
            "message": f"Connexion Splunk réussie{extra}.",
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "version": None,
            "message": f"Erreur connexion Splunk : {sanitize_text(str(exc), secrets)}",
            "latency_ms": latency_ms,
        }


def sync_splunk(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
    actor: str = "admin",
) -> Dict[str, Any]:
    """Synchronise les alertes déclenchées Splunk (`/services/alerts/fired_alerts?output_mode=json`)."""
    started = now_ts()
    cfg = _splunk_settings(settings)
    secrets = [cfg["token"]]

    if not is_splunk_configured(settings):
        msg = "Splunk non configuré (URL ou jeton Bearer manquant)."
        with db.get_conn() as conn:
            record_sync_run(conn, "splunk", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "fetched": 0, "matched": 0, "resolved": 0}

    if is_network_blocked(http=http):
        msg = "Appel réseau Splunk interdit en environnement de test."
        with db.get_conn() as conn:
            record_sync_run(conn, "splunk", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "fetched": 0, "matched": 0, "resolved": 0}

    headers = {
        "Authorization": f"Bearer {cfg['token']}",
        "Accept": "application/json",
    }
    fired_url = f"{cfg['url']}/services/alerts/fired_alerts"

    try:
        resp = _do_http(
            "GET",
            fired_url,
            headers=headers,
            params={"output_mode": "json", "count": 200},
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            http=http,
        )
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            raise RuntimeError(f"Splunk fired_alerts HTTP {resp.status_code} : {body}")
        payload = resp.json() if hasattr(resp, "json") else {}
        entries = payload.get("entry") if isinstance(payload, dict) else []
        if not isinstance(entries, list):
            entries = []
    except Exception as exc:
        clean_err = sanitize_text(str(exc), secrets)
        with db.get_conn() as conn:
            record_sync_run(conn, "splunk", "sync", "ERROR", started_at=started, error=clean_err, actor=actor)
        return {"ok": False, "message": f"Échec synchronisation Splunk : {clean_err}", "fetched": 0, "matched": 0, "resolved": 0}

    now = now_ts()
    active_ids: List[str] = []
    matched = 0

    with db.get_conn() as conn:
        ensure_connector_tables(conn)
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "").strip()
            content = entry.get("content") if isinstance(entry.get("content"), dict) else {}
            # Ignorer les groupes vides (triggered_alert_count == 0) s'il s'agit d'un résumé sans alerte
            if name == "-" and not content.get("savedsearch_name"):
                continue
            ext_id = str(content.get("sid") or entry.get("id") or name).strip()
            if not ext_id:
                continue
            active_ids.append(ext_id)

            sev = _normalize_severity(content.get("severity") or content.get("alert.severity"))
            saved_name = content.get("savedsearch_name") or name or f"Alerte Splunk #{ext_id}"
            triggered = content.get("triggered_alert_count")
            title = f"Splunk — {saved_name}" + (f" ({triggered} déclenchement(s))" if triggered else "")
            title = title[:500]

            host_name = content.get("host") or entry.get("host")
            host_name = str(host_name).strip() if host_name else None
            raw_ip = content.get("src_ip") or content.get("ip") or content.get("dest_ip")
            ip = strip_cidr(str(raw_ip)) if raw_ip else None
            first_seen = _parse_iso_ts(content.get("trigger_time") or entry.get("updated"), now)

            dev_id = match_device_id(conn, ip=ip, hostname=host_name)
            site = None
            if dev_id is not None:
                matched += 1
                row = conn.execute("SELECT site FROM devices WHERE id = ?", (dev_id,)).fetchone()
                if row and row[0]:
                    site = str(row[0])

            conn.execute(
                """INSERT INTO external_alerts
                   (source, external_id, severity, title, host, ip, site, status, matched_device_id, first_seen, last_seen, raw_json)
                   VALUES ('splunk', ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?)
                   ON CONFLICT(source, external_id) DO UPDATE SET
                       severity=excluded.severity,
                       title=excluded.title,
                       host=COALESCE(excluded.host, external_alerts.host),
                       ip=COALESCE(excluded.ip, external_alerts.ip),
                       site=COALESCE(excluded.site, external_alerts.site),
                       status='OPEN',
                       matched_device_id=excluded.matched_device_id,
                       last_seen=excluded.last_seen,
                       raw_json=excluded.raw_json""",
                (
                    ext_id,
                    sev,
                    title,
                    host_name,
                    ip,
                    site,
                    dev_id,
                    first_seen,
                    now,
                    json.dumps(entry, ensure_ascii=False, default=str),
                ),
            )

        if active_ids:
            placeholders = ",".join("?" for _ in active_ids)
            cur = conn.execute(
                f"""UPDATE external_alerts
                    SET status = 'RESOLVED', last_seen = ?
                    WHERE source = 'splunk' AND status = 'OPEN' AND external_id NOT IN ({placeholders})""",
                [now, *active_ids],
            )
            resolved_count = cur.rowcount
        else:
            cur = conn.execute(
                """UPDATE external_alerts
                   SET status = 'RESOLVED', last_seen = ?
                   WHERE source = 'splunk' AND status = 'OPEN'""",
                (now,),
            )
            resolved_count = cur.rowcount

        conn.commit()
        record_sync_run(
            conn,
            "splunk",
            "sync",
            "OK",
            started_at=started,
            finished_at=now,
            items_fetched=len(active_ids),
            items_matched=matched,
            details={"alerts": len(active_ids), "matched": matched, "resolved": resolved_count},
            actor=actor,
        )

    return {
        "ok": True,
        "message": (
            f"Synchronisation Splunk terminée : {len(active_ids)} alerte(s) déclenchée(s) "
            f"({matched} corrélée(s)), {resolved_count} résolue(s)."
        ),
        "fetched": len(active_ids),
        "matched": matched,
        "resolved": resolved_count,
    }


# ---------------------------------------------------------------------------
# 3. Export SIEM Syslog CEF / RFC 5424 (sortant)
# ---------------------------------------------------------------------------

def _syslog_cef_settings(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = get_connector_config("syslog_cef", settings)
    host = (os.environ.get("NAICA_SYSLOG_HOST") or cfg.get("host") or "").strip()
    try:
        port = int(os.environ.get("NAICA_SYSLOG_PORT") or cfg.get("port") or 514)
    except (TypeError, ValueError):
        port = 514
    protocol = str(cfg.get("protocol") or "udp").strip().lower()
    if protocol not in ("udp", "tcp"):
        protocol = "udp"
    min_severity = _normalize_severity(cfg.get("min_severity") or "HAUTE")
    timeout = int(cfg.get("timeout_seconds", 5))
    return {
        "enabled": bool(cfg.get("enabled", False)),
        "host": host,
        "port": port,
        "protocol": protocol,
        "min_severity": min_severity,
        "timeout": timeout,
    }


def is_syslog_cef_configured(settings: Optional[Dict[str, Any]] = None) -> bool:
    cfg = _syslog_cef_settings(settings)
    return bool(cfg["host"] and 1 <= int(cfg["port"]) <= 65535)


def _escape_cef_header(val: Any) -> str:
    """Échappe un champ d'en-tête CEF (`\\` -> `\\\\`, `|` -> `\\|`, sauts de ligne -> espace)."""
    s = str(val if val is not None else "")
    s = s.replace("\\", "\\\\").replace("|", "\\|")
    s = s.replace("\r", " ").replace("\n", " ")
    return s.strip()


def _escape_cef_ext_value(val: Any) -> str:
    """Échappe une valeur d'extension CEF (`\\` -> `\\\\`, `=` -> `\\=`, sauts de ligne -> `\\n`)."""
    s = str(val if val is not None else "")
    s = s.replace("\\", "\\\\").replace("=", "\\=")
    s = s.replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\r")
    return s


def _to_cef_severity(severity: Any) -> int:
    if isinstance(severity, int):
        return max(0, min(10, severity))
    s = str(severity or "").strip().upper()
    if s.isdigit():
        return max(0, min(10, int(s)))
    return _CEF_SEVERITY_MAP.get(s, 5)


def format_cef_event(
    severity: Any,
    signature_id: str,
    name: str,
    extensions: Optional[Dict[str, Any]] = None,
) -> str:
    """Formate un événement au format ArcSight CEF:0 valide avec échappement strict."""
    sig = _escape_cef_header(signature_id or "NAICA-000")
    evt_name = _escape_cef_header(name or "NAICA Event")
    cef_sev = _to_cef_severity(severity)

    ext_parts: List[str] = []
    if extensions:
        for k, v in extensions.items():
            if v is None or v == "":
                continue
            key_clean = "".join(ch for ch in str(k) if ch.isalnum() or ch in ("_", "."))
            if not key_clean:
                continue
            ext_parts.append(f"{key_clean}={_escape_cef_ext_value(v)}")
    ext_str = " ".join(ext_parts)
    return f"CEF:0|NAICA|NAICA|2.0|{sig}|{evt_name}|{cef_sev}|{ext_str}"


def _wrap_rfc5424(cef_payload: str, severity: Any = "INFO") -> str:
    """Encapsule une charge CEF dans une trame Syslog RFC 5424 (facility local0 = 16)."""
    norm = _normalize_severity(severity)
    sev_code = _SYSLOG_SEVERITY_MAP.get(norm, 6)
    pri = 16 * 8 + sev_code
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"<{pri}>1 {ts} naica NAICA - - - {cef_payload}"


def _send_syslog_packet(
    host: str,
    port: int,
    protocol: str,
    payload: str,
    *,
    timeout: int = 5,
    sender: Optional[Callable[..., Any]] = None,
) -> None:
    if sender is not None:
        sender(host=host, port=port, protocol=protocol, message=payload)
        return
    data = payload.encode("utf-8", errors="replace")
    if protocol == "tcp":
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(data + b"\n")
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(data, (host, port))


def test_syslog_cef(
    settings: Optional[Dict[str, Any]] = None,
    sender: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Envoie un événement CEF de test bénin (`NAICA-TEST-001`) vers le collecteur SIEM Syslog."""
    cfg = _syslog_cef_settings(settings)
    if not is_syslog_cef_configured(settings):
        return {
            "ok": False,
            "message": "Export Syslog CEF non configuré (hôte ou port manquant).",
            "sample_cef": None,
            "latency_ms": None,
        }
    if is_network_blocked(http=sender):
        return {
            "ok": False,
            "message": "Envoi réseau Syslog CEF interdit en environnement de test.",
            "sample_cef": None,
            "latency_ms": None,
        }

    sample_cef = format_cef_event(
        "INFO",
        "NAICA-TEST-001",
        "NAICA Syslog CEF Heartbeat",
        {
            "msg": "Test de connectivite export SIEM NAICA",
            "cat": "heartbeat",
            "proto": cfg["protocol"],
        },
    )
    wire_msg = _wrap_rfc5424(sample_cef, "INFO")

    t0 = time.monotonic()
    try:
        _send_syslog_packet(
            cfg["host"],
            cfg["port"],
            cfg["protocol"],
            wire_msg,
            timeout=cfg["timeout"],
            sender=sender,
        )
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": True,
            "message": f"Événement test CEF envoyé vers {cfg['host']}:{cfg['port']} ({cfg['protocol'].upper()}).",
            "sample_cef": sample_cef,
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "message": f"Erreur envoi Syslog CEF : {sanitize_text(str(exc))}",
            "sample_cef": sample_cef,
            "latency_ms": latency_ms,
        }


def _fetch_recent_open_naica_alerts(conn: sqlite3.Connection, min_severity: str) -> List[Dict[str, Any]]:
    """Lit les alertes NAICA ouvertes des dernières 24h répondant au seuil `min_severity`."""
    min_rank = _SEVERITY_RANK.get(_normalize_severity(min_severity), 4)
    cutoff = (datetime.now() - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    results: List[Dict[str, Any]] = []

    try:
        cur = conn.execute(
            """SELECT a.id, a.alert_type, a.severity, a.title, a.description, a.created_at,
                      d.hostname, d.ip, d.site
               FROM alerts a
               LEFT JOIN devices d ON d.id = a.device_id
               WHERE COALESCE(a.is_acked, 0) = 0
                 AND a.created_at >= ?
               ORDER BY a.created_at DESC
               LIMIT 200""",
            (cutoff,),
        )
        cols = [c[0] for c in cur.description]
        for row in cur.fetchall():
            item = dict(zip(cols, row))
            norm_sev = _normalize_severity(item.get("severity"))
            if _SEVERITY_RANK.get(norm_sev, 1) >= min_rank:
                item["severity"] = norm_sev
                results.append(item)
    except sqlite3.OperationalError:
        pass

    return results


def sync_syslog_cef(
    settings: Optional[Dict[str, Any]] = None,
    sender: Optional[Callable[..., Any]] = None,
    actor: str = "admin",
) -> Dict[str, Any]:
    """Exporte les alertes NAICA ouvertes récentes (24h, >= min_severity) en Syslog CEF / RFC 5424."""
    started = now_ts()
    cfg = _syslog_cef_settings(settings)

    if not is_syslog_cef_configured(settings):
        msg = "Export Syslog CEF non configuré (hôte ou port manquant)."
        with db.get_conn() as conn:
            record_sync_run(conn, "syslog_cef", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "exported": 0, "fetched": 0}

    if is_network_blocked(http=sender):
        msg = "Envoi réseau Syslog CEF interdit en environnement de test."
        with db.get_conn() as conn:
            record_sync_run(conn, "syslog_cef", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "exported": 0, "fetched": 0}

    with db.get_conn() as conn:
        ensure_connector_tables(conn)
        alerts = _fetch_recent_open_naica_alerts(conn, cfg["min_severity"])

    exported = 0
    try:
        for alert in alerts:
            sig_id = f"NAICA-{alert.get('alert_type') or 'ALERT'}-{alert.get('id')}"
            cef = format_cef_event(
                alert.get("severity", "HAUTE"),
                sig_id,
                str(alert.get("title") or "Alerte NAICA"),
                {
                    "dhost": alert.get("hostname"),
                    "dst": alert.get("ip"),
                    "cs1Label": "site",
                    "cs1": alert.get("site"),
                    "cat": alert.get("alert_type"),
                    "msg": str(alert.get("description") or "")[:300],
                    "rt": alert.get("created_at"),
                },
            )
            wire = _wrap_rfc5424(cef, alert.get("severity", "HAUTE"))
            _send_syslog_packet(
                cfg["host"],
                cfg["port"],
                cfg["protocol"],
                wire,
                timeout=cfg["timeout"],
                sender=sender,
            )
            exported += 1
    except Exception as exc:
        clean_err = sanitize_text(str(exc))
        with db.get_conn() as conn:
            record_sync_run(conn, "syslog_cef", "sync", "ERROR", started_at=started, error=clean_err, actor=actor)
        return {
            "ok": False,
            "message": f"Échec export Syslog CEF : {clean_err}",
            "exported": exported,
            "fetched": len(alerts),
        }

    now = now_ts()
    with db.get_conn() as conn:
        record_sync_run(
            conn,
            "syslog_cef",
            "sync",
            "OK",
            started_at=started,
            finished_at=now,
            items_fetched=len(alerts),
            items_matched=exported,
            details={
                "host": cfg["host"],
                "port": cfg["port"],
                "protocol": cfg["protocol"],
                "min_severity": cfg["min_severity"],
                "exported": exported,
            },
            actor=actor,
        )

    return {
        "ok": True,
        "message": (
            f"Export Syslog CEF terminé : {exported} alerte(s) envoyée(s) vers "
            f"{cfg['host']}:{cfg['port']} ({cfg['protocol'].upper()}, seuil {cfg['min_severity']})."
        ),
        "exported": exported,
        "fetched": len(alerts),
        "host": cfg["host"],
        "port": cfg["port"],
        "protocol": cfg["protocol"],
    }

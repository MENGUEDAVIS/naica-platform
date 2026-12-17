"""Connecteur Ubiquiti UniFi Network Integration API v11.1.61 en LECTURE SEULE + contournement Syslog brut.

Documentation officielle visée : https://developer.ui.com/network/v11.1.61

Architecture et garanties NAICA :
  - Lecture seule absolue sur la console UniFi (aucune commande d'écriture/adoption/redémarrage).
  - Supporte les deux modes officiels UniFi Network Integration API :
      1. Local Console (`mode="local"`) : `{url}/proxy/network/integration/v1`
      2. Site Manager Cloud Proxy (`mode="cloud"`) :
         `https://api.ui.com/v1/connector/consoles/{console_id}/proxy/network/integration/v1`
  - Authentification via en-tête officiel `X-API-Key` résolu par le coffre en lecture seule
    (`Vault(read_only=True)`, clé par défaut `unifi_api_key`).
  - Les secrets et l'en-tête `X-API-Key` sont systématiquement expurgés (`sanitize_text`).
  - Les équipements et clients vivent dans `external_inventory_items` (`source='unifi'`) et
    n'écrasent JAMAIS la table NAICA `devices`.
  - Contournement du Syslog CEF cassé d'Ubiquiti (clés CEF non conformes / malformées) :
      * Approche API-first : génération déterministe et idempotente d'alertes (`source='unifi'`)
        depuis l'état des équipements et `statistics/latest`, avec clôture automatique (`RESOLVED`)
        au rétablissement.
      * Parseur syslog brut résilient RFC 3164 / RFC 5424 (`parse_unifi_raw_syslog_line`,
        `ingest_unifi_syslog_lines`) qui tolère les payloads CEF malformés et normalise les
        événements critiques dans `external_alerts` (`source='unifi_syslog'`).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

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

UNIFI_API_VERSION = "v11.1.61"
UNIFI_CLOUD_ROOT = "https://api.ui.com"
DEFAULT_TIMEOUT = 10
DEFAULT_MAX_PAGES = 20
DEFAULT_PAGE_LIMIT = 100
DEFAULT_HEARTBEAT_STALE_MINUTES = 15

_X_API_KEY_RE = re.compile(
    r"(X-API-Key|x-api-key)(\s*[:=]\s*)([^\s,;&\"'\}\]]+)",
    re.IGNORECASE,
)

_OFFLINE_STATES = frozenset({
    "OFFLINE",
    "DISCONNECTED",
    "ADOPTION_FAILED",
    "HEARTBEAT_MISSED",
})

_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
_RFC5424_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<ver>\d+)\s+"
    r"(?P<ts>\S+)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<app>\S+)\s+"
    r"(?P<procid>\S+)\s+"
    r"(?P<msgid>\S+)\s+"
    r"(?P<sd>-|(?:\[[^\]]*\])+)"
    r"(?:\s+(?P<msg>.*))?$"
)
_RFC3164_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?"
    r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?:(?!CEF:)(?P<tag>[^:\s]+(?:\[\d+\])?):\s+)?"
    r"(?P<msg>.*)$"
)
_PRI_PREFIX_RE = re.compile(r"^<(?P<pri>\d{1,3})>(?P<rest>.*)$")

_EVENT_TITLES_FR = {
    "link_down": "Lien/Port UniFi tombé",
    "link_up": "Lien/Port UniFi rétabli",
    "ap_disconnected": "Point d'accès UniFi déconnecté",
    "wan_failover": "Basculement WAN UniFi",
    "ids_ips_alert": "Alerte IDS/IPS UniFi",
    "rogue_ap": "Point d'accès non autorisé (Rogue AP) détecté",
    "auth_failure": "Échec d'authentification UniFi",
    "generic_event": "Événement syslog UniFi",
}


def _sanitize_unifi_text(text: Any, secrets: Optional[Iterable[Optional[str]]] = None) -> str:
    """Expurge les secrets connus et tout motif `X-API-Key` d'une chaîne."""
    cleaned = sanitize_text(text, secrets)
    return _X_API_KEY_RE.sub(r"\1\2[REDACTED]", cleaned)


def _parse_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("0", "false", "no", "non", "off", ""):
            return False
        if low in ("1", "true", "yes", "oui", "on"):
            return True
    return bool(value)


def _parse_int(value: Any, default: int, minimum: int = 1) -> int:
    try:
        parsed = int(value)
        return max(minimum, parsed)
    except Exception:
        return default


def _is_cloud_url(url: str) -> bool:
    low = (url or "").strip().lower()
    return low.startswith("https://api.ui.com") or low.startswith("http://api.ui.com")


def load_unifi_config(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Charge et normalise la configuration UniFi Network API v11.1.61.

    Lit `settings["connectors"]["unifi"]` (avec repli sur `settings["unifi"]`) et les variables
    d'environnement `NAICA_UNIFI_URL`, `NAICA_UNIFI_API_KEY`, `NAICA_UNIFI_CONSOLE_ID`,
    `NAICA_UNIFI_MODE`. Résout `api_key` via `Vault(read_only=True)` (`unifi_api_key`).
    """
    cfg = get_connector_config("unifi", settings)
    if not cfg and isinstance(settings, dict) and isinstance(settings.get("unifi"), dict):
        cfg = dict(settings["unifi"])

    raw_url = (
        os.environ.get("NAICA_UNIFI_URL")
        or cfg.get("url")
        or cfg.get("base_url")
        or ""
    ).strip().rstrip("/")

    api_key_ref = (
        os.environ.get("NAICA_UNIFI_API_KEY")
        or cfg.get("api_key")
        or cfg.get("apiKey")
        or cfg.get("token")
        or ""
    )
    api_key = resolve_secret(api_key_ref, fallback_vault_key="unifi_api_key")

    console_id = (
        os.environ.get("NAICA_UNIFI_CONSOLE_ID")
        or cfg.get("console_id")
        or cfg.get("consoleId")
        or ""
    ).strip()

    raw_mode = (os.environ.get("NAICA_UNIFI_MODE") or cfg.get("mode") or "").strip().lower()

    if raw_mode == "cloud" or (
        not raw_mode and console_id and (not raw_url or _is_cloud_url(raw_url))
    ):
        mode = "cloud"
        if "/integration/v1" in raw_url:
            base_url = raw_url
        elif console_id:
            cloud_root = raw_url or UNIFI_CLOUD_ROOT
            if cloud_root.endswith("/v1"):
                cloud_root = cloud_root[:-3]
            base_url = f"{cloud_root}/v1/connector/consoles/{console_id}/proxy/network/integration/v1"
        else:
            base_url = ""
    else:
        mode = "local"
        if not raw_url:
            base_url = ""
        elif "/integration/v1" in raw_url:
            base_url = raw_url
        elif raw_url.endswith("/proxy/network"):
            base_url = f"{raw_url}/integration/v1"
        else:
            base_url = f"{raw_url}/proxy/network/integration/v1"

    return {
        "enabled": _parse_bool(cfg.get("enabled"), False),
        "mode": mode,
        "url": raw_url,
        "base_url": base_url,
        "console_id": console_id,
        "api_key": api_key,
        "verify_tls": _parse_bool(cfg.get("verify_tls"), True),
        "timeout": _parse_int(cfg.get("timeout", cfg.get("timeout_seconds")), DEFAULT_TIMEOUT, minimum=1),
        "max_pages": _parse_int(cfg.get("max_pages"), DEFAULT_MAX_PAGES, minimum=1),
        "include_clients": _parse_bool(cfg.get("include_clients"), True),
        "include_stats": _parse_bool(cfg.get("include_stats"), True),
        "syslog_fallback_enabled": _parse_bool(cfg.get("syslog_fallback_enabled"), True),
        "heartbeat_stale_minutes": _parse_int(
            cfg.get("heartbeat_stale_minutes"),
            DEFAULT_HEARTBEAT_STALE_MINUTES,
            minimum=1,
        ),
        "api_version": UNIFI_API_VERSION,
    }


def is_configured(cfg: Optional[Dict[str, Any]] = None) -> bool:
    """Vrai si la configuration UniFi est prête à interroger l'API Integration v11.1.61."""
    if cfg is None:
        resolved = load_unifi_config()
    elif isinstance(cfg, dict) and {"base_url", "api_key", "mode"}.issubset(cfg.keys()):
        resolved = cfg
    else:
        resolved = load_unifi_config(cfg)

    if not resolved.get("api_key") or not resolved.get("base_url"):
        return False
    if resolved.get("mode") == "cloud":
        if not resolved.get("console_id") and "/consoles/" not in str(resolved.get("base_url") or ""):
            return False
    return True


def is_unifi_configured(settings: Optional[Dict[str, Any]] = None) -> bool:
    """Alias cohérent avec `is_zabbix_configured` / `is_prtg_configured` / `is_netbox_configured`."""
    return is_configured(load_unifi_config(settings))


def _auth_headers(cfg: Dict[str, Any]) -> Dict[str, str]:
    return {
        "X-API-Key": cfg["api_key"],
        "Accept": "application/json",
    }


def _do_get(
    url: str,
    headers: Dict[str, str],
    timeout: int,
    verify_tls: Any,
    http: Optional[Callable[..., Any]] = None,
) -> Any:
    if http is not None:
        return http(url, headers=headers, timeout=timeout, verify=verify_tls)
    return requests.get(url, headers=headers, timeout=timeout, verify=verify_tls)


def _fetch_paginated(
    endpoint_url: str,
    headers: Dict[str, str],
    timeout: int,
    verify_tls: Any,
    secrets: List[str],
    *,
    http: Optional[Callable[..., Any]] = None,
    limit: int = DEFAULT_PAGE_LIMIT,
    max_pages: int = DEFAULT_MAX_PAGES,
) -> List[Dict[str, Any]]:
    """Pagine un endpoint UniFi Integration API (`offset`, `limit`, `totalCount`, `data`)."""
    items: List[Dict[str, Any]] = []
    offset = 0
    sep = "&" if "?" in endpoint_url else "?"

    for _page in range(max_pages):
        url = f"{endpoint_url}{sep}offset={offset}&limit={limit}"
        resp = _do_get(url, headers, timeout, verify_tls, http=http)
        if resp.status_code != 200:
            body = _sanitize_unifi_text(getattr(resp, "text", "")[:250], secrets)
            raise RuntimeError(f"UniFi HTTP {resp.status_code} sur {endpoint_url} : {body}")

        payload = resp.json() if hasattr(resp, "json") else {}
        if isinstance(payload, dict):
            batch = payload.get("data")
            total_count = payload.get("totalCount")
        elif isinstance(payload, list):
            batch = payload
            total_count = len(payload)
        else:
            batch = []
            total_count = 0

        if not isinstance(batch, list) or not batch:
            break

        for row in batch:
            if isinstance(row, dict):
                items.append(row)

        offset += len(batch)
        if isinstance(total_count, int) and offset >= total_count:
            break
        if len(batch) < limit and not (isinstance(total_count, int) and offset < total_count):
            break

    return items


def test_connection(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Teste la connectivité et la clé `X-API-Key` via `GET {base}/sites?offset=0&limit=25`."""
    cfg = load_unifi_config(settings)
    secrets = [cfg["api_key"]]

    if not is_configured(cfg):
        return {
            "ok": False,
            "status": "not_configured",
            "sites_count": 0,
            "sites": [],
            "mode": cfg["mode"],
            "message": "UniFi Network non configuré (URL/console_id ou clé API X-API-Key manquante).",
            "api_version": UNIFI_API_VERSION,
            "latency_ms": None,
        }

    if is_network_blocked(http=http):
        return {
            "ok": False,
            "status": "error",
            "sites_count": 0,
            "sites": [],
            "mode": cfg["mode"],
            "message": "Appel réseau UniFi interdit en environnement de test.",
            "api_version": UNIFI_API_VERSION,
            "latency_ms": None,
        }

    url = f"{cfg['base_url']}/sites?offset=0&limit=25"
    headers = _auth_headers(cfg)
    t0 = time.monotonic()

    try:
        resp = _do_get(url, headers, cfg["timeout"], cfg["verify_tls"], http=http)
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if resp.status_code != 200:
            body = _sanitize_unifi_text(getattr(resp, "text", "")[:250], secrets)
            return {
                "ok": False,
                "status": "error",
                "sites_count": 0,
                "sites": [],
                "mode": cfg["mode"],
                "message": f"Échec connexion UniFi Network (HTTP {resp.status_code}) : {body}",
                "api_version": UNIFI_API_VERSION,
                "latency_ms": latency_ms,
            }

        payload = resp.json() if hasattr(resp, "json") else {}
        raw_sites = payload.get("data") if isinstance(payload, dict) else payload
        if not isinstance(raw_sites, list):
            raw_sites = []

        sites = [
            {
                "id": str(s.get("id") or ""),
                "name": str(s.get("name") or s.get("internalReference") or s.get("id") or ""),
                "internalReference": s.get("internalReference"),
            }
            for s in raw_sites
            if isinstance(s, dict)
        ]
        total_count = (
            payload.get("totalCount")
            if isinstance(payload, dict) and isinstance(payload.get("totalCount"), int)
            else len(sites)
        )
        return {
            "ok": True,
            "status": "ok",
            "sites_count": total_count,
            "sites": sites,
            "mode": cfg["mode"],
            "message": _sanitize_unifi_text(
                f"Connexion UniFi Network réussie ({total_count} site(s), mode={cfg['mode']}).",
                secrets,
            ),
            "api_version": UNIFI_API_VERSION,
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "status": "error",
            "sites_count": 0,
            "sites": [],
            "mode": cfg["mode"],
            "message": f"Erreur connexion UniFi Network : {_sanitize_unifi_text(str(exc), secrets)}",
            "api_version": UNIFI_API_VERSION,
            "latency_ms": latency_ms,
        }


# Alias cohérent avec test_zabbix / test_prtg / test_netbox
test_unifi = test_connection


def _classify_device_kind(dev: Dict[str, Any]) -> Tuple[str, str]:
    """Mappe un équipement UniFi vers `(kind, role)` canonique (`switch`, `gateway`, `access_point`, `device`)."""
    features_raw = dev.get("features")
    feature_tokens: List[str] = []
    if isinstance(features_raw, dict):
        feature_tokens = [str(k).lower() for k in features_raw.keys()]
    elif isinstance(features_raw, list):
        for entry in features_raw:
            if isinstance(entry, str):
                feature_tokens.append(entry.lower())
            elif isinstance(entry, dict):
                feature_tokens.extend(str(k).lower() for k in entry.keys())

    if any(tok in ("gateway", "routing", "wan", "security_gateway") for tok in feature_tokens):
        return "gateway", "gateway"
    if any(tok in ("switching", "switch") for tok in feature_tokens):
        return "switch", "switch"
    if any(tok in ("accesspoint", "access_point", "wifi", "wireless") for tok in feature_tokens):
        return "access_point", "access_point"

    hint = " ".join(
        str(dev.get(k) or "")
        for k in ("deviceType", "type", "role", "model", "name")
    ).lower()

    if any(tok in hint for tok in ("udm", "uxg", "usg", "ucg", "efg", "udr", "udw", "gateway", "ugw", "firewall")):
        return "gateway", "gateway"
    if any(tok in hint for tok in ("usw", "switch", "us-", "aggregation", "flex-mini")):
        return "switch", "switch"
    if any(tok in hint for tok in ("uap", "u6-", "u7-", "u5-", "u6 ", "u7 ", "access_point", "accesspoint", "ac-pro", "ac-lr", "nanohd", "flexhd", "wifi")):
        return "access_point", "access_point"

    return "device", "network_device"


def _extract_float(data: Optional[Dict[str, Any]], *keys: str) -> Optional[float]:
    if not isinstance(data, dict):
        return None
    for k in keys:
        val = data.get(k)
        if val is not None:
            try:
                return float(val)
            except Exception:
                continue
    return None


def _parse_utc_datetime(val: Any) -> Optional[datetime]:
    """Parse un horodatage ISO-8601 ou epoch (secondes ou millisecondes) en datetime UTC."""
    if val is None:
        return None
    if isinstance(val, (int, float)):
        ts = float(val)
        if ts > 1e12:
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except Exception:
            return None
    if isinstance(val, str):
        raw = val.strip()
        if not raw:
            return None
        if raw.isdigit():
            return _parse_utc_datetime(int(raw))
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except Exception:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
                try:
                    return datetime.strptime(raw[:19], fmt).replace(tzinfo=timezone.utc)
                except Exception:
                    continue
    return None


def upsert_external_inventory(
    conn: Any,
    *,
    source: str,
    external_id: str,
    kind: str,
    name: Optional[str],
    ip: Optional[str],
    site: Optional[str],
    role: Optional[str],
    status: Optional[str],
    raw: Dict[str, Any],
    matched_device_id: Optional[int],
    synced_at: str,
) -> None:
    """Insère ou met à jour de manière idempotente une entrée dans `external_inventory_items`."""
    conn.execute(
        """INSERT INTO external_inventory_items
           (source, external_id, kind, name, ip, site, role, status, raw_json, matched_device_id, synced_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(source, external_id, kind) DO UPDATE SET
               name=excluded.name,
               ip=excluded.ip,
               site=excluded.site,
               role=excluded.role,
               status=excluded.status,
               raw_json=excluded.raw_json,
               matched_device_id=excluded.matched_device_id,
               synced_at=excluded.synced_at""",
        (
            source,
            external_id,
            kind,
            name,
            ip,
            site,
            role,
            status,
            json.dumps(raw, ensure_ascii=False, default=str),
            matched_device_id,
            synced_at,
        ),
    )


def upsert_external_alert(
    conn: Any,
    *,
    source: str,
    external_id: str,
    severity: str,
    title: str,
    host: Optional[str],
    ip: Optional[str],
    site: Optional[str],
    status: str,
    matched_device_id: Optional[int],
    first_seen: str,
    last_seen: str,
    raw: Dict[str, Any],
) -> None:
    """Insère ou met à jour de manière idempotente une alerte dans `external_alerts`."""
    conn.execute(
        """INSERT INTO external_alerts
           (source, external_id, severity, title, host, ip, site, status, matched_device_id, first_seen, last_seen, raw_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(source, external_id) DO UPDATE SET
               severity=excluded.severity,
               title=excluded.title,
               host=COALESCE(excluded.host, external_alerts.host),
               ip=COALESCE(excluded.ip, external_alerts.ip),
               site=COALESCE(excluded.site, external_alerts.site),
               status=excluded.status,
               matched_device_id=excluded.matched_device_id,
               last_seen=excluded.last_seen,
               raw_json=excluded.raw_json""",
        (
            source,
            external_id,
            severity,
            title[:500],
            host,
            ip,
            site,
            status,
            matched_device_id,
            first_seen,
            last_seen,
            json.dumps(raw, ensure_ascii=False, default=str),
        ),
    )


def _build_device_alerts(
    *,
    site_id: str,
    site_name: str,
    device_id: str,
    name: str,
    ip: Optional[str],
    kind: str,
    state: str,
    stats: Optional[Dict[str, Any]],
    dev: Dict[str, Any],
    heartbeat_stale_minutes: int,
    now_utc: datetime,
) -> List[Dict[str, Any]]:
    """Génère les alertes API-first déterministes pour un équipement UniFi."""
    alerts: List[Dict[str, Any]] = []

    if state in _OFFLINE_STATES:
        sev = "HAUTE" if kind == "access_point" else "CRITIQUE"
        alerts.append({
            "external_id": f"unifi:{site_id}:{device_id}:state",
            "severity": sev,
            "title": f"UniFi {name} ({site_name}) indisponible — état {state}",
            "host": name,
            "ip": ip,
            "site": site_name,
            "raw": {
                "alert_kind": "device_state",
                "state": state,
                "kind": kind,
                "site_id": site_id,
                "device_id": device_id,
                "model": dev.get("model"),
                "macAddress": dev.get("macAddress"),
            },
        })

    cpu = _extract_float(stats, "cpuUtilizationPct", "cpuPct")
    if cpu is not None and cpu >= 80.0:
        sev = "HAUTE" if cpu >= 90.0 else "MOYENNE"
        label = "critique" if cpu >= 90.0 else "élevé"
        alerts.append({
            "external_id": f"unifi:{site_id}:{device_id}:cpu",
            "severity": sev,
            "title": f"UniFi {name} ({site_name}) : CPU {label} ({cpu:.1f}%)",
            "host": name,
            "ip": ip,
            "site": site_name,
            "raw": {
                "alert_kind": "cpu_high",
                "cpuUtilizationPct": cpu,
                "site_id": site_id,
                "device_id": device_id,
            },
        })

    mem = _extract_float(stats, "memoryUtilizationPct", "memoryPct")
    if mem is not None and mem >= 80.0:
        sev = "HAUTE" if mem >= 90.0 else "MOYENNE"
        label = "critique" if mem >= 90.0 else "élevée"
        alerts.append({
            "external_id": f"unifi:{site_id}:{device_id}:memory",
            "severity": sev,
            "title": f"UniFi {name} ({site_name}) : Mémoire {label} ({mem:.1f}%)",
            "host": name,
            "ip": ip,
            "site": site_name,
            "raw": {
                "alert_kind": "memory_high",
                "memoryUtilizationPct": mem,
                "site_id": site_id,
                "device_id": device_id,
            },
        })

    hb_raw = (stats or {}).get("lastHeartbeatAt") or dev.get("lastHeartbeatAt")
    hb_dt = _parse_utc_datetime(hb_raw)
    if hb_dt is not None:
        age = now_utc - hb_dt
        if age > timedelta(minutes=heartbeat_stale_minutes):
            age_min = int(age.total_seconds() // 60)
            alerts.append({
                "external_id": f"unifi:{site_id}:{device_id}:heartbeat",
                "severity": "HAUTE",
                "title": f"UniFi {name} ({site_name}) : Heartbeat périmé ({age_min} min)",
                "host": name,
                "ip": ip,
                "site": site_name,
                "raw": {
                    "alert_kind": "heartbeat_stale",
                    "lastHeartbeatAt": hb_raw,
                    "age_minutes": age_min,
                    "threshold_minutes": heartbeat_stale_minutes,
                    "site_id": site_id,
                    "device_id": device_id,
                },
            })

    return alerts


def sync_unifi(
    settings: Optional[Dict[str, Any]] = None,
    actor: str = "system",
    http: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Synchronise en lecture seule sites, équipements, statistiques, clients et alertes API-first UniFi."""
    started = now_ts()
    cfg = load_unifi_config(settings)
    secrets = [cfg["api_key"]]

    if not is_configured(cfg):
        msg = "UniFi Network non configuré (URL/console_id ou clé API X-API-Key manquante)."
        with db.get_conn() as conn:
            record_sync_run(conn, "unifi", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {
            "ok": False,
            "status": "not_configured",
            "api_version": UNIFI_API_VERSION,
            "mode": cfg["mode"],
            "sites": 0,
            "devices": 0,
            "clients": 0,
            "stats_collected": 0,
            "matched": 0,
            "alerts_open": 0,
            "alerts_resolved": 0,
            "fetched": 0,
            "message": msg,
        }

    if is_network_blocked(http=http):
        msg = "Appel réseau UniFi interdit en environnement de test."
        with db.get_conn() as conn:
            record_sync_run(conn, "unifi", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {
            "ok": False,
            "status": "error",
            "api_version": UNIFI_API_VERSION,
            "mode": cfg["mode"],
            "sites": 0,
            "devices": 0,
            "clients": 0,
            "stats_collected": 0,
            "matched": 0,
            "alerts_open": 0,
            "alerts_resolved": 0,
            "fetched": 0,
            "message": msg,
        }

    headers = _auth_headers(cfg)
    base = cfg["base_url"]

    # Collecte HTTP complète avant toute écriture SQLite (pas de verrou DB pendant le réseau)
    site_bundles: List[Dict[str, Any]] = []
    stats_collected = 0
    stats_errors = 0
    try:
        sites = _fetch_paginated(
            f"{base}/sites",
            headers,
            cfg["timeout"],
            cfg["verify_tls"],
            secrets,
            http=http,
            limit=DEFAULT_PAGE_LIMIT,
            max_pages=cfg["max_pages"],
        )

        for site in sites:
            site_id = str(site.get("id") or "").strip()
            if not site_id:
                continue
            site_name = str(site.get("name") or site.get("internalReference") or site_id).strip()

            devices = _fetch_paginated(
                f"{base}/sites/{site_id}/devices",
                headers,
                cfg["timeout"],
                cfg["verify_tls"],
                secrets,
                http=http,
                limit=DEFAULT_PAGE_LIMIT,
                max_pages=cfg["max_pages"],
            )

            device_stats: Dict[str, Optional[Dict[str, Any]]] = {}
            if cfg["include_stats"]:
                for dev in devices:
                    dev_id = str(dev.get("id") or "").strip()
                    if not dev_id:
                        continue
                    stats_url = f"{base}/sites/{site_id}/devices/{dev_id}/statistics/latest"
                    try:
                        resp = _do_get(stats_url, headers, cfg["timeout"], cfg["verify_tls"], http=http)
                        if resp.status_code == 200:
                            payload = resp.json() if hasattr(resp, "json") else {}
                            if isinstance(payload, dict):
                                device_stats[dev_id] = payload
                                stats_collected += 1
                            else:
                                device_stats[dev_id] = None
                        else:
                            stats_errors += 1
                            device_stats[dev_id] = None
                    except Exception:
                        stats_errors += 1
                        device_stats[dev_id] = None

            clients: List[Dict[str, Any]] = []
            if cfg["include_clients"]:
                clients = _fetch_paginated(
                    f"{base}/sites/{site_id}/clients",
                    headers,
                    cfg["timeout"],
                    cfg["verify_tls"],
                    secrets,
                    http=http,
                    limit=DEFAULT_PAGE_LIMIT,
                    max_pages=cfg["max_pages"],
                )

            site_bundles.append({
                "site_id": site_id,
                "site_name": site_name,
                "devices": devices,
                "device_stats": device_stats,
                "clients": clients,
            })
    except Exception as exc:
        clean_err = _sanitize_unifi_text(str(exc), secrets)
        with db.get_conn() as conn:
            record_sync_run(conn, "unifi", "sync", "ERROR", started_at=started, error=clean_err, actor=actor)
        return {
            "ok": False,
            "status": "error",
            "api_version": UNIFI_API_VERSION,
            "mode": cfg["mode"],
            "sites": 0,
            "devices": 0,
            "clients": 0,
            "stats_collected": stats_collected,
            "matched": 0,
            "alerts_open": 0,
            "alerts_resolved": 0,
            "fetched": 0,
            "message": f"Échec de la synchronisation UniFi Network : {clean_err}",
        }

    now = now_ts()
    now_utc = datetime.now(timezone.utc)
    total_devices = 0
    total_clients = 0
    matched_devices = 0
    active_alert_ids: List[str] = []

    with db.get_conn() as conn:
        ensure_connector_tables(conn)

        for bundle in site_bundles:
            site_id = bundle["site_id"]
            site_name = bundle["site_name"]
            device_stats = bundle["device_stats"]

            for dev in bundle["devices"]:
                device_id = str(dev.get("id") or dev.get("macAddress") or "").strip()
                if not device_id:
                    continue
                total_devices += 1

                name = str(dev.get("name") or dev.get("hostname") or dev.get("model") or device_id).strip()
                ip = strip_cidr(dev.get("ipAddress") or dev.get("ip"))
                state = str(dev.get("state") or dev.get("status") or "UNKNOWN").strip().upper()
                kind, role = _classify_device_kind(dev)
                stats = device_stats.get(device_id)

                matched_id = match_device_id(conn, ip=ip, hostname=name)
                if matched_id is not None:
                    matched_devices += 1

                uplink_raw = (stats or {}).get("uplink") if isinstance(stats, dict) else None
                raw_payload: Dict[str, Any] = {
                    "site_id": site_id,
                    "site_name": site_name,
                    "device": dev,
                    "model": dev.get("model"),
                    "firmwareVersion": dev.get("firmwareVersion"),
                    "macAddress": dev.get("macAddress"),
                    "interfaces": dev.get("interfaces") or dev.get("ports"),
                    "statistics": None if stats is None else {
                        "cpuUtilizationPct": _extract_float(stats, "cpuUtilizationPct", "cpuPct"),
                        "memoryUtilizationPct": _extract_float(stats, "memoryUtilizationPct", "memoryPct"),
                        "uptimeSec": stats.get("uptimeSec"),
                        "lastHeartbeatAt": stats.get("lastHeartbeatAt"),
                        "uplink": {
                            "txRateBps": uplink_raw.get("txRateBps"),
                            "rxRateBps": uplink_raw.get("rxRateBps"),
                        } if isinstance(uplink_raw, dict) else None,
                    },
                }

                upsert_external_inventory(
                    conn,
                    source="unifi",
                    external_id=device_id,
                    kind=kind,
                    name=name,
                    ip=ip,
                    site=site_name,
                    role=role,
                    status=state,
                    raw=raw_payload,
                    matched_device_id=matched_id,
                    synced_at=now,
                )

                for alert in _build_device_alerts(
                    site_id=site_id,
                    site_name=site_name,
                    device_id=device_id,
                    name=name,
                    ip=ip,
                    kind=kind,
                    state=state,
                    stats=stats,
                    dev=dev,
                    heartbeat_stale_minutes=cfg["heartbeat_stale_minutes"],
                    now_utc=now_utc,
                ):
                    active_alert_ids.append(alert["external_id"])
                    upsert_external_alert(
                        conn,
                        source="unifi",
                        external_id=alert["external_id"],
                        severity=alert["severity"],
                        title=alert["title"],
                        host=alert["host"],
                        ip=alert["ip"],
                        site=alert["site"],
                        status="OPEN",
                        matched_device_id=matched_id,
                        first_seen=now,
                        last_seen=now,
                        raw=alert["raw"],
                    )

            for client in bundle["clients"]:
                client_id = str(client.get("id") or client.get("macAddress") or "").strip()
                if not client_id:
                    continue
                total_clients += 1
                client_name = str(
                    client.get("name")
                    or client.get("hostname")
                    or client.get("macAddress")
                    or client_id
                ).strip()
                client_ip = strip_cidr(client.get("ipAddress") or client.get("ip"))
                client_role = str(client.get("type") or "client").strip().lower()
                client_status = str(client.get("state") or "CONNECTED").strip().upper()
                matched_client_id = match_device_id(conn, ip=client_ip, hostname=client_name)

                upsert_external_inventory(
                    conn,
                    source="unifi",
                    external_id=client_id,
                    kind="client",
                    name=client_name,
                    ip=client_ip,
                    site=site_name,
                    role=client_role,
                    status=client_status,
                    raw={
                        "site_id": site_id,
                        "site_name": site_name,
                        "client": client,
                    },
                    matched_device_id=matched_client_id,
                    synced_at=now,
                )

        # Clôture automatique des alertes UniFi API précédemment ouvertes qui ne sont plus actives
        if active_alert_ids:
            placeholders = ",".join("?" for _ in active_alert_ids)
            cur = conn.execute(
                f"""UPDATE external_alerts
                    SET status = 'RESOLVED', last_seen = ?
                    WHERE source = 'unifi' AND status = 'OPEN' AND external_id NOT IN ({placeholders})""",
                [now, *active_alert_ids],
            )
            resolved_count = cur.rowcount
        else:
            cur = conn.execute(
                """UPDATE external_alerts
                   SET status = 'RESOLVED', last_seen = ?
                   WHERE source = 'unifi' AND status = 'OPEN'""",
                (now,),
            )
            resolved_count = cur.rowcount

        conn.commit()
        details = {
            "mode": cfg["mode"],
            "api_version": UNIFI_API_VERSION,
            "sites": len(site_bundles),
            "devices": total_devices,
            "clients": total_clients,
            "stats_collected": stats_collected,
            "stats_errors": stats_errors,
            "matched": matched_devices,
            "alerts_open": len(active_alert_ids),
            "alerts_resolved": resolved_count,
        }
        record_sync_run(
            conn,
            "unifi",
            "sync",
            "OK",
            started_at=started,
            finished_at=now,
            items_fetched=total_devices + total_clients,
            items_matched=matched_devices,
            details=details,
            actor=actor,
        )

    return {
        "ok": True,
        "status": "ok",
        "api_version": UNIFI_API_VERSION,
        "mode": cfg["mode"],
        "sites": len(site_bundles),
        "devices": total_devices,
        "clients": total_clients,
        "stats_collected": stats_collected,
        "matched": matched_devices,
        "alerts_open": len(active_alert_ids),
        "alerts_resolved": resolved_count,
        "fetched": total_devices + total_clients,
        "message": (
            f"Synchronisation UniFi Network terminée : {len(site_bundles)} site(s), "
            f"{total_devices} équipement(s) ({matched_devices} corrélé(s)), "
            f"{total_clients} client(s), {len(active_alert_ids)} alerte(s) active(s), "
            f"{resolved_count} résolue(s)."
        ),
    }


# ---------------------------------------------------------------------------
# Contournement Syslog brut résilient (indépendant des clés CEF cassées UniFi)
# ---------------------------------------------------------------------------

def _syslog_pri_to_severity(pri: Optional[int]) -> str:
    if pri is None:
        return "INFO"
    sev = pri % 8
    if sev <= 2:
        return "CRITIQUE"
    if sev == 3:
        return "HAUTE"
    if sev == 4:
        return "MOYENNE"
    return "INFO"


def _cef_sev_to_naica(raw_sev: Optional[str]) -> Optional[str]:
    if not raw_sev:
        return None
    low = raw_sev.strip().lower()
    if low in ("critical", "very-high", "emergency", "alert"):
        return "CRITIQUE"
    if low in ("high", "error"):
        return "HAUTE"
    if low in ("medium", "warning", "warn"):
        return "MOYENNE"
    if low in ("low", "info", "informational", "notice"):
        return "INFO"
    try:
        num = int(low)
        if num >= 8:
            return "CRITIQUE"
        if num >= 6:
            return "HAUTE"
        if num >= 4:
            return "MOYENNE"
        return "INFO"
    except Exception:
        return None


def _normalize_syslog_timestamp(raw_ts: Optional[str], fallback: str) -> str:
    if not raw_ts or raw_ts == "-":
        return fallback
    cleaned = raw_ts.strip()
    dt = _parse_utc_datetime(cleaned)
    if dt is not None:
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    # Format RFC 3164 (ex: "Dec 17 13:34:11")
    try:
        year = datetime.now().year
        parsed = datetime.strptime(f"{year} {cleaned}", "%Y %b %d %H:%M:%S")
        return parsed.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return fallback


def _extract_cef_tolerant(payload: str) -> Dict[str, Any]:
    """Extrait tolérant d'un payload CEF UniFi même si les clés CEF sont cassées ou malformées."""
    idx = payload.find("CEF:")
    if idx < 0:
        return {"is_cef": False, "malformed": False}

    cef_part = payload[idx:]
    # Découpage sur les pipes non échappés (max 7 séparateurs → 8 champs)
    parts = re.split(r"(?<!\\)\|", cef_part, maxsplit=7)
    malformed = False
    if len(parts) < 7:
        malformed = True

    sig_id = parts[4].strip() if len(parts) > 4 else ""
    name = parts[5].strip() if len(parts) > 5 else ""
    sev = parts[6].strip() if len(parts) > 6 else ""
    ext = parts[7].strip() if len(parts) > 7 else ""

    kv: Dict[str, str] = {}
    if ext:
        # Vérifie la conformité des clés CEF (Ubiquiti émet souvent des clés cassées, espaces ou `UNIFI*` mal échappés)
        if re.search(r"UNIFI[A-Za-z0-9_]*=", ext) or "==" in ext or re.search(r"=\s*(?:$|\|)", ext):
            malformed = True
        tokens = re.findall(r"([A-Za-z0-9_.\-]+)=([^\s]+(?:\s+(?![A-Za-z0-9_.\-]+=)[^\s]+)*)", ext)
        if not tokens and ext:
            malformed = True
        for k, v in tokens:
            if not re.match(r"^[A-Za-z][A-Za-z0-9]*$", k):
                malformed = True
            kv[k.lower()] = v.strip()
        # Détecte les clés avec caractères invalides avant '=' (ex. "bad key=val" ou "src ip=1.2.3.4")
        if re.search(r"(?:^|\s)[A-Za-z0-9_]+\s+[A-Za-z0-9_]+=", ext):
            malformed = True

    return {
        "is_cef": True,
        "malformed": malformed,
        "sig_id": sig_id,
        "name": name,
        "severity": sev,
        "ext": ext,
        "kv": kv,
    }


def _classify_syslog_event(text: str, pri: Optional[int], cef_sev: Optional[str]) -> Tuple[str, str]:
    """Classifie une ligne syslog UniFi en `(event_type, severity)` sans dépendre de CEF."""
    low = text.lower()

    # 1. IDS/IPS (prioritaire pour ne pas confondre avec auth/link)
    if any(
        kw in low
        for kw in (
            "evt_ips_",
            "ips alert",
            "ids alert",
            "ids/ips",
            "suricata",
            "intrusion",
            "threat management",
            "et malware",
            "et scan",
            "et trojan",
            "et exploit",
            "ips_alert",
            "ids_alert",
        )
    ):
        is_crit = (
            any(k in low for k in ("critical", "priority: 1", "priority 1", "exploit", "malware", "ransomware", "trojan"))
            or _cef_sev_to_naica(cef_sev) == "CRITIQUE"
        )
        return "ids_ips_alert", ("CRITIQUE" if is_crit else "HAUTE")

    # 2. WAN failover (prioritaire sur link_down car un failover mentionne souvent "WAN1 down")
    if any(
        kw in low
        for kw in (
            "wan failover",
            "wan_failover",
            "evt_gw_wantransition",
            "wan transition",
            "failover to wan",
            "primary internet",
            "uplink failover",
            "wan1 down",
            "wan2 active",
            "wan link down",
            "failover",
        )
    ):
        if "restored" in low and "failover" not in low and "down" not in low:
            return "wan_failover", "INFO"
        return "wan_failover", "CRITIQUE"

    # 3. Rogue AP
    if any(
        kw in low
        for kw in (
            "rogue ap",
            "rogue_ap",
            "evt_ap_detectrogueap",
            "rogue access point",
            "unauthorized ap",
        )
    ):
        return "rogue_ap", "HAUTE"

    # 4. AP disconnected
    if any(
        kw in low
        for kw in (
            "evt_ap_lost_contact",
            "ap disconnected",
            "ap_disconnected",
            "access point disconnected",
            "ap offline",
            "lost contact",
        )
    ) or (
        "heartbeat missed" in low
        and any(ap_tok in low for ap_tok in ("uap", "u6", "u7", "ap-", "ap_", "access point", " ap "))
    ):
        return "ap_disconnected", "HAUTE"

    # 5. Auth failure
    if any(
        kw in low
        for kw in (
            "evt_wu_authfailure",
            "auth fail",
            "authentication fail",
            "radius reject",
            "access-reject",
            "802.1x fail",
            "wpa_auth_failure",
            "failed login",
            "invalid password",
            "authentication error",
        )
    ):
        return "auth_failure", "MOYENNE"

    # 6. Link down
    if (
        any(
            kw in low
            for kw in (
                "evt_sw_portdown",
                "link down",
                "link-down",
                "link_down",
                "carrier lost",
                "port down",
            )
        )
        or re.search(r"\b(?:port|interface|eth\d+|sfp\+?\d*)\b.{0,30}\b(?:down|disconnected|offline)\b", low)
    ):
        sev = "CRITIQUE" if any(k in low for k in ("uplink", "trunk", "sfp", "core")) else "HAUTE"
        return "link_down", sev

    # 7. Link up
    if (
        any(
            kw in low
            for kw in (
                "evt_sw_portup",
                "link up",
                "link-up",
                "link_up",
                "carrier acquired",
                "port up",
            )
        )
        or re.search(r"\b(?:port|interface|eth\d+|sfp\+?\d*)\b.{0,30}\b(?:up|connected|online)\b", low)
    ):
        return "link_up", "INFO"

    # 8. Événement générique
    sev = _cef_sev_to_naica(cef_sev) or _syslog_pri_to_severity(pri)
    return "generic_event", sev


def parse_unifi_raw_syslog_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse une ligne syslog brute RFC 3164 / RFC 5424 d'équipement UniFi sans dépendre des clés CEF.

    Retourne `None` pour une ligne vide. Ne lève jamais d'exception sur une ligne CEF cassée.
    """
    if not isinstance(line, str):
        return None
    raw = line.strip()
    if not raw:
        return None

    fallback_ts = now_ts()
    pri: Optional[int] = None
    raw_ts: Optional[str] = None
    host: Optional[str] = None
    app_name: Optional[str] = None
    msg = raw

    m5424 = _RFC5424_RE.match(raw)
    if m5424:
        pri = int(m5424.group("pri")) if m5424.group("pri") else None
        raw_ts = m5424.group("ts")
        host = m5424.group("host")
        app_name = m5424.group("app")
        msg = (m5424.group("msg") or "").strip()
        if host == "-":
            host = None
        if app_name == "-":
            app_name = None
    else:
        m3164 = _RFC3164_RE.match(raw)
        if m3164:
            pri = int(m3164.group("pri")) if m3164.group("pri") else None
            raw_ts = m3164.group("ts")
            host = m3164.group("host")
            app_name = m3164.group("tag")
            msg = (m3164.group("msg") or "").strip()
        else:
            mpri = _PRI_PREFIX_RE.match(raw)
            if mpri:
                pri = int(mpri.group("pri"))
                msg = mpri.group("rest").strip()

    cef = _extract_cef_tolerant(msg)
    kv = cef.get("kv") or {}

    # Résolution tolérante d'IP et d'hôte (RFC header → champs CEF s'ils existent → regex IPv4 brute)
    ip: Optional[str] = None
    if host and _IPV4_RE.fullmatch(host):
        ip = host
    if not ip:
        for key in ("dvc", "unifideviceip", "src", "dst", "ip", "deviceaddress"):
            candidate = kv.get(key)
            if candidate:
                mip = _IPV4_RE.search(candidate)
                if mip:
                    ip = mip.group(0)
                    break
    if not ip:
        for candidate_ip in _IPV4_RE.findall(msg):
            if not candidate_ip.startswith("127."):
                ip = candidate_ip
                break

    if not host:
        host = kv.get("dvchost") or kv.get("shost") or kv.get("dhost") or ip or "unifi-unknown"

    combined_text = " ".join(
        p for p in (app_name or "", cef.get("sig_id") or "", cef.get("name") or "", msg) if p
    )
    event_type, severity = _classify_syslog_event(combined_text, pri, cef.get("severity"))

    clean_msg = _sanitize_unifi_text(msg)
    clean_raw = _sanitize_unifi_text(raw)
    base_title = _EVENT_TITLES_FR.get(event_type, "Événement syslog UniFi")
    detail_snippet = (cef.get("name") or clean_msg)[:180]
    title = f"{base_title} ({host}) : {detail_snippet}" if detail_snippet else f"{base_title} ({host})"

    digest_src = f"{event_type}|{host}|{ip or ''}|{clean_msg}"
    digest = hashlib.sha1(digest_src.encode("utf-8", errors="replace")).hexdigest()[:12]
    external_id = f"unifi_syslog:{event_type}:{digest}"

    return {
        "timestamp": _normalize_syslog_timestamp(raw_ts, fallback_ts),
        "host": host,
        "ip": ip,
        "app_name": app_name,
        "event_type": event_type,
        "severity": severity,
        "title": title[:500],
        "message": clean_msg,
        "cef_malformed": bool(cef.get("malformed", False)),
        "external_id": external_id,
        "raw_line": clean_raw,
    }


def ingest_unifi_syslog_lines(
    lines: Iterable[str],
    actor: str = "syslog",
) -> Dict[str, Any]:
    """Parse et enregistre un lot de lignes syslog brutes UniFi dans `external_alerts` (`source='unifi_syslog'`)."""
    started = now_ts()
    parsed_events: List[Dict[str, Any]] = []
    processed = 0
    ignored = 0
    malformed_cef = 0

    for line in lines:
        processed += 1
        ev = parse_unifi_raw_syslog_line(line)
        if ev is None:
            ignored += 1
            continue
        if ev.get("cef_malformed"):
            malformed_cef += 1
        parsed_events.append(ev)

    now = now_ts()
    matched = 0

    with db.get_conn() as conn:
        ensure_connector_tables(conn)
        for ev in parsed_events:
            dev_id = match_device_id(conn, ip=ev.get("ip"), hostname=ev.get("host"))
            site: Optional[str] = None
            if dev_id is not None:
                matched += 1
                row = conn.execute("SELECT site FROM devices WHERE id = ?", (dev_id,)).fetchone()
                if row and row[0]:
                    site = str(row[0])

            upsert_external_alert(
                conn,
                source="unifi_syslog",
                external_id=ev["external_id"],
                severity=ev["severity"],
                title=ev["title"],
                host=ev.get("host"),
                ip=ev.get("ip"),
                site=site,
                status="OPEN",
                matched_device_id=dev_id,
                first_seen=ev["timestamp"],
                last_seen=now,
                raw={
                    "event_type": ev["event_type"],
                    "app_name": ev.get("app_name"),
                    "cef_malformed": ev["cef_malformed"],
                    "message": ev["message"],
                    "raw_line": ev["raw_line"],
                },
            )

        conn.commit()
        record_sync_run(
            conn,
            "unifi_syslog",
            "ingest_syslog",
            "OK",
            started_at=started,
            finished_at=now,
            items_fetched=len(parsed_events),
            items_matched=matched,
            details={
                "processed": processed,
                "ingested": len(parsed_events),
                "ignored": ignored,
                "matched": matched,
                "malformed_cef_bypassed": malformed_cef,
            },
            actor=actor,
        )

    return {
        "ok": True,
        "processed": processed,
        "ingested": len(parsed_events),
        "matched": matched,
        "ignored": ignored,
        "malformed_cef_bypassed": malformed_cef,
        "events": parsed_events,
    }

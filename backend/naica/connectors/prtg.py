"""Connecteur PRTG Network Monitor en LECTURE SEULE pour NAICA.

Synchronise les capteurs en alerte (Down=5, Warning=4) dans `external_alerts` (`source='prtg'`),
marque `RESOLVED` les capteurs rétablis et corrèle avec NAICA `devices` sans jamais l'altérer.
"""

from __future__ import annotations

import json
import os
import time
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
)
from naica.database import db


def _prtg_settings(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = get_connector_config("prtg", settings)
    url = (os.environ.get("NAICA_PRTG_URL") or cfg.get("url") or "").strip().rstrip("/")
    token_ref = os.environ.get("NAICA_PRTG_TOKEN") or cfg.get("apitoken") or cfg.get("token") or ""
    apitoken = resolve_secret(token_ref, fallback_vault_key="prtg_token")
    username = (os.environ.get("NAICA_PRTG_USER") or cfg.get("username") or "").strip()
    passhash_ref = os.environ.get("NAICA_PRTG_PASSHASH") or cfg.get("passhash") or ""
    passhash = resolve_secret(passhash_ref, fallback_vault_key="prtg_passhash")
    verify_tls = True if cfg.get("verify_tls") is None else bool(cfg.get("verify_tls"))
    timeout = int(cfg.get("timeout_seconds", 15))
    return {
        "enabled": bool(cfg.get("enabled", False)),
        "url": url,
        "apitoken": apitoken,
        "username": username,
        "passhash": passhash,
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def is_prtg_configured(settings: Optional[Dict[str, Any]] = None) -> bool:
    cfg = _prtg_settings(settings)
    return bool(cfg["url"] and (cfg["apitoken"] or (cfg["username"] and cfg["passhash"])))


def _auth_params(cfg: Dict[str, Any]) -> Dict[str, Any]:
    if cfg["apitoken"]:
        return {"apitoken": cfg["apitoken"]}
    return {"username": cfg["username"], "passhash": cfg["passhash"]}


def _do_get(
    url: str,
    params: Any,
    timeout: int,
    verify_tls: Any,
    http: Optional[Callable[..., Any]] = None,
) -> Any:
    if http is not None:
        return http(url, params=params, timeout=timeout, verify=verify_tls)
    return requests.get(url, params=params, timeout=timeout, verify=verify_tls)


def test_prtg(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Teste la connectivité PRTG via `GET {url}/api/status.json`."""
    cfg = _prtg_settings(settings)
    secrets = [cfg["apitoken"], cfg["passhash"]]
    if not is_prtg_configured(settings):
        return {
            "ok": False,
            "version": None,
            "message": "PRTG non configuré (URL ou jeton/identifiants manquants).",
            "latency_ms": None,
        }
    if is_network_blocked(http=http):
        return {
            "ok": False,
            "version": None,
            "message": "Appel réseau PRTG interdit en environnement de test.",
            "latency_ms": None,
        }

    url = f"{cfg['url']}/api/status.json"
    params = _auth_params(cfg)
    t0 = time.monotonic()
    try:
        resp = _do_get(url, params, cfg["timeout"], cfg["verify_tls"], http=http)
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            return {
                "ok": False,
                "version": None,
                "message": f"Échec connexion PRTG (HTTP {resp.status_code}) : {body}",
                "latency_ms": latency_ms,
            }
        data = resp.json() if hasattr(resp, "json") else {}
        version = data.get("Version") or data.get("version") or "inconnue"
        return {
            "ok": True,
            "version": str(version),
            "message": f"Connexion PRTG réussie (version {version}).",
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "version": None,
            "message": f"Erreur connexion PRTG : {sanitize_text(str(exc), secrets)}",
            "latency_ms": latency_ms,
        }


def _map_prtg_severity(status_raw: Any, status_text: Any) -> str:
    try:
        code = int(status_raw)
        if code == 5:
            return "CRITIQUE"
        if code == 4:
            return "MOYENNE"
        if code in (13, 14):
            return "HAUTE"
    except Exception:
        pass
    low = str(status_text or "").lower()
    if "down" in low or "panne" in low:
        return "CRITIQUE"
    if "warn" in low or "avert" in low:
        return "MOYENNE"
    return "HAUTE"


def sync_prtg(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
    actor: str = "admin",
) -> Dict[str, Any]:
    """Synchronise les capteurs PRTG en alerte (Down/Warning) dans `external_alerts` (`source='prtg'`)."""
    started = now_ts()
    cfg = _prtg_settings(settings)
    secrets = [cfg["apitoken"], cfg["passhash"]]

    if not is_prtg_configured(settings):
        msg = "PRTG non configuré (URL ou jeton/identifiants manquants)."
        with db.get_conn() as conn:
            record_sync_run(conn, "prtg", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "fetched": 0, "matched": 0, "resolved": 0}

    if is_network_blocked(http=http):
        msg = "Appel réseau PRTG interdit en environnement de test."
        with db.get_conn() as conn:
            record_sync_run(conn, "prtg", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "fetched": 0, "matched": 0, "resolved": 0}

    url = f"{cfg['url']}/api/table.json"
    params: List[tuple] = [
        ("content", "sensors"),
        ("columns", "objid,device,sensor,status,status_raw,message,host"),
        ("filter_status", "5"),
        ("filter_status", "4"),
    ]
    for k, v in _auth_params(cfg).items():
        params.append((k, v))

    try:
        resp = _do_get(url, params, cfg["timeout"], cfg["verify_tls"], http=http)
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            raise RuntimeError(f"PRTG HTTP {resp.status_code} : {body}")
        payload = resp.json()
        sensors = payload.get("sensors") if isinstance(payload, dict) else []
        if not isinstance(sensors, list):
            sensors = []
    except Exception as exc:
        clean_err = sanitize_text(str(exc), secrets)
        with db.get_conn() as conn:
            record_sync_run(conn, "prtg", "sync", "ERROR", started_at=started, error=clean_err, actor=actor)
        return {"ok": False, "message": f"Échec de la synchronisation PRTG : {clean_err}", "fetched": 0, "matched": 0, "resolved": 0}

    now = now_ts()
    active_ids: List[str] = []
    matched = 0

    with db.get_conn() as conn:
        ensure_connector_tables(conn)
        for s in sensors:
            if not isinstance(s, dict):
                continue
            ext_id = str(s.get("objid") or "")
            if not ext_id:
                continue
            active_ids.append(ext_id)
            device_name = str(s.get("device") or "").strip() or None
            sensor_name = str(s.get("sensor") or "").strip() or f"Capteur #{ext_id}"
            host_ip = str(s.get("host") or "").strip() or None
            sev = _map_prtg_severity(s.get("status_raw"), s.get("status"))
            title = f"{device_name} — {sensor_name}" if device_name else sensor_name

            dev_id = match_device_id(conn, ip=host_ip, hostname=device_name)
            site = None
            if dev_id is not None:
                matched += 1
                row = conn.execute("SELECT site FROM devices WHERE id = ?", (dev_id,)).fetchone()
                if row and row[0]:
                    site = str(row[0])

            conn.execute(
                """INSERT INTO external_alerts
                   (source, external_id, severity, title, host, ip, site, status, matched_device_id, first_seen, last_seen, raw_json)
                   VALUES ('prtg', ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?)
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
                    title[:500],
                    device_name,
                    host_ip,
                    site,
                    dev_id,
                    now,
                    now,
                    json.dumps(s, ensure_ascii=False, default=str),
                ),
            )

        if active_ids:
            placeholders = ",".join("?" for _ in active_ids)
            cur = conn.execute(
                f"""UPDATE external_alerts
                    SET status = 'RESOLVED', last_seen = ?
                    WHERE source = 'prtg' AND status = 'OPEN' AND external_id NOT IN ({placeholders})""",
                [now, *active_ids],
            )
            resolved_count = cur.rowcount
        else:
            cur = conn.execute(
                """UPDATE external_alerts
                   SET status = 'RESOLVED', last_seen = ?
                   WHERE source = 'prtg' AND status = 'OPEN'""",
                (now,),
            )
            resolved_count = cur.rowcount

        conn.commit()
        record_sync_run(
            conn,
            "prtg",
            "sync",
            "OK",
            started_at=started,
            finished_at=now,
            items_fetched=len(active_ids),
            items_matched=matched,
            details={"active_sensors": len(active_ids), "resolved": resolved_count},
            actor=actor,
        )

    return {
        "ok": True,
        "message": f"Synchronisation PRTG terminée : {len(active_ids)} capteur(s) en alerte ({matched} corrélé(s)), {resolved_count} rétabli(s).",
        "fetched": len(active_ids),
        "matched": matched,
        "resolved": resolved_count,
    }

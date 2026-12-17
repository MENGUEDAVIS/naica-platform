"""Connecteur Wazuh (SIEM / XDR — API Manager REST) en LECTURE SEULE pour NAICA.

Authentification par jeton JWT (`POST /security/user/authenticate` via Basic Auth),
enrichissement d'inventaire des agents (`external_inventory_items`, `source='wazuh'`),
et remontée des agents déconnectés ou en anomalie (`external_alerts`, `source='wazuh'`).
N'altère jamais Wazuh ni la table NAICA `devices`.
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime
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


def _wazuh_settings(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = get_connector_config("wazuh", settings)
    url = (os.environ.get("NAICA_WAZUH_URL") or cfg.get("url") or "").strip().rstrip("/")
    username = (os.environ.get("NAICA_WAZUH_USER") or cfg.get("username") or "").strip()
    pass_ref = os.environ.get("NAICA_WAZUH_PASSWORD") or cfg.get("password") or ""
    password = resolve_secret(pass_ref, fallback_vault_key="wazuh_password")
    verify_tls = True if cfg.get("verify_tls") is None else bool(cfg.get("verify_tls"))
    timeout = int(cfg.get("timeout_seconds", 15))
    return {
        "enabled": bool(cfg.get("enabled", False)),
        "url": url,
        "username": username,
        "password": password,
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def is_wazuh_configured(settings: Optional[Dict[str, Any]] = None) -> bool:
    cfg = _wazuh_settings(settings)
    return bool(cfg["url"] and cfg["username"] and cfg["password"])


def _do_request(
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    auth: Optional[tuple] = None,
    params: Optional[Dict[str, Any]] = None,
    timeout: int = 15,
    verify_tls: Any = True,
    http: Optional[Callable[..., Any]] = None,
) -> Any:
    if http is not None:
        return http(
            url,
            method=method,
            headers=headers or {},
            auth=auth,
            params=params,
            timeout=timeout,
            verify=verify_tls,
        )
    if method.upper() == "POST":
        return requests.post(
            url,
            headers=headers or {},
            auth=auth,
            params=params,
            timeout=timeout,
            verify=verify_tls,
        )
    return requests.get(
        url,
        headers=headers or {},
        auth=auth,
        params=params,
        timeout=timeout,
        verify=verify_tls,
    )


def _authenticate(
    cfg: Dict[str, Any],
    secrets: List[str],
    http: Optional[Callable[..., Any]] = None,
) -> str:
    """Obtient un jeton JWT Wazuh via `POST {url}/security/user/authenticate`."""
    auth_url = f"{cfg['url']}/security/user/authenticate"
    resp = _do_request(
        "POST",
        auth_url,
        headers={"Accept": "application/json"},
        auth=(cfg["username"], cfg["password"]),
        timeout=cfg["timeout"],
        verify_tls=cfg["verify_tls"],
        http=http,
    )
    if resp.status_code != 200:
        body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
        raise RuntimeError(f"Authentification Wazuh échouée (HTTP {resp.status_code}) : {body}")

    token = ""
    try:
        data = resp.json() if hasattr(resp, "json") else {}
        if isinstance(data, dict):
            inner = data.get("data")
            if isinstance(inner, dict) and inner.get("token"):
                token = str(inner["token"]).strip()
            elif data.get("token"):
                token = str(data["token"]).strip()
    except Exception:
        token = str(getattr(resp, "text", "")).strip()

    if not token:
        raise RuntimeError("Wazuh n'a renvoyé aucun jeton JWT lors de l'authentification.")
    secrets.append(token)
    return token


def _parse_ts(val: Any, fallback: str) -> str:
    if not val:
        return fallback
    raw = str(val).strip()
    try:
        iso = raw.replace("Z", "+00:00")
        return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return fallback


def test_wazuh(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Teste l'authentification JWT Wazuh puis interroge `GET {url}/`."""
    cfg = _wazuh_settings(settings)
    secrets = [cfg["password"]]

    if not is_wazuh_configured(settings):
        return {
            "ok": False,
            "version": None,
            "message": "Wazuh non configuré (URL, utilisateur ou mot de passe manquant).",
            "latency_ms": None,
        }
    if is_network_blocked(http=http):
        return {
            "ok": False,
            "version": None,
            "message": "Appel réseau Wazuh interdit en environnement de test.",
            "latency_ms": None,
        }

    t0 = time.monotonic()
    try:
        jwt_token = _authenticate(cfg, secrets, http=http)
        info_resp = _do_request(
            "GET",
            f"{cfg['url']}/",
            headers={"Authorization": f"Bearer {jwt_token}", "Accept": "application/json"},
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            http=http,
        )
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if info_resp.status_code != 200:
            body = sanitize_text(getattr(info_resp, "text", "")[:200], secrets)
            return {
                "ok": False,
                "version": None,
                "message": f"Échec lecture API Wazuh (HTTP {info_resp.status_code}) : {body}",
                "latency_ms": latency_ms,
            }
        data = info_resp.json() if hasattr(info_resp, "json") else {}
        inner = data.get("data") if isinstance(data, dict) and isinstance(data.get("data"), dict) else data
        version = None
        if isinstance(inner, dict):
            version = inner.get("api_version") or inner.get("version") or inner.get("title")
        ver_txt = f" (version {version})" if version else ""
        return {
            "ok": True,
            "version": str(version) if version else None,
            "message": f"Connexion Wazuh réussie{ver_txt}.",
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "version": None,
            "message": f"Erreur connexion Wazuh : {sanitize_text(str(exc), secrets)}",
            "latency_ms": latency_ms,
        }


def sync_wazuh(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
    actor: str = "admin",
) -> Dict[str, Any]:
    """Synchronise les agents Wazuh (inventaire) et les agents déconnectés/critiques (alertes)."""
    started = now_ts()
    cfg = _wazuh_settings(settings)
    secrets = [cfg["password"]]

    if not is_wazuh_configured(settings):
        msg = "Wazuh non configuré (URL, utilisateur ou mot de passe manquant)."
        with db.get_conn() as conn:
            record_sync_run(conn, "wazuh", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "agents": 0, "alerts": 0, "matched": 0, "resolved": 0}

    if is_network_blocked(http=http):
        msg = "Appel réseau Wazuh interdit en environnement de test."
        with db.get_conn() as conn:
            record_sync_run(conn, "wazuh", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "agents": 0, "alerts": 0, "matched": 0, "resolved": 0}

    try:
        jwt_token = _authenticate(cfg, secrets, http=http)
        resp = _do_request(
            "GET",
            f"{cfg['url']}/agents",
            headers={"Authorization": f"Bearer {jwt_token}", "Accept": "application/json"},
            params={"limit": 500},
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            http=http,
        )
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            raise RuntimeError(f"Wazuh /agents HTTP {resp.status_code} : {body}")
        payload = resp.json() if hasattr(resp, "json") else {}
        data_block = payload.get("data") if isinstance(payload, dict) else {}
        agents = data_block.get("affected_items") if isinstance(data_block, dict) else []
        if not isinstance(agents, list):
            agents = []
    except Exception as exc:
        clean_err = sanitize_text(str(exc), secrets)
        with db.get_conn() as conn:
            record_sync_run(conn, "wazuh", "sync", "ERROR", started_at=started, error=clean_err, actor=actor)
        return {
            "ok": False,
            "message": f"Échec de la synchronisation Wazuh : {clean_err}",
            "agents": 0,
            "alerts": 0,
            "matched": 0,
            "resolved": 0,
        }

    now = now_ts()
    agents_count = 0
    matched_count = 0
    alerts_count = 0
    active_alert_ids: List[str] = []

    with db.get_conn() as conn:
        ensure_connector_tables(conn)

        for ag in agents:
            if not isinstance(ag, dict):
                continue
            aid = str(ag.get("id") or "").strip()
            if not aid:
                continue
            name = str(ag.get("name") or f"agent-{aid}").strip()
            raw_ip = ag.get("ip") or ag.get("registerIP")
            ip = strip_cidr(str(raw_ip)) if raw_ip and str(raw_ip).lower() not in ("any", "unknown") else None
            status = str(ag.get("status") or "unknown").strip().lower()
            groups = ag.get("group")
            role = ",".join(str(g) for g in groups) if isinstance(groups, list) else (str(groups) if groups else None)
            site = str(ag.get("node_name") or "").strip() or None

            dev_id = match_device_id(conn, ip=ip, hostname=name)
            if dev_id is not None:
                matched_count += 1
                row = conn.execute("SELECT site FROM devices WHERE id = ?", (dev_id,)).fetchone()
                if row and row[0]:
                    site = str(row[0])

            conn.execute(
                """INSERT INTO external_inventory_items
                   (source, external_id, kind, name, ip, site, role, status, raw_json, matched_device_id, synced_at)
                   VALUES ('wazuh', ?, 'agent', ?, ?, ?, ?, ?, ?, ?, ?)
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
                    aid,
                    name,
                    ip,
                    site,
                    role,
                    status,
                    json.dumps(ag, ensure_ascii=False, default=str),
                    dev_id,
                    now,
                ),
            )
            agents_count += 1

            # Agents déconnectés, jamais connectés ou en erreur -> external_alerts
            if status in ("disconnected", "never_connected", "pending") and aid != "000":
                ext_id = f"agent-status:{aid}"
                active_alert_ids.append(ext_id)
                if status == "disconnected":
                    sev = "HAUTE"
                    title = f"Wazuh — Agent déconnecté : {name} (id {aid})"
                elif status == "never_connected":
                    sev = "MOYENNE"
                    title = f"Wazuh — Agent jamais connecté : {name} (id {aid})"
                else:
                    sev = "MOYENNE"
                    title = f"Wazuh — Agent en attente : {name} (id {aid})"
                first_seen = _parse_ts(ag.get("lastKeepAlive") or ag.get("dateAdd"), now)

                conn.execute(
                    """INSERT INTO external_alerts
                       (source, external_id, severity, title, host, ip, site, status, matched_device_id, first_seen, last_seen, raw_json)
                       VALUES ('wazuh', ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?)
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
                        name,
                        ip,
                        site,
                        dev_id,
                        first_seen,
                        now,
                        json.dumps(ag, ensure_ascii=False, default=str),
                    ),
                )
                alerts_count += 1

        # Résolution des alertes Wazuh qui ne sont plus actives (ex. agent reconnecté)
        if active_alert_ids:
            placeholders = ",".join("?" for _ in active_alert_ids)
            cur = conn.execute(
                f"""UPDATE external_alerts
                    SET status = 'RESOLVED', last_seen = ?
                    WHERE source = 'wazuh' AND status = 'OPEN' AND external_id NOT IN ({placeholders})""",
                [now, *active_alert_ids],
            )
            resolved_count = cur.rowcount
        else:
            cur = conn.execute(
                """UPDATE external_alerts
                   SET status = 'RESOLVED', last_seen = ?
                   WHERE source = 'wazuh' AND status = 'OPEN'""",
                (now,),
            )
            resolved_count = cur.rowcount

        conn.commit()
        record_sync_run(
            conn,
            "wazuh",
            "sync",
            "OK",
            started_at=started,
            finished_at=now,
            items_fetched=agents_count,
            items_matched=matched_count,
            details={
                "agents": agents_count,
                "alerts": alerts_count,
                "matched": matched_count,
                "resolved": resolved_count,
            },
            actor=actor,
        )

    return {
        "ok": True,
        "message": (
            f"Synchronisation Wazuh terminée : {agents_count} agent(s) ({matched_count} corrélé(s)), "
            f"{alerts_count} alerte(s) active(s), {resolved_count} résolue(s)."
        ),
        "agents": agents_count,
        "alerts": alerts_count,
        "fetched": agents_count,
        "matched": matched_count,
        "resolved": resolved_count,
    }

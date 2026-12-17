"""Connecteur Zabbix (JSON-RPC 2.0) en LECTURE SEULE pour NAICA.

Synchronise les problèmes actifs Zabbix dans `external_alerts` (`source='zabbix'`),
corrèle les équipements avec la table NAICA `devices` sans jamais l'altérer, et
marque `RESOLVED` les alertes disparues.
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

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

ZABBIX_SEVERITY_MAP = {
    0: "INFO",
    1: "INFO",
    2: "BASSE",
    3: "MOYENNE",
    4: "HAUTE",
    5: "CRITIQUE",
}


def _zabbix_settings(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = get_connector_config("zabbix", settings)
    raw_url = (os.environ.get("NAICA_ZABBIX_URL") or cfg.get("url") or "").strip().rstrip("/")
    if raw_url and not raw_url.endswith("api_jsonrpc.php"):
        rpc_url = f"{raw_url}/api_jsonrpc.php"
    else:
        rpc_url = raw_url

    token_ref = os.environ.get("NAICA_ZABBIX_TOKEN") or cfg.get("token") or ""
    token = resolve_secret(token_ref, fallback_vault_key="zabbix_token")
    username = (os.environ.get("NAICA_ZABBIX_USER") or cfg.get("username") or "").strip()
    pass_ref = os.environ.get("NAICA_ZABBIX_PASSWORD") or cfg.get("password") or ""
    password = resolve_secret(pass_ref, fallback_vault_key="zabbix_password")
    verify_tls = True if cfg.get("verify_tls") is None else bool(cfg.get("verify_tls"))
    timeout = int(cfg.get("timeout_seconds", 15))
    return {
        "enabled": bool(cfg.get("enabled", False)),
        "url": rpc_url,
        "token": token,
        "username": username,
        "password": password,
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def is_zabbix_configured(settings: Optional[Dict[str, Any]] = None) -> bool:
    cfg = _zabbix_settings(settings)
    return bool(cfg["url"] and (cfg["token"] or (cfg["username"] and cfg["password"])))


def _rpc_call(
    url: str,
    method: str,
    params: Any,
    *,
    bearer_token: Optional[str] = None,
    timeout: int = 15,
    verify_tls: Any = True,
    secrets: Optional[List[str]] = None,
    http: Optional[Callable[..., Any]] = None,
    req_id: int = 1,
) -> Any:
    headers = {"Content-Type": "application/json-rpc", "Accept": "application/json"}
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    payload = {
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": req_id,
    }
    if http is not None:
        resp = http(url, json=payload, headers=headers, timeout=timeout, verify=verify_tls)
    else:
        resp = requests.post(url, json=payload, headers=headers, timeout=timeout, verify=verify_tls)

    if resp.status_code != 200:
        body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
        raise RuntimeError(f"Zabbix HTTP {resp.status_code} ({method}) : {body}")
    data = resp.json()
    if isinstance(data, dict) and data.get("error"):
        err = data["error"]
        msg = err.get("data") or err.get("message") or str(err) if isinstance(err, dict) else str(err)
        raise RuntimeError(f"Zabbix RPC {method} : {sanitize_text(msg, secrets)}")
    return data.get("result") if isinstance(data, dict) else data


def _authenticate(
    cfg: Dict[str, Any],
    secrets: List[str],
    http: Optional[Callable[..., Any]] = None,
) -> Tuple[str, str]:
    """Retourne `(bearer_token, auth_mode)` en supportant Bearer API token ou `user.login`."""
    if cfg["token"]:
        return cfg["token"], "bearer_token"
    if cfg["username"] and cfg["password"]:
        res = _rpc_call(
            cfg["url"],
            "user.login",
            {"username": cfg["username"], "password": cfg["password"]},
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            secrets=secrets,
            http=http,
            req_id=2,
        )
        if not res or not isinstance(res, str):
            raise RuntimeError("Zabbix user.login n'a renvoyé aucun jeton de session.")
        secrets.append(res)
        return res, "user_login"
    raise ValueError("Identifiants Zabbix manquants (jeton API ou utilisateur/mot de passe requis).")


def test_zabbix(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Teste la connectivité et l'authentification Zabbix (JSON-RPC 2.0)."""
    cfg = _zabbix_settings(settings)
    secrets = [cfg["token"], cfg["password"]]
    if not is_zabbix_configured(settings):
        return {
            "ok": False,
            "version": None,
            "auth_mode": None,
            "message": "Zabbix non configuré (URL ou identifiants manquants).",
            "latency_ms": None,
        }
    if is_network_blocked(http=http):
        return {
            "ok": False,
            "version": None,
            "auth_mode": None,
            "message": "Appel réseau Zabbix interdit en environnement de test.",
            "latency_ms": None,
        }

    t0 = time.monotonic()
    try:
        version = _rpc_call(
            cfg["url"],
            "apiinfo.version",
            [],
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            secrets=secrets,
            http=http,
            req_id=1,
        )
        token, auth_mode = _authenticate(cfg, secrets, http=http)
        # Vérification effective des droits en lecture seule
        _rpc_call(
            cfg["url"],
            "host.get",
            {"output": ["hostid"], "limit": 1},
            bearer_token=token,
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            secrets=secrets,
            http=http,
            req_id=3,
        )
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": True,
            "version": str(version),
            "auth_mode": auth_mode,
            "message": f"Connexion Zabbix réussie (version {version}, auth={auth_mode}).",
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "version": None,
            "auth_mode": None,
            "message": f"Erreur connexion Zabbix : {sanitize_text(str(exc), secrets)}",
            "latency_ms": latency_ms,
        }


def _clock_to_ts(clock: Any, fallback: str) -> str:
    try:
        return datetime.fromtimestamp(int(clock)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return fallback


def _map_severity(raw: Any) -> str:
    try:
        return ZABBIX_SEVERITY_MAP.get(int(raw), "INFO")
    except Exception:
        return "INFO"


def sync_zabbix(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
    actor: str = "admin",
) -> Dict[str, Any]:
    """Synchronise les problèmes actifs Zabbix dans `external_alerts` (`source='zabbix'`)."""
    started = now_ts()
    cfg = _zabbix_settings(settings)
    secrets = [cfg["token"], cfg["password"]]

    if not is_zabbix_configured(settings):
        msg = "Zabbix non configuré (URL ou identifiants manquants)."
        with db.get_conn() as conn:
            record_sync_run(conn, "zabbix", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "fetched": 0, "matched": 0, "resolved": 0}

    if is_network_blocked(http=http):
        msg = "Appel réseau Zabbix interdit en environnement de test."
        with db.get_conn() as conn:
            record_sync_run(conn, "zabbix", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "fetched": 0, "matched": 0, "resolved": 0}

    try:
        token, _auth_mode = _authenticate(cfg, secrets, http=http)
        hosts = _rpc_call(
            cfg["url"],
            "host.get",
            {"output": ["hostid", "host", "name"], "selectInterfaces": ["ip", "dns", "main"]},
            bearer_token=token,
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            secrets=secrets,
            http=http,
            req_id=10,
        ) or []
        problems = _rpc_call(
            cfg["url"],
            "problem.get",
            {"output": "extend", "selectTags": "extend", "recent": False},
            bearer_token=token,
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            secrets=secrets,
            http=http,
            req_id=11,
        ) or []
    except Exception as exc:
        clean_err = sanitize_text(str(exc), secrets)
        with db.get_conn() as conn:
            record_sync_run(conn, "zabbix", "sync", "ERROR", started_at=started, error=clean_err, actor=actor)
        return {"ok": False, "message": f"Échec de la synchronisation Zabbix : {clean_err}", "fetched": 0, "matched": 0, "resolved": 0}

    host_index: Dict[str, Dict[str, Optional[str]]] = {}
    for h in hosts:
        if not isinstance(h, dict):
            continue
        hid = str(h.get("hostid") or "")
        if not hid:
            continue
        hostname = h.get("host") or h.get("name") or ""
        ip = None
        for iface in h.get("interfaces") or []:
            if isinstance(iface, dict) and iface.get("ip"):
                ip = str(iface["ip"]).strip()
                if str(iface.get("main")) == "1":
                    break
        host_index[hid] = {"host": hostname, "ip": ip}

    now = now_ts()
    active_ids: List[str] = []
    matched = 0

    with db.get_conn() as conn:
        ensure_connector_tables(conn)
        for p in problems:
            if not isinstance(p, dict):
                continue
            ext_id = str(p.get("eventid") or p.get("objectid") or "")
            if not ext_id:
                continue
            active_ids.append(ext_id)

            host_name = p.get("host") or None
            host_ip = p.get("ip") or None
            # Résolution de l'hôte depuis hostid ou hosts[] si présent
            if not host_name:
                if p.get("hostid") and str(p["hostid"]) in host_index:
                    info = host_index[str(p["hostid"])]
                    host_name = info["host"]
                    host_ip = host_ip or info["ip"]
                elif isinstance(p.get("hosts"), list) and p["hosts"]:
                    h0 = p["hosts"][0]
                    if isinstance(h0, dict):
                        hid = str(h0.get("hostid") or "")
                        info = host_index.get(hid) or {}
                        host_name = h0.get("host") or h0.get("name") or info.get("host")
                        host_ip = host_ip or info.get("ip")

            site = None
            for tag in p.get("tags") or []:
                if isinstance(tag, dict) and str(tag.get("tag", "")).lower() == "site" and tag.get("value"):
                    site = str(tag["value"]).strip()
                    break

            dev_id = match_device_id(conn, ip=host_ip, hostname=host_name)
            if dev_id is not None:
                matched += 1
                if not site:
                    row = conn.execute("SELECT site FROM devices WHERE id = ?", (dev_id,)).fetchone()
                    if row and row[0]:
                        site = str(row[0])

            sev = _map_severity(p.get("severity"))
            title = str(p.get("name") or f"Problème Zabbix #{ext_id}")[:500]
            first_seen = _clock_to_ts(p.get("clock"), now)

            conn.execute(
                """INSERT INTO external_alerts
                   (source, external_id, severity, title, host, ip, site, status, matched_device_id, first_seen, last_seen, raw_json)
                   VALUES ('zabbix', ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?)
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
                    host_ip,
                    site,
                    dev_id,
                    first_seen,
                    now,
                    json.dumps(p, ensure_ascii=False, default=str),
                ),
            )

        # Marquer RESOLVED les alertes Zabbix précédemment OPEN qui ne sont plus actives
        if active_ids:
            placeholders = ",".join("?" for _ in active_ids)
            cur = conn.execute(
                f"""UPDATE external_alerts
                    SET status = 'RESOLVED', last_seen = ?
                    WHERE source = 'zabbix' AND status = 'OPEN' AND external_id NOT IN ({placeholders})""",
                [now, *active_ids],
            )
            resolved_count = cur.rowcount
        else:
            cur = conn.execute(
                """UPDATE external_alerts
                   SET status = 'RESOLVED', last_seen = ?
                   WHERE source = 'zabbix' AND status = 'OPEN'""",
                (now,),
            )
            resolved_count = cur.rowcount

        conn.commit()
        record_sync_run(
            conn,
            "zabbix",
            "sync",
            "OK",
            started_at=started,
            finished_at=now,
            items_fetched=len(active_ids),
            items_matched=matched,
            details={"hosts": len(host_index), "active_problems": len(active_ids), "resolved": resolved_count},
            actor=actor,
        )

    return {
        "ok": True,
        "message": f"Synchronisation Zabbix terminée : {len(active_ids)} problème(s) actif(s) ({matched} corrélé(s)), {resolved_count} résolu(s).",
        "fetched": len(active_ids),
        "matched": matched,
        "resolved": resolved_count,
    }

"""Connecteur OpenNMS (API REST v2 / v1) en LECTURE SEULE pour NAICA.

Synchronise les alarmes actives, pannes en cours (outages) et nœuds depuis OpenNMS
vers les tables dédiées (`external_alerts` et `external_inventory_items`, `source='opennms'`)
sans jamais altérer les équipements mesurés NAICA (`devices`).
"""

from __future__ import annotations

import json
import os
import re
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
    strip_cidr,
)
from naica.database import db

_OPENNMS_INTERNAL = {"localhost", "127.0.0.1", "::1"}


def _load_raw_settings(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if settings is not None:
        return settings or {}
    try:
        from config.loader import load_settings
        return load_settings().raw() or {}
    except Exception:
        return {}


def _opennms_settings(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    st = _load_raw_settings(settings)
    top_cfg = dict(st.get("opennms") or {})
    conn_cfg = get_connector_config("opennms", st)
    # Priorité à `settings["opennms"]`, repli sur `settings["connectors"]["opennms"]`
    merged: Dict[str, Any] = {**conn_cfg, **{k: v for k, v in top_cfg.items() if v is not None}}

    base_url = (
        os.environ.get("NAICA_OPENNMS_URL")
        or merged.get("base_url")
        or merged.get("url")
        or ""
    ).strip().rstrip("/")
    api_path = (merged.get("api_path") or "/api/v2").strip()
    if api_path and not api_path.startswith("/"):
        api_path = f"/{api_path}"
    api_path = api_path.rstrip("/")

    username = (os.environ.get("NAICA_OPENNMS_USER") or merged.get("username") or "").strip()
    pass_ref = os.environ.get("NAICA_OPENNMS_PASS") or merged.get("password") or ""
    password = resolve_secret(pass_ref, fallback_vault_key="opennms_pass")
    verify_tls = True if merged.get("verify_tls") is None else bool(merged.get("verify_tls"))
    timeout = int(merged.get("timeout_seconds", 15))
    return {
        "enabled": bool(merged.get("enabled", False)),
        "base_url": base_url,
        "api_path": api_path or "/api/v2",
        "username": username,
        "password": password,
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def is_opennms_configured(settings: Optional[Dict[str, Any]] = None) -> bool:
    cfg = _opennms_settings(settings)
    return bool(cfg["base_url"] and cfg["username"] and cfg["password"])


def _do_get(
    url: str,
    *,
    auth: Tuple[str, str],
    params: Optional[Dict[str, Any]] = None,
    timeout: int = 15,
    verify_tls: Any = True,
    http: Optional[Callable[..., Any]] = None,
) -> Any:
    headers = {"Accept": "application/json"}
    if http is not None:
        return http(url, auth=auth, headers=headers, params=params or {}, timeout=timeout, verify=verify_tls)
    return requests.get(url, auth=auth, headers=headers, params=params or {}, timeout=timeout, verify=verify_tls)


def _clean_text(s: Any) -> str:
    if not s:
        return ""
    cleaned = re.sub(r"<[^>]+>", " ", str(s))
    return re.sub(r"\s+", " ", cleaned).strip()


def _map_severity(sev: Any) -> str:
    s = str(sev or "").strip().lower()
    if s in ("critical", "6", "7") or "critical" in s:
        return "CRITIQUE"
    if s in ("major", "5") or "major" in s:
        return "HAUTE"
    if s in ("minor", "warning", "4", "3") or "minor" in s or "warning" in s:
        return "MOYENNE"
    if s in ("normal", "cleared", "indeterminate", "1", "2"):
        return "INFO"
    return "MOYENNE"


def _parse_ts(val: Any, fallback: str) -> str:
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
        return _parse_ts(int(raw), fallback)
    try:
        iso = raw.replace("Z", "+00:00")
        return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return fallback


def _extract_list(payload: Any, key: str) -> List[Dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    items = payload.get(key)
    if isinstance(items, dict):
        return [items]
    if isinstance(items, list):
        return [x for x in items if isinstance(x, dict)]
    return []


def _extract_node_ip(node: Dict[str, Any]) -> Optional[str]:
    for k in ("ipInterfaces", "ipInterface"):
        ifaces = node.get(k)
        if isinstance(ifaces, list) and ifaces:
            first = ifaces[0]
            if isinstance(first, dict) and first.get("ipAddress"):
                return strip_cidr(str(first["ipAddress"]))
        elif isinstance(ifaces, dict) and ifaces.get("ipAddress"):
            return strip_cidr(str(ifaces["ipAddress"]))
    if node.get("ipAddress"):
        return strip_cidr(str(node["ipAddress"]))
    return None


def _is_internal_noise(node_label: str, ip: Optional[str], service_name: str = "") -> bool:
    lbl = (node_label or "").strip().lower()
    clean_ip = (ip or "").strip().lower()
    svc = (service_name or "").strip()
    if lbl in _OPENNMS_INTERNAL or clean_ip in _OPENNMS_INTERNAL:
        return True
    if svc.lower().startswith("opennms") or "DB-Stats" in svc:
        return True
    return False


def test_opennms(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Teste la connectivité OpenNMS (`GET {base_url}{api_path}/info` ou `/nodes?limit=1`)."""
    cfg = _opennms_settings(settings)
    secrets = [cfg["password"]]

    if not is_opennms_configured(settings):
        return {
            "ok": False,
            "version": None,
            "message": "OpenNMS non configuré (URL, utilisateur ou mot de passe manquant).",
            "latency_ms": None,
        }
    if is_network_blocked(http=http):
        return {
            "ok": False,
            "version": None,
            "message": "Appel réseau OpenNMS interdit en environnement de test.",
            "latency_ms": None,
        }

    auth = (cfg["username"], cfg["password"])
    info_url = f"{cfg['base_url']}{cfg['api_path']}/info"
    nodes_url = f"{cfg['base_url']}{cfg['api_path']}/nodes"
    t0 = time.monotonic()
    try:
        resp = _do_get(info_url, auth=auth, timeout=cfg["timeout"], verify_tls=cfg["verify_tls"], http=http)
        if resp.status_code == 404:
            resp = _do_get(
                nodes_url,
                auth=auth,
                params={"limit": 1},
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
                "message": f"Échec connexion OpenNMS (HTTP {resp.status_code}) : {body}",
                "latency_ms": latency_ms,
            }
        data = resp.json() if hasattr(resp, "json") and getattr(resp, "content", b"1") else {}
        version = None
        if isinstance(data, dict):
            version = data.get("displayVersion") or data.get("version") or data.get("packageDescription")
        ver_txt = f" (version {version})" if version else ""
        return {
            "ok": True,
            "version": str(version) if version else None,
            "message": f"Connexion OpenNMS réussie{ver_txt}.",
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "version": None,
            "message": f"Erreur connexion OpenNMS : {sanitize_text(str(exc), secrets)}",
            "latency_ms": latency_ms,
        }


def sync_opennms(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
    actor: str = "admin",
) -> Dict[str, Any]:
    """Synchronise alarmes, outages actifs et nœuds OpenNMS en lecture seule."""
    started = now_ts()
    cfg = _opennms_settings(settings)
    secrets = [cfg["password"]]

    if not is_opennms_configured(settings):
        msg = "OpenNMS non configuré (URL, utilisateur ou mot de passe manquant)."
        with db.get_conn() as conn:
            record_sync_run(conn, "opennms", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "nodes": 0, "alarms": 0, "outages": 0, "matched": 0, "resolved": 0}

    if is_network_blocked(http=http):
        msg = "Appel réseau OpenNMS interdit en environnement de test."
        with db.get_conn() as conn:
            record_sync_run(conn, "opennms", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "nodes": 0, "alarms": 0, "outages": 0, "matched": 0, "resolved": 0}

    auth = (cfg["username"], cfg["password"])
    api_base = f"{cfg['base_url']}{cfg['api_path']}"

    try:
        r_nodes = _do_get(
            f"{api_base}/nodes",
            auth=auth,
            params={"limit": 500},
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            http=http,
        )
        if r_nodes.status_code != 200:
            body = sanitize_text(getattr(r_nodes, "text", "")[:200], secrets)
            raise RuntimeError(f"OpenNMS /nodes HTTP {r_nodes.status_code} : {body}")
        nodes = _extract_list(r_nodes.json() if getattr(r_nodes, "content", b"1") else {}, "node")

        r_alarms = _do_get(
            f"{api_base}/alarms",
            auth=auth,
            params={"limit": 100, "orderBy": "lastEventTime", "order": "desc"},
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            http=http,
        )
        if r_alarms.status_code != 200:
            body = sanitize_text(getattr(r_alarms, "text", "")[:200], secrets)
            raise RuntimeError(f"OpenNMS /alarms HTTP {r_alarms.status_code} : {body}")
        alarms = _extract_list(r_alarms.json() if getattr(r_alarms, "content", b"1") else {}, "alarm")

        r_outages = _do_get(
            f"{api_base}/outages",
            auth=auth,
            params={"limit": 100},
            timeout=cfg["timeout"],
            verify_tls=cfg["verify_tls"],
            http=http,
        )
        if r_outages.status_code != 200:
            body = sanitize_text(getattr(r_outages, "text", "")[:200], secrets)
            raise RuntimeError(f"OpenNMS /outages HTTP {r_outages.status_code} : {body}")
        all_outages = _extract_list(r_outages.json() if getattr(r_outages, "content", b"1") else {}, "outage")
        active_outages = [o for o in all_outages if not o.get("ifRegainedService")]
    except Exception as exc:
        clean_err = sanitize_text(str(exc), secrets)
        with db.get_conn() as conn:
            record_sync_run(conn, "opennms", "sync", "ERROR", started_at=started, error=clean_err, actor=actor)
        return {
            "ok": False,
            "message": f"Échec de la synchronisation OpenNMS : {clean_err}",
            "nodes": 0,
            "alarms": 0,
            "outages": 0,
            "matched": 0,
            "resolved": 0,
        }

    now = now_ts()
    node_count = 0
    node_matched = 0
    alarm_count = 0
    outage_count = 0
    alert_matched = 0
    active_alert_ids: List[str] = []

    with db.get_conn() as conn:
        ensure_connector_tables(conn)

        # 1. Nœuds -> external_inventory_items
        for node in nodes:
            nid = str(node.get("id") or "").strip()
            label = str(node.get("label") or "").strip()
            ip = _extract_node_ip(node)
            if not nid or _is_internal_noise(label, ip):
                continue
            site = str(node.get("foreignSource") or node.get("location") or "").strip() or None
            status = str(node.get("type") or "A").strip()
            dev_id = match_device_id(conn, ip=ip, hostname=label)
            if dev_id is not None:
                node_matched += 1
                if not site:
                    row = conn.execute("SELECT site FROM devices WHERE id = ?", (dev_id,)).fetchone()
                    if row and row[0]:
                        site = str(row[0])
            conn.execute(
                """INSERT INTO external_inventory_items
                   (source, external_id, kind, name, ip, site, role, status, raw_json, matched_device_id, synced_at)
                   VALUES ('opennms', ?, 'node', ?, ?, ?, NULL, ?, ?, ?, ?)
                   ON CONFLICT(source, external_id, kind) DO UPDATE SET
                       name=excluded.name,
                       ip=excluded.ip,
                       site=excluded.site,
                       status=excluded.status,
                       raw_json=excluded.raw_json,
                       matched_device_id=excluded.matched_device_id,
                       synced_at=excluded.synced_at""",
                (
                    nid,
                    label or f"node-{nid}",
                    ip,
                    site,
                    status,
                    json.dumps(node, ensure_ascii=False, default=str),
                    dev_id,
                    now,
                ),
            )
            node_count += 1

        # 2. Alarmes -> external_alerts
        for alarm in alarms:
            aid = str(alarm.get("id") or "").strip()
            node_label = str(alarm.get("nodeLabel") or "").strip()
            ip = strip_cidr(str(alarm.get("ipAddress") or ""))
            svc_obj = alarm.get("serviceType")
            svc = str(svc_obj.get("name") or "") if isinstance(svc_obj, dict) else ""
            if not aid or not node_label or _is_internal_noise(node_label, ip, svc):
                continue
            ext_id = f"alarm:{aid}"
            active_alert_ids.append(ext_id)
            uei = str(alarm.get("uei") or "")
            sev = _map_severity(alarm.get("severity"))
            if "LostService" in uei or "nodeDown" in uei or "interfaceDown" in uei:
                title = f"OpenNMS — {svc or 'service'} perdu sur {node_label}"
            else:
                desc = _clean_text(alarm.get("logMessage") or alarm.get("description") or "")
                if svc:
                    title = f"OpenNMS — {node_label} ({svc})"
                elif desc:
                    title = f"OpenNMS — {node_label} : {desc}"
                else:
                    title = f"OpenNMS — {node_label}"
            title = title[:500]
            first_seen = _parse_ts(alarm.get("firstEventTime") or alarm.get("lastEventTime"), now)
            dev_id = match_device_id(conn, ip=ip, hostname=node_label)
            site = None
            if dev_id is not None:
                alert_matched += 1
                row = conn.execute("SELECT site FROM devices WHERE id = ?", (dev_id,)).fetchone()
                if row and row[0]:
                    site = str(row[0])

            conn.execute(
                """INSERT INTO external_alerts
                   (source, external_id, severity, title, host, ip, site, status, matched_device_id, first_seen, last_seen, raw_json)
                   VALUES ('opennms', ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?)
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
                    node_label,
                    ip,
                    site,
                    dev_id,
                    first_seen,
                    now,
                    json.dumps(alarm, ensure_ascii=False, default=str),
                ),
            )
            alarm_count += 1

        # 3. Pannes actives (outages) -> external_alerts
        for outage in active_outages:
            oid = str(outage.get("id") or "").strip()
            node_label = str(outage.get("nodeLabel") or "").strip()
            ip = strip_cidr(str(outage.get("ipAddress") or ""))
            svc_obj = outage.get("monitoredService") or outage.get("serviceType")
            svc = ""
            if isinstance(svc_obj, dict):
                svc = str(svc_obj.get("serviceName") or svc_obj.get("name") or "")
            if not oid or _is_internal_noise(node_label, ip, svc):
                continue
            ext_id = f"outage:{oid}"
            active_alert_ids.append(ext_id)
            host_display = node_label or ip or f"outage-{oid}"
            title = f"OpenNMS Panne active — {svc or 'service'} indisponible sur {host_display}"[:500]
            first_seen = _parse_ts(outage.get("ifLostService"), now)
            dev_id = match_device_id(conn, ip=ip, hostname=node_label or None)
            site = None
            if dev_id is not None:
                alert_matched += 1
                row = conn.execute("SELECT site FROM devices WHERE id = ?", (dev_id,)).fetchone()
                if row and row[0]:
                    site = str(row[0])

            conn.execute(
                """INSERT INTO external_alerts
                   (source, external_id, severity, title, host, ip, site, status, matched_device_id, first_seen, last_seen, raw_json)
                   VALUES ('opennms', ?, 'CRITIQUE', ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?)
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
                    title,
                    node_label or None,
                    ip,
                    site,
                    dev_id,
                    first_seen,
                    now,
                    json.dumps(outage, ensure_ascii=False, default=str),
                ),
            )
            outage_count += 1

        # Résolution des alertes OpenNMS disparues
        if active_alert_ids:
            placeholders = ",".join("?" for _ in active_alert_ids)
            cur = conn.execute(
                f"""UPDATE external_alerts
                    SET status = 'RESOLVED', last_seen = ?
                    WHERE source = 'opennms' AND status = 'OPEN' AND external_id NOT IN ({placeholders})""",
                [now, *active_alert_ids],
            )
            resolved_count = cur.rowcount
        else:
            cur = conn.execute(
                """UPDATE external_alerts
                   SET status = 'RESOLVED', last_seen = ?
                   WHERE source = 'opennms' AND status = 'OPEN'""",
                (now,),
            )
            resolved_count = cur.rowcount

        conn.commit()
        total_fetched = node_count + alarm_count + outage_count
        total_matched = node_matched + alert_matched
        record_sync_run(
            conn,
            "opennms",
            "sync",
            "OK",
            started_at=started,
            finished_at=now,
            items_fetched=total_fetched,
            items_matched=total_matched,
            details={
                "nodes": node_count,
                "nodes_matched": node_matched,
                "alarms": alarm_count,
                "outages": outage_count,
                "alerts_matched": alert_matched,
                "resolved": resolved_count,
            },
            actor=actor,
        )

    return {
        "ok": True,
        "message": (
            f"Synchronisation OpenNMS terminée : {node_count} nœud(s), {alarm_count} alarme(s), "
            f"{outage_count} panne(s) active(s) ({total_matched} corrélé(s)), {resolved_count} résolu(s)."
        ),
        "nodes": node_count,
        "alarms": alarm_count,
        "outages": outage_count,
        "fetched": total_fetched,
        "matched": total_matched,
        "resolved": resolved_count,
    }

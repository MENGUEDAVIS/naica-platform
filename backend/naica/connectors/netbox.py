"""Connecteur NetBox (DCIM / IPAM) en LECTURE SEULE pour NAICA.

Ne modifie JAMAIS NetBox et n'écrase JAMAIS les équipements mesurés par NAICA (`devices`).
Toutes les données synchronisées sont stockées dans `external_inventory_items` (`source='netbox'`).
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

from naica.connectors.base import (
    ensure_connector_tables,
    get_connector_config,
    is_network_blocked,
    list_naica_devices,
    match_device_id,
    now_ts,
    record_sync_run,
    resolve_secret,
    sanitize_text,
    strip_cidr,
)
from naica.database import db

MAX_ITEMS_PER_KIND = 500
PAGE_LIMIT = 100


def _netbox_settings(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = get_connector_config("netbox", settings)
    url = (os.environ.get("NAICA_NETBOX_URL") or cfg.get("url") or "").strip().rstrip("/")
    token_ref = os.environ.get("NAICA_NETBOX_TOKEN") or cfg.get("token") or ""
    token = resolve_secret(token_ref, fallback_vault_key="netbox_token")
    verify_tls = True if cfg.get("verify_tls") is None else bool(cfg.get("verify_tls"))
    timeout = int(cfg.get("timeout_seconds", 15))
    return {
        "enabled": bool(cfg.get("enabled", False)),
        "url": url,
        "token": token,
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def is_netbox_configured(settings: Optional[Dict[str, Any]] = None) -> bool:
    cfg = _netbox_settings(settings)
    return bool(cfg["url"] and cfg["token"])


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


def test_netbox(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Teste la connectivité NetBox via `GET {url}/api/status/`."""
    cfg = _netbox_settings(settings)
    secrets = [cfg["token"]]
    if not cfg["url"] or not cfg["token"]:
        return {
            "ok": False,
            "version": None,
            "message": "NetBox non configuré (URL ou jeton API manquant).",
            "latency_ms": None,
        }
    if is_network_blocked(http=http):
        return {
            "ok": False,
            "version": None,
            "message": "Appel réseau NetBox interdit en environnement de test.",
            "latency_ms": None,
        }

    url = f"{cfg['url']}/api/status/"
    headers = {
        "Authorization": f"Token {cfg['token']}",
        "Accept": "application/json",
    }
    t0 = time.monotonic()
    try:
        resp = _do_get(url, headers, cfg["timeout"], cfg["verify_tls"], http=http)
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            return {
                "ok": False,
                "version": None,
                "message": f"Échec connexion NetBox (HTTP {resp.status_code}) : {body}",
                "latency_ms": latency_ms,
            }
        data = resp.json() if hasattr(resp, "json") else {}
        version = data.get("netbox-version") or data.get("version") or "inconnue"
        return {
            "ok": True,
            "version": str(version),
            "message": f"Connexion NetBox réussie (version {version}).",
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "version": None,
            "message": f"Erreur connexion NetBox : {sanitize_text(str(exc), secrets)}",
            "latency_ms": latency_ms,
        }


def _fetch_paginated(
    start_url: str,
    headers: Dict[str, str],
    timeout: int,
    verify_tls: Any,
    secrets: List[str],
    http: Optional[Callable[..., Any]] = None,
    cap: int = MAX_ITEMS_PER_KIND,
) -> List[Dict[str, Any]]:
    """Suit la pagination NetBox (`next`) jusqu'à un plafond sécurisé."""
    items: List[Dict[str, Any]] = []
    next_url: Optional[str] = f"{start_url}?limit={PAGE_LIMIT}" if "?" not in start_url else start_url
    pages = 0
    max_pages = max(1, (cap // PAGE_LIMIT) + 2)

    while next_url and len(items) < cap and pages < max_pages:
        pages += 1
        resp = _do_get(next_url, headers, timeout, verify_tls, http=http)
        if resp.status_code != 200:
            body = sanitize_text(getattr(resp, "text", "")[:200], secrets)
            raise RuntimeError(f"HTTP {resp.status_code} sur {start_url} : {body}")
        payload = resp.json()
        results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(results, list):
            break
        for row in results:
            if isinstance(row, dict):
                items.append(row)
                if len(items) >= cap:
                    break
        nxt = payload.get("next") if isinstance(payload, dict) else None
        next_url = str(nxt) if isinstance(nxt, str) and nxt.strip() else None

    return items


def _nested_name(obj: Any) -> Optional[str]:
    if isinstance(obj, dict):
        return obj.get("name") or obj.get("label") or obj.get("value") or obj.get("slug")
    if isinstance(obj, str):
        return obj
    return None


def _extract_device_ip(dev: Dict[str, Any]) -> Optional[str]:
    for key in ("primary_ip4", "primary_ip", "primary_ip6"):
        val = dev.get(key)
        if isinstance(val, dict) and val.get("address"):
            return strip_cidr(str(val["address"]))
        if isinstance(val, str) and val.strip():
            return strip_cidr(val)
    return None


def _upsert_inventory_item(
    conn: Any,
    *,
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
    conn.execute(
        """INSERT INTO external_inventory_items
           (source, external_id, kind, name, ip, site, role, status, raw_json, matched_device_id, synced_at)
           VALUES ('netbox', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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


def sync_netbox(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
    actor: str = "admin",
) -> Dict[str, Any]:
    """Synchronise sites, équipements et préfixes depuis NetBox vers `external_inventory_items`."""
    started = now_ts()
    cfg = _netbox_settings(settings)
    secrets = [cfg["token"]]

    if not cfg["url"] or not cfg["token"]:
        msg = "NetBox non configuré (URL ou jeton API manquant)."
        with db.get_conn() as conn:
            record_sync_run(conn, "netbox", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "sites": 0, "devices": 0, "prefixes": 0, "matched": 0}

    if is_network_blocked(http=http):
        msg = "Appel réseau NetBox interdit en environnement de test."
        with db.get_conn() as conn:
            record_sync_run(conn, "netbox", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "sites": 0, "devices": 0, "prefixes": 0, "matched": 0}

    headers = {
        "Authorization": f"Token {cfg['token']}",
        "Accept": "application/json",
    }

    try:
        sites = _fetch_paginated(f"{cfg['url']}/api/dcim/sites/", headers, cfg["timeout"], cfg["verify_tls"], secrets, http=http)
        devices = _fetch_paginated(f"{cfg['url']}/api/dcim/devices/", headers, cfg["timeout"], cfg["verify_tls"], secrets, http=http)
        prefixes = _fetch_paginated(f"{cfg['url']}/api/ipam/prefixes/", headers, cfg["timeout"], cfg["verify_tls"], secrets, http=http)
    except Exception as exc:
        clean_err = sanitize_text(str(exc), secrets)
        with db.get_conn() as conn:
            record_sync_run(conn, "netbox", "sync", "ERROR", started_at=started, error=clean_err, actor=actor)
        return {
            "ok": False,
            "message": f"Échec de la synchronisation NetBox : {clean_err}",
            "sites": 0,
            "devices": 0,
            "prefixes": 0,
            "matched": 0,
        }

    synced_at = now_ts()
    matched = 0
    with db.get_conn() as conn:
        ensure_connector_tables(conn)
        for s in sites:
            ext_id = str(s.get("id") or s.get("slug") or s.get("name") or "")
            if not ext_id:
                continue
            name = s.get("name") or ext_id
            _upsert_inventory_item(
                conn,
                external_id=ext_id,
                kind="site",
                name=name,
                ip=None,
                site=name,
                role=None,
                status=_nested_name(s.get("status")),
                raw=s,
                matched_device_id=None,
                synced_at=synced_at,
            )

        for d in devices:
            ext_id = str(d.get("id") or d.get("name") or "")
            if not ext_id:
                continue
            name = d.get("name") or d.get("display") or ext_id
            ip = _extract_device_ip(d)
            site_name = _nested_name(d.get("site"))
            role_name = _nested_name(d.get("role") or d.get("device_role"))
            status_val = _nested_name(d.get("status"))
            dev_id = match_device_id(conn, ip=ip, hostname=name)
            if dev_id is not None:
                matched += 1
            _upsert_inventory_item(
                conn,
                external_id=ext_id,
                kind="device",
                name=name,
                ip=ip,
                site=site_name,
                role=role_name,
                status=status_val,
                raw=d,
                matched_device_id=dev_id,
                synced_at=synced_at,
            )

        for p in prefixes:
            ext_id = str(p.get("id") or p.get("prefix") or "")
            if not ext_id:
                continue
            prefix_str = p.get("prefix") or ext_id
            _upsert_inventory_item(
                conn,
                external_id=ext_id,
                kind="prefix",
                name=prefix_str,
                ip=prefix_str,
                site=_nested_name(p.get("site")),
                role=_nested_name(p.get("role")),
                status=_nested_name(p.get("status")),
                raw=p,
                matched_device_id=None,
                synced_at=synced_at,
            )

        conn.commit()
        total_fetched = len(sites) + len(devices) + len(prefixes)
        details = {"sites": len(sites), "devices": len(devices), "prefixes": len(prefixes), "matched": matched}
        record_sync_run(
            conn,
            "netbox",
            "sync",
            "OK",
            started_at=started,
            finished_at=synced_at,
            items_fetched=total_fetched,
            items_matched=matched,
            details=details,
            actor=actor,
        )

    return {
        "ok": True,
        "message": f"Synchronisation NetBox terminée : {len(sites)} site(s), {len(devices)} équipement(s) ({matched} corrélé(s)), {len(prefixes)} préfixe(s).",
        "sites": len(sites),
        "devices": len(devices),
        "prefixes": len(prefixes),
        "matched": matched,
    }


def get_netbox_diff() -> Dict[str, Any]:
    """Compare les équipements NetBox (`external_inventory_items`) avec l'inventaire mesuré NAICA (`devices`)."""
    with db.get_conn() as conn:
        ensure_connector_tables(conn)
        cur = conn.execute(
            """SELECT external_id, name, ip, site, role, status, matched_device_id, synced_at
               FROM external_inventory_items
               WHERE source = 'netbox' AND kind = 'device'
               ORDER BY name"""
        )
        cols = [c[0] for c in cur.description]
        nb_devices = [dict(zip(cols, r)) for r in cur.fetchall()]
        naica_devices = list_naica_devices(conn)

    naica_by_id = {int(d["id"]): d for d in naica_devices}
    naica_by_ip = {strip_cidr(d.get("ip")): d for d in naica_devices if strip_cidr(d.get("ip"))}
    naica_by_host = {(d.get("hostname") or "").strip().lower(): d for d in naica_devices if d.get("hostname")}

    matched: List[Dict[str, Any]] = []
    only_in_netbox: List[Dict[str, Any]] = []
    site_mismatches: List[Dict[str, Any]] = []
    matched_naica_ids = set()

    for nb in nb_devices:
        naica_dev = None
        if nb.get("matched_device_id") and int(nb["matched_device_id"]) in naica_by_id:
            naica_dev = naica_by_id[int(nb["matched_device_id"])]
        elif strip_cidr(nb.get("ip")) in naica_by_ip:
            naica_dev = naica_by_ip[strip_cidr(nb.get("ip"))]
        elif (nb.get("name") or "").strip().lower() in naica_by_host:
            naica_dev = naica_by_host[(nb.get("name") or "").strip().lower()]

        if naica_dev is None:
            only_in_netbox.append({
                "external_id": nb["external_id"],
                "name": nb["name"],
                "ip": nb["ip"],
                "site": nb["site"],
                "role": nb["role"],
                "status": nb["status"],
                "synced_at": nb["synced_at"],
            })
        else:
            matched_naica_ids.add(int(naica_dev["id"]))
            pair = {
                "naica_device_id": int(naica_dev["id"]),
                "hostname": naica_dev["hostname"],
                "ip": naica_dev["ip"],
                "naica_site": naica_dev["site"],
                "netbox_external_id": nb["external_id"],
                "netbox_name": nb["name"],
                "netbox_ip": nb["ip"],
                "netbox_site": nb["site"],
                "netbox_role": nb["role"],
                "netbox_status": nb["status"],
            }
            matched.append(pair)
            ns = (naica_dev.get("site") or "").strip().lower()
            nbs = (nb.get("site") or "").strip().lower()
            if ns and nbs and ns != nbs:
                site_mismatches.append(pair)

    only_in_naica = [
        {
            "device_id": int(d["id"]),
            "hostname": d["hostname"],
            "ip": d["ip"],
            "site": d["site"],
            "role": d["role"],
            "model": d["model"],
        }
        for d in naica_devices
        if int(d["id"]) not in matched_naica_ids
    ]

    return {
        "only_in_netbox": only_in_netbox,
        "only_in_naica": only_in_naica,
        "matched": matched,
        "site_mismatches": site_mismatches,
        "summary": {
            "netbox_total": len(nb_devices),
            "naica_total": len(naica_devices),
            "matched_count": len(matched),
            "only_in_netbox_count": len(only_in_netbox),
            "only_in_naica_count": len(only_in_naica),
            "site_mismatches_count": len(site_mismatches),
        },
    }

"""Connecteur Flux d'annonces opérateurs (RSS 2.0, Atom, JSON Statuspage) pour NAICA.

Lit les flux configurés sous `connectors.operator_feeds.feeds` et insère de façon
idempotente les maintenances/incidents annoncés dans `operator_maintenances`
(sans jamais dupliquer une entrée déjà importée).
"""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Dict, List, Optional

import requests

from naica import commissioning
from naica.connectors.base import (
    ensure_connector_tables,
    get_connector_config,
    is_network_blocked,
    now_ts,
    record_sync_run,
    sanitize_text,
)
from naica.database import db

_FMT_MAINT = "%Y-%m-%d %H:%M"
_UNSAFE_XML = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
_HTML_TAG = re.compile(r"<[^>]+>")


def _feeds_config(settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = get_connector_config("operator_feeds", settings)
    feeds = cfg.get("feeds")
    if not isinstance(feeds, list):
        feeds = []
    normalized: List[Dict[str, Any]] = []
    for f in feeds:
        if not isinstance(f, dict) or not (f.get("url") or "").strip():
            continue
        normalized.append({
            "name": str(f.get("name") or f.get("operator") or f["url"]).strip(),
            "operator": str(f.get("operator") or f.get("name") or "Opérateur").strip(),
            "url": str(f["url"]).strip(),
            "format": str(f.get("format") or "rss").strip().lower(),
            "enabled": bool(f.get("enabled", True)),
            "site": (str(f["site"]).strip() or None) if f.get("site") else None,
        })
    return {
        "enabled": bool(cfg.get("enabled", bool(normalized))),
        "timeout": int(cfg.get("timeout_seconds", 15)),
        "verify_tls": True if cfg.get("verify_tls") is None else bool(cfg.get("verify_tls")),
        "feeds": normalized,
    }


def is_operator_feeds_configured(settings: Optional[Dict[str, Any]] = None) -> bool:
    cfg = _feeds_config(settings)
    return any(f["enabled"] for f in cfg["feeds"])


def _clean_text(value: Any, limit: int = 800) -> str:
    if value is None:
        return ""
    txt = _HTML_TAG.sub(" ", str(value))
    txt = re.sub(r"\s+", " ", txt).strip()
    return txt[:limit]


def _parse_datetime(value: Any) -> Optional[datetime]:
    if not value:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt.replace(tzinfo=None)
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        return dt.replace(tzinfo=None)
    except Exception:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(raw[: len(fmt)], fmt)
        except ValueError:
            continue
    return None


def _safe_xml_root(payload: Any) -> ET.Element:
    if isinstance(payload, bytes):
        text = payload.decode("utf-8-sig", errors="replace")
    else:
        text = str(payload or "")
    if "\x00" in text or _UNSAFE_XML.search(text):
        raise ValueError("Contenu XML refusé (DOCTYPE/ENTITY interdit).")
    return ET.fromstring(text)


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _child_text(elem: ET.Element, *names: str) -> str:
    wanted = {n.lower() for n in names}
    for child in elem:
        if _strip_ns(child.tag).lower() in wanted:
            if child.text and child.text.strip():
                return child.text.strip()
            if _strip_ns(child.tag).lower() == "link" and child.attrib.get("href"):
                return child.attrib["href"].strip()
    return ""


def parse_feed_payload(payload: Any, fmt: str, operator: str, default_site: Optional[str] = None) -> List[Dict[str, Any]]:
    """Parse un flux RSS 2.0, Atom ou JSON Statuspage en liste normalisée d'entrées de maintenance."""
    fmt_l = (fmt or "rss").strip().lower()
    now = datetime.now()
    entries: List[Dict[str, Any]] = []

    if fmt_l == "json":
        if isinstance(payload, (bytes, str)):
            doc = json.loads(payload.decode("utf-8-sig") if isinstance(payload, bytes) else payload)
        else:
            doc = payload
        raw_items: List[Dict[str, Any]] = []
        if isinstance(doc, dict):
            for key in ("scheduled_maintenances", "incidents", "items"):
                val = doc.get(key)
                if isinstance(val, list):
                    raw_items.extend(x for x in val if isinstance(x, dict))
        elif isinstance(doc, list):
            raw_items.extend(x for x in doc if isinstance(x, dict))

        for it in raw_items:
            ext_id = str(it.get("id") or it.get("shortlink") or "").strip()
            title = _clean_text(it.get("name") or it.get("title") or "Annonce opérateur", 300)
            updates = it.get("incident_updates")
            body = ""
            if isinstance(updates, list) and updates and isinstance(updates[0], dict):
                body = _clean_text(updates[0].get("body"), 450)
            elif it.get("description") or it.get("body"):
                body = _clean_text(it.get("description") or it.get("body"), 450)
            desc = f"{title} — {body}" if body and body.lower() not in title.lower() else title
            start_dt = (
                _parse_datetime(it.get("scheduled_for"))
                or _parse_datetime(it.get("starts_at"))
                or _parse_datetime(it.get("started_at"))
                or _parse_datetime(it.get("created_at"))
                or now
            )
            end_dt = (
                _parse_datetime(it.get("scheduled_until"))
                or _parse_datetime(it.get("ends_at"))
                or _parse_datetime(it.get("resolved_at"))
                or (start_dt + timedelta(hours=2))
            )
            if end_dt <= start_dt:
                end_dt = start_dt + timedelta(hours=2)
            ref_key = ext_id or hashlib.sha1(f"{operator}:{title}:{start_dt.strftime(_FMT_MAINT)}".encode("utf-8")).hexdigest()[:16]
            entries.append({
                "operator": operator,
                "site": default_site,
                "starts_at": start_dt.strftime(_FMT_MAINT),
                "ends_at": end_dt.strftime(_FMT_MAINT),
                "description": desc[:800],
                "reference": f"feed:{operator}:{ref_key}"[:200],
            })
        return entries

    # RSS 2.0 ou Atom XML
    root = _safe_xml_root(payload)
    root_name = _strip_ns(root.tag).lower()
    nodes: List[ET.Element] = []
    if root_name == "rss":
        channel = next((c for c in root if _strip_ns(c.tag).lower() == "channel"), None)
        if channel is not None:
            nodes = [c for c in channel if _strip_ns(c.tag).lower() == "item"]
    elif root_name == "feed":
        nodes = [c for c in root if _strip_ns(c.tag).lower() == "entry"]
    else:
        raise ValueError(f"Format XML non reconnu ({root.tag}).")

    for node in nodes:
        title = _clean_text(_child_text(node, "title") or "Annonce opérateur", 300)
        summary = _clean_text(_child_text(node, "description", "summary", "content"), 450)
        guid = _child_text(node, "guid", "id", "link")
        pub_raw = _child_text(node, "pubDate", "published", "updated")
        start_dt = _parse_datetime(pub_raw) or now
        end_dt = start_dt + timedelta(hours=2)
        desc = f"{title} — {summary}" if summary and summary.lower() not in title.lower() else title
        ref_key = guid or hashlib.sha1(f"{operator}:{title}:{start_dt.strftime(_FMT_MAINT)}".encode("utf-8")).hexdigest()[:16]
        entries.append({
            "operator": operator,
            "site": default_site,
            "starts_at": start_dt.strftime(_FMT_MAINT),
            "ends_at": end_dt.strftime(_FMT_MAINT),
            "description": desc[:800],
            "reference": f"feed:{operator}:{ref_key}"[:200],
        })
    return entries


def _fetch_url(
    url: str,
    timeout: int,
    verify_tls: Any,
    http: Optional[Callable[..., Any]] = None,
) -> Any:
    headers = {"User-Agent": "NAICA-operator-feeds/1 (read-only)"}
    if http is not None:
        return http(url, headers=headers, timeout=timeout, verify=verify_tls)
    return requests.get(url, headers=headers, timeout=timeout, verify=verify_tls)


def test_operator_feeds(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
    url: Optional[str] = None,
) -> Dict[str, Any]:
    """Teste l'accessibilité et le parsing des flux opérateurs configurés (ou d'une URL unique)."""
    cfg = _feeds_config(settings)
    if url:
        targets = [{"name": url, "operator": "Test", "url": url, "format": "json" if url.endswith(".json") else "rss", "enabled": True, "site": None}]
    else:
        targets = [f for f in cfg["feeds"] if f["enabled"]]

    if not targets:
        return {
            "ok": False,
            "results": [],
            "message": "Aucun flux opérateur actif configuré.",
        }
    if is_network_blocked(http=http):
        return {
            "ok": False,
            "results": [],
            "message": "Appel réseau des flux opérateurs interdit en environnement de test.",
        }

    results: List[Dict[str, Any]] = []
    all_ok = True
    for feed in targets:
        try:
            resp = _fetch_url(feed["url"], cfg["timeout"], cfg["verify_tls"], http=http)
            if resp.status_code != 200:
                all_ok = False
                results.append({
                    "name": feed["name"],
                    "operator": feed["operator"],
                    "url": feed["url"],
                    "ok": False,
                    "status_code": resp.status_code,
                    "items_detected": 0,
                    "message": f"HTTP {resp.status_code}",
                })
                continue
            raw_body = resp.content if hasattr(resp, "content") and resp.content is not None else resp.text
            items = parse_feed_payload(raw_body, feed["format"], feed["operator"], feed.get("site"))
            results.append({
                "name": feed["name"],
                "operator": feed["operator"],
                "url": feed["url"],
                "ok": True,
                "status_code": 200,
                "items_detected": len(items),
                "message": f"OK ({len(items)} entrée(s) détectée(s))",
            })
        except Exception as exc:
            all_ok = False
            results.append({
                "name": feed["name"],
                "operator": feed["operator"],
                "url": feed["url"],
                "ok": False,
                "status_code": None,
                "items_detected": 0,
                "message": sanitize_text(str(exc)),
            })

    ok_count = sum(1 for r in results if r["ok"])
    return {
        "ok": all_ok,
        "results": results,
        "message": f"Test des flux opérateurs : {ok_count}/{len(results)} joignable(s) et valide(s).",
    }


def _ensure_maintenances_table(conn: Any) -> None:
    for ddl in commissioning.MIGRATIONS:
        conn.execute(ddl)
    conn.commit()


def sync_operator_feeds(
    settings: Optional[Dict[str, Any]] = None,
    http: Optional[Callable[..., Any]] = None,
    actor: str = "admin",
) -> Dict[str, Any]:
    """Synchronise les flux opérateurs configurés vers `operator_maintenances` de manière idempotente."""
    started = now_ts()
    cfg = _feeds_config(settings)
    targets = [f for f in cfg["feeds"] if f["enabled"]]

    if not targets:
        msg = "Aucun flux opérateur actif configuré."
        with db.get_conn() as conn:
            record_sync_run(conn, "operator_feeds", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "fetched": 0, "inserted": 0, "skipped": 0, "errors": [msg]}

    if is_network_blocked(http=http):
        msg = "Appel réseau des flux opérateurs interdit en environnement de test."
        with db.get_conn() as conn:
            record_sync_run(conn, "operator_feeds", "sync", "ERROR", started_at=started, error=msg, actor=actor)
        return {"ok": False, "message": msg, "fetched": 0, "inserted": 0, "skipped": 0, "errors": [msg]}

    total_fetched = 0
    inserted = 0
    skipped = 0
    errors: List[str] = []
    declared_at = datetime.now().strftime(_FMT_MAINT)
    declared_by = f"feed:{actor}" if not str(actor).startswith("feed:") else str(actor)

    with db.get_conn() as conn:
        ensure_connector_tables(conn)
        _ensure_maintenances_table(conn)

        for feed in targets:
            try:
                resp = _fetch_url(feed["url"], cfg["timeout"], cfg["verify_tls"], http=http)
                if resp.status_code != 200:
                    errors.append(f"{feed['name']} : HTTP {resp.status_code}")
                    continue
                raw_body = resp.content if hasattr(resp, "content") and resp.content is not None else resp.text
                items = parse_feed_payload(raw_body, feed["format"], feed["operator"], feed.get("site"))
                total_fetched += len(items)
                for item in items:
                    exists = conn.execute(
                        """SELECT id FROM operator_maintenances
                           WHERE (reference IS NOT NULL AND reference != '' AND reference = ?)
                              OR (operator = ? AND description = ? AND starts_at = ?)
                           LIMIT 1""",
                        (item["reference"], item["operator"], item["description"], item["starts_at"]),
                    ).fetchone()
                    if exists:
                        skipped += 1
                        continue
                    conn.execute(
                        """INSERT INTO operator_maintenances
                           (operator, site, starts_at, ends_at, description, reference, declared_by, declared_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            item["operator"],
                            item["site"],
                            item["starts_at"],
                            item["ends_at"],
                            item["description"],
                            item["reference"],
                            declared_by,
                            declared_at,
                        ),
                    )
                    inserted += 1
            except Exception as exc:
                errors.append(f"{feed['name']} : {sanitize_text(str(exc))}")

        conn.commit()
        status = "OK" if not errors else ("PARTIAL" if inserted > 0 or total_fetched > 0 else "ERROR")
        record_sync_run(
            conn,
            "operator_feeds",
            "sync",
            status,
            started_at=started,
            finished_at=now_ts(),
            items_fetched=total_fetched,
            items_matched=inserted,
            details={"feeds_checked": len(targets), "inserted": inserted, "skipped": skipped, "errors": errors},
            error="; ".join(errors) if errors else None,
            actor=actor,
        )

    return {
        "ok": len(errors) == 0,
        "message": f"Synchronisation des flux opérateurs terminée : {inserted} ajoutée(s), {skipped} déjà présente(s).",
        "fetched": total_fetched,
        "inserted": inserted,
        "skipped": skipped,
        "errors": errors,
    }

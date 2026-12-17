"""
Recherche globale NAICA (palette de commandes) — LECTURE SEULE.

Une seule requête, groupée par type d'objet, qui ne renvoie que des identifiants et des liens profonds :
sites, équipements (nom, IP, numéro de série, modèle), alertes, incidents, CVE, tickets, traitements.
Aucune évaluation, aucune écriture, aucune règle métier : les statuts sont ceux de la base canonique.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Callable, Dict, List
from urllib.parse import quote

from naica.database import db

MIN_QUERY = 2
PER_GROUP = 6

GROUP_LABELS = {
    "site": "Sites", "device": "Équipements", "alert": "Alertes", "incident": "Incidents",
    "cve": "CVE", "ticket": "Tickets", "treatment": "Traitements",
}


def _like(q: str) -> str:
    esc = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{esc}%"


def _rows(conn: sqlite3.Connection, sql: str, params: tuple) -> List[sqlite3.Row]:
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.OperationalError:
        return []  # table absente (base ancienne / vide) : groupe vide, jamais une erreur


def _sites(conn, q, like):
    rows = _rows(conn, "SELECT site, COUNT(*) n FROM devices WHERE site LIKE ? ESCAPE '\\' GROUP BY site ORDER BY site LIMIT ?",
                 (like, PER_GROUP))
    return [{"type": "site", "id": r["site"], "label": r["site"], "sub": f"{r['n']} équipement(s)",
             "href": f"/sites/{quote(r['site'], safe='')}"} for r in rows]


def _devices(conn, q, like):
    out: Dict[str, Dict[str, Any]] = {}
    for r in _rows(conn, """SELECT hostname, ip, site, model, serial FROM devices
                            WHERE hostname LIKE ?1 ESCAPE '\\' OR ip LIKE ?1 ESCAPE '\\' OR serial LIKE ?1 ESCAPE '\\'
                               OR model LIKE ?1 ESCAPE '\\' ORDER BY hostname LIMIT ?2""", (like, PER_GROUP)):
        matched = "numéro de série" if q.lower() in (r["serial"] or "").lower() else None
        sub = " · ".join(x for x in (r["site"], r["ip"], f"S/N {r['serial']}" if matched else r["model"]) if x)
        out[r["hostname"]] = {"type": "device", "id": r["hostname"], "label": r["hostname"], "sub": sub,
                              "href": f"/device/{quote(r['hostname'], safe='')}"}
    # Numéro de série confirmé par l'identité d'actif (JSON) : parcours borné de la table d'identités
    if len(out) < PER_GROUP:
        ql = q.lower()
        for r in _rows(conn, "SELECT hostname, data FROM asset_identity", ()):
            if r["hostname"] in out or len(out) >= PER_GROUP:
                continue
            try:
                serial = ((json.loads(r["data"] or "{}").get("product") or {}).get("serial") or {}).get("value")
            except (ValueError, AttributeError):
                continue
            if serial and ql in str(serial).lower():
                out[r["hostname"]] = {"type": "device", "id": r["hostname"], "label": r["hostname"],
                                      "sub": f"S/N {serial}", "href": f"/device/{quote(r['hostname'], safe='')}"}
    return list(out.values())[:PER_GROUP]


def _alerts(conn, q, like):
    rows = _rows(conn, """SELECT id, title, site, device_hostname, status FROM operational_alerts
                          WHERE id LIKE ?1 ESCAPE '\\' OR title LIKE ?1 ESCAPE '\\' OR device_hostname LIKE ?1 ESCAPE '\\'
                          ORDER BY CASE WHEN status IN ('OPEN','REOPENED','ACKNOWLEDGED') THEN 0 ELSE 1 END, last_seen DESC LIMIT ?2""",
                 (like, PER_GROUP))
    return [{"type": "alert", "id": r["id"], "label": r["title"] or r["id"],
             "sub": f"{r['id']} · {r['site']} · {r['status']}", "href": f"/alertes?search={quote(r['id'], safe='')}"} for r in rows]


def _incidents(conn, q, like):
    rows = _rows(conn, """SELECT id, incident_number, title, site, status FROM operational_incidents
                          WHERE id LIKE ?1 ESCAPE '\\' OR title LIKE ?1 ESCAPE '\\' OR CAST(incident_number AS TEXT) = ?3
                          ORDER BY CASE status WHEN 'OPEN' THEN 0 ELSE 1 END, updated_at DESC LIMIT ?2""",
                 (like, PER_GROUP, q.lstrip("#")))
    return [{"type": "incident", "id": r["id"], "label": f"#{r['incident_number']} {r['title']}".strip(),
             "sub": f"{r['site']} · {r['status']}", "href": f"/incidents/{quote(r['id'], safe='')}"} for r in rows]


def _cves(conn, q, like):
    rows = _rows(conn, """SELECT cve_id, MAX(cvss_score) cvss, COUNT(DISTINCT device_id) n FROM cve_findings
                          WHERE cve_id LIKE ? ESCAPE '\\' GROUP BY cve_id ORDER BY cvss DESC LIMIT ?""", (like, PER_GROUP))
    return [{"type": "cve", "id": r["cve_id"], "label": r["cve_id"],
             "sub": f"CVSS {r['cvss'] if r['cvss'] is not None else 'n/a'} · {r['n']} équipement(s)",
             "href": f"/vulnerabilites?search={quote(r['cve_id'], safe='')}"} for r in rows]


def _tickets(conn, q, like):
    rows = _rows(conn, """SELECT id, incident_id, alert_id, site, title, status, delivery_state FROM operational_tickets
                          WHERE id LIKE ?1 ESCAPE '\\' OR title LIKE ?1 ESCAPE '\\' OR subject LIKE ?1 ESCAPE '\\'
                          ORDER BY created_at DESC LIMIT ?2""", (like, PER_GROUP))
    out = []
    for r in rows:
        if r["incident_id"]:
            href = f"/incidents/{quote(r['incident_id'], safe='')}"
        elif r["alert_id"]:
            href = f"/alertes?search={quote(r['alert_id'], safe='')}"
        else:
            href = "/incidents"
        out.append({"type": "ticket", "id": r["id"], "label": f"{r['id']} — {r['title']}",
                    "sub": f"{r['site']} · état local {r['status']} · envoi {r['delivery_state'] or 'inconnu'}", "href": href})
    return out


def _treatments(conn, q, like):
    out: List[Dict[str, Any]] = []
    ql = q.lower()
    try:
        from naica.compliance.catalog import get_catalog
        for p in get_catalog().active_policies():
            if ql in p.id.lower() or ql in (p.title or "").lower():
                out.append({"type": "treatment", "id": p.id, "label": f"{p.id} — {p.title}", "sub": "Politique et traitements",
                            "href": f"/conformite/policy/{quote(p.id, safe='')}"})
    except Exception:
        pass
    for r in _rows(conn, """SELECT policy_id, scope_type, scope_value, status FROM compliance_treatments
                            WHERE policy_id LIKE ?1 ESCAPE '\\' OR scope_value LIKE ?1 ESCAPE '\\' LIMIT ?2""", (like, PER_GROUP)):
        if not any(o["id"] == r["policy_id"] for o in out):
            out.append({"type": "treatment", "id": r["policy_id"], "label": f"{r['policy_id']} · {r['scope_value']}",
                        "sub": f"Traitement {r['status']}", "href": f"/conformite/policy/{quote(r['policy_id'], safe='')}"})
    return out[:PER_GROUP]


_SOURCES: Dict[str, Callable] = {
    "site": _sites, "device": _devices, "alert": _alerts, "incident": _incidents,
    "cve": _cves, "ticket": _tickets, "treatment": _treatments,
}


def global_search(query: str, allowed: Any = None) -> Dict[str, Any]:
    """`allowed` : ensemble de vues lisibles du compte (None = non restreint)."""
    from naica.access import SEARCH_KIND_VIEW
    q = (query or "").strip()
    if len(q) < MIN_QUERY:
        return {"query": q, "too_short": True, "min_length": MIN_QUERY, "groups": [], "total": 0}
    like = _like(q)
    groups: List[Dict[str, Any]] = []
    with db.get_conn() as conn:
        conn.row_factory = sqlite3.Row
        for kind, fn in _SOURCES.items():
            if allowed is not None and SEARCH_KIND_VIEW.get(kind) not in allowed:
                continue
            try:
                items = fn(conn, q, like)
            except Exception:  # noqa: BLE001 - un groupe en panne ne bloque pas les autres
                items = []
            if items:
                groups.append({"type": kind, "label": GROUP_LABELS[kind], "items": items})
    return {"query": q, "too_short": False, "min_length": MIN_QUERY, "groups": groups,
            "total": sum(len(g["items"]) for g in groups)}

"""Snapshot exécutif quotidien (R4) : base des tendances 12 mois sans relire de métriques brutes.

Règles :
  - une ligne par jour (`snapshot_date` unique), écriture idempotente (rejouer le même jour remplace) ;
  - un fait non évalué est NULL, jamais 0 (« inconnu » ne devient pas « sain »/« aucun risque ») ;
  - écriture = côté WRITE uniquement (job planifié) ; la lecture (`list_snapshots`) ne modifie rien.
"""
import json
import sqlite3
from datetime import datetime
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = 1

MIGRATIONS = [
    """CREATE TABLE IF NOT EXISTS executive_daily_snapshot (
        snapshot_date TEXT PRIMARY KEY, overall_state TEXT NOT NULL,
        sites_total INTEGER, sites_stable INTEGER, sites_watch INTEGER, sites_at_risk INTEGER, sites_unknown INTEGER,
        major_incidents_open INTEGER, decisions_open INTEGER, decisions_overdue INTEGER,
        critical_exposure_count INTEGER, applicable_cve_count INTEGER,
        unsupported_assets INTEGER, renewal_due_assets INTEGER,
        compliance_score REAL, knowledge_coverage REAL, wan_state_summary TEXT,
        source_generated_at TEXT, source_freshness TEXT, schema_version INTEGER NOT NULL, recorded_at TEXT NOT NULL)""",
]

_COLUMNS = ["snapshot_date", "overall_state", "sites_total", "sites_stable", "sites_watch", "sites_at_risk",
            "sites_unknown", "major_incidents_open", "decisions_open", "decisions_overdue",
            "critical_exposure_count", "applicable_cve_count", "unsupported_assets", "renewal_due_assets",
            "compliance_score", "knowledge_coverage", "wan_state_summary", "source_generated_at",
            "source_freshness", "schema_version", "recorded_at"]


def extract_snapshot(overview: Dict[str, Any], snapshot_date: str, recorded_at: Optional[str] = None) -> Dict[str, Any]:
    """Projette l'overview exécutif en une ligne de snapshot. Fonction pure."""
    sites = overview.get("sites") or []
    states = [s.get("executive_state") for s in sites]
    cyber = overview.get("cyber_exposure") or {}
    cyber_known = cyber.get("state") not in (None, "UNKNOWN")
    renewal = overview.get("renewal") or {}
    comp = ((overview.get("kpis") or {}).get("compliance") or {}).get("value")
    wan: Dict[str, int] = {}
    for s in sites:
        wan[s.get("wan_state") or "UNKNOWN"] = wan.get(s.get("wan_state") or "UNKNOWN", 0) + 1
    decisions = overview.get("decisions") or []
    return {
        "snapshot_date": snapshot_date,
        "overall_state": overview.get("state") or "UNKNOWN",
        "sites_total": len(sites),
        "sites_stable": states.count("STABLE"), "sites_watch": states.count("WATCH"),
        "sites_at_risk": states.count("AT_RISK") + states.count("CRITICAL"),
        "sites_unknown": states.count("UNKNOWN"),
        "major_incidents_open": len(overview.get("major_incidents") or []),
        "decisions_open": sum(1 for d in decisions if d.get("decision_required")),
        "decisions_overdue": None,            # aucune échéance de décision n'est suivie : non évalué
        "critical_exposure_count": cyber.get("critical_applicable") if cyber_known else None,
        "applicable_cve_count": cyber.get("confirmed_applicable") if cyber_known else None,
        "unsupported_assets": None,           # statut de support non dérivé de l'overview : non évalué
        "renewal_due_assets": renewal.get("to_replace") if renewal.get("analyzed") else None,
        "compliance_score": comp,
        "knowledge_coverage": None,           # absent de l'overview : non évalué
        "wan_state_summary": json.dumps(wan, sort_keys=True),
        "source_generated_at": overview.get("generated_at"),
        "source_freshness": overview.get("freshness"),
        "schema_version": SCHEMA_VERSION,
        "recorded_at": recorded_at or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def write_daily_snapshot(conn: sqlite3.Connection, overview: Dict[str, Any],
                         now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or datetime.now()
    row = extract_snapshot(overview, now.strftime("%Y-%m-%d"), now.strftime("%Y-%m-%d %H:%M:%S"))
    update_cols = ",".join(f"{c}=excluded.{c}" for c in _COLUMNS if c != "snapshot_date")
    conn.execute(
        f"INSERT INTO executive_daily_snapshot ({','.join(_COLUMNS)}) "
        f"VALUES ({','.join('?' for _ in _COLUMNS)}) "
        f"ON CONFLICT(snapshot_date) DO UPDATE SET {update_cols}",
        [row[c] for c in _COLUMNS],
    )
    conn.commit()
    return row


def list_snapshots(conn: sqlite3.Connection, days: int = 365) -> List[Dict[str, Any]]:
    """Lecture seule. Table absente => liste vide (NO_DATA), jamais de création."""
    from naica.database import db
    if not db.table_exists(conn, "executive_daily_snapshot"):
        return []
    rows = conn.execute(f"SELECT {','.join(_COLUMNS)} FROM executive_daily_snapshot "
                        "ORDER BY snapshot_date DESC LIMIT ?", (max(1, min(int(days), 3650)),)).fetchall()
    out = []
    for r in rows:
        d = dict(zip(_COLUMNS, tuple(r)))
        d["wan_state_summary"] = json.loads(d["wan_state_summary"]) if d["wan_state_summary"] else None
        out.append(d)
    return out

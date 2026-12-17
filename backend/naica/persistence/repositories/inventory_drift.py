"""Écarts d'inventaire détectés (R4, persistence layer) : constats, état de traitement, audit.

Un constat = une ligne identifiée par une EMPREINTE stable (type|site|sujet|signature de l'action) : rejouer la
détection est idempotent (aucun doublon), un constat ignoré (DISMISSED) n'est jamais rouvert, un constat dont la
condition a disparu passe en RESOLVED. before/after d'une correction automatique sont conservés dans `details`.
"""
import json
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

import sqlalchemy as sa

from naica.persistence import engine as eng

_TS_FMT = "%Y-%m-%d %H:%M:%S"
OPEN, AUTO_APPLIED, APPLIED, DISMISSED, RESOLVED = "OPEN", "AUTO_APPLIED", "APPLIED", "DISMISSED", "RESOLVED"

MIGRATIONS = [
    """CREATE TABLE IF NOT EXISTS inventory_drift (
        id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT NOT NULL UNIQUE, kind TEXT NOT NULL,
        site TEXT, subject TEXT NOT NULL, severity TEXT NOT NULL, status TEXT NOT NULL,
        title TEXT NOT NULL, details TEXT NOT NULL, action TEXT,
        detected_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, resolved_at TEXT,
        handled_by TEXT, handled_at TEXT, notified_at TEXT)""",
    "CREATE INDEX IF NOT EXISTS idx_inv_drift_status ON inventory_drift(status, site)",
]


def _now() -> str:
    return datetime.now().strftime(_TS_FMT)


class InventoryDriftRepository:
    def __init__(self, engine: Optional[sa.Engine] = None):
        self._engine = engine

    def _tx(self):
        return eng.transaction(self._engine)

    @staticmethod
    def _d(row) -> Dict[str, Any]:
        d = dict(row._mapping)
        for k in ("details", "action"):
            d[k] = json.loads(d[k]) if d.get(k) else None
        return d

    def upsert_finding(self, f: Dict[str, Any], now: Optional[str] = None) -> Tuple[int, bool]:
        """Retourne (id, created). Existant : met à jour last_seen/détails sauf s'il est clos (DISMISSED/APPLIED...)."""
        t, stamp = eng.table("inventory_drift"), now or _now()
        with self._tx() as conn:
            row = conn.execute(sa.select(t.c.id, t.c.status).where(t.c.fingerprint == f["fingerprint"])).first()
            if row:
                vals: Dict[str, Any] = {"last_seen_at": stamp}
                if row.status == OPEN:
                    vals.update(details=json.dumps(f["details"], default=str), severity=f["severity"], title=f["title"])
                elif row.status == RESOLVED:        # la condition est revenue : on rouvre
                    vals.update(status=OPEN, resolved_at=None, details=json.dumps(f["details"], default=str))
                conn.execute(sa.update(t).where(t.c.id == row.id).values(**vals))
                return row.id, False
            res = conn.execute(sa.insert(t).values(
                fingerprint=f["fingerprint"], kind=f["kind"], site=f.get("site"), subject=f["subject"],
                severity=f["severity"], status=OPEN, title=f["title"], details=json.dumps(f["details"], default=str),
                action=json.dumps(f.get("action"), default=str) if f.get("action") else None,
                detected_at=stamp, last_seen_at=stamp))
            return res.inserted_primary_key[0], True

    def set_status(self, finding_id: int, status: str, by: str, now: Optional[str] = None,
                   details_patch: Optional[Dict[str, Any]] = None) -> bool:
        t, stamp = eng.table("inventory_drift"), now or _now()
        with self._tx() as conn:
            row = conn.execute(sa.select(t.c.details).where(t.c.id == finding_id)).first()
            if not row:
                return False
            vals: Dict[str, Any] = {"status": status, "handled_by": by, "handled_at": stamp}
            if status == RESOLVED:
                vals["resolved_at"] = stamp
            if details_patch:
                vals["details"] = json.dumps({**json.loads(row.details), **details_patch}, default=str)
            conn.execute(sa.update(t).where(t.c.id == finding_id).values(**vals))
            return True

    def resolve_missing(self, seen_fingerprints: Iterable[str], now: Optional[str] = None) -> int:
        """OPEN dont la condition n'est plus détectée -> RESOLVED (par le scan lui-même, sans intervention)."""
        t, stamp, seen = eng.table("inventory_drift"), now or _now(), set(seen_fingerprints)
        with self._tx() as conn:
            ids = [r.id for r in conn.execute(sa.select(t.c.id, t.c.fingerprint).where(t.c.status == OPEN))
                   if r.fingerprint not in seen]
            if ids:
                conn.execute(sa.update(t).where(t.c.id.in_(ids)).values(status=RESOLVED, resolved_at=stamp,
                                                                         handled_by="scan", handled_at=stamp))
            return len(ids)

    def mark_notified(self, finding_id: int, now: Optional[str] = None) -> None:
        t = eng.table("inventory_drift")
        with self._tx() as conn:
            conn.execute(sa.update(t).where(t.c.id == finding_id).values(notified_at=now or _now()))

    def get(self, finding_id: int) -> Optional[Dict[str, Any]]:
        t = eng.table("inventory_drift")
        with self._tx() as conn:
            row = conn.execute(sa.select(t).where(t.c.id == finding_id)).first()
            return self._d(row) if row else None

    def list(self, status: Optional[str] = None, site: Optional[str] = None, limit: int = 500) -> List[Dict[str, Any]]:
        t = eng.table("inventory_drift")
        stmt = sa.select(t)
        if status:
            stmt = stmt.where(t.c.status == status)
        if site:
            stmt = stmt.where(t.c.site == site)
        order = sa.case((t.c.severity == "high", 0), (t.c.severity == "warning", 1), else_=2)
        with self._tx() as conn:
            return [self._d(r) for r in conn.execute(stmt.order_by(order, t.c.id.desc()).limit(limit))]

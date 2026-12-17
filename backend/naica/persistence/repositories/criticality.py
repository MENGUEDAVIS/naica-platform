"""Business criticality (R4): declared by people, never inferred.

Values: CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN. Default is UNKNOWN. Scopes: 'site' and 'asset' (hostname).
Resolution order: asset declaration, then site declaration, then UNKNOWN. A technical role (core, firewall...) never
produces a business value: technical impact and business criticality are different facts.
Every change is audited (who, when, old -> new, note).
"""
from datetime import datetime
from typing import Any, Dict, List, Optional

import sqlalchemy as sa

from naica.persistence import engine as eng

_TS_FMT = "%Y-%m-%d %H:%M:%S"
VALUES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
SCOPES = ("site", "asset")

MIGRATIONS = [
    """CREATE TABLE IF NOT EXISTS business_criticality (
        scope_kind TEXT NOT NULL, scope_key TEXT NOT NULL, value TEXT NOT NULL, note TEXT,
        set_by TEXT NOT NULL, set_at TEXT NOT NULL, PRIMARY KEY (scope_kind, scope_key))""",
    """CREATE TABLE IF NOT EXISTS business_criticality_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT, scope_kind TEXT NOT NULL, scope_key TEXT NOT NULL,
        old_value TEXT, new_value TEXT NOT NULL, note TEXT, changed_by TEXT NOT NULL, changed_at TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_bc_audit_scope ON business_criticality_audit(scope_kind, scope_key)",
]


def _now() -> str:
    return datetime.now().strftime(_TS_FMT)


class CriticalityRepository:
    def __init__(self, engine: Optional[sa.Engine] = None):
        self._engine = engine

    def _tx(self):
        return eng.transaction(self._engine)

    def set(self, scope_kind: str, scope_key: str, value: str, by: str, note: Optional[str] = None,
            now: Optional[str] = None) -> Dict[str, Any]:
        value = (value or "").upper()
        if scope_kind not in SCOPES:
            raise ValueError("invalid_scope")
        if value not in VALUES:
            raise ValueError("invalid_value")
        if not (scope_key or "").strip() or not (by or "").strip():
            raise ValueError("scope_key_and_actor_required")
        t, a, stamp = eng.table("business_criticality"), eng.table("business_criticality_audit"), now or _now()
        with self._tx() as conn:
            old = conn.execute(sa.select(t.c.value).where(t.c.scope_kind == scope_kind, t.c.scope_key == scope_key)).first()
            if old is not None and old.value == value and not note:
                return {"changed": False, "value": value}
            eng.upsert(conn, t, {"scope_kind": scope_kind, "scope_key": scope_key, "value": value, "note": note,
                                 "set_by": by, "set_at": stamp}, ["scope_kind", "scope_key"],
                       {"value": value, "note": note, "set_by": by, "set_at": stamp})
            conn.execute(sa.insert(a).values(scope_kind=scope_kind, scope_key=scope_key, old_value=old.value if old else None,
                                             new_value=value, note=note, changed_by=by, changed_at=stamp))
            return {"changed": True, "value": value, "previous": old.value if old else None}

    def list(self, scope_kind: Optional[str] = None) -> List[Dict[str, Any]]:
        t = eng.table("business_criticality")
        stmt = sa.select(t).order_by(t.c.scope_kind, t.c.scope_key)
        if scope_kind:
            stmt = stmt.where(t.c.scope_kind == scope_kind)
        with self._tx() as conn:
            return [dict(r._mapping) for r in conn.execute(stmt)]

    def audit(self, scope_kind: str, scope_key: str, limit: int = 100) -> List[Dict[str, Any]]:
        a = eng.table("business_criticality_audit")
        with self._tx() as conn:
            return [dict(r._mapping) for r in conn.execute(
                sa.select(a).where(a.c.scope_kind == scope_kind, a.c.scope_key == scope_key).order_by(a.c.id.desc()).limit(limit))]

    def resolver(self):
        """Snapshot -> callable(site, hostname) -> {"value", "source"}; one read for a whole evaluation."""
        rows = self.list()
        by = {(r["scope_kind"], r["scope_key"]): r["value"] for r in rows}

        def resolve(site: Optional[str], hostname: Optional[str]) -> Dict[str, str]:
            v = by.get(("asset", hostname))
            if v and v != "UNKNOWN":
                return {"value": v, "source": "asset"}
            v = by.get(("site", site))
            if v and v != "UNKNOWN":
                return {"value": v, "source": "site"}
            return {"value": "UNKNOWN", "source": "default"}
        return resolve

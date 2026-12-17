"""Suivi des pannes localisées entre deux cycles de ping (R4, persistence layer).

Sert l'hystérésis : une panne n'alerte qu'après N cycles consécutifs (un ping manqué n'est pas une panne) et ne se
clôt qu'après N cycles sans la condition. Une ligne = une panne (site + empreinte de cause). Les lignes ne sont
qu'un état de travail : l'historique durable est dans les alertes.
"""
from datetime import datetime
from typing import Any, Dict, List, Optional

import sqlalchemy as sa

from naica.persistence import engine as eng

_TS_FMT = "%Y-%m-%d %H:%M:%S"

MIGRATIONS = [
    """CREATE TABLE IF NOT EXISTS outage_tracker (
        id INTEGER PRIMARY KEY AUTOINCREMENT, site TEXT NOT NULL, fingerprint TEXT NOT NULL, kind TEXT NOT NULL,
        severity TEXT NOT NULL, headline TEXT NOT NULL, impact_count INTEGER NOT NULL DEFAULT 0,
        consecutive INTEGER NOT NULL DEFAULT 1, clear_cycles INTEGER NOT NULL DEFAULT 0, alert_id INTEGER,
        first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, UNIQUE(site, fingerprint))""",
]


def _now() -> str:
    return datetime.now().strftime(_TS_FMT)


class OutageTrackerRepository:
    def __init__(self, engine: Optional[sa.Engine] = None):
        self._engine = engine

    def _tx(self):
        return eng.transaction(self._engine)

    def list_all(self, site: Optional[str] = None) -> List[Dict[str, Any]]:
        t = eng.table("outage_tracker")
        stmt = sa.select(t).order_by(t.c.site, t.c.id)
        if site:
            stmt = stmt.where(t.c.site == site)
        with self._tx() as conn:
            return [dict(r._mapping) for r in conn.execute(stmt)]

    def observe(self, site: str, fingerprint: str, kind: str, severity: str, headline: str, impact: int,
                now: Optional[str] = None) -> Dict[str, Any]:
        """Condition présente ce cycle : crée (consecutive=1) ou incrémente ; remet clear_cycles à 0."""
        t, stamp = eng.table("outage_tracker"), now or _now()
        with self._tx() as conn:
            row = conn.execute(sa.select(t).where(t.c.site == site, t.c.fingerprint == fingerprint)).first()
            if row is None:
                res = conn.execute(sa.insert(t).values(site=site, fingerprint=fingerprint, kind=kind, severity=severity,
                                                       headline=headline, impact_count=impact, consecutive=1, clear_cycles=0,
                                                       first_seen_at=stamp, last_seen_at=stamp))
                row_id = res.inserted_primary_key[0]
            else:
                row_id = row.id
                conn.execute(sa.update(t).where(t.c.id == row_id).values(
                    consecutive=row.consecutive + 1, clear_cycles=0, last_seen_at=stamp, severity=severity,
                    headline=headline, impact_count=impact))
            return dict(conn.execute(sa.select(t).where(t.c.id == row_id)).first()._mapping)

    def set_alert(self, row_id: int, alert_id: Optional[int], impact: Optional[int] = None) -> None:
        t = eng.table("outage_tracker")
        vals: Dict[str, Any] = {"alert_id": alert_id}
        if impact is not None:
            vals["impact_count"] = impact
        with self._tx() as conn:
            conn.execute(sa.update(t).where(t.c.id == row_id).values(**vals))

    def clear_cycle(self, row_id: int) -> int:
        """Condition absente ce cycle : incrémente clear_cycles et le retourne."""
        t = eng.table("outage_tracker")
        with self._tx() as conn:
            row = conn.execute(sa.select(t.c.clear_cycles).where(t.c.id == row_id)).first()
            n = (row.clear_cycles if row else 0) + 1
            conn.execute(sa.update(t).where(t.c.id == row_id).values(clear_cycles=n))
            return n

    def delete(self, row_id: int) -> None:
        t = eng.table("outage_tracker")
        with self._tx() as conn:
            conn.execute(sa.delete(t).where(t.c.id == row_id))

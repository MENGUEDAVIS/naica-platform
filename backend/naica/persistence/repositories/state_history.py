"""Journal des changements d'état de joignabilité (ping) par équipement (R4, persistence layer).

Pourquoi : `devices.is_online` est écrasé à chaque cycle de ping (toutes les 2 min). Sans journal, une panne
intermittente (« internet venait, ça repartait ») ne laisse aucune trace et la chronologie d'un incident doit être
reconstituée à la main. On n'écrit QUE les transitions (UP<->DOWN) et la première observation : volume faible.

Contrat : timestamps locaux-naïfs fournis par l'appelant ; hostname/site dénormalisés (l'historique survit à un
renommage ou à une suppression d'équipement) ; aucune création de schéma ici (migration 0009).
"""
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional

import sqlalchemy as sa

from naica.persistence import engine as eng

_TS_FMT = "%Y-%m-%d %H:%M:%S"
UP, DOWN = "UP", "DOWN"

MIGRATIONS = [
    """CREATE TABLE IF NOT EXISTS device_state_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id INTEGER NOT NULL, hostname TEXT NOT NULL, site TEXT,
        state TEXT NOT NULL, previous_state TEXT, changed_at TEXT NOT NULL,
        latency_ms REAL, source TEXT NOT NULL DEFAULT 'icmp')""",
    "CREATE INDEX IF NOT EXISTS idx_dse_site_time ON device_state_events(site, changed_at)",
    "CREATE INDEX IF NOT EXISTS idx_dse_device_time ON device_state_events(device_id, changed_at)",
]


def _fmt(dt: datetime) -> str:
    return dt.strftime(_TS_FMT)


class StateHistoryRepository:
    def __init__(self, engine: Optional[sa.Engine] = None):
        self._engine = engine

    def _tx(self):
        return eng.transaction(self._engine)

    def record_transitions(self, observations: Iterable[Dict[str, Any]], now: Optional[str] = None) -> int:
        """observations: {device_id, hostname, site, is_online(bool), previous_online(bool|None), latency_ms}.
        Insère une ligne seulement si l'état change ou s'il n'y avait aucune observation antérieure."""
        t = eng.table("device_state_events")
        stamp = now or _fmt(datetime.now())
        rows = []
        for o in observations:
            state = UP if o["is_online"] else DOWN
            prev = o.get("previous_online")
            previous = None if prev is None else (UP if prev else DOWN)
            if previous == state:
                continue
            rows.append({"device_id": o["device_id"], "hostname": o["hostname"], "site": o.get("site"),
                         "state": state, "previous_state": previous, "changed_at": stamp,
                         "latency_ms": o.get("latency_ms"), "source": "icmp"})
        if rows:
            with self._tx() as conn:
                conn.execute(sa.insert(t), rows)
        return len(rows)

    def timeline(self, site: Optional[str] = None, hours: int = 24, now: Optional[datetime] = None,
                 limit: int = 1000) -> List[Dict[str, Any]]:
        t = eng.table("device_state_events")
        since = _fmt((now or datetime.now()) - timedelta(hours=hours))
        stmt = sa.select(t).where(t.c.changed_at >= since)
        if site:
            stmt = stmt.where(t.c.site == site)
        stmt = stmt.order_by(t.c.changed_at.desc(), t.c.id.desc()).limit(limit)
        with self._tx() as conn:
            return [dict(r._mapping) for r in conn.execute(stmt)]

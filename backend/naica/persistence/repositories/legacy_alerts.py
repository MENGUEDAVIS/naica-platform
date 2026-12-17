"""Legacy `alerts` table (generation 1, ingestion buffer written by the detectors). R4 persistence layer, domain 4b.

Contracts kept from naica.database.db (identical on SQLite and PostgreSQL):
  - insert_alert DEDUPLICATES: an UNACKED alert with the same (device_id, alert_type), or (alert_type, title) when the device is None, is
    updated in place (title, description, severity, remediation, created_at) and its id returned; id, device_id, alert_type, llm_analysis
    and the acknowledgement state are preserved. No time window. (DEDUP = same event repeated; CORRELATION is another mechanism.)
  - acknowledging sets a date and keeps the row; nothing is deleted;
  - recovery acknowledges only down/auth/console alerts of THAT device, in the same transaction as the device update.
Booleans: `alerts.is_acked/notified_*` are BOOLEAN while `operational_alerts.notified_*` are INTEGER: each table is written with its own type.
"""
from datetime import datetime
from typing import Optional

import sqlalchemy as sa

from naica.persistence import engine as eng

_TS_FMT = "%Y-%m-%d %H:%M:%S"
RECOVERY_TYPES = ("device_down", "auth_failed", "console_unreachable")


def _now() -> str:
    return datetime.now().strftime(_TS_FMT)


class LegacyAlertRepository:
    def __init__(self, engine: Optional[sa.Engine] = None):
        self._engine = engine

    def _tx(self):
        return eng.transaction(self._engine)

    def insert(self, device_id: Optional[int], alert_type: str, severity: str, title: str, description: str,
               remediation: str = "", llm_analysis: str = "", now: Optional[str] = None) -> int:
        t, stamp = eng.table("alerts"), now or _now()
        with self._tx() as c:
            q = sa.select(t.c.id).where(t.c.is_acked.is_(False))
            if device_id is not None:
                q = q.where(t.c.device_id == device_id, t.c.alert_type == alert_type)
            else:
                q = q.where(t.c.alert_type == alert_type, t.c.title == title)
            row = c.execute(q.order_by(t.c.id.desc()).limit(1)).first()
            if row:
                c.execute(sa.update(t).where(t.c.id == row.id).values(title=title, description=description, severity=severity,
                                                                       remediation=remediation or "", created_at=stamp))
                return row.id
            return c.execute(sa.insert(t).values(device_id=device_id, created_at=stamp, alert_type=alert_type, severity=severity, title=title,
                                                 description=description, remediation=remediation, llm_analysis=llm_analysis)).inserted_primary_key[0]

    def cleanup_spam(self, now: Optional[str] = None) -> int:
        """Acknowledge historical duplicates: keep only the newest unacked alert per (device_id, alert_type)."""
        t = eng.table("alerts")
        newest = sa.select(sa.func.max(t.c.id)).where(t.c.is_acked.is_(False)).group_by(t.c.device_id, t.c.alert_type)
        with self._tx() as c:
            return c.execute(sa.update(t).where(t.c.is_acked.is_(False), t.c.id.not_in(newest))
                             .values(is_acked=True, acked_at=now or _now())).rowcount

    def has_active(self, title: str, device_id: Optional[int] = None) -> bool:
        t = eng.table("alerts")
        q = sa.select(sa.literal(1)).where(t.c.is_acked.is_(False), t.c.title == title)
        if device_id is not None:
            q = q.where(t.c.device_id == device_id)
        with self._tx() as c:
            return c.execute(q.limit(1)).first() is not None

    def ack(self, alert_id: int, now: Optional[str] = None) -> None:
        t = eng.table("alerts")
        with self._tx() as c:
            c.execute(sa.update(t).where(t.c.id == alert_id).values(is_acked=True, acked_at=now or _now()))

    def mark_notified(self, alert_id, mail: bool = False, teams: bool = False) -> None:
        """A canonical id (`ALT-...`) designates operational_alerts (INTEGER flags); a numeric id designates the legacy alerts row (BOOLEAN)."""
        canonical = isinstance(alert_id, str) and not alert_id.isdigit()
        t = eng.table("operational_alerts" if canonical else "alerts")
        key = alert_id if canonical else int(alert_id)
        on = 1 if canonical else True
        with self._tx() as c:
            if mail:
                c.execute(sa.update(t).where(t.c.id == key).values(notified_mail=on))
            if teams:
                c.execute(sa.update(t).where(t.c.id == key).values(notified_teams=on))

    def device_recovered(self, device_id: int, now: Optional[str] = None) -> None:
        """Device reachable again: update the device and acknowledge ITS down/auth/console alerts in ONE transaction."""
        d, a, stamp = eng.table("devices"), eng.table("alerts"), now or _now()
        with self._tx() as c:
            c.execute(sa.update(d).where(d.c.id == device_id).values(is_reachable=True, is_online=True, last_seen=stamp))
            c.execute(sa.update(a).where(a.c.device_id == device_id, a.c.alert_type.in_(RECOVERY_TYPES), a.c.is_acked.is_(False))
                      .values(is_acked=True, acked_at=stamp))

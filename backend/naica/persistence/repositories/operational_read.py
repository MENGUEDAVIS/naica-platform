"""Operational read model persistence (R4 persistence layer, domain 4a): alerts, incidents, site trust snapshots, ticket counts.

READ-ONLY. Returns raw rows; every conversion (severity labels, JSON columns, trust semantics) stays in
naica.operational.queries, which is pure. Portable SQLAlchemy Core: identical on SQLite and PostgreSQL.

Behaviours kept from the SQLite-era queries:
  - alert ordering: priority CRITICAL=1, HAUTE=2, HIGH=2, MOYENNE=3, anything else (including the French CRITIQUE) = 4, then last_seen DESC;
  - incident ordering: CRITIQUE/CRITICAL=1, HAUTE/HIGH=2, else 3, then updated_at DESC;
  - the French severity filter matches source_severity, operational_priority, or the French label derived from the priority;
  - `id` is appended as a final tie-break so equal timestamps give a stable, engine-independent order (the legacy order of ties was unspecified).
"""
from typing import Any, Dict, List, Optional, Sequence, Tuple

import sqlalchemy as sa

from naica.persistence import engine as eng


def _d(row) -> Dict[str, Any]:
    return dict(row._mapping)


class OperationalReadRepository:
    def __init__(self, engine: Optional[sa.Engine] = None):
        self._engine = engine

    def _tx(self):
        return eng.transaction(self._engine)

    @staticmethod
    def _snapshots(c) -> List[Tuple[str, Optional[str], str]]:
        t = eng.table("operational_site_snapshots")
        return [(r.site, r.payload_json, r.evaluated_at) for r in c.execute(sa.select(t.c.site, t.c.payload_json, t.c.evaluated_at))]

    def site_snapshots(self) -> List[Tuple[str, Optional[str], str]]:
        with self._tx() as c:
            return self._snapshots(c)

    def alerts(self, statuses: Optional[Sequence[str]], site: Optional[str], severity: Optional[str], severity_label: Optional[str],
               finding_type: Optional[str], since: Optional[str], limit: int) -> Tuple[List[Dict[str, Any]], List[Tuple[str, Optional[str], str]]]:
        """(alert rows, site snapshots) read in ONE connection."""
        t = eng.table("operational_alerts")
        stmt = sa.select(t)
        if statuses:
            stmt = stmt.where(t.c.status.in_(list(statuses)))
        if site:
            stmt = stmt.where(t.c.site == site)
        if severity:
            french = sa.case((t.c.operational_priority.in_(("CRITICAL", "CRITIQUE")), "CRITIQUE"),
                             (t.c.operational_priority.in_(("HIGH", "HAUTE")), "HAUTE"), else_="MOYENNE")
            stmt = stmt.where(sa.or_(t.c.source_severity == severity, t.c.operational_priority == severity, french == severity_label))
        if finding_type:
            stmt = stmt.where(t.c.finding_type == finding_type)
        if since:
            stmt = stmt.where(t.c.first_seen >= since)
        rank = sa.case((t.c.operational_priority == "CRITICAL", 1), (t.c.operational_priority == "HAUTE", 2),
                       (t.c.operational_priority == "HIGH", 2), (t.c.operational_priority == "MOYENNE", 3), else_=4)
        stmt = stmt.order_by(rank, t.c.last_seen.desc(), t.c.id).limit(limit)
        with self._tx() as c:
            return [_d(r) for r in c.execute(stmt)], self._snapshots(c)

    def alerts_by_ids(self, ids: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Tuple[str, Optional[str], str]]]:
        t = eng.table("operational_alerts")
        with self._tx() as c:
            rows = [_d(r) for r in c.execute(sa.select(t).where(t.c.id.in_(list(ids))).order_by(t.c.id))]
            return rows, self._snapshots(c)

    def alert_count_rows(self, site: Optional[str]) -> List[Tuple[str, Optional[str], int]]:
        t = eng.table("operational_alerts")
        stmt = sa.select(t.c.status, t.c.operational_priority, sa.func.count()).group_by(t.c.status, t.c.operational_priority)
        if site:
            stmt = stmt.where(t.c.site == site)
        with self._tx() as c:
            return [(r[0], r[1], int(r[2])) for r in c.execute(stmt)]

    def active_alert_rows_by_site(self) -> List[Tuple[str, Optional[str], int]]:
        t = eng.table("operational_alerts")
        stmt = (sa.select(t.c.site, t.c.operational_priority, sa.func.count())
                .where(t.c.status.in_(("OPEN", "REOPENED", "ACKNOWLEDGED"))).group_by(t.c.site, t.c.operational_priority))
        with self._tx() as c:
            return [(r[0], r[1], int(r[2])) for r in c.execute(stmt)]

    def count_by_type_since(self, since: str) -> Dict[str, int]:
        t = eng.table("operational_alerts")
        with self._tx() as c:
            return {r[0]: int(r[1]) for r in c.execute(
                sa.select(t.c.finding_type, sa.func.count()).where(t.c.first_seen >= since).group_by(t.c.finding_type))}

    def incidents(self, statuses: Optional[Sequence[str]], site: Optional[str], limit: int) -> Tuple[List[Dict[str, Any]], Dict[str, List[str]]]:
        t, links = eng.table("operational_incidents"), eng.table("alert_incident_correlations")
        stmt = sa.select(t)
        if statuses:
            stmt = stmt.where(t.c.status.in_(list(statuses)))
        if site:
            stmt = stmt.where(t.c.site == site)
        rank = sa.case((t.c.severity == "CRITIQUE", 1), (t.c.severity == "CRITICAL", 1), (t.c.severity == "HAUTE", 2),
                       (t.c.severity == "HIGH", 2), else_=3)
        stmt = stmt.order_by(rank, t.c.updated_at.desc(), t.c.id).limit(limit)
        with self._tx() as c:
            rows = [_d(r) for r in c.execute(stmt)]
            out: Dict[str, List[str]] = {r["id"]: [] for r in rows}
            ids = list(out)
            for i in range(0, len(ids), 500):
                q = sa.select(links.c.incident_id, links.c.alert_id).where(links.c.incident_id.in_(ids[i:i + 500])).order_by(links.c.alert_id)
                for inc, al in c.execute(q):
                    out[inc].append(al)
            return rows, out

    def incident_count_rows(self, site: Optional[str]) -> List[Tuple[str, int]]:
        t = eng.table("operational_incidents")
        stmt = sa.select(t.c.status, sa.func.count()).group_by(t.c.status)
        if site:
            stmt = stmt.where(t.c.site == site)
        with self._tx() as c:
            return [(r[0], int(r[1])) for r in c.execute(stmt)]

    def ticket_count_rows(self) -> List[Tuple[Optional[str], Optional[str], int]]:
        t = eng.table("operational_tickets")
        with self._tx() as c:
            return [(r[0], r[1], int(r[2])) for r in c.execute(
                sa.select(t.c.status, t.c.delivery_state, sa.func.count()).group_by(t.c.status, t.c.delivery_state))]

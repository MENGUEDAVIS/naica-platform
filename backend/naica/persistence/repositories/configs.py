"""Configuration evidence repository (R4 persistence layer, slice 2): configs, config_observations, config_diffs.

Invariants preserved from naica.database.db and identical on every backend:
  - "latest" means MAX(id) (true insertion order), never collected_at;
  - content identical to the LATEST version -> no new row, an `unchanged` observation is recorded;
  - A -> B -> A yields THREE versions: the legacy UNIQUE(device_id, checksum) forces the third row's `checksum`
    to "<sha>~rN" while `content_checksum` keeps the real hash;
  - timestamps are local-naive text from the caller's clock; no schema creation.
Cache invalidation (assurance/guardrails) is the caller's job and happens outside the transaction.
"""
import json
import hashlib
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional

import sqlalchemy as sa

from naica.persistence import engine as eng

_TS_FMT = "%Y-%m-%d %H:%M:%S"
_BATCH = 500


def _now() -> str:
    return datetime.now().strftime(_TS_FMT)


class ConfigRepository:
    def __init__(self, engine: Optional[sa.Engine] = None):
        self._engine = engine

    def _tx(self):
        return eng.transaction(self._engine)

    @staticmethod
    def _d(row) -> Dict[str, Any]:
        return dict(row._mapping)

    # ---------------- versions ----------------
    def insert_config(self, device_id: int, running_config: str, show_version: str = "", show_trunk: str = "",
                      show_vlan: str = "", show_stp: str = "", extra_shows: Optional[Dict[str, str]] = None,
                      now: Optional[str] = None) -> Optional[int]:
        c, o = eng.table("configs"), eng.table("config_observations")
        checksum = hashlib.sha256(running_config.encode("utf-8")).hexdigest()
        extra_json = json.dumps(extra_shows or {}, ensure_ascii=False)
        stamp = now or _now()
        with self._tx() as conn:
            latest = conn.execute(
                sa.select(c.c.id, sa.func.coalesce(c.c.content_checksum, c.c.checksum).label("cs"))
                .where(c.c.device_id == device_id).order_by(c.c.id.desc()).limit(1)).first()
            if latest and latest.cs == checksum:
                self._observe(conn, o, device_id, latest.id, checksum, "unchanged", stamp)
                return None
            stored, kind = checksum, "new"
            older = conn.execute(
                sa.select(sa.func.count()).select_from(c).where(
                    c.c.device_id == device_id,
                    sa.or_(c.c.checksum == checksum, c.c.checksum.like(checksum + "~r%")))).scalar_one()
            if older:  # already seen, but not the latest: a return to an earlier state
                stored, kind = "%s~r%d" % (checksum, older), "reverted"
            res = conn.execute(sa.insert(c).values(
                device_id=device_id, collected_at=stamp, observed_at=stamp, running_config=running_config,
                show_version=show_version, show_trunk=show_trunk, show_vlan=show_vlan, show_stp=show_stp,
                checksum=stored, content_checksum=checksum, extra_shows=extra_json))
            new_id = res.inserted_primary_key[0]
            self._observe(conn, o, device_id, new_id, checksum, kind, stamp)
            return new_id

    @staticmethod
    def _observe(conn, o, device_id, config_id, checksum, kind, stamp):
        conn.execute(sa.insert(o).values(device_id=device_id, config_id=config_id, content_checksum=checksum,
                                         observed_at=stamp, kind=kind))

    def refresh_latest_observation(self, device_id: int, show_trunk: str = "", show_vlan: str = "",
                                   show_stp: str = "", extra_shows: Optional[Dict[str, str]] = None,
                                   now: Optional[str] = None) -> bool:
        c = eng.table("configs")
        latest = sa.select(sa.func.max(c.c.id)).where(c.c.device_id == device_id).scalar_subquery()
        with self._tx() as conn:
            res = conn.execute(sa.update(c).where(c.c.id == latest).values(
                show_trunk=show_trunk, show_vlan=show_vlan, show_stp=show_stp,
                extra_shows=json.dumps(extra_shows or {}, ensure_ascii=False), observed_at=now or _now()))
            return res.rowcount > 0

    # ---------------- reads ----------------
    def list_observations(self, device_id: int, limit: int = 100) -> List[Dict[str, Any]]:
        o = eng.table("config_observations")
        with self._tx() as conn:
            return [self._d(r) for r in conn.execute(
                sa.select(o).where(o.c.device_id == device_id).order_by(o.c.id.desc()).limit(limit))]

    def get_latest(self, device_id: int) -> Optional[Dict[str, Any]]:
        c = eng.table("configs")
        with self._tx() as conn:
            row = conn.execute(sa.select(c).where(c.c.device_id == device_id).order_by(c.c.id.desc()).limit(1)).first()
            return self._d(row) if row else None

    def get(self, config_id: int) -> Optional[Dict[str, Any]]:
        c = eng.table("configs")
        with self._tx() as conn:
            row = conn.execute(sa.select(c).where(c.c.id == config_id)).first()
            return self._d(row) if row else None

    def _last_ids(self, c, ids: List[int]):
        return sa.select(sa.func.max(c.c.id).label("mid")).where(c.c.device_id.in_(ids)).group_by(c.c.device_id).subquery()

    def list_latest(self, site: Optional[str] = None) -> List[Dict[str, Any]]:
        c, d = eng.table("configs"), eng.table("devices")
        last = sa.select(sa.func.max(c.c.id).label("mid")).group_by(c.c.device_id).subquery()
        stmt = (sa.select(c.c.id.label("config_id"), c.c.device_id, c.c.collected_at,
                          sa.func.coalesce(c.c.observed_at, c.c.collected_at).label("observed_at"),
                          c.c.show_trunk, c.c.show_vlan, c.c.extra_shows, d.c.hostname, d.c.ip, d.c.site, d.c.role, d.c.protocol)
                .select_from(c.join(last, last.c.mid == c.c.id).join(d, d.c.id == c.c.device_id)))
        if site is not None:
            stmt = stmt.where(d.c.site == site)
        with self._tx() as conn:
            return [self._d(r) for r in conn.execute(stmt)]

    def latest_show_versions(self, device_ids: Iterable[int]) -> Dict[int, str]:
        c = eng.table("configs")
        ids, out = list(device_ids), {}
        with self._tx() as conn:
            for i in range(0, len(ids), _BATCH):
                last = self._last_ids(c, ids[i:i + _BATCH])
                for r in conn.execute(sa.select(c.c.device_id, c.c.show_version).join(last, last.c.mid == c.c.id)):
                    out[r.device_id] = r.show_version or ""
        return out

    def latest_by_device_ids(self, device_ids: Iterable[int]) -> Dict[int, Dict[str, Any]]:
        c = eng.table("configs")
        ids, out = list(device_ids), {}
        if not ids:
            return out
        with self._tx() as conn:
            for i in range(0, len(ids), _BATCH):
                last = self._last_ids(c, ids[i:i + _BATCH])
                for r in conn.execute(sa.select(c).join(last, last.c.mid == c.c.id)):
                    d = self._d(r)
                    out[d["device_id"]] = d
        return out

    def latest_running_configs(self, device_ids: Iterable[int]) -> Dict[int, Dict[str, Any]]:
        c = eng.table("configs")
        ids, out = list(device_ids), {}
        with self._tx() as conn:
            for i in range(0, len(ids), _BATCH):
                last = self._last_ids(c, ids[i:i + _BATCH])
                stmt = sa.select(c.c.device_id, c.c.id.label("config_id"), c.c.collected_at,
                                 sa.func.coalesce(c.c.observed_at, c.c.collected_at).label("observed_at"),
                                 c.c.running_config).join(last, last.c.mid == c.c.id)
                for r in conn.execute(stmt):
                    out[r.device_id] = self._d(r)
        return out

    # ---------------- diffs ----------------
    def insert_diff(self, device_id: int, prev_id: Optional[int], curr_id: int, diff_text: str,
                    affected_sections: List[str], severity: str, now: Optional[str] = None) -> int:
        t = eng.table("config_diffs")
        with self._tx() as conn:
            return conn.execute(sa.insert(t).values(
                device_id=device_id, detected_at=now or _now(), prev_config_id=prev_id, curr_config_id=curr_id,
                diff_text=diff_text, affected_sections=json.dumps(affected_sections), severity=severity)).inserted_primary_key[0]

    def list_recent_diffs(self, hours: int = 24, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
        t, dev = eng.table("config_diffs"), eng.table("devices")
        since = ((now or datetime.now()) - timedelta(hours=hours)).strftime(_TS_FMT)
        stmt = (sa.select(t, dev.c.hostname, dev.c.site).select_from(t.join(dev, dev.c.id == t.c.device_id))
                .where(t.c.detected_at >= since).order_by(t.c.detected_at.desc(), t.c.id.desc()))
        with self._tx() as conn:
            return [self._d(r) for r in conn.execute(stmt)]

    def get_last_diff(self, device_id: int) -> Optional[Dict[str, Any]]:
        t = eng.table("config_diffs")
        # id DESC is a deterministic tie-break; the legacy query left ties to the engine.
        with self._tx() as conn:
            row = conn.execute(sa.select(t).where(t.c.device_id == device_id)
                               .order_by(t.c.detected_at.desc(), t.c.id.desc()).limit(1)).first()
            return self._d(row) if row else None

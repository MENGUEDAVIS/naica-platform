"""Device inventory repository (R4 persistence layer, slice 1).

Behavioural contract preserved from naica.database.db (SQLite era), identical on every backend:
  - upsert by hostname; "sticky" fields: a NULL in the update never erases an existing value (COALESCE),
    except ip/site which are always overwritten;
  - timestamps are local-naive text supplied by the caller's clock (no database clock);
  - boolean columns surface as 0/1 integers;
  - no schema creation, no dialect-specific SQL strings.
"""
from datetime import datetime
from typing import Any, Dict, List, Optional

import sqlalchemy as sa

from naica.persistence import engine as eng

_TS_FMT = "%Y-%m-%d %H:%M:%S"

_STICKY = ("role", "model", "ios_version", "serial", "protocol", "username", "snmp_enabled", "snmp_community",
           "requires_jump", "jump_host_hostname", "note", "is_reachable", "is_online", "ping_latency_ms",
           "last_ping", "last_seen")
_DEFAULTS = {c: None for c in _STICKY}
_DEFAULTS["protocol"] = "telnet"
_INSERT_COLUMNS = ("hostname", "ip", "site") + _STICKY


def _now() -> str:
    return datetime.now().strftime(_TS_FMT)


class DeviceRepository:
    def __init__(self, engine: Optional[sa.Engine] = None):
        self._engine = engine

    def _tx(self):
        return eng.transaction(self._engine)

    @property
    def _t(self) -> sa.Table:
        return eng.table("devices")

    def _plain(self, row) -> Dict[str, Any]:
        return eng.plain_row(row, eng.bool_columns(self._t))

    def upsert(self, device: Dict[str, Any], now: Optional[str] = None) -> int:
        t = self._t
        payload = {**_DEFAULTS, **device}
        for flag in ("snmp_enabled", "requires_jump", "is_reachable", "is_online"):
            if payload.get(flag) is not None:
                payload[flag] = bool(payload[flag])
        values = {c: payload.get(c) for c in _INSERT_COLUMNS}
        stamp = now or _now()
        update: Dict[str, Any] = {"ip": lambda s: s.excluded.ip, "site": lambda s: s.excluded.site}
        for col in _STICKY:
            update[col] = (lambda c: lambda s: sa.func.coalesce(s.excluded[c], t.c[c]))(col)
        update["updated_at"] = stamp
        with self._tx() as conn:
            eng.upsert(conn, t, values, ["hostname"], update)
            return conn.execute(sa.select(t.c.id).where(t.c.hostname == payload["hostname"])).scalar_one()

    def set_ping_result(self, hostname: str, is_online: bool, latency_ms: Optional[float] = None,
                        now: Optional[str] = None) -> None:
        t = self._t
        with self._tx() as conn:
            conn.execute(sa.update(t).where(t.c.hostname == hostname).values(
                is_online=bool(is_online), ping_latency_ms=latency_ms, last_ping=now or _now()))

    def set_check_result(self, hostname: str, is_reachable: bool, model: Optional[str] = None,
                         ios_version: Optional[str] = None, is_online: Optional[bool] = None,
                         now: Optional[str] = None) -> None:
        t = self._t
        stamp = now or _now()
        values: Dict[str, Any] = {
            "is_reachable": bool(is_reachable),
            "model": sa.func.coalesce(model or None, t.c.model),
            "ios_version": sa.func.coalesce(ios_version or None, t.c.ios_version),
            "last_seen": stamp if is_reachable else None,
            "updated_at": stamp,
        }
        if is_online is not None:
            values["is_online"] = bool(is_online)
        with self._tx() as conn:
            conn.execute(sa.update(t).where(t.c.hostname == hostname).values(**values))

    def set_protocol(self, hostname: str, protocol: str, now: Optional[str] = None) -> None:
        t = self._t
        with self._tx() as conn:
            conn.execute(sa.update(t).where(t.c.hostname == hostname).values(protocol=protocol, updated_at=now or _now()))

    def delete(self, hostname: str) -> bool:
        t = self._t
        with self._tx() as conn:
            return conn.execute(sa.delete(t).where(t.c.hostname == hostname)).rowcount > 0

    def rename(self, old_hostname: str, new_hostname: str, now: Optional[str] = None) -> Dict[str, Any]:
        old, new = (old_hostname or "").strip(), (new_hostname or "").strip()
        if not old or not new:
            raise ValueError("Ancien et nouveau nom d'hôte obligatoires")
        if old == new:
            row = self.get_by_hostname(old)
            if not row:
                raise ValueError(f"Équipement introuvable: {old}")
            return {"ok": True, "id": row["id"], "old": old, "new": new, "unchanged": True}
        t, jobs = self._t, eng.table("edit_jobs")
        stamp = now or _now()
        with self._tx() as conn:
            row = conn.execute(sa.select(t.c.id).where(t.c.hostname == old)).first()
            if not row:
                raise ValueError(f"Équipement introuvable: {old}")
            if conn.execute(sa.select(t.c.id).where(t.c.hostname == new)).first():
                raise ValueError(f"Un équipement nommé « {new} » existe déjà")
            conn.execute(sa.update(t).where(t.c.hostname == old).values(hostname=new, updated_at=stamp))
            conn.execute(sa.update(jobs).where(jobs.c.hostname == old).values(hostname=new))
            conn.execute(sa.update(t).where(t.c.jump_host_hostname == old).values(jump_host_hostname=new))
            return {"ok": True, "id": row[0], "old": old, "new": new, "unchanged": False}

    def get(self, device_id: int) -> Optional[Dict[str, Any]]:
        t = self._t
        with self._tx() as conn:
            row = conn.execute(sa.select(t).where(t.c.id == device_id)).first()
            return self._plain(row) if row else None

    def get_by_hostname(self, hostname: str) -> Optional[Dict[str, Any]]:
        t = self._t
        with self._tx() as conn:
            row = conn.execute(sa.select(t).where(t.c.hostname == hostname)).first()
            return self._plain(row) if row else None

    def list(self, site: Optional[str] = None, reachable_only: bool = False) -> List[Dict[str, Any]]:
        t = self._t
        stmt = sa.select(t)
        if site:
            stmt = stmt.where(t.c.site == site)
        if reachable_only:
            stmt = stmt.where(t.c.is_reachable.is_(True))
        stmt = stmt.order_by(t.c.site, t.c.hostname)
        with self._tx() as conn:
            return [self._plain(r) for r in conn.execute(stmt)]

"""Leases that stop a scheduled job from running twice at once (R4 scheduler safety).

acquire(): atomic. The lease is granted only if absent or EXPIRED; a running job whose lease has not expired blocks a new
start (SKIPPED_OVERLAP). expires_at = start + max runtime, so a hung job is taken over only after its maximum runtime,
never before. release()/heartbeat() are FENCED by owner: a late finisher whose lease was taken over cannot clobber the
new holder's lease nor report success for it.
"""
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, Optional

import sqlalchemy as sa

from naica.persistence import engine as eng

_TS_FMT = "%Y-%m-%d %H:%M:%S"

MIGRATIONS = [
    """CREATE TABLE IF NOT EXISTS job_leases (
        job_name TEXT PRIMARY KEY, owner TEXT, status TEXT NOT NULL, acquired_at TEXT, heartbeat_at TEXT, expires_at TEXT,
        last_started_at TEXT, last_finished_at TEXT, last_status TEXT, last_error TEXT, last_success_at TEXT,
        last_failure_at TEXT, runs INTEGER NOT NULL DEFAULT 0, overlaps_skipped INTEGER NOT NULL DEFAULT 0)""",
]


def _f(dt: datetime) -> str:
    return dt.strftime(_TS_FMT)


class JobLeaseRepository:
    def __init__(self, engine: Optional[sa.Engine] = None):
        self._engine = engine

    def _tx(self):
        return eng.transaction(self._engine)

    def acquire(self, job: str, max_runtime_s: int, now: Optional[datetime] = None) -> Optional[str]:
        """Returns the owner token, or None if another run holds an unexpired lease."""
        t, now = eng.table("job_leases"), now or datetime.now()
        owner = uuid.uuid4().hex
        values = {"job_name": job, "owner": owner, "status": "RUNNING", "acquired_at": _f(now), "heartbeat_at": _f(now),
                  "expires_at": _f(now + timedelta(seconds=max_runtime_s)), "last_started_at": _f(now), "runs": 1}
        with self._tx() as conn:
            if conn.dialect.name == "postgresql":
                from sqlalchemy.dialects.postgresql import insert
            else:
                from sqlalchemy.dialects.sqlite import insert
            stmt = insert(t).values(**values)
            stmt = stmt.on_conflict_do_update(
                index_elements=["job_name"],
                set_={"owner": owner, "status": "RUNNING", "acquired_at": _f(now), "heartbeat_at": _f(now),
                      "expires_at": values["expires_at"], "last_started_at": _f(now), "runs": t.c.runs + 1},
                where=sa.or_(t.c.status != "RUNNING", t.c.expires_at < _f(now)))
            # RETURNING, not rowcount: with psycopg an INSERT .. ON CONFLICT reports rowcount -1. A row comes back only if we won.
            won = conn.execute(stmt.returning(t.c.owner)).first()
            if won is not None and won.owner == owner:
                return owner
            conn.execute(sa.update(t).where(t.c.job_name == job).values(overlaps_skipped=t.c.overlaps_skipped + 1))
            return None

    def holds(self, job: str, owner: str, now: Optional[datetime] = None) -> bool:
        t = eng.table("job_leases")
        with self._tx() as conn:
            row = conn.execute(sa.select(t.c.owner, t.c.status, t.c.expires_at).where(t.c.job_name == job)).first()
        return bool(row and row.owner == owner and row.status == "RUNNING" and row.expires_at >= _f(now or datetime.now()))

    def heartbeat(self, job: str, owner: str, max_runtime_s: int, now: Optional[datetime] = None) -> bool:
        t, now = eng.table("job_leases"), now or datetime.now()
        with self._tx() as conn:
            return conn.execute(sa.update(t).where(t.c.job_name == job, t.c.owner == owner, t.c.status == "RUNNING")
                                .values(heartbeat_at=_f(now), expires_at=_f(now + timedelta(seconds=max_runtime_s)))).rowcount == 1

    def release(self, job: str, owner: str, status: str, error: Optional[str] = None, now: Optional[datetime] = None) -> bool:
        t, now = eng.table("job_leases"), now or datetime.now()
        vals: Dict[str, Any] = {"status": "IDLE", "last_finished_at": _f(now), "last_status": status, "last_error": error}
        vals["last_success_at" if status == "OK" else "last_failure_at"] = _f(now)
        with self._tx() as conn:
            return conn.execute(sa.update(t).where(t.c.job_name == job, t.c.owner == owner).values(**vals)).rowcount == 1

    def get(self, job: str) -> Optional[Dict[str, Any]]:
        t = eng.table("job_leases")
        with self._tx() as conn:
            row = conn.execute(sa.select(t).where(t.c.job_name == job)).first()
            return dict(row._mapping) if row else None

    def list(self):
        t = eng.table("job_leases")
        with self._tx() as conn:
            return [dict(r._mapping) for r in conn.execute(sa.select(t).order_by(t.c.job_name))]


def guarded_run(job: str, fn, max_runtime_s: int, repo: Optional[JobLeaseRepository] = None,
                now: Optional[datetime] = None) -> Dict[str, Any]:
    """Runs fn(still_held) under a lease. fn must call still_held() before each write phase and stop if it returns False."""
    repo = repo or JobLeaseRepository()
    owner = repo.acquire(job, max_runtime_s, now=now)
    if owner is None:
        return {"job": job, "status": "SKIPPED_OVERLAP"}
    try:
        result = fn(lambda: repo.holds(job, owner))
        held = repo.holds(job, owner)
        repo.release(job, owner, "OK" if held else "LEASE_LOST")
        return {"job": job, "status": "OK" if held else "LEASE_LOST", "result": result}
    except Exception as exc:
        repo.release(job, owner, "FAILED", str(exc)[:300])
        return {"job": job, "status": "FAILED", "error": str(exc)[:300]}

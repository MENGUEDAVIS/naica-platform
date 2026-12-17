"""Assurance persistence (R4 persistence layer, domain 3): provider cache, lifecycle entries, asset identity, evidence conflicts,
advisories + applicability, knowledge gaps, discovery sessions/commands/reports.

Ported from naica.assurance.store with its contracts intact, identical on SQLite and PostgreSQL:
  - nothing here deletes history: "resolutions" set a date, they never remove a row;
  - a provider error never erases the last valid payload (status/error change, the payload stays);
  - JSON columns are stored as text and returned parsed;
  - timestamps are local-naive text from the caller's clock (an explicit `now` can be injected);
  - business logic and cache invalidation stay in the caller (store.py / service.py).
Batch readers (`identities_by_device_ids`, `cache_get_many`) exist so a caller can read N items with one connection.
"""
import json
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

import sqlalchemy as sa

from naica.persistence import engine as eng

_TS_FMT = "%Y-%m-%d %H:%M:%S"
_BATCH = 500


def _now() -> str:
    return datetime.now().strftime(_TS_FMT)


def _j(v: Any) -> str:
    return json.dumps(v, ensure_ascii=False, default=str)


def _load(v: Optional[str], default: Any = None) -> Any:
    if not v:
        return default
    try:
        return json.loads(v)
    except Exception:
        return default


def _d(row) -> Dict[str, Any]:
    return dict(row._mapping)


class AssuranceRepository:
    def __init__(self, engine: Optional[sa.Engine] = None):
        self._engine = engine

    def _tx(self):
        return eng.transaction(self._engine)

    # ------------------------------------------------------------ provider cache (stale-while-revalidate)
    def cache_get(self, provider: str, key: str) -> Optional[Dict[str, Any]]:
        t = eng.table("assurance_cache")
        with self._tx() as c:
            r = c.execute(sa.select(t).where(t.c.provider == provider, t.c.key == key)).first()
        if not r:
            return None
        d = _d(r)
        d["payload"] = _load(d.get("payload"))
        return d

    def cache_get_many(self, provider: str, keys: Iterable[str]) -> Dict[str, Dict[str, Any]]:
        t, ks, out = eng.table("assurance_cache"), sorted({k for k in keys if k}), {}
        with self._tx() as c:
            for i in range(0, len(ks), _BATCH):
                for r in c.execute(sa.select(t).where(t.c.provider == provider, t.c.key.in_(ks[i:i + _BATCH]))):
                    d = _d(r)
                    d["payload"] = _load(d.get("payload"))
                    out[d["key"]] = d
        return out

    def cache_put(self, provider: str, key: str, payload: Any, ttl_s: int, etag: Optional[str] = None, now: Optional[str] = None) -> None:
        t, stamp = eng.table("assurance_cache"), now or _now()
        vals = {"payload": _j(payload), "retrieved_at": stamp, "ttl_s": ttl_s, "status": "ok", "error": None, "etag": etag, "last_attempt_at": stamp}
        with self._tx() as c:
            eng.upsert(c, t, {"provider": provider, "key": key, **vals}, ["provider", "key"], vals)

    def cache_mark_error(self, provider: str, key: str, error: str, now: Optional[str] = None) -> None:
        """An error NEVER erases the last valid value: only status and error change."""
        t, stamp = eng.table("assurance_cache"), now or _now()
        with self._tx() as c:
            n = c.execute(sa.update(t).where(t.c.provider == provider, t.c.key == key)
                          .values(status="stale", error=error[:500], last_attempt_at=stamp)).rowcount
            if n == 0:
                c.execute(sa.insert(t).values(provider=provider, key=key, payload=None, retrieved_at=None, ttl_s=0, status="error",
                                              error=error[:500], last_attempt_at=stamp))

    def cache_summary(self) -> List[Dict[str, Any]]:
        t = eng.table("assurance_cache")
        x = t.alias("x")
        last_error = (sa.select(x.c.error).where(x.c.provider == t.c.provider, x.c.error.is_not(None))
                      .order_by(x.c.last_attempt_at.desc()).limit(1).scalar_subquery())
        stmt = sa.select(t.c.provider, sa.func.count().label("entries"), sa.func.max(t.c.retrieved_at).label("last_success"),
                         sa.func.max(t.c.last_attempt_at).label("last_attempt"),
                         sa.func.sum(sa.case((t.c.status != "ok", 1), else_=0)).label("not_ok"),
                         last_error.label("last_error")).group_by(t.c.provider)
        with self._tx() as c:
            rows = [_d(r) for r in c.execute(stmt)]
        for r in rows:
            r["not_ok"] = None if r["not_ok"] is None else int(r["not_ok"])      # PostgreSQL returns Decimal for SUM
        return rows

    # ------------------------------------------------------------ imported lifecycle entries
    def add_lifecycle_entry(self, scope_kind: str, key: str, dates: Dict[str, Optional[str]], source_label: str, source_url: Optional[str],
                            retrieved_at: str, confidence: Optional[float], entered_by: Optional[str], now: Optional[str] = None) -> int:
        t = eng.table("lifecycle_entries")
        with self._tx() as c:
            return c.execute(sa.insert(t).values(scope_kind=scope_kind, key=key.strip(), dates=_j(dates), source_label=source_label,
                                                 source_url=source_url, retrieved_at=retrieved_at, confidence=confidence,
                                                 entered_by=entered_by, imported_at=now or _now())).inserted_primary_key[0]

    def list_lifecycle_entries(self) -> List[Dict[str, Any]]:
        t = eng.table("lifecycle_entries")
        with self._tx() as c:
            rows = [_d(r) for r in c.execute(sa.select(t).order_by(t.c.id.desc()))]
        for d in rows:
            d["dates"] = _load(d["dates"], {})
        return rows

    # ------------------------------------------------------------ asset identity
    def save_identity(self, device_id: int, identity: Dict[str, Any], now: Optional[str] = None) -> None:
        t = eng.table("asset_identity")
        pid = (identity.get("product") or {}).get("exact_pid") or {}
        sw = identity.get("software") or {}
        vals = {"hostname": identity.get("hostname"), "observed_at": identity.get("observed_at"), "updated_at": now or _now(),
                "identity_state": identity.get("identity_state"), "identity_confidence": identity.get("identity_confidence"),
                "exact_pid": pid.get("value"), "pid_state": pid.get("state"),
                "os_family": (sw.get("os_family") or {}).get("value"), "version_raw": sw.get("version_raw"), "data": _j(identity)}
        with self._tx() as c:
            eng.upsert(c, t, {"device_id": device_id, **vals}, ["device_id"], vals)

    def get_identity(self, device_id: int) -> Optional[Dict[str, Any]]:
        t = eng.table("asset_identity")
        with self._tx() as c:
            r = c.execute(sa.select(t.c.data, t.c.updated_at).where(t.c.device_id == device_id)).first()
        if not r:
            return None
        d = _load(r.data, {})
        d["stored_at"] = r.updated_at
        return d

    def identities_by_device_ids(self, device_ids: Iterable[int]) -> Dict[int, Dict[str, Any]]:
        t, ids, out = eng.table("asset_identity"), list(device_ids), {}
        with self._tx() as c:
            for i in range(0, len(ids), _BATCH):
                for r in c.execute(sa.select(t.c.device_id, t.c.data, t.c.updated_at).where(t.c.device_id.in_(ids[i:i + _BATCH]))):
                    d = _load(r.data, {})
                    d["stored_at"] = r.updated_at
                    out[r.device_id] = d
        return out

    def list_identity_rows(self) -> List[Dict[str, Any]]:
        t = eng.table("asset_identity")
        cols = [t.c[n] for n in ("device_id", "hostname", "observed_at", "identity_state", "identity_confidence", "exact_pid", "pid_state", "os_family", "version_raw")]
        with self._tx() as c:
            return [_d(r) for r in c.execute(sa.select(*cols))]

    # ------------------------------------------------------------ evidence conflicts
    def add_conflict(self, subject: str, field: str, previous: Dict[str, Any], new: Dict[str, Any], note: Optional[str] = None,
                     now: Optional[str] = None) -> int:
        t = eng.table("evidence_conflicts")
        with self._tx() as c:
            dup = c.execute(sa.select(t.c.id).where(t.c.subject == subject, t.c.field == field, t.c.status == "open", t.c.new == _j(new))).first()
            if dup:
                return dup.id
            return c.execute(sa.insert(t).values(subject=subject, field=field, previous=_j(previous), new=_j(new),
                                                 detected_at=now or _now(), status="open", note=note)).inserted_primary_key[0]

    def list_conflicts(self, status: Optional[str] = None, subject: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
        t = eng.table("evidence_conflicts")
        stmt = sa.select(t)
        if status:
            stmt = stmt.where(t.c.status == status)
        if subject:
            stmt = stmt.where(t.c.subject == subject)
        with self._tx() as c:
            rows = [_d(r) for r in c.execute(stmt.order_by(t.c.id.desc()).limit(limit))]
        for d in rows:
            d["previous"], d["new"] = _load(d["previous"]), _load(d["new"])
        return rows

    def set_conflict_status(self, conflict_id: int, status: str, note: Optional[str] = None, now: Optional[str] = None) -> bool:
        t = eng.table("evidence_conflicts")
        vals: Dict[str, Any] = {"status": status}
        if note is not None:
            vals["note"] = note                       # COALESCE(note, existing): a None note keeps the existing one
        if status == "resolved":
            vals["resolved_at"] = now or _now()
        with self._tx() as c:
            return c.execute(sa.update(t).where(t.c.id == conflict_id).values(**vals)).rowcount > 0

    # ------------------------------------------------------------ advisories + applicability
    def save_advisories(self, advisories: Iterable[Dict[str, Any]], now: Optional[str] = None) -> None:
        t, stamp = eng.table("psirt_advisories"), now or _now()
        with self._tx() as c:
            for a in advisories:
                vals = {"os_family": a.get("os_family"), "payload": _j(a), "retrieved_at": stamp}
                eng.upsert(c, t, {"advisory_id": a["advisory_id"], **vals}, ["advisory_id"], vals)

    def get_advisories(self, ids: List[str]) -> Dict[str, Dict[str, Any]]:
        if not ids:
            return {}
        t, out = eng.table("psirt_advisories"), {}
        with self._tx() as c:
            for i in range(0, len(ids), _BATCH):
                for r in c.execute(sa.select(t.c.advisory_id, t.c.payload, t.c.retrieved_at).where(t.c.advisory_id.in_(ids[i:i + _BATCH]))):
                    out[r.advisory_id] = {**_load(r.payload, {}), "retrieved_at": r.retrieved_at}
        return out

    def save_applicability(self, device_id: int, rows: List[Dict[str, Any]], now: Optional[str] = None) -> None:
        t = eng.table("advisory_applicability")
        with self._tx() as c:
            for r in rows:
                vals = {"state": r["state"], "confidence": r["confidence"], "reasons": _j(r["reasons"]), "conditions": _j(r["conditions"]),
                        "installed_version": r.get("installed_version"),
                        "vendor_says_release_affected": None if r.get("vendor_says_release_affected") is None else int(bool(r["vendor_says_release_affected"])),
                        "assessed_at": r.get("assessed_at") or now or _now()}
                eng.upsert(c, t, {"device_id": device_id, "advisory_id": r["advisory_id"], **vals}, ["device_id", "advisory_id"], vals)

    def list_applicability(self, device_id: Optional[int] = None, state: Optional[str] = None) -> List[Dict[str, Any]]:
        t = eng.table("advisory_applicability")
        stmt = sa.select(t)
        if device_id is not None:
            stmt = stmt.where(t.c.device_id == device_id)
        if state:
            stmt = stmt.where(t.c.state == state)
        with self._tx() as c:
            rows = [_d(r) for r in c.execute(stmt)]
        for d in rows:
            d["reasons"], d["conditions"] = _load(d["reasons"], []), _load(d["conditions"], [])
        return rows

    # ------------------------------------------------------------ knowledge gaps
    def sync_gaps(self, site: Optional[str], current: List[Dict[str, Any]], scope_prefix: Optional[str] = None,
                  now: Optional[str] = None) -> Dict[str, int]:
        """Gaps absent from `current` are marked RESOLVED (date set, row kept); new ones are created; persisting ones advance last_seen."""
        t, ts = eng.table("knowledge_gaps"), now or _now()
        keys, new, persisted, resolved = set(), 0, 0, 0
        with self._tx() as c:
            for g in current:
                key = f"{g['code']}|{site or ''}|{g.get('scope', '')}|{g.get('subject', '')}"
                keys.add(key)
                if c.execute(sa.select(t.c.gap_key).where(t.c.gap_key == key)).first() is None:
                    c.execute(sa.insert(t).values(gap_key=key, code=g["code"], site=site, scope=g.get("scope"), subject=g.get("subject"),
                                                  layer=g.get("layer"), message=g.get("message"), impact=g.get("impact"), first_seen=ts, last_seen=ts))
                    new += 1
                else:
                    c.execute(sa.update(t).where(t.c.gap_key == key).values(last_seen=ts, message=g.get("message"), impact=g.get("impact"), resolved_at=None))
                    persisted += 1
            for r in c.execute(sa.select(t.c.gap_key).where(sa.func.coalesce(t.c.site, "") == (site or ""), t.c.resolved_at.is_(None))).all():
                if r.gap_key not in keys:
                    c.execute(sa.update(t).where(t.c.gap_key == r.gap_key).values(resolved_at=ts))
                    resolved += 1
        return {"new": new, "persisting": persisted, "resolved": resolved}

    def list_gaps(self, site: Optional[str] = None, include_resolved: bool = False, subject: Optional[str] = None) -> List[Dict[str, Any]]:
        t = eng.table("knowledge_gaps")
        stmt = sa.select(t)
        if site is not None:
            stmt = stmt.where(t.c.site == site)
        if subject:
            stmt = stmt.where(t.c.subject == subject)
        if not include_resolved:
            stmt = stmt.where(t.c.resolved_at.is_(None))
        with self._tx() as c:
            return [_d(r) for r in c.execute(stmt.order_by(t.c.first_seen.desc()))]

    # ------------------------------------------------------------ discovery
    def create_session(self, session_id: str, mode: str, scope: Dict[str, Any], options: Dict[str, Any], requested_by: Optional[str],
                       now: Optional[str] = None) -> None:
        t = eng.table("discovery_sessions")
        with self._tx() as c:
            c.execute(sa.insert(t).values(id=session_id, created_at=now or _now(), mode=mode, scope=_j(scope), options=_j(options),
                                          status="queued", requested_by=requested_by, progress=_j({"total": 0, "done": 0})))

    def update_session(self, session_id: str, **fields: Any) -> None:
        allowed = {"started_at", "finished_at", "status", "progress"}
        vals = {k: (_j(v) if k == "progress" else v) for k, v in fields.items() if k in allowed}
        if not vals:
            return
        t = eng.table("discovery_sessions")
        with self._tx() as c:
            c.execute(sa.update(t).where(t.c.id == session_id).values(**vals))

    @staticmethod
    def _session(r) -> Dict[str, Any]:
        d = _d(r)
        for k in ("scope", "options", "progress"):
            d[k] = _load(d.get(k), {})
        return d

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        t = eng.table("discovery_sessions")
        with self._tx() as c:
            r = c.execute(sa.select(t).where(t.c.id == session_id)).first()
        return self._session(r) if r else None

    def list_sessions(self, limit: int = 20) -> List[Dict[str, Any]]:
        t = eng.table("discovery_sessions")
        with self._tx() as c:       # one query (the legacy code re-read each session separately)
            return [self._session(r) for r in c.execute(sa.select(t).order_by(t.c.created_at.desc(), t.c.id.desc()).limit(limit))]

    def log_command(self, session_id: str, hostname: str, layer: Optional[int], command: str, variant_index: int, started_at: str,
                    duration_ms: int, status: str, output_bytes: int, error: Optional[str]) -> None:
        t = eng.table("discovery_commands")
        with self._tx() as c:
            c.execute(sa.insert(t).values(session_id=session_id, hostname=hostname, layer=layer, command=command, variant_index=variant_index,
                                          started_at=started_at, duration_ms=duration_ms, status=status, output_bytes=output_bytes,
                                          error=(error or "")[:300] or None))

    def list_commands(self, session_id: str, hostname: Optional[str] = None) -> List[Dict[str, Any]]:
        t = eng.table("discovery_commands")
        stmt = sa.select(t).where(t.c.session_id == session_id)
        if hostname:
            stmt = stmt.where(t.c.hostname == hostname)
        with self._tx() as c:
            return [_d(r) for r in c.execute(stmt.order_by(t.c.id))]

    def save_device_report(self, session_id: str, hostname: str, report: Dict[str, Any], now: Optional[str] = None) -> None:
        t = eng.table("discovery_device_reports")
        vals = {"report": _j(report), "updated_at": now or _now()}
        with self._tx() as c:
            eng.upsert(c, t, {"session_id": session_id, "hostname": hostname, **vals}, ["session_id", "hostname"], vals)

    def get_device_reports(self, session_id: str) -> List[Dict[str, Any]]:
        t = eng.table("discovery_device_reports")
        with self._tx() as c:
            rows = c.execute(sa.select(t.c.hostname, t.c.report).where(t.c.session_id == session_id).order_by(t.c.hostname)).all()
        return [{"hostname": r.hostname, **_load(r.report, {})} for r in rows]

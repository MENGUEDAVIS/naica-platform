"""FROZEN COPY of naica.assurance.store at the start of persistence domain 3 — the behavioural oracle for the repository port. DO NOT EDIT.

Accès base des tables Infrastructure Assurance v4 (voir schema.py). Fonctions courtes, SQL paramétré, sans logique métier.
Rien ici ne supprime d'historique : les « résolutions » posent une date, elles ne retirent pas de ligne.
"""

import json
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

from naica.database import db  # noqa


def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _j(v: Any) -> str:
    return json.dumps(v, ensure_ascii=False, default=str)


def _load(v: Optional[str], default: Any = None) -> Any:
    if not v:
        return default
    try:
        return json.loads(v)
    except Exception:
        return default


# ------------------------------------------------------------------ cache fournisseurs (stale-while-revalidate)

def cache_get(provider: str, key: str) -> Optional[Dict[str, Any]]:
    with db.get_conn() as c:
        r = c.execute("SELECT * FROM assurance_cache WHERE provider=? AND key=?", (provider, key)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["payload"] = _load(d.get("payload"))
    return d


def cache_put(provider: str, key: str, payload: Any, ttl_s: int, etag: Optional[str] = None) -> None:
    with db.get_conn() as c:
        c.execute(
            """INSERT INTO assurance_cache (provider,key,payload,retrieved_at,ttl_s,status,error,etag,last_attempt_at)
               VALUES (?,?,?,?,?,'ok',NULL,?,?)
               ON CONFLICT(provider,key) DO UPDATE SET payload=excluded.payload, retrieved_at=excluded.retrieved_at,
                 ttl_s=excluded.ttl_s, status='ok', error=NULL, etag=excluded.etag, last_attempt_at=excluded.last_attempt_at""",
            (provider, key, _j(payload), now(), ttl_s, etag, now()))


def cache_mark_error(provider: str, key: str, error: str) -> None:
    """Une erreur n'efface JAMAIS la dernière valeur valide : seul le statut et l'erreur changent."""
    with db.get_conn() as c:
        cur = c.execute("UPDATE assurance_cache SET status='stale', error=?, last_attempt_at=? WHERE provider=? AND key=?",
                        (error[:500], now(), provider, key))
        if cur.rowcount == 0:
            c.execute("INSERT INTO assurance_cache (provider,key,payload,retrieved_at,ttl_s,status,error,last_attempt_at) "
                      "VALUES (?,?,NULL,NULL,0,'error',?,?)", (provider, key, error[:500], now()))


def cache_summary() -> List[Dict[str, Any]]:
    with db.get_conn() as c:
        rows = c.execute(
            """SELECT provider, COUNT(*) AS entries, MAX(retrieved_at) AS last_success, MAX(last_attempt_at) AS last_attempt,
                      SUM(CASE WHEN status!='ok' THEN 1 ELSE 0 END) AS not_ok,
                      (SELECT error FROM assurance_cache x WHERE x.provider=a.provider AND x.error IS NOT NULL
                        ORDER BY last_attempt_at DESC LIMIT 1) AS last_error
               FROM assurance_cache a GROUP BY provider""").fetchall()
    return [dict(r) for r in rows]


# ------------------------------------------------------------------ entrées de cycle de vie importées

_LIFECYCLE_ENTRIES_CACHE: Dict[Tuple[str, Optional[str], Optional[str]], List[Dict[str, Any]]] = {}


def clear_lifecycle_cache() -> None:
    _LIFECYCLE_ENTRIES_CACHE.clear()


def _invalidate_device_assurance(device_id: Optional[int]) -> None:
    try:
        from naica.assurance.workspace import clear_assurance_caches
        site = None
        if device_id is not None:
            dev = db.get_device(device_id)
            if dev:
                site = dev.get("site")
        clear_assurance_caches(site=site)
    except Exception:
        pass


def add_lifecycle_entry(scope_kind: str, key: str, dates: Dict[str, Optional[str]], source_label: str,
                        source_url: Optional[str], retrieved_at: str, confidence: Optional[float], entered_by: Optional[str]) -> int:
    clear_lifecycle_cache()
    with db.get_conn() as c:
        cur = c.execute(
            """INSERT INTO lifecycle_entries (scope_kind,key,dates,source_label,source_url,retrieved_at,confidence,entered_by,imported_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (scope_kind, key.strip(), _j(dates), source_label, source_url, retrieved_at, confidence, entered_by, now()))
        return cur.lastrowid


def list_lifecycle_entries(scope_kind: Optional[str] = None, key: Optional[str] = None) -> List[Dict[str, Any]]:
    db_key = str(db.DB_PATH)
    key_up = key.upper() if key else None
    cache_key = (db_key, scope_kind, key_up)
    if cache_key in _LIFECYCLE_ENTRIES_CACHE:
        return [dict(d) for d in _LIFECYCLE_ENTRIES_CACHE[cache_key]]

    all_key = (db_key, None, None)
    if all_key not in _LIFECYCLE_ENTRIES_CACHE:
        with db.get_conn() as c:
            rows = c.execute("SELECT * FROM lifecycle_entries ORDER BY id DESC").fetchall()
        all_rows = []
        for r in rows:
            d = dict(r)
            d["dates"] = _load(d["dates"], {})
            all_rows.append(d)
        _LIFECYCLE_ENTRIES_CACHE[all_key] = all_rows

    base_rows = _LIFECYCLE_ENTRIES_CACHE[all_key]
    out = [
        d for d in base_rows
        if (not scope_kind or d.get("scope_kind") == scope_kind)
        and (not key_up or (d.get("key") or "").upper() == key_up)
    ]
    _LIFECYCLE_ENTRIES_CACHE[cache_key] = out
    return [dict(d) for d in out]


# ------------------------------------------------------------------ identité d'actif

def save_identity(device_id: int, identity: Dict[str, Any]) -> None:
    pid = (identity.get("product") or {}).get("exact_pid") or {}
    sw = identity.get("software") or {}
    with db.get_conn() as c:
        c.execute(
            """INSERT INTO asset_identity (device_id,hostname,observed_at,updated_at,identity_state,identity_confidence,exact_pid,pid_state,os_family,version_raw,data)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(device_id) DO UPDATE SET hostname=excluded.hostname, observed_at=excluded.observed_at, updated_at=excluded.updated_at,
                 identity_state=excluded.identity_state, identity_confidence=excluded.identity_confidence, exact_pid=excluded.exact_pid,
                 pid_state=excluded.pid_state, os_family=excluded.os_family, version_raw=excluded.version_raw, data=excluded.data""",
            (device_id, identity.get("hostname"), identity.get("observed_at"), now(), identity.get("identity_state"),
             identity.get("identity_confidence"), pid.get("value"), pid.get("state"),
             (sw.get("os_family") or {}).get("value"), sw.get("version_raw"), _j(identity)))
    _invalidate_device_assurance(device_id)


def get_identity(device_id: int) -> Optional[Dict[str, Any]]:
    with db.get_conn() as c:
        r = c.execute("SELECT data, updated_at FROM asset_identity WHERE device_id=?", (device_id,)).fetchone()
    if not r:
        return None
    d = _load(r["data"], {})
    d["stored_at"] = r["updated_at"]
    return d


def get_identities_by_device_ids(device_ids: Any) -> Dict[int, Dict[str, Any]]:
    """Récupère l'identité d'un ensemble d'équipements en une seule requête (sans N+1)."""
    if not device_ids:
        return {}
    out: Dict[int, Dict[str, Any]] = {}
    ids = list(device_ids)
    with db.get_conn() as c:
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            marks = ",".join("?" * len(chunk))
            rows = c.execute(
                f"SELECT device_id, data, updated_at FROM asset_identity WHERE device_id IN ({marks})",
                chunk,
            ).fetchall()
            for r in rows:
                d = _load(r["data"], {})
                d["stored_at"] = r["updated_at"]
                out[r["device_id"]] = d
    return out


def list_identity_rows() -> List[Dict[str, Any]]:
    with db.get_conn() as c:
        rows = c.execute("SELECT device_id,hostname,observed_at,identity_state,identity_confidence,exact_pid,pid_state,os_family,version_raw FROM asset_identity").fetchall()
    return [dict(r) for r in rows]


# ------------------------------------------------------------------ conflits de preuve

def add_conflict(subject: str, field: str, previous: Dict[str, Any], new: Dict[str, Any], note: Optional[str] = None) -> int:
    with db.get_conn() as c:
        dup = c.execute("SELECT id FROM evidence_conflicts WHERE subject=? AND field=? AND status='open' AND new=?",
                        (subject, field, _j(new))).fetchone()
        if dup:
            return dup["id"]
        cur = c.execute("INSERT INTO evidence_conflicts (subject,field,previous,new,detected_at,status,note) VALUES (?,?,?,?,?,'open',?)",
                        (subject, field, _j(previous), _j(new), now(), note))
        return cur.lastrowid


def list_conflicts(status: Optional[str] = None, subject: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
    sql, params = "SELECT * FROM evidence_conflicts WHERE 1=1", []
    if status:
        sql += " AND status=?"
        params.append(status)
    if subject:
        sql += " AND subject=?"
        params.append(subject)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with db.get_conn() as c:
        rows = c.execute(sql, params).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["previous"], d["new"] = _load(d["previous"]), _load(d["new"])
        out.append(d)
    return out


def set_conflict_status(conflict_id: int, status: str, note: Optional[str] = None) -> bool:
    with db.get_conn() as c:
        cur = c.execute("UPDATE evidence_conflicts SET status=?, note=COALESCE(?,note), resolved_at=CASE WHEN ?='resolved' THEN ? ELSE resolved_at END WHERE id=?",
                        (status, note, status, now(), conflict_id))
        return cur.rowcount > 0


# ------------------------------------------------------------------ avis + applicabilité

def save_advisories(advisories: Iterable[Dict[str, Any]]) -> None:
    with db.get_conn() as c:
        for a in advisories:
            c.execute(
                """INSERT INTO psirt_advisories (advisory_id,os_family,payload,retrieved_at) VALUES (?,?,?,?)
                   ON CONFLICT(advisory_id) DO UPDATE SET os_family=excluded.os_family, payload=excluded.payload, retrieved_at=excluded.retrieved_at""",
                (a["advisory_id"], a.get("os_family"), _j(a), now()))


def get_advisories(ids: List[str]) -> Dict[str, Dict[str, Any]]:
    if not ids:
        return {}
    with db.get_conn() as c:
        q = ",".join("?" * len(ids))
        rows = c.execute(f"SELECT advisory_id,payload,retrieved_at FROM psirt_advisories WHERE advisory_id IN ({q})", ids).fetchall()
    return {r["advisory_id"]: {**_load(r["payload"], {}), "retrieved_at": r["retrieved_at"]} for r in rows}


def save_applicability(device_id: int, rows: List[Dict[str, Any]]) -> None:
    with db.get_conn() as c:
        for r in rows:
            c.execute(
                """INSERT INTO advisory_applicability (device_id,advisory_id,state,confidence,reasons,conditions,installed_version,vendor_says_release_affected,assessed_at)
                   VALUES (?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(device_id,advisory_id) DO UPDATE SET state=excluded.state, confidence=excluded.confidence, reasons=excluded.reasons,
                     conditions=excluded.conditions, installed_version=excluded.installed_version,
                     vendor_says_release_affected=excluded.vendor_says_release_affected, assessed_at=excluded.assessed_at""",
                (device_id, r["advisory_id"], r["state"], r["confidence"], _j(r["reasons"]), _j(r["conditions"]),
                 r.get("installed_version"), None if r.get("vendor_says_release_affected") is None else int(bool(r["vendor_says_release_affected"])),
                 r.get("assessed_at") or now()))
    _invalidate_device_assurance(device_id)


def list_applicability(device_id: Optional[int] = None, state: Optional[str] = None) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM advisory_applicability WHERE 1=1"
    params: List[Any] = []
    if device_id is not None:
        sql += " AND device_id=?"
        params.append(device_id)
    if state:
        sql += " AND state=?"
        params.append(state)
    with db.get_conn() as c:
        rows = c.execute(sql, params).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["reasons"], d["conditions"] = _load(d["reasons"], []), _load(d["conditions"], [])
        out.append(d)
    return out


# ------------------------------------------------------------------ lacunes de connaissance

def sync_gaps(site: Optional[str], current: List[Dict[str, Any]], scope_prefix: Optional[str] = None) -> Dict[str, int]:
    """Met à jour le registre des lacunes d'un site : les lacunes absentes de `current` sont marquées RÉSOLUES (date posée,
    ligne conservée) ; les nouvelles sont créées ; les persistantes voient leur last_seen avancer."""
    ts = now()
    keys = set()
    new = persisted = 0
    with db.get_conn() as c:
        for g in current:
            key = f"{g['code']}|{site or ''}|{g.get('scope','')}|{g.get('subject','')}"
            keys.add(key)
            r = c.execute("SELECT resolved_at FROM knowledge_gaps WHERE gap_key=?", (key,)).fetchone()
            if r is None:
                c.execute("INSERT INTO knowledge_gaps (gap_key,code,site,scope,subject,layer,message,impact,first_seen,last_seen) VALUES (?,?,?,?,?,?,?,?,?,?)",
                          (key, g["code"], site, g.get("scope"), g.get("subject"), g.get("layer"), g.get("message"), g.get("impact"), ts, ts))
                new += 1
            else:
                c.execute("UPDATE knowledge_gaps SET last_seen=?, message=?, impact=?, resolved_at=NULL WHERE gap_key=?",
                          (ts, g.get("message"), g.get("impact"), key))
                persisted += 1
        rows = c.execute("SELECT gap_key FROM knowledge_gaps WHERE COALESCE(site,'')=? AND resolved_at IS NULL", (site or "",)).fetchall()
        resolved = 0
        for r in rows:
            if r["gap_key"] not in keys:
                c.execute("UPDATE knowledge_gaps SET resolved_at=? WHERE gap_key=?", (ts, r["gap_key"]))
                resolved += 1
    return {"new": new, "persisting": persisted, "resolved": resolved}


def list_gaps(site: Optional[str] = None, include_resolved: bool = False, subject: Optional[str] = None) -> List[Dict[str, Any]]:
    sql, params = "SELECT * FROM knowledge_gaps WHERE 1=1", []
    if site is not None:
        sql += " AND site=?"
        params.append(site)
    if subject:
        sql += " AND subject=?"
        params.append(subject)
    if not include_resolved:
        sql += " AND resolved_at IS NULL"
    sql += " ORDER BY first_seen DESC"
    with db.get_conn() as c:
        return [dict(r) for r in c.execute(sql, params).fetchall()]


# ------------------------------------------------------------------ découverte

def create_session(session_id: str, mode: str, scope: Dict[str, Any], options: Dict[str, Any], requested_by: Optional[str]) -> None:
    with db.get_conn() as c:
        c.execute("INSERT INTO discovery_sessions (id,created_at,mode,scope,options,status,requested_by,progress) VALUES (?,?,?,?,?,'queued',?,?)",
                  (session_id, now(), mode, _j(scope), _j(options), requested_by, _j({"total": 0, "done": 0})))


def update_session(session_id: str, **fields: Any) -> None:
    allowed = {"started_at", "finished_at", "status", "progress"}
    sets, params = [], []
    for k, v in fields.items():
        if k in allowed:
            sets.append(f"{k}=?")
            params.append(_j(v) if k == "progress" else v)
    if not sets:
        return
    params.append(session_id)
    with db.get_conn() as c:
        c.execute(f"UPDATE discovery_sessions SET {', '.join(sets)} WHERE id=?", params)


def get_session(session_id: str) -> Optional[Dict[str, Any]]:
    with db.get_conn() as c:
        r = c.execute("SELECT * FROM discovery_sessions WHERE id=?", (session_id,)).fetchone()
    if not r:
        return None
    d = dict(r)
    for k in ("scope", "options", "progress"):
        d[k] = _load(d.get(k), {})
    return d


def list_sessions(limit: int = 20) -> List[Dict[str, Any]]:
    with db.get_conn() as c:
        rows = c.execute("SELECT id FROM discovery_sessions ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [get_session(r["id"]) for r in rows]


def log_command(session_id: str, hostname: str, layer: Optional[int], command: str, variant_index: int, started_at: str,
                duration_ms: int, status: str, output_bytes: int, error: Optional[str]) -> None:
    with db.get_conn() as c:
        c.execute("INSERT INTO discovery_commands (session_id,hostname,layer,command,variant_index,started_at,duration_ms,status,output_bytes,error) VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (session_id, hostname, layer, command, variant_index, started_at, duration_ms, status, output_bytes, (error or "")[:300] or None))


def list_commands(session_id: str, hostname: Optional[str] = None) -> List[Dict[str, Any]]:
    sql, params = "SELECT * FROM discovery_commands WHERE session_id=?", [session_id]
    if hostname:
        sql += " AND hostname=?"
        params.append(hostname)
    sql += " ORDER BY id"
    with db.get_conn() as c:
        return [dict(r) for r in c.execute(sql, params).fetchall()]


def save_device_report(session_id: str, hostname: str, report: Dict[str, Any]) -> None:
    with db.get_conn() as c:
        c.execute("INSERT INTO discovery_device_reports (session_id,hostname,report,updated_at) VALUES (?,?,?,?) "
                  "ON CONFLICT(session_id,hostname) DO UPDATE SET report=excluded.report, updated_at=excluded.updated_at",
                  (session_id, hostname, _j(report), now()))


def get_device_reports(session_id: str) -> List[Dict[str, Any]]:
    with db.get_conn() as c:
        rows = c.execute("SELECT hostname,report FROM discovery_device_reports WHERE session_id=? ORDER BY hostname", (session_id,)).fetchall()
    return [{"hostname": r["hostname"], **_load(r["report"], {})} for r in rows]

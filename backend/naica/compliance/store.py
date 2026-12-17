"""Persistance des évaluations (état courant + historique des changements d'état), exceptions et suivi des traitements."""

import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from naica.compliance import model as M
from naica.database import db

_TS = "%Y-%m-%d %H:%M:%S"


def _now() -> str:
    return datetime.now().strftime(_TS)


def save_evaluation(device_id: int, ev: M.Evaluation, config_id: Optional[int] = None) -> bool:
    """Un enregistrement COURANT par (équipement, politique) ; une ligne d'historique à chaque changement d'état.
    Retourne True si l'état a changé (ou premier enregistrement)."""
    now = ev.evaluated_at or _now()
    payload = json.dumps([e.to_dict() for e in ev.evidence], ensure_ascii=False)
    with db.get_conn() as c:
        cur = c.execute("SELECT state, state_since FROM policy_evaluations WHERE device_id=? AND policy_id=?",
                        (device_id, ev.policy_id)).fetchone()
        changed = cur is None or cur["state"] != ev.state
        since = now if changed else cur["state_since"]
        c.execute(
            """
            INSERT INTO policy_evaluations (device_id, policy_id, policy_version, evaluator_version, state, reason, evidence,
                                            config_id, stale, details, state_since, evaluated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(device_id, policy_id) DO UPDATE SET policy_version=excluded.policy_version,
              evaluator_version=excluded.evaluator_version, state=excluded.state, reason=excluded.reason,
              evidence=excluded.evidence, config_id=excluded.config_id, stale=excluded.stale, details=excluded.details,
              state_since=excluded.state_since, evaluated_at=excluded.evaluated_at
            """,
            (device_id, ev.policy_id, ev.policy_version, ev.evaluator_version, ev.state, ev.reason, payload, config_id,
             1 if ev.stale else 0, json.dumps(ev.details, ensure_ascii=False, default=str), since, now))
        if changed:
            c.execute("INSERT INTO policy_evaluation_history (device_id, policy_id, state, reason, at) VALUES (?,?,?,?,?)",
                      (device_id, ev.policy_id, ev.state, ev.reason, now))
    return changed


def _row(r) -> Dict[str, Any]:
    d = dict(r)
    d["evidence"] = json.loads(d.get("evidence") or "[]")
    d["details"] = json.loads(d.get("details") or "{}")
    d["stale"] = bool(d.get("stale"))
    return d


def list_current(device_id: Optional[int] = None, policy_id: Optional[str] = None) -> List[Dict[str, Any]]:
    sql = ("SELECT e.*, d.hostname, d.site, d.role FROM policy_evaluations e JOIN devices d ON d.id = e.device_id WHERE 1=1")
    args: List[Any] = []
    if device_id is not None:
        sql += " AND e.device_id = ?"
        args.append(device_id)
    if policy_id:
        sql += " AND e.policy_id = ?"
        args.append(policy_id)
    with db.get_conn() as c:
        return [_row(r) for r in c.execute(sql + " ORDER BY d.site, d.hostname, e.policy_id", args).fetchall()]


def states_at(ts: str) -> Dict[tuple, str]:
    """{(device_id, policy_id): état} tel qu'il était à l'instant `ts` (dernier changement d'état ≤ ts)."""
    with db.get_conn() as c:
        rows = c.execute(
            """
            SELECT h.device_id, h.policy_id, h.state FROM policy_evaluation_history h
            JOIN (SELECT device_id, policy_id, MAX(id) mid FROM policy_evaluation_history WHERE at <= ?
                  GROUP BY device_id, policy_id) m ON m.mid = h.id
            """, (ts,)).fetchall()
    return {(r["device_id"], r["policy_id"]): r["state"] for r in rows}


# ---------------- Exceptions ----------------

def insert_exception(e: M.ComplianceException) -> int:
    with db.get_conn() as c:
        cur = c.execute(
            """INSERT INTO compliance_exceptions (policy_id, scope_type, scope_value, justification, compensating_controls,
                                                  owner, status, approved_by, approved_at, expires_at, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (e.policy_id, e.scope_type, e.scope_value, e.justification, json.dumps(e.compensating_controls, ensure_ascii=False),
             e.owner, e.status, e.approved_by, e.approved_at, e.expires_at, _now()))
        return cur.lastrowid


def update_exception(exc_id: int, **fields: Any) -> None:
    allowed = {"status", "approved_by", "approved_at", "expires_at", "justification", "compensating_controls", "owner"}
    sets, args = [], []
    for k, v in fields.items():
        if k in allowed:
            sets.append(f"{k} = ?")
            args.append(json.dumps(v, ensure_ascii=False) if k == "compensating_controls" else v)
    if sets:
        with db.get_conn() as c:
            c.execute(f"UPDATE compliance_exceptions SET {', '.join(sets)} WHERE id = ?", (*args, exc_id))


def list_exceptions(policy_id: Optional[str] = None, status: Optional[str] = None) -> List[Dict[str, Any]]:
    sql, args = "SELECT * FROM compliance_exceptions WHERE 1=1", []
    if policy_id:
        sql += " AND policy_id = ?"
        args.append(policy_id)
    if status:
        sql += " AND status = ?"
        args.append(status)
    with db.get_conn() as c:
        rows = c.execute(sql + " ORDER BY id DESC", args).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["compensating_controls"] = json.loads(d.get("compensating_controls") or "[]")
        out.append(d)
    return out


# ---------------- Suivi des traitements ----------------

TREATMENT_STATUSES = ("proposed", "planned", "in_progress", "done", "declined")


def set_treatment(policy_id: str, scope_type: str, scope_value: str, option_id: str, status: str,
                  owner: Optional[str] = None, note: Optional[str] = None) -> None:
    if status not in TREATMENT_STATUSES:
        raise ValueError(f"statut de traitement invalide : {status}")
    with db.get_conn() as c:
        c.execute(
            """INSERT INTO compliance_treatments (policy_id, scope_type, scope_value, option_id, status, owner, note, updated_at)
               VALUES (?,?,?,?,?,?,?,?)
               ON CONFLICT(policy_id, scope_type, scope_value) DO UPDATE SET option_id=excluded.option_id, status=excluded.status,
                 owner=excluded.owner, note=excluded.note, updated_at=excluded.updated_at""",
            (policy_id, scope_type, scope_value, option_id, status, owner, note, _now()))


def list_treatments(policy_id: Optional[str] = None) -> List[Dict[str, Any]]:
    with db.get_conn() as c:
        rows = c.execute("SELECT * FROM compliance_treatments WHERE (? IS NULL OR policy_id = ?) ORDER BY updated_at DESC",
                         (policy_id, policy_id)).fetchall()
    return [dict(r) for r in rows]

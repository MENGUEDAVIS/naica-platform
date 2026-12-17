"""Journal « qui a validé quoi » (R4). Append-only : une validation n'est jamais modifiée ni purgée (hors périmètre de rétention).

Une validation = un humain authentifié atteste d'un constat sur un sujet (canal de notification, test sur équipement, lot de
dérive, version déployée...). L'acteur vient TOUJOURS de la session, jamais du corps de la requête.
"""
import json
from datetime import datetime
from typing import Any, Dict, List, Optional

VERDICTS = ("VALIDATED", "REJECTED", "NEEDS_WORK")
SUBJECT_KINDS = ("notification_channel", "device_test", "drift", "release", "outage_analysis", "other")

MIGRATIONS = [
    """CREATE TABLE IF NOT EXISTS validation_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT, subject_kind TEXT NOT NULL, subject_key TEXT NOT NULL,
        verdict TEXT NOT NULL, note TEXT, evidence_json TEXT, actor TEXT NOT NULL, actor_role TEXT, validated_at TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_validation_subject ON validation_records(subject_kind, subject_key, validated_at)",
]


def record(conn, subject_kind: str, subject_key: str, verdict: str, actor: str, actor_role: Optional[str] = None,
           note: Optional[str] = None, evidence: Optional[Dict[str, Any]] = None) -> int:
    if verdict not in VERDICTS:
        raise ValueError("verdict")
    if subject_kind not in SUBJECT_KINDS:
        raise ValueError("subject_kind")
    if not (subject_key or "").strip() or not (actor or "").strip():
        raise ValueError("subject_key/actor")
    cur = conn.execute(
        "INSERT INTO validation_records (subject_kind, subject_key, verdict, note, evidence_json, actor, actor_role, validated_at)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (subject_kind, subject_key.strip(), verdict, note, json.dumps(evidence, ensure_ascii=False, default=str) if evidence else None,
         actor, actor_role, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    return int(cur.lastrowid)


def list_records(conn, subject_kind: Optional[str] = None, subject_key: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
    sql, args = "SELECT * FROM validation_records WHERE 1=1", []
    if subject_kind:
        sql += " AND subject_kind=?"; args.append(subject_kind)
    if subject_key:
        sql += " AND subject_key=?"; args.append(subject_key)
    sql += " ORDER BY validated_at DESC, id DESC LIMIT ?"; args.append(max(1, min(int(limit), 1000)))
    cur = conn.execute(sql, args)
    cols = [c[0] for c in cur.description]
    out = []
    for r in cur.fetchall():
        d = dict(zip(cols, r))
        d["evidence"] = json.loads(d.pop("evidence_json")) if d.get("evidence_json") else None
        d.pop("evidence_json", None)
        out.append(d)
    return out

"""
NAICA CFAO — Operational Event Engine.

Garantit la règle d'or d'invariance d'événements :
"Persist state transitions, not repeated snapshots."

Exemple Gi1/0/24 :
10:00 UP
10:02 DOWN
10:03 DOWN
10:04 DOWN
-> Produit UNE transition UP -> DOWN à 10:02, et zéro événement supplémentaire pour 10:03 et 10:04.
"""

from datetime import datetime, timezone
import json
import sqlite3
from typing import Any, Dict, List, Optional, Tuple


def record_event(
    conn: sqlite3.Connection,
    event_key: str,
    site: str,
    hostname: Optional[str],
    event_type: str,
    current_state: str,
    evidence: Optional[Dict[str, Any]] = None,
    confidence: float = 1.0,
    transition_time: Optional[datetime] = None,
    existing_states: Optional[Dict[str, Tuple[str, str, int]]] = None,
    deferred_updates: Optional[List[Tuple[str, str, str]]] = None,
) -> Optional[Dict[str, Any]]:
    """Enregistre un événement UNIQUEMENT si une transition d'état a eu lieu.

    Retourne le dictionnaire de l'événement inséré, ou None si l'état observé est inchangé.
    """
    now = transition_time or datetime.now()
    now_str = now.strftime("%Y-%m-%d %H:%M:%S")
    evidence_json = json.dumps(evidence or {}, ensure_ascii=False)

    cur = conn.cursor()
    if existing_states is not None:
        row = existing_states.get(event_key)
    else:
        cur.execute(
            "SELECT last_state, last_transition_at, observation_count FROM operational_entity_states WHERE entity_key = ?",
            (event_key,),
        )
        row = cur.fetchone()

    if row is not None:
        last_state = row[0]
        if last_state == current_state:
            # Même état : incrémente le compteur d'observation sans créer de doublon d'événement
            if deferred_updates is not None:
                deferred_updates.append((now_str, evidence_json, event_key))
            else:
                cur.execute(
                    """UPDATE operational_entity_states
                       SET last_observed_at = ?, observation_count = observation_count + 1, evidence_json = ?
                       WHERE entity_key = ?""",
                    (now_str, evidence_json, event_key),
                )
            return None

        # Vraie transition d'état (ex: UP -> DOWN, PASS -> FAIL, fresh -> stale)
        cur.execute(
            """INSERT INTO operational_events
               (event_key, site, hostname, event_type, previous_state, current_state, transition_time, confidence, evidence_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (event_key, site, hostname, event_type, last_state, current_state, now_str, confidence, evidence_json),
        )
        event_id = cur.lastrowid

        cur.execute(
            """UPDATE operational_entity_states
               SET last_state = ?, last_transition_at = ?, last_observed_at = ?,
                   observation_count = observation_count + 1, evidence_json = ?
               WHERE entity_key = ?""",
            (current_state, now_str, now_str, evidence_json, event_key),
        )
        if existing_states is not None:
            existing_states[event_key] = (current_state, now_str, (row[2] or 0) + 1)

        return {
            "id": event_id,
            "event_key": event_key,
            "site": site,
            "hostname": hostname,
            "event_type": event_type,
            "previous_state": last_state,
            "current_state": current_state,
            "transition_time": now_str,
            "confidence": confidence,
            "evidence": evidence or {},
        }

    # Première observation enregistrée
    cur.execute(
        """INSERT INTO operational_entity_states
           (entity_key, site, hostname, event_type, last_state, last_transition_at, last_observed_at, observation_count, evidence_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)""",
        (event_key, site, hostname, event_type, current_state, now_str, now_str, evidence_json),
    )

    # Si l'état initial est un état anormal ou dégradé (DOWN, FAIL, stale, unreachable), on trace la transition initiale
    is_anomaly = current_state.upper() in ("DOWN", "FAIL", "STALE", "UNREACHABLE", "CRITICAL", "HIGH")
    if is_anomaly:
        cur.execute(
            """INSERT INTO operational_events
               (event_key, site, hostname, event_type, previous_state, current_state, transition_time, confidence, evidence_json)
               VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?)""",
            (event_key, site, hostname, event_type, current_state, now_str, confidence, evidence_json),
        )
        event_id = cur.lastrowid
        return {
            "id": event_id,
            "event_key": event_key,
            "site": site,
            "hostname": hostname,
            "event_type": event_type,
            "previous_state": None,
            "current_state": current_state,
            "transition_time": now_str,
            "confidence": confidence,
            "evidence": evidence or {},
        }

    return None


def list_events(
    conn: sqlite3.Connection,
    site: Optional[str] = None,
    hostname: Optional[str] = None,
    event_type: Optional[str] = None,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    """Récupère l'historique chronologique des transitions d'état."""
    query = "SELECT id, event_key, site, hostname, event_type, previous_state, current_state, transition_time, confidence, evidence_json FROM operational_events WHERE 1=1"
    params: List[Any] = []
    if site:
        query += " AND site = ?"
        params.append(site)
    if hostname:
        query += " AND hostname = ?"
        params.append(hostname)
    if event_type:
        query += " AND event_type = ?"
        params.append(event_type)
    query += " ORDER BY transition_time DESC, id DESC LIMIT ?"
    params.append(limit)

    cur = conn.cursor()
    cur.execute(query, params)
    rows = cur.fetchall()

    out = []
    for r in rows:
        ev_json = {}
        if r[9]:
            try:
                ev_json = json.loads(r[9])
            except Exception:
                pass
        out.append({
            "id": r[0],
            "event_key": r[1],
            "site": r[2],
            "hostname": r[3],
            "event_type": r[4],
            "previous_state": r[5],
            "current_state": r[6],
            "transition_time": r[7],
            "confidence": r[8],
            "evidence": ev_json,
        })
    return out

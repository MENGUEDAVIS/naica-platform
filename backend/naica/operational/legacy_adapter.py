"""
Adaptateur d'ingestion des alertes de génération 1 (`alerts`) vers le modèle canonique (RC2 Phase 1).

Les détecteurs historiques (CVE, trafic, dérive de configuration, OpenNMS) écrivent encore dans `alerts`,
qui n'est plus qu'un TAMPON d'ingestion. Ce module projette, de façon IDEMPOTENTE, ces lignes non
acquittées en alertes canoniques `operational_alerts` :

  - empreinte stable `legacy-<sha>` sur (type, équipement, titre) : N lignes identiques = UNE alerte
    dédoublonnée (`occurrence_count`), et non N alertes ;
  - preuve honnête : `evidence_state='legacy_import'`, fraîcheur `unknown` (le détecteur d'origine n'a
    pas fourni de provenance exploitable), confiance du site `UNKNOWN`, raison d'éligibilité explicite ;
  - audit (`operational_audit_log`) et événement `AlertOpened` / `AlertReopened` (outbox) ;
  - l'acquittement/la résolution canonique se répercute sur les lignes d'origine (`is_acked=1`) ;
  - RIEN n'est supprimé ni réécrit dans `alerts` (historique conservé).

Types SUPERSEDED (device_down, console_unreachable, auth_failed) : déjà couverts par la joignabilité
canonique (tri-état, Phase 0) ; les projeter créerait des doublons. Ils restent en historique.
"""

import hashlib
import json
import sqlite3
from datetime import datetime
from typing import Any, Dict, Optional

from naica.database import db
from naica.events.envelope import build_event
from naica.events.outbox import next_aggregate_sequence

SUPERSEDED_TYPES = frozenset({"device_down", "console_unreachable", "auth_failed"})
ACTOR = "adapter:legacy-alerts"

_PRIORITY = {"CRITIQUE": ("CRITICAL", "CRITICAL", 90.0), "HAUTE": ("HIGH", "HAUTE", 70.0)}
_DEFAULT_PRIORITY = ("MEDIUM", "MOYENNE", 40.0)


def _fingerprint(alert_type: str, device_id: Optional[int], title: str) -> str:
    raw = f"legacy::{alert_type}::{device_id or 0}::{(title or '').strip().lower()}"
    return "legacy-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:18]


def _emit(conn: sqlite3.Connection, event_type: str, alert_id: str, site: str, now: str, payload: Dict[str, Any]) -> None:
    from naica.events.outbox import emit_outbox_event
    seq = next_aggregate_sequence(conn, "alert", alert_id)
    ev = build_event(event_type=event_type, aggregate_type="alert", aggregate_id=alert_id, site=site,
                     occurred_at=now, sequence=seq, payload={"alert_id": alert_id, "site": site, **payload})
    try:
        emit_outbox_event(conn, ev)
    except sqlite3.OperationalError as exc:
        if "no such table: assurance_outbox" not in str(exc):
            raise


def _audit(conn, alert_id, action, prev, new, reason, now) -> None:
    conn.execute(
        """INSERT INTO operational_audit_log
           (entity_type, entity_id, action, actor, previous_state, new_state, reason, note, timestamp)
           VALUES ('alert', ?, ?, ?, ?, ?, ?, NULL, ?)""", (alert_id, action, ACTOR, prev, new, reason, now))


def ingest_legacy_alerts(conn: Optional[sqlite3.Connection] = None) -> Dict[str, int]:
    """Projette les alertes `alerts` non acquittées -> `operational_alerts`. Idempotent."""
    def _do(c: sqlite3.Connection) -> Dict[str, int]:
        c.row_factory = sqlite3.Row
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        out = {"created": 0, "deduplicated": 0, "reopened": 0, "skipped_superseded": 0, "acked_back": 0}
        rows = c.execute(
            """SELECT a.id, a.created_at, a.device_id, a.alert_type, a.severity, a.title, a.description,
                      d.hostname, d.role, d.site
               FROM alerts a LEFT JOIN devices d ON d.id = a.device_id
               WHERE a.is_acked = 0 ORDER BY a.id""").fetchall()
        for r in rows:
            atype = (r["alert_type"] or "unknown").strip()
            if atype in SUPERSEDED_TYPES:
                out["skipped_superseded"] += 1
                continue
            fp = _fingerprint(atype, r["device_id"], r["title"])
            site = r["site"] or "Flotte"
            ex = c.execute("SELECT id, status, evidence_payload_json FROM operational_alerts WHERE fingerprint = ?",
                           (fp,)).fetchone()
            if ex is None:
                src, prio, score = _PRIORITY.get((r["severity"] or "").upper(), _DEFAULT_PRIORITY)
                a_id = "ALT-LEG-" + fp[-10:].upper()
                payload = {"source": "legacy_alerts", "legacy_last_id": r["id"], "legacy_alert_type": atype,
                           "legacy_created_at": r["created_at"]}
                c.execute(
                    """INSERT INTO operational_alerts
                       (id, fingerprint, site, device_hostname, device_role, finding_type, target, title, description,
                        source_severity, operational_priority, priority_score, priority_components_json, status,
                        evidence_state, evidence_freshness, site_trust, eligibility_reason,
                        first_seen, last_seen, occurrence_count, evidence_payload_json)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', 'legacy_import', 'unknown', 'UNKNOWN',
                               ?, ?, ?, 1, ?)""",
                    (a_id, fp, site, r["hostname"], r["role"], f"legacy_{atype}", atype, r["title"] or atype,
                     r["description"], src, prio, score,
                     json.dumps({"basis": "legacy_severity_mapping", "legacy_severity": r["severity"]}),
                     "Importé du flux historique `alerts` : sévérité d'origine conservée, preuve et fraîcheur "
                     "non fournies par le détecteur, non réévalué par le moteur d'éligibilité.",
                     r["created_at"] or now, now, json.dumps(payload)))
                _audit(c, a_id, "create", None, "OPEN", "legacy_import", now)
                _emit(c, "AlertOpened", a_id, site, now, {"previous_state": None, "current_state": "OPEN",
                                                          "finding_type": f"legacy_{atype}", "source": "legacy_alerts"})
                out["created"] += 1
                continue
            payload = json.loads(ex["evidence_payload_json"] or "{}")
            if int(payload.get("legacy_last_id", 0)) >= r["id"]:
                continue  # déjà projetée : idempotence
            payload["legacy_last_id"] = r["id"]
            status = ex["status"]
            if status == "RESOLVED":
                c.execute("UPDATE operational_alerts SET status='REOPENED', resolved_at=NULL, resolved_by=NULL, "
                          "resolution_reason=NULL, last_seen=?, occurrence_count=occurrence_count+1, "
                          "evidence_payload_json=?, updated_at=? WHERE id=?", (now, json.dumps(payload), now, ex["id"]))
                _audit(c, ex["id"], "reopen", "RESOLVED", "REOPENED", "legacy_reappeared", now)
                _emit(c, "AlertReopened", ex["id"], site, now, {"previous_state": "RESOLVED", "current_state": "REOPENED"})
                out["reopened"] += 1
            else:
                c.execute("UPDATE operational_alerts SET last_seen=?, occurrence_count=occurrence_count+1, "
                          "evidence_payload_json=?, updated_at=? WHERE id=?", (now, json.dumps(payload), now, ex["id"]))
                out["deduplicated"] += 1

        # Canonique -> historique : une alerte acquittée/résolue n'a plus à rester « non acquittée » dans le tampon.
        for ca in c.execute("""SELECT o.id, o.target, o.title, o.evidence_payload_json, d.id AS device_id
                               FROM operational_alerts o LEFT JOIN devices d ON d.hostname = o.device_hostname
                               WHERE o.fingerprint LIKE 'legacy-%' AND o.status IN ('ACKNOWLEDGED','RESOLVED')""").fetchall():
            last_id = int(json.loads(ca["evidence_payload_json"] or "{}").get("legacy_last_id", 0))
            cur = c.execute(
                """UPDATE alerts SET is_acked = 1, acked_at = ?
                   WHERE is_acked = 0 AND id <= ? AND alert_type = ? AND title = ?
                     AND COALESCE(device_id, 0) = COALESCE(?, 0)""",
                (db._now(), last_id, ca["target"], ca["title"], ca["device_id"]))
            out["acked_back"] += cur.rowcount
        c.commit()
        return out

    if conn is not None:
        return _do(conn)
    with db.get_conn() as c:
        return _do(c)

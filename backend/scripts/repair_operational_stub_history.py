#!/usr/bin/env python3
"""
NAICA — Réparation explicite et auditée de l'historique opérationnel d'un stub d'inventaire invalide.

CONTEXTE (RC2 Phase 0, GAP-004)
  L'évaluation opérationnelle supprimait silencieusement, par nom d'hôte codé en dur
  (CMACADLASW04a), les alertes de joignabilité de ce stub d'inventaire jamais collecté.
  Une suppression cachée dans le runtime efface l'historique et rend tout post-mortem
  impossible. Ce comportement a été retiré du service ; la donnée invalide connue se
  traite ici, EXPLICITEMENT :

    - aucune suppression : les alertes et incidents liés TRANSITENT vers RESOLVED
      (resolution_reason = `invalid_inventory_stub`, resolved_at, resolved_by = acteur) ;
    - une entrée d'audit est écrite pour chaque transition (journal immuable) ;
    - IDEMPOTENT : une seconde exécution ne change rien ;
    - par défaut, REFUSE de s'exécuter sur la base de référence (backend/data/naica.db) :
      travailler sur une COPIE JETABLE. `--allow-live-db` n'existe que pour une opération
      explicitement autorisée, hors périmètre de la Phase 0 (jamais utilisé par ce changement).

USAGE
    python scripts/repair_operational_stub_history.py --db <copie.db> [--hostname CMACADLASW04a] [--apply]

  Sans `--apply` : simulation (liste ce qui serait résolu, n'écrit rien).
"""

import argparse
import os
import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_HOSTNAME = "CMACADLASW04a"
REASON = "invalid_inventory_stub"
ACTOR = "repair:rc2-phase0"
SUMMARY = (
    "Stub d'inventaire jamais collecté (aucune config, modèle ni OS) : l'alerte de joignabilité "
    "ne reflétait aucune panne prouvée. Résolu par réparation explicite ; historique conservé."
)


def _source_db_path() -> Path:
    """Base de référence principale telle que résolue par le harnais (conservée pour compatibilité)."""
    try:
        from naica.operational.harness import resolve_source_cfao_db
        return resolve_source_cfao_db()
    except Exception:
        return (Path(__file__).resolve().parent.parent / "data" / "naica.db").resolve()


def _protected_db_paths() -> list:
    """TOUTES les bases de référence connues (fail-closed).

    `resolve_source_cfao_db()` ne renvoie que le premier candidat existant (deploy/data/naica.db avant
    backend/data/naica.db) : s'y limiter laissait backend/data/naica.db non protégée. On protège donc
    l'union de tous les emplacements de référence et de la base courante de l'application.
    """
    backend = Path(__file__).resolve().parent.parent
    repo = backend.parent
    paths = [backend / "data" / "naica.db", repo / "deploy" / "data" / "naica.db",
             Path("data/naica.db"), Path("backend/data/naica.db"), Path("deploy/data/naica.db")]
    try:
        from naica.operational.harness import resolve_source_cfao_db
        paths.append(resolve_source_cfao_db())
    except Exception:
        pass
    try:
        from naica.database import db as _db
        paths.append(Path(_db.DB_PATH))
    except Exception:
        pass
    env = os.environ.get("NAICA_DB_PATH")
    if env:
        paths.append(Path(env))
    return [p.resolve() for p in paths]


def _is_protected(db_path: Path) -> bool:
    for ref in _protected_db_paths():
        if db_path == ref:
            return True
        try:
            if ref.exists() and db_path.exists() and os.path.samefile(db_path, ref):
                return True
        except OSError:
            return True  # incertitude => refus
    return False


def repair(conn: sqlite3.Connection, hostname: str, apply: bool, actor: str = ACTOR) -> Dict[str, Any]:
    """Transite les alertes/incidents ouverts du stub vers RESOLVED. Retourne un compte rendu."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cur = conn.cursor()
    alerts: List[sqlite3.Row] = cur.execute(
        """SELECT id, status, incident_id FROM operational_alerts
           WHERE device_hostname = ? AND finding_type = 'reachability'
             AND status IN ('OPEN', 'REOPENED', 'ACKNOWLEDGED', 'SUPPRESSED')""",
        (hostname,),
    ).fetchall()
    incidents: List[sqlite3.Row] = cur.execute(
        """SELECT id, status FROM operational_incidents
           WHERE status = 'OPEN' AND (primary_device = ? OR id LIKE ?)""",
        (hostname, f"%{hostname}%"),
    ).fetchall()

    report: Dict[str, Any] = {
        "hostname": hostname, "apply": apply,
        "alerts": [r[0] for r in alerts], "incidents": [r[0] for r in incidents],
    }
    if not apply:
        return report

    for a_id, status, _inc in alerts:
        conn.execute(
            """UPDATE operational_alerts
               SET status = 'RESOLVED', resolved_at = ?, resolved_by = ?, resolution_reason = ?,
                   resolution_note = ?, updated_at = ?
               WHERE id = ?""",
            (now, actor, REASON, SUMMARY, now, a_id),
        )
        conn.execute(
            """INSERT INTO operational_audit_log
               (entity_type, entity_id, action, actor, previous_state, new_state, reason, note, timestamp)
               VALUES ('alert', ?, 'resolve', ?, ?, 'RESOLVED', ?, ?, ?)""",
            (a_id, actor, status, REASON, SUMMARY, now),
        )
    for i_id, status in incidents:
        conn.execute(
            """UPDATE operational_incidents
               SET status = 'RESOLVED', resolved_at = ?, resolution_reason = ?, resolution_summary = ?,
                   updated_at = ?
               WHERE id = ?""",
            (now, REASON, SUMMARY, now, i_id),
        )
        conn.execute(
            """INSERT INTO operational_audit_log
               (entity_type, entity_id, action, actor, previous_state, new_state, reason, note, timestamp)
               VALUES ('incident', ?, 'resolve_incident', ?, ?, 'RESOLVED', ?, ?, ?)""",
            (i_id, actor, status, REASON, SUMMARY, now),
        )
        conn.execute(
            """INSERT OR IGNORE INTO incident_timeline
               (incident_id, timestamp, source, event, state_transition, evidence, confidence)
               VALUES (?, ?, ?, ?, 'OPEN -> RESOLVED', ?, 1.0)""",
            (i_id, now, actor, "Incident résolu par réparation explicite", SUMMARY),
        )
    conn.commit()
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", required=True, help="Chemin de la COPIE JETABLE de la base")
    ap.add_argument("--hostname", default=DEFAULT_HOSTNAME)
    ap.add_argument("--apply", action="store_true", help="Écrire (sinon simulation)")
    ap.add_argument("--allow-live-db", action="store_true",
                    help="Autorise la base de référence (hors Phase 0 ; non utilisé par ce changement)")
    args = ap.parse_args()

    db_path = Path(args.db).resolve()
    if not db_path.exists():
        print(f"Base introuvable : {db_path}", file=sys.stderr)
        return 2
    if _is_protected(db_path) and not args.allow_live_db:
        print("REFUS : la base de référence backend/data/naica.db est en lecture seule. "
              "Travaillez sur une copie jetable (--db <copie>).", file=sys.stderr)
        return 3

    conn = sqlite3.connect(str(db_path))
    try:
        rep = repair(conn, args.hostname, args.apply)
    finally:
        conn.close()
    mode = "APPLIQUÉ" if args.apply else "SIMULATION"
    print(f"[{mode}] {rep['hostname']} : {len(rep['alerts'])} alerte(s), {len(rep['incidents'])} incident(s) -> RESOLVED")
    for x in rep["alerts"] + rep["incidents"]:
        print(f"  - {x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Politique de rétention centralisée (R4.0).

Une seule source de vérité pour les durées : `DEFAULTS`, surchargeable par la section `retention:` de
settings.yaml. Les purges sont :
  - explicites (table, colonne temporelle, durée) ;
  - par LOTS (jamais un DELETE géant qui garde le verrou d'écriture SQLite) ;
  - isolées par table (l'échec d'une table n'empêche pas les suivantes) ;
  - journalisées (table `retention_runs`) pour l'observabilité.

Volontairement HORS périmètre (aucune purge tant qu'un agrégat/rollup n'existe pas) :
compliance_scores, policy_evaluation_history, operational_audit_log, assurance_outbox /
assurance_processed_events, alerts, cve_findings, configs. Voir docs/operations/retention-audit-r4.md.
"""
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

# durées en jours (flows_raw_hours converti)
DEFAULTS: Dict[str, float] = {
    "wan_raw_days": 7,
    "snmp_raw_days": 14,
    "flows_raw_hours": 72,
    "config_observations_days": 90,
    "operational_events_days": 180,
    "discovery_commands_days": 30,
    "fortigate_scans_days": 90,
    "notification_audit_days": 365,
    "sessions_expired_grace_days": 0,
    "executive_snapshots_days": 1825,
    "device_state_events_days": 90,
    # Décision propriétaire : l'historique du chat est conservé 1 mois puis supprimé automatiquement.
    "chat_days": 30,
    # Garde-fous : seuls les événements TERMINÉS (processed) sont purgés ; ni pending, ni failed, ni dead_letter.
    "outbox_processed_days": 90,
    "outbox_ledger_days": 90,
    "compliance_scores_days": 730,
    "policy_evaluation_days": 730,
}

BATCH_ROWS = 5000
MAX_BATCHES_PER_TABLE = 200  # borne de durée d'un passage ; le reste est repris au passage suivant


@dataclass(frozen=True)
class Rule:
    key: str          # clé de configuration
    table: str
    column: str       # colonne temporelle (texte 'YYYY-MM-DD HH:MM:SS' comparable)
    unit: str = "days"
    guard: str = ""   # condition SQL supplémentaire (ET) : ce qui ne la satisfait pas n'est JAMAIS purgé


RULES: List[Rule] = [
    Rule("wan_raw_days", "wan_probes", "probed_at"),
    Rule("snmp_raw_days", "snmp_metrics", "collected_at"),
    Rule("flows_raw_hours", "flows", "collected_at", "hours"),
    Rule("config_observations_days", "config_observations", "observed_at"),
    Rule("operational_events_days", "operational_events", "created_at"),
    Rule("discovery_commands_days", "discovery_commands", "started_at"),
    Rule("fortigate_scans_days", "fortigate_scans", "scanned_at"),
    Rule("notification_audit_days", "notification_audit_log", "sent_at"),
    Rule("sessions_expired_grace_days", "sessions", "expires_at"),
    Rule("executive_snapshots_days", "executive_daily_snapshot", "snapshot_date"),
    Rule("device_state_events_days", "device_state_events", "changed_at"),
    Rule("chat_days", "chat_messages", "created_at"),
    Rule("outbox_processed_days", "assurance_outbox", "recorded_at", guard="processing_status = 'processed'"),
    Rule("outbox_ledger_days", "assurance_processed_events", "processed_at",
         guard="processed_event_id NOT IN (SELECT event_id FROM assurance_outbox)"),
    Rule("compliance_scores_days", "compliance_scores", "scored_at"),
    Rule("policy_evaluation_days", "policy_evaluation_history", "at"),
]
# operational_audit_log, alerts, cve_findings, configs, validation_records : JAMAIS purgés (traçabilité « qui a fait/validé quoi »).
# chat_sessions : les sessions VIDES et plus anciennes que la fenêtre sont retirées après les messages (voir _purge_empty_chat_sessions).


def load_policy(raw_settings: Optional[Dict[str, Any]] = None) -> Dict[str, float]:
    """DEFAULTS + surcharges de `retention:`. Valeur invalide ou <= 0 (hors grace) => défaut conservé."""
    policy = dict(DEFAULTS)
    section = (raw_settings or {}).get("retention") or {}
    for key, default in DEFAULTS.items():
        if key in section:
            try:
                value = float(section[key])
            except (TypeError, ValueError):
                continue
            if value > 0 or (key == "sessions_expired_grace_days" and value >= 0):
                policy[key] = value
    return policy


def cutoff_for(rule: Rule, policy: Dict[str, float], now: datetime) -> str:
    amount = policy[rule.key]
    delta = timedelta(hours=amount) if rule.unit == "hours" else timedelta(days=amount)
    return (now - delta).strftime("%Y-%m-%d %H:%M:%S")


# NB : un identifiant entre guillemets doubles inexistant est lu par SQLite comme un LITTÉRAL texte (purge
# silencieusement fausse) ; les colonnes sont donc citées par backticks, qui lèvent une erreur si absentes.
def _purge_table(conn: sqlite3.Connection, rule: Rule, cutoff: str, batch: int, max_batches: int) -> int:
    from naica.database import db
    if not db.table_exists(conn, rule.table):
        return 0
    is_pg = db.is_pg_conn(conn)
    row_id_col = "ctid" if is_pg else "rowid"
    col_ref = f'"{rule.column}"' if is_pg else f'`{rule.column}`'
    deleted = 0
    for _ in range(max_batches):
        cur = conn.execute(
            f'DELETE FROM "{rule.table}" WHERE {row_id_col} IN '
            f'(SELECT {row_id_col} FROM "{rule.table}" WHERE {col_ref} < ?' + (f' AND ({rule.guard})' if rule.guard else '') + ' LIMIT ?)',
            (cutoff, batch))
        conn.commit()  # libère le verrou d'écriture entre deux lots
        deleted += cur.rowcount
        if cur.rowcount < batch:
            break
    return deleted


def _purge_empty_chat_sessions(conn: sqlite3.Connection, cutoff: str) -> int:
    """Retire les sessions de chat plus vieilles que la fenêtre ET sans aucun message (une session active est intacte)."""
    from naica.database import db
    if not db.table_exists(conn, "chat_sessions"):
        return 0
    cur = conn.execute("DELETE FROM chat_sessions WHERE created_at < ? "
                       "AND NOT EXISTS (SELECT 1 FROM chat_messages m WHERE m.session_id = chat_sessions.id)", (cutoff,))
    conn.commit()
    return cur.rowcount


# Politique de rétention et d'auto-acquittement par type d'alerte (hygiène opérationnelle).
# auto_ack_hours = None => alerte structurelle : JAMAIS auto-acquittée (traitement humain requis).
# purge_acked_days = None => jamais purgée.
ALERT_RETENTION_POLICY: Dict[str, Dict[str, Optional[int]]] = {
    "icmp_packet_loss":            {"auto_ack_hours": 24,   "purge_acked_days": 30},
    "site_outage_recovered":       {"auto_ack_hours": 48,   "purge_acked_days": 60},
    "opennms":                     {"auto_ack_hours": 48,   "purge_acked_days": 60},
    "topology_drift":              {"auto_ack_hours": 48,   "purge_acked_days": 60},
    "cdp_disabled_global":         {"auto_ack_hours": 48,   "purge_acked_days": 60},
    "traffic":                     {"auto_ack_hours": 168,  "purge_acked_days": 60},
    "cve":                         {"auto_ack_hours": 168,  "purge_acked_days": 60},
    "stp_tcn_storm":               {"auto_ack_hours": 168,  "purge_acked_days": 90},
    "interface_errors_cli":        {"auto_ack_hours": 168,  "purge_acked_days": 90},
    "link_buffer_exhaustion":      {"auto_ack_hours": 168,  "purge_acked_days": 90},
    "link_bottleneck_fastethernet":{"auto_ack_hours": 168,  "purge_acked_days": 90},
    "config_drift":                {"auto_ack_hours": 720,  "purge_acked_days": 180},
    # Alertes structurelles critiques : jamais auto-acquittées tant que non résolues par l'équipe.
    "stp_root_mismatch":           {"auto_ack_hours": None, "purge_acked_days": 180},
    "stp_uplinkfast_core":         {"auto_ack_hours": None, "purge_acked_days": 180},
    "stp_port_blocked":            {"auto_ack_hours": None, "purge_acked_days": 180},
    "link_hardware_degradation":   {"auto_ack_hours": None, "purge_acked_days": 180},
    "link_duplex_mismatch":        {"auto_ack_hours": None, "purge_acked_days": 180},
    "rogue_l2_device_detected":    {"auto_ack_hours": None, "purge_acked_days": 180},
    "auth_failed":                 {"auto_ack_hours": None, "purge_acked_days": 180},
}


def apply_alert_retention(
    conn: Any,
    now: Optional[datetime] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Applique la politique d'auto-acquittement et de purge par type d'alerte (SQLite + PostgreSQL)."""
    from naica.database import db
    now = now or datetime.now()
    now_str = now.strftime("%Y-%m-%d %H:%M:%S")
    if not db.table_exists(conn, "alerts"):
        return {"acked": 0, "purged": 0, "by_type": {}}

    acked_total = 0
    purged_total = 0
    by_type: Dict[str, Dict[str, int]] = {}

    # 1. Auto-acquittement des alertes sur équipements retirés (role='retired') ou revenus en ligne/joignables
    has_devices = db.table_exists(conn, "devices")
    if has_devices:
        for label, sql in (
            ("retired_devices",
             "SELECT id FROM alerts WHERE COALESCE(is_acked, 0) = 0 AND device_id IN (SELECT id FROM devices WHERE role = 'retired')"),
            ("recovered_device_down",
             "SELECT id FROM alerts WHERE COALESCE(is_acked, 0) = 0 AND alert_type = 'device_down' AND device_id IN (SELECT id FROM devices WHERE is_online = 1)"),
            ("recovered_console",
             "SELECT id FROM alerts WHERE COALESCE(is_acked, 0) = 0 AND alert_type = 'console_unreachable' AND device_id IN (SELECT id FROM devices WHERE is_reachable = 1)"),
        ):
            ids = [r[0] for r in conn.execute(sql).fetchall()]
            if ids and not dry_run:
                placeholders = ",".join("?" for _ in ids)
                conn.execute(
                    f"UPDATE alerts SET is_acked = 1, acked_at = ? WHERE id IN ({placeholders})",
                    (now_str, *ids),
                )
            by_type[label] = {"acked": len(ids), "purged": 0}
            acked_total += len(ids)

    # 2. Politique par type d'alerte (auto-acquittement + purge des anciennes alertes déjà acquittées)
    for alert_type, spec in ALERT_RETENTION_POLICY.items():
        n_ack = 0
        n_purge = 0
        ack_h = spec.get("auto_ack_hours")
        if ack_h is not None:
            cutoff_ack = (now - timedelta(hours=ack_h)).strftime("%Y-%m-%d %H:%M:%S")
            if dry_run:
                n_ack = conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE alert_type = ? AND COALESCE(is_acked, 0) = 0 AND created_at < ?",
                    (alert_type, cutoff_ack),
                ).fetchone()[0]
            else:
                cur = conn.execute(
                    "UPDATE alerts SET is_acked = 1, acked_at = ? WHERE alert_type = ? AND COALESCE(is_acked, 0) = 0 AND created_at < ?",
                    (now_str, alert_type, cutoff_ack),
                )
                n_ack = cur.rowcount or 0
        purge_d = spec.get("purge_acked_days")
        if purge_d is not None:
            cutoff_purge = (now - timedelta(days=purge_d)).strftime("%Y-%m-%d %H:%M:%S")
            if dry_run:
                n_purge = conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE alert_type = ? AND is_acked = 1 AND created_at < ?",
                    (alert_type, cutoff_purge),
                ).fetchone()[0]
            else:
                cur = conn.execute(
                    "DELETE FROM alerts WHERE alert_type = ? AND is_acked = 1 AND created_at < ?",
                    (alert_type, cutoff_purge),
                )
                n_purge = cur.rowcount or 0
        if n_ack or n_purge:
            by_type[alert_type] = {"acked": n_ack, "purged": n_purge}
            acked_total += n_ack
            purged_total += n_purge

    if not dry_run:
        conn.commit()
    return {"acked": acked_total, "purged": purged_total, "by_type": by_type}


def run_retention(conn: sqlite3.Connection, policy: Optional[Dict[str, float]] = None,
                  now: Optional[datetime] = None, batch: int = BATCH_ROWS,
                  max_batches: int = MAX_BATCHES_PER_TABLE, dry_run: bool = False) -> Dict[str, Any]:
    """Applique la politique. `dry_run` compte sans supprimer. Une table en échec n'arrête pas les autres."""
    policy = policy or dict(DEFAULTS)
    now = now or datetime.now()
    started = time.time()
    results: Dict[str, Any] = {}
    for rule in RULES:
        cutoff = cutoff_for(rule, policy, now)
        t0 = time.time()
        try:
            if dry_run:
                from naica.database import db
                exists = db.table_exists(conn, rule.table)
                col_ref = f'"{rule.column}"' if db.is_pg_conn(conn) else f'`{rule.column}`'
                n = conn.execute(f'SELECT COUNT(*) FROM "{rule.table}" WHERE {col_ref} < ?' + (f' AND ({rule.guard})' if rule.guard else ''),
                                 (cutoff,)).fetchone()[0] if exists else 0
            else:
                n = _purge_table(conn, rule, cutoff, batch, max_batches)
            results[rule.table] = {"deleted": n, "cutoff": cutoff, "status": "dry_run" if dry_run else "ok",
                                   "seconds": round(time.time() - t0, 3)}
            if rule.table == "chat_messages" and not dry_run:
                n2 = _purge_empty_chat_sessions(conn, cutoff)
                results["chat_sessions"] = {"deleted": n2, "cutoff": cutoff, "status": "ok", "seconds": 0.0}
        except Exception as exc:  # isolation : la table suivante est quand même traitée
            conn.rollback()
            results[rule.table] = {"deleted": 0, "cutoff": cutoff, "status": "error", "error": str(exc)[:200],
                                   "seconds": round(time.time() - t0, 3)}
    try:
        alerts_res = apply_alert_retention(conn, now=now, dry_run=dry_run)
    except Exception as exc:
        conn.rollback()
        alerts_res = {"acked": 0, "purged": 0, "error": str(exc)[:200], "by_type": {}}
    summary = {"ran_at": now.strftime("%Y-%m-%d %H:%M:%S"), "dry_run": dry_run,
               "total_deleted": sum(r["deleted"] for r in results.values()),
               "alerts_retention": alerts_res,
               "errors": sum(1 for r in results.values() if r["status"] == "error"),
               "seconds": round(time.time() - started, 3), "tables": results}
    if not dry_run:
        _record(conn, summary)
    return summary


def _record(conn: sqlite3.Connection, summary: Dict[str, Any]) -> None:
    """Journal d'observabilité. Absence de table (schéma non prêt) => pas d'écriture, pas de création."""
    from naica.database import db
    if not db.table_exists(conn, "retention_runs"):
        return
    for table, r in summary["tables"].items():
        conn.execute("INSERT INTO retention_runs (ran_at, table_name, rows_deleted, cutoff, status, error, seconds) "
                     "VALUES (?,?,?,?,?,?,?)",
                     (summary["ran_at"], table, r["deleted"], r["cutoff"], r["status"], r.get("error"), r["seconds"]))
    conn.commit()


MIGRATIONS = [
    """CREATE TABLE IF NOT EXISTS retention_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ran_at TEXT NOT NULL, table_name TEXT NOT NULL,
        rows_deleted INTEGER NOT NULL, cutoff TEXT, status TEXT NOT NULL, error TEXT, seconds REAL)""",
    "CREATE INDEX IF NOT EXISTS idx_retention_runs_time ON retention_runs(ran_at, table_name)",
]

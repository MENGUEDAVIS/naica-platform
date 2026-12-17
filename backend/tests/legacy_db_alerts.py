"""FROZEN extraction of the legacy `alerts` write functions of naica.database.db at the start of persistence domain 4b - the behavioural
oracle for the repository port. Extracted programmatically, never edited by hand. DO NOT EDIT."""
from typing import Any, Dict, List, Optional

from naica.database.db import get_conn, _now


def insert_alert(device_id: Optional[int], alert_type: str, severity: str, title: str,
                 description: str, remediation: str = "", llm_analysis: str = "") -> int:
    """Insère une alerte legacy (tampon d'ingestion `alerts`) avec dédoublonnage anti-spam.

    DEDUP (ici) = même événement répété. Distinct de la CORRÉLATION opérationnelle
    (naica.operational.correlation) = événements différents rattachés à un même incident.

    Doublon : une alerte NON acquittée (is_acked = 0) existe déjà avec
      - même (device_id, alert_type) si device_id est renseigné ;
      - sinon même (alert_type, title).
    Il n'y a pas de fenêtre temporelle : l'alerte reste « active » jusqu'à son acquittement.
    Fusionné (mis à jour sur l'alerte existante) : title, description, severity, remediation, created_at.
    Préservé : id (retourné), device_id, alert_type, llm_analysis, état d'acquittement.
    """
    with get_conn() as conn:
        now_val = _now()
        if device_id is not None:
            cur = conn.execute(
                """
                SELECT id FROM alerts
                WHERE device_id = ? AND alert_type = ? AND is_acked = 0
                ORDER BY id DESC LIMIT 1
                """,
                (device_id, alert_type),
            )
        else:
            cur = conn.execute(
                """
                SELECT id FROM alerts
                WHERE alert_type = ? AND title = ? AND is_acked = 0
                ORDER BY id DESC LIMIT 1
                """,
                (alert_type, title),
            )
        row = cur.fetchone()
        if row:
            conn.execute(
                """
                UPDATE alerts
                SET title = ?, description = ?, severity = ?, remediation = ?, created_at = ?
                WHERE id = ?
                """,
                (title, description, severity, remediation or "", now_val, row[0]),
            )
            return row[0]
        cur = conn.execute(
            """
            INSERT INTO alerts (device_id, created_at, alert_type, severity, title, description, remediation, llm_analysis)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (device_id, now_val, alert_type, severity, title, description, remediation, llm_analysis),
        )
        return cur.lastrowid

def cleanup_alert_spam() -> int:
    """Acquitte et compacte les alertes historiques en doublon dans la table alerts."""
    with get_conn() as conn:
        cur = conn.execute(
            """
            UPDATE alerts
            SET is_acked = 1, acked_at = ?
            WHERE is_acked = 0 AND id NOT IN (
                SELECT MAX(id) FROM alerts
                WHERE is_acked = 0
                GROUP BY device_id, alert_type
            )
            """,
            (_now(),),
        )
        return cur.rowcount

def has_active_alert(title: str, device_id: Optional[int] = None) -> bool:
    """True si une alerte non acquittée porte déjà ce titre (anti-spam des détecteurs)."""
    sql = "SELECT 1 FROM alerts WHERE is_acked = 0 AND title = ?"
    params: List[Any] = [title]
    if device_id is not None:
        sql += " AND device_id = ?"
        params.append(device_id)
    with get_conn() as conn:
        return conn.execute(sql + " LIMIT 1", params).fetchone() is not None

def ack_alert(alert_id: int) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE alerts SET is_acked = 1, acked_at = ? WHERE id = ?",
            (_now(), alert_id),
        )

def mark_alert_notified(alert_id: Any, mail: bool = False, teams: bool = False) -> None:
    """Marque l'alerte canonique (id `ALT-…`) ; un id numérique désigne une ligne historique `alerts`."""
    table = "operational_alerts" if isinstance(alert_id, str) and not alert_id.isdigit() else "alerts"
    with get_conn() as conn:
        if mail:
            conn.execute(f"UPDATE {table} SET notified_mail = 1 WHERE id = ?", (alert_id,))
        if teams:
            conn.execute(f"UPDATE {table} SET notified_teams = 1 WHERE id = ?", (alert_id,))

def mark_device_reachable(device_id: int) -> None:
    with get_conn() as conn:
        now_val = _now()
        conn.execute(
            "UPDATE devices SET is_reachable = 1, is_online = 1, last_seen = ? WHERE id = ?",
            (now_val, device_id),
        )
        # Rétablissement : acquitte automatiquement les alertes de déconnexion/authentification
        conn.execute(
            """
            UPDATE alerts SET is_acked = 1, acked_at = ?
            WHERE device_id = ? AND alert_type IN ('device_down', 'auth_failed', 'console_unreachable') AND is_acked = 0
            """,
            (now_val, device_id),
        )

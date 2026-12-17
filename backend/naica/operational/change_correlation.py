"""
NAICA CFAO — Configuration Change Correlation Model.

Garantit la conformité à la règle :
"Correlate alerts with recent configuration changes when possible.
Show:
    possible_recent_change_correlation = true
not:
    root_cause = configuration change
unless evidence proves causality."
"""

from datetime import datetime, timedelta
import json
import sqlite3
from typing import Any, Dict, Optional


def preload_site_recent_changes(
    conn: sqlite3.Connection,
    site_name: str,
    alert_time: Optional[datetime] = None,
    window_hours: int = 2,
) -> Dict[str, Dict[str, Any]]:
    """Précharge en une seule requête les changements récents (config_diffs et config_observations) pour tous les équipements d'un site."""
    now = alert_time or datetime.now()
    cutoff = (now - timedelta(hours=window_hours)).strftime("%Y-%m-%d %H:%M:%S")
    cur = conn.cursor()
    by_host: Dict[str, Dict[str, Any]] = {}
    try:
        cur.execute(
            """
            SELECT 'diff' AS src, d.hostname, cd.detected_at AS ts, cd.affected_sections AS col1, cd.severity AS col2
            FROM config_diffs cd
            JOIN devices d ON d.id = cd.device_id
            WHERE d.site = ? AND cd.detected_at >= ?
            UNION ALL
            SELECT 'obs' AS src, d.hostname, co.observed_at AS ts, co.kind AS col1, NULL AS col2
            FROM config_observations co
            JOIN devices d ON d.id = co.device_id
            WHERE d.site = ? AND co.observed_at >= ? AND co.kind IN ('new', 'reverted')
            ORDER BY ts DESC
            """,
            (site_name, cutoff, site_name, cutoff),
        )
        for src, hname, ts, col1, col2 in cur.fetchall():
            if not hname:
                continue
            entry = by_host.setdefault(hname, {})
            if src == "diff" and "diff" not in entry:
                entry["diff"] = (ts, col1, col2)
            elif src == "obs" and "obs" not in entry:
                entry["obs"] = (ts, col1)
    except Exception:
        pass
    return by_host


def check_recent_change_correlation(
    conn: sqlite3.Connection,
    device_hostname: Optional[str],
    alert_time: Optional[datetime] = None,
    window_hours: int = 2,
    preloaded: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Vérifie si un changement de configuration a été observé sur l'équipement dans la fenêtre récente."""
    if not device_hostname:
        return {"possible_recent_change_correlation": False, "details": "Aucun équipement cible spécifié"}

    if preloaded is not None:
        host_changes = preloaded.get(device_hostname, {})
        diff_row = host_changes.get("diff")
        obs_row = host_changes.get("obs")
    else:
        now = alert_time or datetime.now()
        cutoff = (now - timedelta(hours=window_hours)).strftime("%Y-%m-%d %H:%M:%S")

        cur = conn.cursor()
        # 1. Vérifier dans config_diffs
        cur.execute(
            """SELECT cd.detected_at, cd.affected_sections, cd.severity
               FROM config_diffs cd
               JOIN devices d ON d.id = cd.device_id
               WHERE d.hostname = ? AND cd.detected_at >= ?
               ORDER BY cd.detected_at DESC LIMIT 1""",
            (device_hostname, cutoff),
        )
        diff_row = cur.fetchone()
        obs_row = None
        if not diff_row:
            try:
                cur.execute(
                    """SELECT co.observed_at, co.kind
                       FROM config_observations co
                       JOIN devices d ON d.id = co.device_id
                       WHERE d.hostname = ? AND co.observed_at >= ? AND co.kind IN ('new', 'reverted')
                       ORDER BY co.observed_at DESC LIMIT 1""",
                    (device_hostname, cutoff),
                )
                obs_row = cur.fetchone()
            except Exception:
                obs_row = None

    if diff_row:
        sections = []
        if diff_row[1]:
            try:
                sections = json.loads(diff_row[1])
            except Exception:
                sections = [str(diff_row[1])]
        return {
            "possible_recent_change_correlation": True,
            "change_detected_at": diff_row[0],
            "affected_sections": sections,
            "change_severity": diff_row[2],
            "details": (
                f"Modification de configuration observée le {diff_row[0]} "
                f"(sections affectées : {', '.join(sections) if sections else 'général'}). "
                "Corrélation temporelle possible — causalité non démontrée."
            ),
        }

    if obs_row:
        return {
            "possible_recent_change_correlation": True,
            "change_detected_at": obs_row[0],
            "affected_sections": ["running_config"],
            "details": f"Nouvelle version de configuration collectée à {obs_row[0]} ({obs_row[1]}).",
        }

    return {
        "possible_recent_change_correlation": False,
        "details": f"Aucune modification de configuration observée sur {device_hostname} dans les {window_hours}h précédentes.",
    }

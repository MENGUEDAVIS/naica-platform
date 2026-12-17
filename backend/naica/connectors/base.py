"""Socle commun des connecteurs externes NAICA (lecture seule sur les outils tiers).

Règles de sécurité et de vérité :
  - Aucun secret ou jeton n'est jamais journalisé ni renvoyé dans une erreur ou réponse API.
  - Les secrets `VAULT:<clé>` sont résolus via `config.vault.Vault(read_only=True).resolve(...)`
    avec repli gracieux (jamais d'exception non contrôlée ni de génération de clé).
  - Les données synchronisées depuis NetBox, Zabbix ou PRTG vivent dans des tables dédiées
    (`connector_sync_runs`, `external_inventory_items`, `external_alerts`) et n'écrasent JAMAIS
    les faits mesurés par NAICA (`devices`, `configs`, `alerts`, etc.).
  - Sous pytest (`PYTEST_CURRENT_TEST`), tout appel réseau réel est bloqué sauf si un client
    mock (`http` / `session`) est explicitement injecté ou si `NAICA_ALLOW_TEST_NETWORK=1`.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

_TS_FMT = "%Y-%m-%d %H:%M:%S"

CONNECTOR_DDL = [
    """CREATE TABLE IF NOT EXISTS connector_sync_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        connector TEXT NOT NULL,
        action TEXT NOT NULL,
        status TEXT NOT NULL,
        started_at TEXT NOT NULL,
        finished_at TEXT,
        items_fetched INTEGER DEFAULT 0,
        items_matched INTEGER DEFAULT 0,
        details_json TEXT,
        error TEXT,
        actor TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS external_inventory_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source TEXT NOT NULL,
        external_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        name TEXT,
        ip TEXT,
        site TEXT,
        role TEXT,
        status TEXT,
        raw_json TEXT,
        matched_device_id INTEGER,
        synced_at TEXT NOT NULL,
        UNIQUE(source, external_id, kind)
    )""",
    """CREATE TABLE IF NOT EXISTS external_alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source TEXT NOT NULL,
        external_id TEXT NOT NULL,
        severity TEXT NOT NULL,
        title TEXT NOT NULL,
        host TEXT,
        ip TEXT,
        site TEXT,
        status TEXT NOT NULL DEFAULT 'OPEN',
        matched_device_id INTEGER,
        first_seen TEXT,
        last_seen TEXT NOT NULL,
        raw_json TEXT,
        UNIQUE(source, external_id)
    )""",
]

_SECRET_PATTERN = re.compile(
    r"(Authorization|Token|Bearer|App-Token|Session-Token|user_token|apitoken|passhash|apiKey|password|secret|auth)"
    r"(\s*[:=]\s*)"
    r"([^\s,;&\"'\}\]]+)",
    re.IGNORECASE,
)


def now_ts() -> str:
    """Horodatage local naïf canonique NAICA (`YYYY-MM-DD HH:MM:SS`)."""
    return datetime.now().strftime(_TS_FMT)


def ensure_connector_tables(conn: sqlite3.Connection) -> None:
    """Crée de manière idempotente les tables connecteurs (alignées migration 0022)."""
    for ddl in CONNECTOR_DDL:
        conn.execute(ddl)
    conn.commit()


def resolve_secret(val: Optional[str], fallback_vault_key: Optional[str] = None) -> str:
    """Résout une valeur éventuellement référencée `VAULT:...` via le coffre en lecture seule.

    Ne lève jamais d'exception et ne crée jamais de fichier de clé. Retourne `""` si absent ou illisible.
    """
    raw = (val or "").strip() if isinstance(val, str) else ""
    if raw.startswith("VAULT:"):
        try:
            from config.vault import Vault
            resolved = Vault(read_only=True).resolve(raw)
            if isinstance(resolved, str) and not resolved.startswith("VAULT:"):
                return resolved.strip()
        except Exception:
            return ""
        return ""
    if raw:
        return raw
    if fallback_vault_key:
        try:
            from config.vault import Vault
            resolved = Vault(read_only=True).resolve(f"VAULT:{fallback_vault_key}")
            if isinstance(resolved, str) and not resolved.startswith("VAULT:"):
                return resolved.strip()
        except Exception:
            return ""
    return ""


def sanitize_text(text: Any, secrets: Optional[Iterable[Optional[str]]] = None) -> str:
    """Masque tout secret connu et tout motif d'en-tête/paramètre sensible dans un texte."""
    if text is None:
        return ""
    out = str(text)
    if secrets:
        for secret in secrets:
            if secret and isinstance(secret, str) and len(secret) > 3:
                out = out.replace(secret, "[REDACTED]")
    out = _SECRET_PATTERN.sub(r"\1\2[REDACTED]", out)
    return out


def is_network_blocked(http: Any = None, session: Any = None) -> bool:
    """Vrai si l'environnement de test interdit un appel réseau réel non mocké."""
    if http is not None or session is not None:
        return False
    if "PYTEST_CURRENT_TEST" in os.environ and not os.environ.get("NAICA_ALLOW_TEST_NETWORK"):
        return True
    return False


def get_connector_config(name: str, settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Charge la sous-configuration d'un connecteur depuis `settings.yaml` (ou dict fourni)."""
    if settings is None:
        try:
            from config.loader import load_settings
            st = load_settings().raw() or {}
        except Exception:
            st = {}
    else:
        st = settings or {}

    connectors = st.get("connectors") or {}
    cfg = dict(connectors.get(name) or {})

    if name == "glpi" and not cfg:
        cfg = dict((st.get("notifications") or {}).get("glpi") or {})
    elif name == "nvd" and not cfg:
        cfg = dict((st.get("watch") or {}).get("nvd") or {})
    return cfg


def record_sync_run(
    conn: sqlite3.Connection,
    connector: str,
    action: str,
    status: str,
    *,
    started_at: Optional[str] = None,
    finished_at: Optional[str] = None,
    items_fetched: int = 0,
    items_matched: int = 0,
    details: Optional[Dict[str, Any]] = None,
    error: Optional[str] = None,
    actor: str = "admin",
) -> int:
    """Enregistre une exécution de connecteur dans `connector_sync_runs`."""
    ensure_connector_tables(conn)
    started = started_at or now_ts()
    finished = finished_at or now_ts()
    details_json = json.dumps(details, ensure_ascii=False, default=str) if details is not None else None
    cur = conn.execute(
        """INSERT INTO connector_sync_runs
           (connector, action, status, started_at, finished_at, items_fetched, items_matched, details_json, error, actor)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            connector,
            action,
            status,
            started,
            finished,
            int(items_fetched),
            int(items_matched),
            details_json,
            error,
            actor,
        ),
    )
    conn.commit()
    return int(cur.lastrowid)


def get_last_runs(conn: sqlite3.Connection) -> Dict[str, Dict[str, Any]]:
    """Retourne la dernière exécution connue pour chaque connecteur."""
    ensure_connector_tables(conn)
    cur = conn.execute(
        """SELECT r.*
           FROM connector_sync_runs r
           INNER JOIN (
               SELECT connector, MAX(id) AS max_id
               FROM connector_sync_runs
               GROUP BY connector
           ) latest ON r.id = latest.max_id"""
    )
    cols = [c[0] for c in cur.description]
    out: Dict[str, Dict[str, Any]] = {}
    for row in cur.fetchall():
        d = dict(zip(cols, row))
        if d.get("details_json"):
            try:
                d["details"] = json.loads(d["details_json"])
            except Exception:
                d["details"] = None
        else:
            d["details"] = None
        out[d["connector"]] = d
    return out


def strip_cidr(ip: Optional[str]) -> Optional[str]:
    """Extrait l'adresse IP nue d'une chaîne éventuellement en notation CIDR (`10.0.0.1/24` -> `10.0.0.1`)."""
    if not ip or not isinstance(ip, str):
        return None
    cleaned = ip.strip()
    if not cleaned:
        return None
    if "/" in cleaned:
        cleaned = cleaned.split("/", 1)[0].strip()
    return cleaned or None


def match_device_id(
    conn: sqlite3.Connection,
    ip: Optional[str] = None,
    hostname: Optional[str] = None,
) -> Optional[int]:
    """Corrèle un équipement externe avec la table NAICA `devices` (lecture seule, par IP ou hostname)."""
    clean_ip = strip_cidr(ip)
    clean_host = (hostname or "").strip()
    try:
        if clean_ip:
            row = conn.execute("SELECT id FROM devices WHERE ip = ? LIMIT 1", (clean_ip,)).fetchone()
            if row:
                return int(row[0])
        if clean_host:
            row = conn.execute(
                "SELECT id FROM devices WHERE LOWER(hostname) = LOWER(?) LIMIT 1",
                (clean_host,),
            ).fetchone()
            if row:
                return int(row[0])
            if "." in clean_host:
                short_host = clean_host.split(".", 1)[0]
                row = conn.execute(
                    "SELECT id FROM devices WHERE LOWER(hostname) = LOWER(?) LIMIT 1",
                    (short_host,),
                ).fetchone()
                if row:
                    return int(row[0])
    except sqlite3.OperationalError:
        return None
    return None


def list_naica_devices(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """Lit les équipements NAICA (lecture seule) pour comparaison/corrélation."""
    try:
        cur = conn.execute("SELECT id, hostname, ip, site, role, model, ios_version FROM devices ORDER BY hostname")
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]
    except sqlite3.OperationalError:
        return []

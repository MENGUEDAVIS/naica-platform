"""
NAICA Database Layer
SQLite helpers with connection management, CRUD, and retention policies.
"""

import os
import sqlite3
import json
import hashlib
import re
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, List, Dict, Any, Tuple
from contextlib import contextmanager


def _autoload_dotenv() -> None:
    """Load repo-root .env when NAICA_DB_BACKEND is unset (skipped under pytest)."""
    import sys
    if "pytest" in sys.modules or "PYTEST_CURRENT_TEST" in os.environ or "NAICA_DB_BACKEND" in os.environ:
        return
    repo_root = Path(__file__).resolve().parents[3]
    env_file = repo_root / ".env"
    if not env_file.is_file():
        return
    try:
        for raw_line in env_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        pass


_autoload_dotenv()


def is_postgres() -> bool:
    """Return True when PostgreSQL backend is explicitly enabled with NAICA_PG_URL."""
    return (
        (os.environ.get("NAICA_DB_BACKEND") or "").strip().lower() == "postgres"
        and bool((os.environ.get("NAICA_PG_URL") or "").strip())
    )


def is_pg_conn(conn: Any) -> bool:
    """Return True when *conn* is a PostgreSQL connection (PgConnection / psycopg)."""
    return type(conn).__name__ == "PgConnection" or (
        not isinstance(conn, sqlite3.Connection)
        and getattr(conn, "_raw", None) is not None
    )


def table_exists(conn: Any, name: str) -> bool:
    """Dialect-aware check for whether *name* exists as a table on *conn*."""
    if is_pg_conn(conn):
        row = conn.execute(
            "SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = ?",
            (name,),
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (name,),
        ).fetchone()
    return row is not None


def list_tables(conn: Any) -> set:
    """Dialect-aware set of user table names on *conn* (PostgreSQL or SQLite)."""
    if is_pg_conn(conn):
        rows = conn.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    return {r[0] for r in rows}


def table_columns(conn: Any, table: str) -> set:
    """Dialect-aware set of column names for *table* on *conn* (PostgreSQL or SQLite)."""
    if is_pg_conn(conn):
        rows = conn.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = ?",
            (table,),
        ).fetchall()
        return {r[0] for r in rows}
    rows = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
    return {r[1] for r in rows}


def _resolve_default_db_path() -> Path:
    env = os.environ.get("NAICA_DB_PATH")
    if env:
        return Path(env)
    backend_p = Path(__file__).resolve().parent.parent.parent / "data" / "naica.db"
    if backend_p.exists():
        return backend_p
    p = Path("data/naica.db")
    if p.exists():
        return p
    return backend_p

DB_PATH = _resolve_default_db_path()
SCHEMA_PATH = Path(__file__).parent / "schema.sql"
_wal_ready_paths: set = set()
_wal_lock = threading.Lock()


def _ensure_wal(conn: sqlite3.Connection, db_path: Path) -> None:
    """Passe la base en WAL une fois par fichier.

    `PRAGMA journal_mode=WAL` redemandé à chaque connexion prend un verrou exclusif.
    Pendant une collecte, des dizaines de connexions le demandent ensemble sur le
    bind-mount Windows : les threads restent bloqués et l'API ne répond plus.
    """
    key = os.path.abspath(str(db_path))
    if key in _wal_ready_paths:
        return
    with _wal_lock:
        if key in _wal_ready_paths:
            return
        try:
            row = conn.execute("PRAGMA journal_mode = WAL").fetchone()
            if row and str(row[0]).lower() == "wal":
                conn.execute("PRAGMA journal_size_limit = 67108864")
                _wal_ready_paths.add(key)
        except sqlite3.OperationalError:
            pass

# RÈGLE CANONIQUE DES HORODATAGES (RC2) : toute valeur persistée est une heure LOCALE NAÏVE du serveur,
# au format SQLite « YYYY-MM-DD HH:MM:SS » (Cameroun = UTC+1, sans changement d'heure). Toute comparaison de
# fraîcheur (48 h, 7 j…) se fait avec `_now()` / `_since()`.
# INTERDIT pour une écriture ou une comparaison : CURRENT_TIMESTAMP et datetime('now') — ils sont en UTC et
# décalent la preuve d'une heure par rapport au reste du modèle (constat live A2/A3 du 19/10/2026).
# Les lignes écrites AVANT ce correctif (devices.last_ping / last_seen / updated_at, etc.) peuvent être en UTC :
# ce sont des preuves historiques à l'horodatage de provenance incertaine, non converties.
_TS_FMT = "%Y-%m-%d %H:%M:%S"


def _now() -> str:
    return datetime.now().strftime(_TS_FMT)


def _since(*, hours: int = 0, days: int = 0) -> str:
    return (datetime.now() - timedelta(hours=hours, days=days)).strftime(_TS_FMT)


def get_db_path() -> Path:
    """Return the database path, ensuring parent dir exists."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return DB_PATH


def init_db() -> None:
    """Initialize the database from schema.sql (SQLite) or portable metadata (PostgreSQL)."""
    if is_postgres():
        from naica.persistence import engine as pengine, schema as pschema
        eng = pengine.default_engine()
        md, _fks, _findings = pschema.build_metadata(pschema.load_manifest())
        md.create_all(eng, checkfirst=True)
        return
    db_path = get_db_path()
    # timeout/busy_timeout explicites : sur une base en bind mount, une écriture de schéma
    # concurrente pouvait bloquer indéfiniment et empêcher le démarrage de l'API.
    conn = sqlite3.connect(str(db_path), timeout=30)
    conn.execute("PRAGMA busy_timeout = 15000")
    try:
        # Persistent journal setup belongs to initialization, never a GET connection.
        _ensure_wal(conn, db_path)
        cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='devices'")
        tables = cur.fetchall()
        if not tables:
            schema = SCHEMA_PATH.read_text(encoding="utf-8")
            conn.executescript(schema)
            conn.commit()
        _run_migrations(conn)
    finally:
        conn.close()


def _run_migrations(conn: sqlite3.Connection) -> None:
    """Idempotent ALTER TABLE migrations (ignore if column already exists)."""
    migrations = [
        # Déclencheur updated_at : heure LOCALE (règle canonique) — l'ancien utilisait CURRENT_TIMESTAMP (UTC).
        "DROP TRIGGER IF EXISTS trg_devices_updated_at",
        """CREATE TRIGGER IF NOT EXISTS trg_devices_updated_at
           AFTER UPDATE ON devices
           FOR EACH ROW
           WHEN NEW.updated_at IS OLD.updated_at
           BEGIN
               UPDATE devices SET updated_at = datetime('now','localtime') WHERE id = OLD.id;
           END""",
        "CREATE INDEX IF NOT EXISTS idx_scores_device_time ON compliance_scores(device_id, scored_at)",
        "ALTER TABLE configs ADD COLUMN extra_shows TEXT",  # JSON blob of extra show commands
        # Date de mise en service réelle (saisie manuelle ; la collecte ne l'écrase jamais)
        "ALTER TABLE devices ADD COLUMN in_service_since DATE",
        # Nom d'utilisateur SSH/Telnet (équipements ajoutés manuellement via l'UI)
        "ALTER TABLE devices ADD COLUMN username TEXT",
        # Connectivité IP (ping ICMP) vs Accès d'administration (SSH/Telnet)
        "ALTER TABLE devices ADD COLUMN is_online BOOLEAN",
        "ALTER TABLE devices ADD COLUMN ping_latency_ms REAL",
        "ALTER TABLE devices ADD COLUMN last_ping DATETIME",
        # Index couvrant pour « dernière métrique système par équipement » (page Serveurs,
        # exporteur Prometheus). Sans lui, la requête balaie toute la table snmp_metrics
        # (plus d'un million de lignes en production) à chaque appel.
        "CREATE INDEX IF NOT EXISTS idx_snmp_iface_device ON snmp_metrics(interface_name, device_id, id)",
        # Dernier score / dernière config par équipement : une requête groupée, pas un N+1.
        "CREATE INDEX IF NOT EXISTS idx_scores_device_id ON compliance_scores(device_id, id)",
        "CREATE INDEX IF NOT EXISTS idx_configs_device_id ON configs(device_id, id)",
        # Analyse de flux NetFlow/sFlow : conversations agrégées par fenêtre
        """CREATE TABLE IF NOT EXISTS flows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            collected_at DATETIME,
            exporter_ip TEXT,
            src_ip TEXT,
            dst_ip TEXT,
            src_port INTEGER,
            dst_port INTEGER,
            protocol INTEGER,
            app TEXT,
            bytes INTEGER,
            packets INTEGER
        )""",
        "CREATE INDEX IF NOT EXISTS idx_flows_time ON flows(collected_at)",
        "CREATE INDEX IF NOT EXISTS idx_flows_src ON flows(src_ip)",
        # Historisation des analyses FortiGate (suivi des dérives de politiques)
        """CREATE TABLE IF NOT EXISTS fortigate_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scanned_at DATETIME,
            site TEXT,
            source TEXT,
            policy_count INTEGER,
            counts TEXT,
            findings TEXT
        )""",
        "CREATE INDEX IF NOT EXISTS idx_fgscan_site ON fortigate_scans(site, scanned_at)",
        # RBAC : comptes nominatifs + sessions persistées
        """CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'viewer',
            active INTEGER DEFAULT 1,
            created_at DATETIME,
            last_login DATETIME
        )""",
        """CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            username TEXT,
            role TEXT,
            created_at DATETIME,
            expires_at DATETIME
        )""",
        # Persona fonctionnelle (UX : ce que l'utilisateur voit en premier) — distincte du rôle de sécurité. NULL = défaut.
        "ALTER TABLE users ADD COLUMN persona TEXT",
        # Mode édition : jobs d'application de commandes (file + audit)
        """CREATE TABLE IF NOT EXISTS edit_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
            hostname TEXT,
            requested_by TEXT,
            commands TEXT,
            dry_run INTEGER DEFAULT 0,
            save_config INTEGER DEFAULT 0,
            status TEXT DEFAULT 'queued',
            output TEXT,
            error TEXT,
            backup_config_id INTEGER,
            created_at DATETIME,
            started_at DATETIME,
            finished_at DATETIME
        )""",
        # Assistant RAG : sessions de chat
        """CREATE TABLE IF NOT EXISTS chat_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            title TEXT,
            created_at DATETIME
        )""",
        """CREATE TABLE IF NOT EXISTS chat_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER REFERENCES chat_sessions(id) ON DELETE CASCADE,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            sources_json TEXT,
            created_at DATETIME
        )""",
        "CREATE INDEX IF NOT EXISTS idx_chat_msg_session ON chat_messages(session_id)",
        # Origine IA d'un message assistant (déterministe / généré par IA, état d'ancrage, modèle)
        "ALTER TABLE chat_messages ADD COLUMN ai_meta_json TEXT",
        # Network Truth v2 — dernière OBSERVATION d'une config (≠ date du dernier changement) :
        # une collecte sans changement de running-config rafraîchit désormais les sorties show.
        "ALTER TABLE configs ADD COLUMN observed_at DATETIME",
        # Network Truth v2 — dernier instantané FortiGate normalisé (interfaces/routes/SD-WAN/HA/ARP),
        # un par équipement ; JSON de faits normalisés, jamais la configuration brute.
        """CREATE TABLE IF NOT EXISTS fortigate_snapshots (
            hostname TEXT PRIMARY KEY,
            site TEXT,
            host_ip TEXT,
            collected_at DATETIME,
            ok INTEGER DEFAULT 1,
            errors TEXT,
            data TEXT
        )""",
        "CREATE INDEX IF NOT EXISTS idx_fgsnap_site ON fortigate_snapshots(site)",
        # Compliance Intelligence v3 — résultat courant par (équipement, politique) + historique des changements d'état
        """CREATE TABLE IF NOT EXISTS policy_evaluations (
            device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
            policy_id TEXT NOT NULL,
            policy_version INTEGER,
            evaluator_version TEXT,
            state TEXT NOT NULL,
            reason TEXT,
            evidence TEXT,
            config_id INTEGER,
            stale INTEGER DEFAULT 0,
            details TEXT,
            state_since DATETIME,
            evaluated_at DATETIME,
            PRIMARY KEY (device_id, policy_id)
        )""",
        """CREATE TABLE IF NOT EXISTS policy_evaluation_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER NOT NULL,
            policy_id TEXT NOT NULL,
            state TEXT NOT NULL,
            reason TEXT,
            at DATETIME NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS idx_peh_dev_pol ON policy_evaluation_history(device_id, policy_id, at)",
        """CREATE TABLE IF NOT EXISTS compliance_exceptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            policy_id TEXT NOT NULL,
            scope_type TEXT NOT NULL,
            scope_value TEXT NOT NULL,
            justification TEXT NOT NULL,
            compensating_controls TEXT,
            owner TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            approved_by TEXT,
            approved_at DATETIME,
            expires_at DATETIME,
            created_at DATETIME
        )""",
        "CREATE INDEX IF NOT EXISTS idx_cexc_policy ON compliance_exceptions(policy_id, status)",
        """CREATE TABLE IF NOT EXISTS compliance_treatments (
            policy_id TEXT NOT NULL,
            scope_type TEXT NOT NULL,
            scope_value TEXT NOT NULL,
            option_id TEXT,
            status TEXT NOT NULL,
            owner TEXT,
            note TEXT,
            updated_at DATETIME,
            PRIMARY KEY (policy_id, scope_type, scope_value)
        )""",
    ]
    from naica.assurance.schema import MIGRATIONS as _ASSURANCE_MIGRATIONS
    from naica.operational.schema import OPERATIONAL_MIGRATIONS as _OPERATIONAL_MIGRATIONS
    from naica.database.read_side_schema import MIGRATIONS as _READ_SIDE_MIGRATIONS, bootstrap_wan_links
    from naica.retention import MIGRATIONS as _RETENTION_MIGRATIONS
    from naica.executive.snapshot import MIGRATIONS as _SNAPSHOT_MIGRATIONS
    from naica.watch.schema import MIGRATIONS as _WATCH_MIGRATIONS
    from naica.persistence.repositories.state_history import MIGRATIONS as _STATE_HISTORY_MIGRATIONS
    from naica.persistence.repositories.inventory_drift import MIGRATIONS as _DRIFT_MIGRATIONS
    from naica.persistence.repositories.outage_tracker import MIGRATIONS as _OUTAGE_MIGRATIONS
    from naica.watch.schema import MIGRATIONS_V2 as _WATCH_V2_MIGRATIONS
    from naica.persistence.repositories.criticality import MIGRATIONS as _CRIT_MIGRATIONS
    from naica.validation_log import MIGRATIONS as _VALIDATION_MIGRATIONS
    from naica.servers_map import MIGRATIONS as _SERVER_MIGRATIONS
    from naica.commissioning import MIGRATIONS as _COMMISSIONING_MIGRATIONS
    _ACCESS_MIGRATIONS = [
        """CREATE TABLE IF NOT EXISTS view_grants (
            username TEXT NOT NULL, view TEXT NOT NULL, level TEXT NOT NULL, granted_by TEXT NOT NULL, granted_at TEXT NOT NULL,
            PRIMARY KEY (username, view))"""]
    _SCORE_MIGRATIONS = [f"ALTER TABLE compliance_scores ADD COLUMN {c} INTEGER" for c in
                         ("technical_score", "architecture_score", "system_score", "coverage_pct")]
    _CONNECTORS_MIGRATIONS = [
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
        "CREATE INDEX IF NOT EXISTS idx_conn_runs_connector ON connector_sync_runs(connector, started_at DESC)",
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
        "CREATE INDEX IF NOT EXISTS idx_ext_inv_source_kind ON external_inventory_items(source, kind)",
        "CREATE INDEX IF NOT EXISTS idx_ext_inv_device ON external_inventory_items(matched_device_id)",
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
        "CREATE INDEX IF NOT EXISTS idx_ext_alerts_source_status ON external_alerts(source, status)",
        "CREATE INDEX IF NOT EXISTS idx_ext_alerts_device ON external_alerts(matched_device_id)",
    ]
    from naica.persistence.repositories.job_leases import MIGRATIONS as _LEASE_MIGRATIONS
    from naica.notify.default_policies import MIGRATIONS as _OUTAGE_POLICY_MIGRATIONS

    conn.execute(
        """CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            description TEXT NOT NULL,
            checksum TEXT NOT NULL,
            applied_at DATETIME NOT NULL
        )"""
    )
    conn.commit()

    def _batch_checksum(stmts: List[str]) -> str:
        return hashlib.sha256("\n".join(stmts).encode("utf-8")).hexdigest()[:16]

    batches: List[Tuple[str, str, List[str]]] = [
        ("0001_core_v3", "Core v3 schema & compliance tables", list(migrations)),
        ("0002_assurance_v4", "Assurance v4 identity, lifecycle, CVE applicability & discovery", list(_ASSURANCE_MIGRATIONS)),
        ("0003_operational_events_rc_v1", "Operational assurance, durable outbox, projections & RC hardening", list(_OPERATIONAL_MIGRATIONS)),
        ("0005_read_side_schema_v1", "Read-side WAN schema and one-time notification defaults", list(_READ_SIDE_MIGRATIONS)),
        ("0006_retention_runs_v1", "Retention run journal (storage observability)", list(_RETENTION_MIGRATIONS)),
        ("0007_executive_daily_snapshot_v1", "Executive daily snapshot (long-term trends)", list(_SNAPSHOT_MIGRATIONS)),
        ("0008_watch_intelligence_v1", "Structured external watch (sources, items, asset matches, relevance)", list(_WATCH_MIGRATIONS)),
        ("0009_device_state_history_v1", "Device reachability transition journal (outage timeline, flapping)", list(_STATE_HISTORY_MIGRATIONS)),
        ("0010_inventory_drift_v1", "Inventory drift findings (detect, auto-fix safe, propose, notify)", list(_DRIFT_MIGRATIONS)),
        ("0011_outage_tracker_v1", "Outage tracker (confirmation, escalation, recovery of localized outages)", list(_OUTAGE_MIGRATIONS)),
        ("0012_watch_applicability_v2", "Watch applicability, relevance and per-item outcomes; advisory_id canonical key", list(_WATCH_V2_MIGRATIONS)),
        ("0013_business_criticality_v1", "Declared business criticality (site/asset) with audit trail", list(_CRIT_MIGRATIONS)),
        ("0014_job_leases_v1", "Job leases (scheduler overlap protection)", list(_LEASE_MIGRATIONS)),
        ("0015_outage_notification_policy_v1", "Default notification policy for localized outages (found by E2E validation)", list(_OUTAGE_POLICY_MIGRATIONS)),
        ("0016_validation_records_v1", "Append-only journal of who validated what", list(_VALIDATION_MIGRATIONS)),
        ("0017_server_profiles_v1", "Declared server profiles and decommission decisions", list(_SERVER_MIGRATIONS)),
        ("0018_proportional_scores_v1", "Proportional compliance score: technical, architecture, system, coverage", _SCORE_MIGRATIONS),
        ("0019_view_grants_v1", "Per-account access level by view (none/read/write)", _ACCESS_MIGRATIONS),
        ("0020_commissioning_v1", "Declared sites, operators and operator maintenances", list(_COMMISSIONING_MIGRATIONS)),
        ("0021_change_execution_v1", "Link edit jobs to approved change requests and record the rollback outcome",
         ["ALTER TABLE edit_jobs ADD COLUMN change_id INTEGER", "ALTER TABLE edit_jobs ADD COLUMN rollback_state TEXT"]),
        ("0022_connectors_v1", "External connectors sync runs, inventory enrichment and correlated alerts", list(_CONNECTORS_MIGRATIONS)),
    ]

    applied_rows = {
        r[0]: r[1]
        for r in conn.execute("SELECT version, checksum FROM schema_migrations").fetchall()
    }

    # Verify sentinels to detect partially upgraded databases even if a version row was pre-populated
    def _sentinels_intact() -> bool:
        try:
            tables = {
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            required_tables = {
                "policy_evaluations",
                "compliance_treatments",
                "asset_identity",
                "operational_alerts",
                "assurance_outbox",
                "site_assurance_projection",
            }
            if not required_tables.issubset(tables):
                return False
            outbox_cols = {
                r[1] for r in conn.execute("PRAGMA table_info(assurance_outbox)").fetchall()
            }
            treat_cols = {
                r[1] for r in conn.execute("PRAGMA table_info(compliance_treatments)").fetchall()
            }
            return "claimed_by" in outbox_cols and "approved_by" in treat_cols
        except Exception:
            return False

    sentinels_ok = _sentinels_intact()
    now_ts = _now()
    batches_applied = 0
    statements_executed = 0

    for ver, desc, stmts in batches:
        chk = _batch_checksum(stmts)
        if ver in applied_rows and applied_rows[ver] == chk and sentinels_ok:
            continue
        for stmt in stmts:
            try:
                conn.execute(stmt)
                statements_executed += 1
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if "duplicate column" in msg or "already exists" in msg:
                    continue
                raise
        if ver == "0005_read_side_schema_v1" and ver not in applied_rows:
            bootstrap_wan_links(conn)
        conn.execute(
            """INSERT INTO schema_migrations (version, description, checksum, applied_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(version) DO UPDATE SET
                   description = excluded.description,
                   checksum = excluded.checksum,
                   applied_at = excluded.applied_at""",
            (ver, desc, chk, now_ts),
        )
        conn.commit()
        batches_applied += 1

    inv_ver = "0004_inventory_corrections_v1"
    if inv_ver not in applied_rows:
        _apply_inventory_corrections(conn)
        conn.execute(
            """INSERT INTO schema_migrations (version, description, checksum, applied_at)
               VALUES (?, 'One-time inventory role & duplicate reconciliation', 'inv-v1', ?)
               ON CONFLICT(version) DO UPDATE SET
                   description = excluded.description,
                   checksum = excluded.checksum,
                   applied_at = excluded.applied_at""",
            (inv_ver, now_ts),
        )
        conn.commit()
        batches_applied += 1

    global _LAST_MIGRATION_RUN
    _LAST_MIGRATION_RUN = {
        "batches_applied": batches_applied,
        "statements_executed": statements_executed,
        "already_up_to_date": batches_applied == 0,
        "up_to_date": True,
        "checked_at": now_ts,
    }
    return dict(_LAST_MIGRATION_RUN)


_LAST_MIGRATION_RUN: Dict[str, Any] = {
    "batches_applied": 0,
    "statements_executed": 0,
    "already_up_to_date": True,
    "up_to_date": True,
    "checked_at": None,
}


def get_migration_status(conn: Optional[sqlite3.Connection] = None) -> Dict[str, Any]:
    """Returns current schema migration journal state and last startup migration summary."""
    expected_versions = [
        "0001_core_v3",
        "0002_assurance_v4",
        "0003_operational_events_rc_v1",
        "0004_inventory_corrections_v1",
        "0005_read_side_schema_v1",
        "0006_retention_runs_v1",
        "0007_executive_daily_snapshot_v1",
        "0008_watch_intelligence_v1",
        "0009_device_state_history_v1",
        "0010_inventory_drift_v1",
        "0011_outage_tracker_v1",
        "0012_watch_applicability_v2",
        "0013_business_criticality_v1",
        "0014_job_leases_v1",
        "0015_outage_notification_policy_v1",
        "0016_validation_records_v1",
        "0017_server_profiles_v1",
        "0018_proportional_scores_v1",
        "0019_view_grants_v1",
        "0020_commissioning_v1",
        "0021_change_execution_v1",
        "0022_connectors_v1",
    ]

    def _inspect(c: sqlite3.Connection) -> Dict[str, Any]:
        if not table_exists(c, "schema_migrations"):
            return {
                "journal_initialized": False,
                "current_version": None,
                "applied_versions": [],
                "pending_versions": expected_versions,
                "missing_versions": expected_versions,
                "is_up_to_date": False,
                "up_to_date": False,
                "last_run": dict(_LAST_MIGRATION_RUN),
            }
        rows = c.execute(
            "SELECT version, description, checksum, applied_at FROM schema_migrations ORDER BY version ASC"
        ).fetchall()
        applied = [
            {"version": r[0], "description": r[1], "checksum": r[2], "applied_at": r[3]}
            for r in rows
        ]
        applied_ids = {r[0] for r in rows}
        pending = [v for v in expected_versions if v not in applied_ids]
        up_to_date = len(pending) == 0
        return {
            "journal_initialized": True,
            "current_version": applied[-1]["version"] if applied else None,
            "applied_versions": applied,
            "pending_versions": pending,
            "missing_versions": pending,
            "is_up_to_date": up_to_date,
            "up_to_date": up_to_date,
            "last_run": dict(_LAST_MIGRATION_RUN),
        }

    if conn is not None:
        return _inspect(conn)
    with get_conn() as c:
        return _inspect(c)


def _apply_inventory_corrections(conn: sqlite3.Connection) -> None:
    """Hook de corrections d'inventaire idempotentes (aucune donnée client codée en dur)."""
    return None


@contextmanager
def get_conn():
    """Open existing storage; schema and journal initialization are explicit startup work."""
    if is_postgres():
        from naica.database.pg_compat import open_pg_conn
        conn = open_pg_conn()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        return
    db_path = Path(DB_PATH).resolve()
    conn = sqlite3.connect(db_path.as_uri() + "?mode=rw", uri=True, timeout=60)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA synchronous = NORMAL")
    except sqlite3.OperationalError:
        pass
    conn.execute("PRAGMA busy_timeout = 60000")
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ---------------- Device operations ----------------

def _devices():
    from naica.persistence.repositories.devices import DeviceRepository
    return DeviceRepository()


def upsert_device(device: Dict[str, Any]) -> int:
    """Insert or update a device by hostname. Returns device id. (Logic: persistence.repositories.devices)"""
    return _devices().upsert(device)


def set_device_ping_result(hostname: str, is_online: bool, latency_ms: Optional[float] = None) -> None:
    """Met à jour l'état de connectivité IP (ping ICMP) d'un équipement."""
    _devices().set_ping_result(hostname, is_online, latency_ms)


def set_device_check_result(hostname: str, is_reachable: bool,
                            model: Optional[str] = None, ios_version: Optional[str] = None,
                            is_online: Optional[bool] = None) -> None:
    """Met à jour l'état d'un équipement après un test de connectivité (ne touche pas au reste)."""
    _devices().set_check_result(hostname, is_reachable, model, ios_version, is_online)


def checkpoint_wal() -> Optional[tuple]:
    """Force un point de contrôle COMPLET du journal WAL et le tronque.

    Filet de sécurité : si l'auto-checkpoint de SQLite échoue (typiquement sur un
    bind mount Windows), le fichier -wal grossit indéfiniment et finit par rendre
    l'ouverture de la base interminable — l'application ne démarre plus.
    Retourne (busy, pages_journal, pages_recopiées)."""
    if is_postgres():
        return None
    with get_conn() as conn:
        row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        return tuple(row) if row else None


def set_device_protocol(hostname: str, protocol: str) -> None:
    """Fixe le protocole d'accès (ssh/telnet) — ex. après détection auto au test."""
    _devices().set_protocol(hostname, protocol)


def delete_device(hostname: str) -> bool:
    """Supprime un équipement (et ses données liées via cascade applicative légère)."""
    return _devices().delete(hostname)


def rename_device(old_hostname: str, new_hostname: str) -> Dict[str, Any]:
    """Renomme un équipement (clé UNIQUE hostname). Retourne {ok, id, old, new} ou lève ValueError."""
    return _devices().rename(old_hostname, new_hostname)


def get_device(device_id: int) -> Optional[Dict[str, Any]]:
    return _devices().get(device_id)


def get_device_by_hostname(hostname: str) -> Optional[Dict[str, Any]]:
    return _devices().get_by_hostname(hostname)


def list_devices(site: Optional[str] = None, reachable_only: bool = False) -> List[Dict[str, Any]]:
    return _devices().list(site, reachable_only)


def set_device_in_service(hostname: str, in_service_since: Optional[str]) -> None:
    """Renseigne (ou efface) la date de mise en service d'un équipement.
    Champ indépendant de la collecte : upsert_device ne le touche pas."""
    with get_conn() as conn:
        conn.execute(
            "UPDATE devices SET in_service_since = ? WHERE hostname = ?",
            (in_service_since or None, hostname),
        )


def mark_device_unreachable(hostname: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE devices SET is_reachable = 0, last_seen = ? WHERE hostname = ?",
            (_now(), hostname),
        )


def mark_device_reachable(device_id: int) -> None:
    # Rétablissement : met à jour l'équipement ET acquitte ses alertes de déconnexion/authentification, dans UNE transaction.
    _legacy_alerts().device_recovered(device_id)


# ---------------- Config operations ----------------

def _configs():
    from naica.persistence.repositories.configs import ConfigRepository
    return ConfigRepository()


def _invalidate_assurance_for_device(device_id: int) -> None:
    try:
        from naica.assurance.workspace import clear_assurance_caches
        from naica.edit.guardrails import clear_guardrails_cache
        clear_guardrails_cache()
        dev = get_device(device_id)
        clear_assurance_caches(site=dev.get("site") if dev else None)
    except Exception:
        pass


def insert_config(device_id: int, running_config: str, show_version: str = "",
                  show_trunk: str = "", show_vlan: str = "", show_stp: str = "",
                  extra_shows: Optional[Dict[str, str]] = None) -> Optional[int]:
    """Enregistre une version de configuration. Retourne config_id, ou None si le contenu est identique à la
    DERNIÈRE version (aucune nouvelle version ; l'observation est tracée dans `config_observations`).

    Sémantique : Config A -> B -> A produit TROIS versions (suffixe `~rN` sur `checksum`, vrai hachage dans
    `content_checksum`). Logique : persistence.repositories.configs."""
    row_id = _configs().insert_config(device_id, running_config, show_version, show_trunk, show_vlan, show_stp, extra_shows)
    # Hors transaction : l'invalidation ne doit pas garder le verrou d'écriture.
    _invalidate_assurance_for_device(device_id)
    return row_id


def refresh_latest_observation(device_id: int, show_trunk: str = "", show_vlan: str = "",
                               show_stp: str = "", extra_shows: Optional[Dict[str, str]] = None) -> bool:
    """Running-config inchangé : rafraîchit les sorties `show` de la DERNIÈRE ligne et son `observed_at`.
    N'écrit ni nouvelle version ni diff ; `collected_at` n'est pas modifié."""
    updated = _configs().refresh_latest_observation(device_id, show_trunk, show_vlan, show_stp, extra_shows)
    if updated:
        _invalidate_assurance_for_device(device_id)
    return updated


def list_config_observations(device_id: int, limit: int = 100) -> List[Dict[str, Any]]:
    return _configs().list_observations(device_id, limit)


def get_latest_config(device_id: int) -> Optional[Dict[str, Any]]:
    # « Dernière » = id max (ordre d'insertion réel), jamais collected_at (précision seconde, ambigu).
    return _configs().get_latest(device_id)


def get_config(config_id: int) -> Optional[Dict[str, Any]]:
    return _configs().get(config_id)


def list_latest_configs(site: Optional[str] = None) -> List[Dict[str, Any]]:
    """Dernière config de chaque équipement (ou d'un seul site) en UNE requête ; « dernière » = id max."""
    return _configs().list_latest(site)


def get_latest_show_versions(device_ids: List[int]) -> Dict[int, str]:
    """`show version` de la dernière config de chaque équipement demandé (par lots, sans N+1)."""
    return _configs().latest_show_versions(device_ids)


def get_latest_configs_by_device_ids(device_ids: Any) -> Dict[int, Dict[str, Any]]:
    """Dernière config (complète) de chaque équipement demandé, par lots (élimine le N+1)."""
    return _configs().latest_by_device_ids(device_ids or [])


# ---------------- Config Diffs ----------------

def insert_config_diff(device_id: int, prev_id: Optional[int], curr_id: int,
                       diff_text: str, affected_sections: List[str], severity: str) -> int:
    return _configs().insert_diff(device_id, prev_id, curr_id, diff_text, affected_sections, severity)


def list_recent_diffs(hours: int = 24) -> List[Dict[str, Any]]:
    return _configs().list_recent_diffs(hours)


# ---------------- Findings (CIS) ----------------

def insert_finding(device_id: int, config_id: Optional[int], rule_id: str, rule_name: str,
                   description: str, severity: str, remediation_cmd: str,
                   llm_context: str = "") -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO findings (device_id, config_id, detected_at, rule_id, rule_name, description,
                                  severity, remediation_cmd, llm_context)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (device_id, config_id, _now(), rule_id, rule_name, description, severity, remediation_cmd, llm_context),
        )
        return cur.lastrowid


def list_active_findings(device_id: Optional[int] = None, severity: Optional[str] = None) -> List[Dict[str, Any]]:
    sql = "SELECT f.*, d.hostname, d.site FROM findings f JOIN devices d ON d.id = f.device_id WHERE f.is_resolved = 0"
    params = []
    if device_id:
        sql += " AND f.device_id = ?"
        params.append(device_id)
    if severity:
        sql += " AND f.severity = ?"
        params.append(severity)
    sql += " ORDER BY f.detected_at DESC"
    with get_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]


def delete_active_findings(device_id: int) -> int:
    """Supprime les non-conformités actives (non résolues) d'un équipement.
    Appelé avant une nouvelle analyse pour repartir d'un état propre (idempotence) —
    évite l'accumulation de doublons à chaque passage du moteur CIS."""
    with get_conn() as conn:
        cur = conn.execute(
            "DELETE FROM findings WHERE device_id = ? AND is_resolved = 0", (device_id,)
        )
        return cur.rowcount


def resolve_finding(finding_id: int) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE findings SET is_resolved = 1, resolved_at = ? WHERE id = ?",
            (_now(), finding_id),
        )


def list_findings_with_llm() -> List[Dict[str, Any]]:
    """Findings that have an LLM contextual analysis attached."""
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT f.*, d.hostname, d.site FROM findings f
            JOIN devices d ON d.id = f.device_id
            WHERE f.llm_context IS NOT NULL AND f.llm_context != ''
            ORDER BY f.detected_at DESC
            """
        ).fetchall()
        return [dict(r) for r in rows]


def get_top_findings(limit: int = 10) -> List[Dict[str, Any]]:
    """Most frequent active non-conformities across the fleet."""
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT rule_id, rule_name, severity, COUNT(*) as count
            FROM findings
            WHERE is_resolved = 0
            GROUP BY rule_id, rule_name, severity
            ORDER BY count DESC, severity
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


# ---------------- CVE Findings ----------------

def insert_cve_finding(device_id: int, cve_id: str, cvss_score: float, cvss_vector: str,
                       description: str, advisory_url: str, ios_version: str,
                       applicability: Optional[str] = None, advisory_id: Optional[str] = None) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO cve_findings (device_id, detected_at, cve_id, cvss_score, cvss_vector, description,
                                      advisory_url, ios_version, applicability, advisory_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (device_id, _now(), cve_id, cvss_score, cvss_vector, description, advisory_url, ios_version, applicability, advisory_id),
        )
        return cur.lastrowid


def set_cve_applicability(device_id: int, cve_id: str, applicability: str, advisory_id: Optional[str]) -> None:
    """Met à jour l'applicabilité d'un finding existant (jamais de suppression : un avis non applicable reste consultable)."""
    with get_conn() as conn:
        conn.execute("UPDATE cve_findings SET applicability = ?, advisory_id = COALESCE(?, advisory_id) WHERE device_id = ? AND cve_id = ?",
                     (applicability, advisory_id, device_id, cve_id))


def list_active_cves(device_id: Optional[int] = None, min_cvss: float = 7.0,
                     include_not_applicable: bool = False) -> List[Dict[str, Any]]:
    sql = """
        SELECT c.*, d.hostname, d.site FROM cve_findings c
        JOIN devices d ON d.id = c.device_id
        WHERE c.is_resolved = 0 AND c.cvss_score >= ?
    """
    if not include_not_applicable:
        sql += " AND COALESCE(c.applicability, 'legacy') != 'not_applicable'"
    params = [min_cvss]
    if device_id:
        sql += " AND c.device_id = ?"
        params.append(device_id)
    sql += " ORDER BY c.cvss_score DESC, c.detected_at DESC"
    with get_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]


# ---------------- SNMP Metrics ----------------

def insert_snmp_metric(device_id: int, interface_name: str, in_bps: float, out_bps: float,
                       in_errors: int, out_errors: int, oper_status: str,
                       cpu_pct: Optional[float] = None, mem_pct: Optional[float] = None) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO snmp_metrics (device_id, collected_at, interface_name, in_bps, out_bps, in_errors, out_errors,
                                      oper_status, cpu_pct, mem_pct)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (device_id, _now(), interface_name, in_bps, out_bps, in_errors, out_errors, oper_status, cpu_pct, mem_pct),
        )
        return cur.lastrowid


def insert_snmp_metrics_batch(metrics: List[Tuple[int, str, float, float, int, int, str, Optional[float], Optional[float]]]) -> int:
    """Insère un lot de métriques SNMP en une seule transaction (réduit la contention SQLite)."""
    if not metrics:
        return 0
    now_str = _now()
    params = [(m[0], now_str, m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8]) for m in metrics]
    with get_conn() as conn:
        conn.executemany(
            """
            INSERT INTO snmp_metrics (device_id, collected_at, interface_name, in_bps, out_bps, in_errors, out_errors,
                                      oper_status, cpu_pct, mem_pct)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            params,
        )
        return len(metrics)


def get_recent_snmp_metrics(device_id: int, hours: int = 2) -> List[Dict[str, Any]]:
    since = _since(hours=hours)
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM snmp_metrics WHERE device_id = ? AND collected_at >= ? ORDER BY collected_at",
            (device_id, since),
        ).fetchall()
        return [dict(r) for r in rows]


def cleanup_old_snmp_metrics(retention_days: int = 30) -> int:
    """Delete SNMP metrics older than retention_days. Return count deleted."""
    cutoff = _since(days=retention_days)
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM snmp_metrics WHERE collected_at < ?", (cutoff,))
        return cur.rowcount


def cleanup_old_wan_probes(retention_days: int = 7) -> int:
    """Purge les sondes WAN antérieures au seuil de rétention."""
    cutoff = _since(days=retention_days)
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM wan_probes WHERE probed_at < ?", (cutoff,))
        return cur.rowcount


# ---------------- Alerts ----------------

def _legacy_alerts():
    from naica.persistence.repositories.legacy_alerts import LegacyAlertRepository
    return LegacyAlertRepository()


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
    Logique : persistence.repositories.legacy_alerts (test différentiel contre l'ancienne implémentation).
    """
    return _legacy_alerts().insert(device_id, alert_type, severity, title, description, remediation, llm_analysis)


def cleanup_alert_spam() -> int:
    """Acquitte et compacte les alertes historiques en doublon dans la table alerts."""
    return _legacy_alerts().cleanup_spam()


# RC2 Phase 1 — `alerts` (génération 1) n'est plus qu'un tampon d'ingestion écrit par les détecteurs
# (insert_alert). Toute LECTURE d'alertes ci-dessous passe par le modèle canonique `operational_alerts`
# (naica.operational.queries) : une seule définition de « alerte active » pour toutes les surfaces.

def list_active_alerts(severity: Optional[str] = None) -> List[Dict[str, Any]]:
    """Alertes canoniques ouvertes/acquittées (forme historique conservée : severity CRITIQUE/HAUTE/MOYENNE)."""
    from naica.operational import queries
    return queries.list_alerts(queries.ACTIVE_STATUSES, severity=severity)


def has_active_alert(title: str, device_id: Optional[int] = None) -> bool:
    """True si une alerte non acquittée porte déjà ce titre (anti-spam des détecteurs)."""
    return _legacy_alerts().has_active(title, device_id)


def ack_alert(alert_id: int) -> None:
    _legacy_alerts().ack(alert_id)


def mark_alert_notified(alert_id: Any, mail: bool = False, teams: bool = False) -> None:
    """Marque l'alerte canonique (id `ALT-…`) ; un id numérique désigne une ligne historique `alerts`."""
    _legacy_alerts().mark_notified(alert_id, mail, teams)


# ---------------- Compliance Scores ----------------

def insert_compliance_score(device_id: int, site: str, score: int,
                            findings_crit: int = 0, findings_high: int = 0, findings_med: int = 0,
                            cve_critical: int = 0, cve_high: int = 0, technical_score: Optional[int] = None,
                            architecture_score: Optional[int] = None, system_score: Optional[int] = None,
                            coverage_pct: Optional[int] = None) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO compliance_scores (device_id, scored_at, site, score, findings_crit, findings_high,
                                           findings_med, cve_critical, cve_high, technical_score, architecture_score,
                                           system_score, coverage_pct)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (device_id, _now(), site, score, findings_crit, findings_high, findings_med, cve_critical, cve_high,
             technical_score, architecture_score, system_score, coverage_pct),
        )
        return cur.lastrowid


def get_fortigate_measured_timestamps(conn: Optional[sqlite3.Connection] = None) -> Dict[str, str]:
    """Horodatage de dernière mesure valide pour chaque FortiGate ({hostname_lower / site_lower: ts}).

    Un FortiGate est considéré mesuré s'il dispose soit :
      - d'un snapshot `fortigate_snapshots` valide (`ok = 1` avec au moins une interface ou route),
      - soit d'un scan `fortigate_scans` enregistré pour son site.
    Un pare-feu sans aucune de ces deux preuves est absent de la map (donc non mesuré).
    """
    out: Dict[str, str] = {}

    def _put(key: Optional[str], ts: Optional[str]) -> None:
        if not key or not ts:
            return
        k = str(key).strip().lower()
        t = str(ts).strip()
        if not k or not t:
            return
        if k not in out or t > out[k]:
            out[k] = t

    def _run(c: sqlite3.Connection) -> None:
        try:
            for r in c.execute(
                "SELECT site, hostname, collected_at, data FROM fortigate_snapshots WHERE ok = 1"
            ).fetchall():
                raw = r["data"]
                if not raw:
                    continue
                try:
                    parsed = json.loads(raw) if isinstance(raw, str) else raw
                except Exception:
                    continue
                if not isinstance(parsed, dict):
                    continue
                if (parsed.get("interfaces") or []) or (parsed.get("routes") or []):
                    _put(r["hostname"], r["collected_at"])
                    _put(r["site"], r["collected_at"])
        except sqlite3.OperationalError:
            pass

        try:
            for r in c.execute(
                "SELECT site, MAX(scanned_at) AS scanned_at FROM fortigate_scans WHERE site IS NOT NULL GROUP BY site"
            ).fetchall():
                _put(r["site"], r["scanned_at"])
        except sqlite3.OperationalError:
            pass

    if conn is not None:
        _run(conn)
    else:
        with get_conn() as c:
            _run(c)
    return out


def enrich_firewall_measurements(
    devices: List[Dict[str, Any]],
    conn: Optional[sqlite3.Connection] = None,
) -> List[Dict[str, Any]]:
    """Injecte `fortigate_collected_at` sur les équipements `role == 'firewall'` disposant
    d'une preuve de collecte FortiGate (snapshot valide ou scan)."""
    if not any((d.get("role") or "").strip().lower() == "firewall" for d in devices):
        return devices
    fg_ts = get_fortigate_measured_timestamps(conn=conn)
    if not fg_ts:
        return devices
    enriched: List[Dict[str, Any]] = []
    for d in devices:
        if (d.get("role") or "").strip().lower() == "firewall":
            host_key = (d.get("hostname") or "").strip().lower()
            site_key = (d.get("site") or "").strip().lower()
            ts = fg_ts.get(host_key) or fg_ts.get(site_key)
            if ts:
                copy = dict(d)
                copy["fortigate_collected_at"] = ts
                enriched.append(copy)
                continue
        enriched.append(d)
    return enriched


def get_latest_scores_by_site() -> Dict[str, float]:
    """Score moyen par site = moyenne du DERNIER score de chaque équipement réseau mesuré
    (hors serveurs, qui ne relèvent pas d'un audit de configuration Cisco IOS)."""
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT cs.site, AVG(cs.score) AS avg_score
            FROM compliance_scores cs
            LEFT JOIN devices d ON d.id = cs.device_id
            WHERE cs.id IN (SELECT MAX(id) FROM compliance_scores WHERE device_id IS NOT NULL GROUP BY device_id)
              AND LOWER(COALESCE(d.role, '')) != 'server'
            GROUP BY cs.site
            """
        ).fetchall()
        return {r["site"]: round(r["avg_score"], 1) if r["avg_score"] is not None else 0 for r in rows}


def count_active_findings_by_site() -> Dict[str, Dict[str, int]]:
    """Non-conformités actives par site et sévérité — {site: {sévérité: n}}."""
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT d.site AS site, UPPER(COALESCE(f.severity,'MOYENNE')) AS sev, COUNT(*) AS c
            FROM findings f JOIN devices d ON d.id = f.device_id
            WHERE f.is_resolved = 0 GROUP BY 1, 2
            """
        ).fetchall()
    out: Dict[str, Dict[str, int]] = {}
    for r in rows:
        out.setdefault(r["site"], {})[r["sev"]] = r["c"]
    return out


def count_critical_cves_by_site(min_cvss: float = 9.0) -> Dict[str, int]:
    """CVE actives de CVSS ≥ min_cvss par site."""
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT d.site AS site, COUNT(*) AS c FROM cve_findings v
            JOIN devices d ON d.id = v.device_id
            WHERE v.is_resolved = 0 AND v.cvss_score >= ? GROUP BY 1
            """,
            (min_cvss,),
        ).fetchall()
    return {r["site"]: r["c"] for r in rows}


def get_latest_running_configs(device_ids: List[int]) -> Dict[int, Dict[str, Any]]:
    """running_config + horodatage de la dernière collecte des équipements demandés (par lots)."""
    return _configs().latest_running_configs(device_ids)


def get_device_aliases() -> Dict[int, str]:
    """Extrait le hostname configuré dans la dernière running_config de chaque équipement.
    Permet de résoudre les alias d'inventaire (ex. CMASOYDENET2 -> CMACAYDENET9)."""
    out: Dict[int, str] = {}
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT c.device_id, c.running_config
            FROM configs c
            JOIN (SELECT MAX(id) AS mid FROM configs GROUP BY device_id) l ON l.mid = c.id
            WHERE c.running_config IS NOT NULL
            """
        ).fetchall()
        for r in rows:
            rc = r["running_config"] or ""
            m = re.search(r"^\s*hostname\s+(\S+)", rc, re.MULTILINE)
            if m:
                out[r["device_id"]] = m.group(1).strip()
    return out


def get_device_score_history(device_id: int, days: int = 30) -> List[Dict[str, Any]]:
    since = _since(days=days)
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT scored_at, score FROM compliance_scores WHERE device_id = ? AND scored_at >= ? ORDER BY scored_at",
            (device_id, since),
        ).fetchall()
        return [{"time": r["scored_at"], "score": r["score"]} for r in rows]


# ---------------- Stats / Dashboard helpers ----------------

def get_global_stats() -> Dict[str, Any]:
    with get_conn() as conn:
        from naica.status import summarize_fleet
        dev_rows = [dict(r) for r in conn.execute(
            "SELECT hostname, site, role, is_online, is_reachable, last_ping, last_seen FROM devices"
        ).fetchall()]
        fleet = summarize_fleet(enrich_firewall_measurements(dev_rows, conn=conn))
        total = fleet["total"]
        # Tri-état : online/offline ne comptent que des mesures ; le reste est « unknown ».
        online = fleet["online"]
        offline = fleet["offline"]
        reachable = fleet["console_reachable"]
        unreachable = fleet["console_unreachable"]
        online_reachable = fleet["online_reachable"]
        online_unreachable = fleet["online_unreachable"]
        crit_findings = conn.execute("SELECT COUNT(*) as c FROM findings WHERE is_resolved=0 AND severity='CRITIQUE'").fetchone()["c"]
        high_findings = conn.execute("SELECT COUNT(*) as c FROM findings WHERE is_resolved=0 AND severity='HAUTE'").fetchone()["c"]
        try:  # canonique : ouvertes + acquittées (même définition que /alertes « active »)
            active_alerts = conn.execute(
                "SELECT COUNT(*) as c FROM operational_alerts WHERE status IN ('OPEN','REOPENED','ACKNOWLEDGED')"
            ).fetchone()["c"]
        except sqlite3.OperationalError:
            active_alerts = 0
        recent_drift = conn.execute("SELECT COUNT(*) as c FROM config_diffs WHERE detected_at >= ?", (_since(hours=24),)).fetchone()["c"]
        cve_crit = conn.execute("SELECT COUNT(*) as c FROM cve_findings WHERE is_resolved=0 AND cvss_score >= 9.0").fetchone()["c"]
        avg_row = conn.execute(
            """
            SELECT AVG(cs.score) AS s
            FROM compliance_scores cs
            LEFT JOIN devices d ON d.id = cs.device_id
            WHERE cs.id IN (SELECT MAX(id) FROM compliance_scores WHERE device_id IS NOT NULL GROUP BY device_id)
              AND LOWER(COALESCE(d.role, '')) != 'server'
            """
        ).fetchone()
        # Aucune évaluation = score INCONNU (avg_score reste 0 pour compatibilité des consommateurs
        # numériques ; les surfaces d'affichage lisent `avg_score_known` et montrent « — »).
        avg_known = bool(avg_row) and avg_row["s"] is not None
        avg_score = round(avg_row["s"], 1) if avg_known else 0
        return {
            "total_devices": total,
            "online": online,
            "offline": offline,
            "reachable": reachable,
            "unreachable": unreachable,
            "online_reachable": online_reachable,
            "online_unreachable": online_unreachable,
            "unknown": fleet["unknown"],
            "stale": fleet["stale"],
            "critical_findings": crit_findings,
            "high_findings": high_findings,
            "active_alerts": active_alerts,
            "config_drifts_24h": recent_drift,
            "cve_critical": cve_crit,
            "avg_score": avg_score,
            "avg_score_known": avg_known,
        }


def get_latest_scores_map() -> Dict[int, int]:
    """Dernier score de conformité par équipement en UNE requête (remplace les
    get_latest_score(device_id) appelés en boucle)."""
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT device_id, score FROM compliance_scores
            WHERE id IN (SELECT MAX(id) FROM compliance_scores WHERE device_id IS NOT NULL GROUP BY device_id)
            """
        ).fetchall()
        return {r["device_id"]: r["score"] for r in rows}


def count_active_findings_by_severity() -> Dict[str, int]:
    """Non-conformités actives par sévérité (agrégat SQL, sans charger les lignes)."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT UPPER(COALESCE(severity,'MOYENNE')) AS sev, COUNT(*) AS c "
            "FROM findings WHERE is_resolved = 0 GROUP BY 1"
        ).fetchall()
        return {r["sev"]: r["c"] for r in rows}


def count_active_alerts_by_site() -> Dict[str, Dict[str, int]]:
    """Alertes canoniques actives par site et sévérité — {site: {sévérité: n}}."""
    from naica.operational import queries
    return queries.active_by_site()


def get_latest_score(device_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM compliance_scores WHERE device_id = ? ORDER BY scored_at DESC LIMIT 1",
            (device_id,),
        ).fetchone()
        return dict(row) if row else None


def latest_scores_by_device() -> Dict[int, Dict[str, Any]]:
    """Dernier score de chaque équipement, en une requête."""
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT cs.device_id, cs.score, cs.scored_at
            FROM compliance_scores cs
            JOIN (
                SELECT device_id, MAX(id) AS mid
                FROM compliance_scores
                GROUP BY device_id
            ) last ON cs.id = last.mid
            """
        ).fetchall()
        return {r["device_id"]: {"score": r["score"], "scored_at": r["scored_at"]} for r in rows}


def latest_show_versions() -> Dict[int, str]:
    """show version de la dernière config, sans charger le running-config."""
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT c.device_id, c.show_version
            FROM configs c
            JOIN (
                SELECT device_id, MAX(id) AS mid
                FROM configs
                GROUP BY device_id
            ) last ON c.id = last.mid
            WHERE c.show_version IS NOT NULL AND c.show_version != ''
            """
        ).fetchall()
        return {r["device_id"]: r["show_version"] for r in rows}


def count_active_findings_by_severity() -> Dict[str, int]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT UPPER(COALESCE(severity, 'MOYENNE')) AS severity, COUNT(*) AS c
            FROM findings
            WHERE is_resolved = 0
            GROUP BY UPPER(COALESCE(severity, 'MOYENNE'))
            """
        ).fetchall()
        return {r["severity"]: r["c"] for r in rows}


def get_last_collection_time() -> Optional[str]:
    with get_conn() as conn:
        row = conn.execute("SELECT MAX(collected_at) as t FROM configs").fetchone()
        return row["t"] if row else None


def list_all_alerts(status: str = "active", severity: Optional[str] = None,
                    alert_type: Optional[str] = None) -> List[Dict[str, Any]]:
    """Alertes canoniques. status : active (ouvertes+acquittées) | open | acked | all."""
    from naica.operational import queries
    statuses = {"active": queries.ACTIVE_STATUSES, "open": queries.OPEN_STATUSES,
                "acked": ("ACKNOWLEDGED",), "all": None}.get(status, queries.ACTIVE_STATUSES)
    return queries.list_alerts(statuses, severity=severity, finding_type=alert_type, limit=500)


def ack_all_alerts(site: Optional[str] = None, severity: Optional[str] = None,
                   actor: str = "operator") -> int:
    """Acquitte EN LOT les alertes canoniques ouvertes (audit + événement par alerte)."""
    from naica.operational import queries
    from naica.operational.service import acknowledge_alert
    n = 0
    for a in queries.list_alerts(queries.OPEN_STATUSES, site=site, severity=severity, limit=5000):
        try:
            acknowledge_alert(a["id"], actor=actor, note="Acquittement en lot")
            n += 1
        except Exception:
            continue
    return n


def get_last_config(device_id: int) -> Optional[Dict[str, Any]]:
    return get_latest_config(device_id)


def get_last_diff(device_id: int) -> Optional[Dict[str, Any]]:
    return _configs().get_last_diff(device_id)


def delete_device_by_hostname(hostname: str) -> None:
    with get_conn() as conn:
        row = conn.execute("SELECT id FROM devices WHERE hostname = ?", (hostname,)).fetchone()
        if row:
            did = row["id"]
            for tbl in ("findings", "cve_findings", "snmp_metrics", "alerts",
                        "compliance_scores", "configs", "config_diffs"):
                conn.execute(f"DELETE FROM {tbl} WHERE device_id = ?", (did,))
            conn.execute("DELETE FROM devices WHERE id = ?", (did,))


# ---------------- FortiGate scans (historisation) ----------------

def insert_fortigate_scan(site: str, source: str, report: Dict[str, Any]) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO fortigate_scans (scanned_at, site, source, policy_count, counts, findings)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (_now(), site, source, report.get("policy_count", 0),
             json.dumps(report.get("counts", {}), ensure_ascii=False),
             json.dumps(report.get("findings", []), ensure_ascii=False)),
        )
        return cur.lastrowid


def get_last_fortigate_scan(site: str, before_id: Optional[int] = None) -> Optional[Dict[str, Any]]:
    sql = "SELECT * FROM fortigate_scans WHERE site = ?"
    params: List[Any] = [site]
    if before_id is not None:
        sql += " AND id < ?"
        params.append(before_id)
    sql += " ORDER BY id DESC LIMIT 1"
    with get_conn() as conn:
        row = conn.execute(sql, params).fetchone()
        return dict(row) if row else None


def list_fortigate_scans(site: Optional[str] = None, limit: int = 30) -> List[Dict[str, Any]]:
    sql = "SELECT id, scanned_at, site, source, policy_count, counts FROM fortigate_scans"
    params: List[Any] = []
    if site:
        sql += " WHERE site = ?"
        params.append(site)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with get_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]


# ---------------- Users & sessions (RBAC) ----------------

def create_user(username: str, password_hash: str, role: str = "viewer", persona: Optional[str] = None) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, role, active, created_at, persona) VALUES (?, ?, ?, 1, ?, ?)",
            (username, password_hash, role, _now(), persona),
        )
        return cur.lastrowid


def update_user_persona(username: str, persona: Optional[str]) -> None:
    with get_conn() as conn:
        conn.execute("UPDATE users SET persona = ? WHERE username = ?", (persona, username))


def get_user(username: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return dict(row) if row else None


def get_view_grants(username: str) -> Dict[str, str]:
    with get_conn() as conn:
        return {r["view"]: r["level"] for r in conn.execute("SELECT view, level FROM view_grants WHERE username = ?", (username,)).fetchall()}


def set_view_grants(username: str, grants: Dict[str, str], granted_by: str) -> None:
    """Remplace les droits propres du compte (atomique)."""
    with get_conn() as conn:
        conn.execute("DELETE FROM view_grants WHERE username = ?", (username,))
        for view, level in grants.items():
            conn.execute("INSERT INTO view_grants (username, view, level, granted_by, granted_at) VALUES (?,?,?,?,?)",
                         (username, view, level, granted_by, _now()))
        conn.commit()


def list_users() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT id, username, role, persona, active, created_at, last_login FROM users ORDER BY username").fetchall()
        return [dict(r) for r in rows]


def count_users() -> int:
    with get_conn() as conn:
        return conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]


def update_user_password(username: str, password_hash: str) -> None:
    with get_conn() as conn:
        conn.execute("UPDATE users SET password_hash = ? WHERE username = ?", (password_hash, username))


def update_user_role(username: str, role: str) -> None:
    with get_conn() as conn:
        conn.execute("UPDATE users SET role = ? WHERE username = ?", (role, username))


def set_user_active(username: str, active: bool) -> None:
    with get_conn() as conn:
        conn.execute("UPDATE users SET active = ? WHERE username = ?", (1 if active else 0, username))


def delete_user(username: str) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM users WHERE username = ?", (username,))


def touch_user_login(username: str) -> None:
    with get_conn() as conn:
        conn.execute("UPDATE users SET last_login = ? WHERE username = ?", (_now(), username))


def _session_token_hash(token: str) -> str:
    """Hache un jeton de session (SHA-256) avant stockage en base."""
    return "sha256:" + hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(token: str, username: str, role: str, ttl_hours: int = 24) -> None:
    expires = (datetime.now() + timedelta(hours=ttl_hours)).strftime(_TS_FMT)
    stored = _session_token_hash(token)
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO sessions (token, username, role, created_at, expires_at)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(token) DO UPDATE SET
                   username = excluded.username,
                   role = excluded.role,
                   created_at = excluded.created_at,
                   expires_at = excluded.expires_at""",
            (stored, username, role, _now(), expires),
        )


def get_session(token: str) -> Optional[Dict[str, Any]]:
    hashed = _session_token_hash(token)
    with get_conn() as conn:
        row = conn.execute(
            """SELECT s.*
               FROM sessions s
               LEFT JOIN users u ON u.username = s.username
               WHERE s.token IN (?, ?)
                 AND s.expires_at > ?
                 AND (u.username IS NULL OR u.active = 1)""",
            (hashed, token, _now()),
        ).fetchone()
        return dict(row) if row else None


def delete_session(token: str) -> None:
    hashed = _session_token_hash(token)
    with get_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE token IN (?, ?)", (hashed, token))


def delete_user_sessions(username: str) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE username = ?", (username,))


def cleanup_expired_sessions() -> int:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (_now(),))
        return cur.rowcount


# ---------------- Flows (NetFlow/sFlow) ----------------

def insert_flows_bulk(rows: List[Dict[str, Any]]) -> int:
    """Insère un lot de conversations agrégées. rows: liste de dicts
    {exporter_ip, src_ip, dst_ip, src_port, dst_port, protocol, app, bytes, packets}."""
    if not rows:
        return 0
    ts = _now()
    with get_conn() as conn:
        conn.executemany(
            """
            INSERT INTO flows (collected_at, exporter_ip, src_ip, dst_ip, src_port,
                               dst_port, protocol, app, bytes, packets)
            VALUES (:collected_at, :exporter_ip, :src_ip, :dst_ip, :src_port,
                    :dst_port, :protocol, :app, :bytes, :packets)
            """,
            [{"collected_at": ts, **r} for r in rows],
        )
    return len(rows)


def get_flow_top_talkers(hours: int = 1, limit: int = 15) -> List[Dict[str, Any]]:
    since = _since(hours=hours)
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT src_ip, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows
            FROM flows WHERE collected_at >= ?
            GROUP BY src_ip ORDER BY bytes DESC LIMIT ?
            """,
            (since, limit),
        ).fetchall()
        return [dict(r) for r in rows]


def get_flow_top_apps(hours: int = 1, limit: int = 12) -> List[Dict[str, Any]]:
    since = _since(hours=hours)
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT app, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows
            FROM flows WHERE collected_at >= ?
            GROUP BY app ORDER BY bytes DESC LIMIT ?
            """,
            (since, limit),
        ).fetchall()
        return [dict(r) for r in rows]


def get_flow_top_conversations(hours: int = 1, limit: int = 20) -> List[Dict[str, Any]]:
    since = _since(hours=hours)
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT src_ip, dst_ip, dst_port, protocol, app,
                   SUM(bytes) AS bytes, SUM(packets) AS packets
            FROM flows WHERE collected_at >= ?
            GROUP BY src_ip, dst_ip, dst_port, protocol, app
            ORDER BY bytes DESC LIMIT ?
            """,
            (since, limit),
        ).fetchall()
        return [dict(r) for r in rows]


def get_flow_stats(hours: int = 1) -> Dict[str, Any]:
    since = _since(hours=hours)
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) AS records, COALESCE(SUM(bytes),0) AS bytes,
                   COUNT(DISTINCT src_ip) AS talkers, COUNT(DISTINCT exporter_ip) AS exporters,
                   MAX(collected_at) AS last_seen
            FROM flows WHERE collected_at >= ?
            """,
            (since,),
        ).fetchone()
        return dict(row) if row else {}


def get_flow_by_exporter(hours: int = 1, limit: int = 20) -> List[Dict[str, Any]]:
    """Volume par équipement exportateur NetFlow (→ rattaché à un site en amont)."""
    since = _since(hours=hours)
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT exporter_ip, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flows
            FROM flows WHERE collected_at >= ?
            GROUP BY exporter_ip ORDER BY bytes DESC LIMIT ?
            """,
            (since, limit),
        ).fetchall()
        return [dict(r) for r in rows]


def cleanup_old_flows(retention_days: int = 7) -> int:
    cutoff = _since(days=retention_days)
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM flows WHERE collected_at < ?", (cutoff,))
        return cur.rowcount


# ---------------- Edit jobs (mode édition) ----------------

def insert_edit_job(device_id: Optional[int], hostname: str, requested_by: str,
                    commands: List[str], dry_run: bool, save_config: bool,
                    status: str = "queued", error: str = "") -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO edit_jobs (device_id, hostname, requested_by, commands, dry_run,
                                   save_config, status, error, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (device_id, hostname, requested_by, json.dumps(commands, ensure_ascii=False),
             int(dry_run), int(save_config), status, error, _now()),
        )
        return cur.lastrowid


def update_edit_job(job_id: int, **fields) -> None:
    allowed = {"status", "output", "error", "backup_config_id", "started_at", "finished_at", "change_id", "rollback_state"}
    sets, params = [], []
    for k, v in fields.items():
        if k in allowed:
            sets.append(f"{k} = ?")
            params.append(v)
    if not sets:
        return
    params.append(job_id)
    with get_conn() as conn:
        conn.execute(f"UPDATE edit_jobs SET {', '.join(sets)} WHERE id = ?", params)


def list_change_jobs(change_id: int) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM edit_jobs WHERE change_id = ? ORDER BY id", (change_id,)).fetchall()]


def get_edit_job(job_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM edit_jobs WHERE id = ?", (job_id,)).fetchone()
        return dict(row) if row else None


def list_edit_jobs(hostname: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM edit_jobs"
    params: List[Any] = []
    if hostname:
        sql += " WHERE hostname = ?"
        params.append(hostname)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with get_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]


def get_collection_history(limit: int = 50) -> List[Dict[str, Any]]:
    """Return last N collection events derived from configs table."""
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT
                SUBSTR(CAST(collected_at AS TEXT), 1, 16) as started_at,
                COUNT(*) as total,
                COUNT(*) as ok_count,
                0 as error_count,
                NULL as error_devices,
                NULL as site,
                0 as drifts
            FROM configs
            GROUP BY SUBSTR(CAST(collected_at AS TEXT), 1, 16)
            ORDER BY started_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


# ---------------- RAG FTS5 ----------------

def init_rag_fts() -> None:
    """Crée la table virtuelle FTS5 pour la recherche RAG."""
    with get_conn() as conn:
        conn.execute(
            """
            CREATE VIRTUAL TABLE IF NOT EXISTS rag_fts USING fts5(
                source_type,
                source_id UNINDEXED,
                hostname,
                site,
                content,
                tokenize='unicode61'
            )
            """
        )


def rag_reindex(documents: List[Tuple]) -> int:
    """
    Remplace l'index FTS5.
    documents: liste de (source_type, source_id, hostname, site, content)
    """
    init_rag_fts()
    with get_conn() as conn:
        conn.execute("DELETE FROM rag_fts")
        for doc in documents:
            conn.execute(
                "INSERT INTO rag_fts (source_type, source_id, hostname, site, content) VALUES (?, ?, ?, ?, ?)",
                doc,
            )
        return len(documents)


def rag_document_count() -> int:
    with get_conn() as conn:
        try:
            row = conn.execute("SELECT COUNT(*) as c FROM rag_fts").fetchone()
            return row["c"] if row else 0
        except sqlite3.OperationalError:
            return 0


def rag_search(query: str, limit: int = 8) -> List[Dict[str, Any]]:
    """Recherche FTS5 — retourne des extraits indexés."""
    init_rag_fts()
    if not query.strip():
        return []
    # Nettoyage basique pour FTS5
    stopwords = {"quel", "quels", "quelle", "les", "des", "une", "sur", "par", "avec", "dans", "pour", "sont", "est"}
    terms = [t for t in re.findall(r"\w{3,}", query, re.I) if t.lower() not in stopwords]
    if not terms:
        terms = [query[:50]]

    host_terms = [t for t in terms if re.match(r"^(CMA|CM|FGT)[A-Z0-9]+$", t, re.I)]

    with get_conn() as conn:
        results: List[Dict[str, Any]] = []
        seen = set()
        queries: List[str] = []
        if host_terms:
            queries.append(" OR ".join(f"hostname:{h}" for h in host_terms[:3]))
        if len(terms) > 1:
            queries.append(" ".join(terms[:6]))
        queries.append(" OR ".join(terms[:6]))
        queries.append(" OR ".join(f"{t}*" for t in terms[:4]))
        for fts_query in queries:
            try:
                rows = conn.execute(
                    """
                    SELECT source_type, source_id, hostname, site, content
                    FROM rag_fts
                    WHERE rag_fts MATCH ?
                    LIMIT ?
                    """,
                    (fts_query, limit),
                ).fetchall()
                for r in rows:
                    key = (r["source_type"], r["source_id"])
                    if key not in seen:
                        seen.add(key)
                        results.append(dict(r))
                if results:
                    break
            except sqlite3.OperationalError:
                continue
        return results[:limit]


# ---------------- Chat sessions ----------------

def create_chat_session(username: Optional[str] = None, title: str = "Nouvelle conversation") -> int:
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO chat_sessions (username, title, created_at) VALUES (?, ?, ?)",
            (username, title, _now()),
        )
        return cur.lastrowid


def add_chat_message(session_id: int, role: str, content: str, sources_json: str = "",
                     ai_meta_json: str = "") -> int:
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO chat_messages (session_id, role, content, sources_json, created_at, ai_meta_json)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (session_id, role, content, sources_json or "", _now(), ai_meta_json or None),
        )
        return cur.lastrowid


def list_chat_sessions(username: Optional[str] = None, limit: int = 20) -> List[Dict[str, Any]]:
    sql = """
        SELECT s.id, s.username, s.title, s.created_at,
               COUNT(m.id) AS message_count,
               MAX(m.created_at) AS last_message_at
        FROM chat_sessions s
        LEFT JOIN chat_messages m ON m.session_id = s.id
    """
    params: List[Any] = []
    if username:
        sql += " WHERE s.username = ?"
        params.append(username)
    sql += " GROUP BY s.id, s.username, s.title, s.created_at ORDER BY COALESCE(MAX(m.created_at), s.created_at) DESC LIMIT ?"
    params.append(limit)
    with get_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]


def get_chat_session(session_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM chat_sessions WHERE id = ?", (session_id,)).fetchone()
        return dict(row) if row else None


def delete_chat_session(session_id: int, username: Optional[str] = None) -> bool:
    with get_conn() as conn:
        if username:
            row = conn.execute(
                "SELECT id FROM chat_sessions WHERE id = ? AND username = ?",
                (session_id, username),
            ).fetchone()
            if not row:
                return False
        conn.execute("DELETE FROM chat_messages WHERE session_id = ?", (session_id,))
        conn.execute("DELETE FROM chat_sessions WHERE id = ?", (session_id,))
        return True


def get_chat_messages(session_id: int) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM chat_messages WHERE session_id = ? ORDER BY created_at",
            (session_id,),
        ).fetchall()
        return [dict(r) for r in rows]


# ---------------- Rapport hebdomadaire (activité & analyses) ----------------

def get_findings_since(days: int = 7, resolved_only: bool = False) -> List[Dict[str, Any]]:
    since = _since(days=days)
    sql = """
        SELECT f.*, d.hostname, d.site, d.ip FROM findings f
        JOIN devices d ON d.id = f.device_id
        WHERE """
    if resolved_only:
        sql += "f.is_resolved = 1 AND f.resolved_at >= ?"
    else:
        sql += "f.detected_at >= ?"
    sql += " ORDER BY f.detected_at DESC"
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(sql, (since,)).fetchall()]


def get_alerts_since(days: int = 7) -> List[Dict[str, Any]]:
    """Alertes canoniques apparues sur la période (rapports)."""
    from naica.operational import queries
    return queries.list_alerts(None, since=_since(days=days), limit=5000)


def get_cves_since(days: int = 7) -> List[Dict[str, Any]]:
    since = _since(days=days)
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT c.*, d.hostname, d.site FROM cve_findings c
            JOIN devices d ON d.id = c.device_id
            WHERE c.detected_at >= ?
            ORDER BY c.cvss_score DESC, c.detected_at DESC
            """,
            (since,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_collection_stats_since(days: int = 7) -> Dict[str, Any]:
    since = _since(days=days)
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT SUBSTR(CAST(collected_at AS TEXT), 1, 10) as day,
                   COUNT(*) as configs,
                   COUNT(DISTINCT device_id) as devices
            FROM configs
            WHERE collected_at >= ?
            GROUP BY SUBSTR(CAST(collected_at AS TEXT), 1, 10)
            ORDER BY day
            """,
            (since,),
        ).fetchall()
        daily = [dict(r) for r in rows]
        total = conn.execute(
            "SELECT COUNT(*) as c, COUNT(DISTINCT device_id) as d FROM configs WHERE collected_at >= ?",
            (since,),
        ).fetchone()
        return {
            "daily": daily,
            "total_configs": total["c"] if total else 0,
            "unique_devices": total["d"] if total else 0,
            "collection_runs": len(daily),
        }


def get_score_evolution_by_site(days: int = 7) -> Dict[str, Dict[str, Any]]:
    """Score moyen début vs fin de période par site."""
    since = _since(days=days)
    sites = {}
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT site, scored_at, score FROM compliance_scores
            WHERE scored_at >= ?
            ORDER BY site, scored_at
            """,
            (since,),
        ).fetchall()
        for r in rows:
            site = r["site"]
            if site not in sites:
                sites[site] = {"scores": [], "first": None, "last": None}
            sites[site]["scores"].append(r["score"])
            if sites[site]["first"] is None:
                sites[site]["first"] = r["score"]
            sites[site]["last"] = r["score"]
    for site, data in sites.items():
        scores = data["scores"]
        data["avg"] = round(sum(scores) / len(scores), 1) if scores else 0
        data["delta"] = (data["last"] - data["first"]) if data["first"] is not None and data["last"] is not None else 0
    return sites


def get_snmp_poll_count_since(days: int = 7) -> int:
    since = _since(days=days)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT COUNT(*) as c FROM snmp_metrics WHERE collected_at >= ?",
            (since,),
        ).fetchone()
        return row["c"] if row else 0


def get_edit_jobs_since(days: int = 7) -> List[Dict[str, Any]]:
    since = _since(days=days)
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM edit_jobs WHERE created_at >= ? ORDER BY created_at DESC",
            (since,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_assistant_activity_since(days: int = 7) -> Dict[str, int]:
    since = _since(days=days)
    with get_conn() as conn:
        try:
            sessions = conn.execute(
                "SELECT COUNT(*) as c FROM chat_sessions WHERE created_at >= ?", (since,)
            ).fetchone()["c"]
            questions = conn.execute(
                "SELECT COUNT(*) as c FROM chat_messages WHERE role = 'user' AND created_at >= ?",
                (since,),
            ).fetchone()["c"]
            return {"sessions": sessions, "questions": questions}
        except sqlite3.OperationalError:
            return {"sessions": 0, "questions": 0}


# ---------------- FortiGate : instantanés réseau normalisés (Network Truth v2) ----------------

def save_fortigate_snapshot(hostname: str, site: str, host_ip: str, collected_at: str,
                            data: Dict[str, Any], errors: Optional[List[str]] = None) -> None:
    """Un instantané (le dernier) par pare-feu : faits normalisés, jamais la configuration brute."""
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO fortigate_snapshots (hostname, site, host_ip, collected_at, ok, errors, data)
            VALUES (?, ?, ?, ?, 1, ?, ?)
            ON CONFLICT(hostname) DO UPDATE SET site=excluded.site, host_ip=excluded.host_ip,
                collected_at=excluded.collected_at, ok=1, errors=excluded.errors, data=excluded.data
            """,
            (hostname, site, host_ip, collected_at, json.dumps(errors or [], ensure_ascii=False),
             json.dumps(data, ensure_ascii=False)),
        )


def mark_fortigate_snapshot_failed(hostname: str, site: str, host_ip: str, error: str) -> None:
    """Échec complet de collecte : le dernier bon instantané est CONSERVÉ (seul l'état d'échec change)."""
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO fortigate_snapshots (hostname, site, host_ip, collected_at, ok, errors, data)
            VALUES (?, ?, ?, NULL, 0, ?, NULL)
            ON CONFLICT(hostname) DO UPDATE SET ok=0, errors=excluded.errors, site=excluded.site, host_ip=excluded.host_ip
            """,
            (hostname, site, host_ip, json.dumps([error], ensure_ascii=False)),
        )


def list_fortigate_snapshots(site: Optional[str] = None) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT hostname, site, host_ip, collected_at, ok, errors, data FROM fortigate_snapshots "
            "WHERE (? IS NULL OR site = ?) ORDER BY hostname", (site, site)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["data"] = json.loads(d["data"]) if d.get("data") else None
        d["errors"] = json.loads(d["errors"]) if d.get("errors") else []
        d["ok"] = bool(d["ok"])
        out.append(d)
    return out


def get_fortigate_scans_since(days: int = 7) -> List[Dict[str, Any]]:
    since = _since(days=days)
    with get_conn() as conn:
        try:
            rows = conn.execute(
                "SELECT * FROM fortigate_scans WHERE scanned_at >= ? ORDER BY scanned_at DESC",
                (since,),
            ).fetchall()
            return [dict(r) for r in rows]
        except sqlite3.OperationalError:
            return []


def count_alerts_by_type_since(days: int = 7) -> Dict[str, int]:
    from naica.operational import queries
    return queries.count_by_type_since(_since(days=days))

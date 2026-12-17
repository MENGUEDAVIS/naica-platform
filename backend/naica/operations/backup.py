"""
NAICA — Deterministic Backup, Restore, and Integrity Verification (RC v1).

Implements Sections 5, 6, 17:
- Online SQLite backup (`sqlite3.Connection.backup`) of a disposable database copy
- Evidence / config snapshot + deterministic `manifest.json` with SHA-256 digests
- Full restore into a clean target directory and verification across:
  devices, topology, compliance, vulnerabilities, lifecycle, renewal,
  treatments, alerts, incidents, audit trail, event outbox, projections, and schema_migrations
- SQLite `PRAGMA integrity_check` and `PRAGMA foreign_key_check`
"""

from datetime import datetime
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import time
from typing import Any, Dict, List, Optional


VERIFICATION_TABLES: List[str] = [
    "devices",
    "configs",
    "findings",
    "compliance_scores",
    "policy_evaluations",
    "compliance_treatments",
    "compliance_exceptions",
    "asset_identity",
    "lifecycle_assessments",
    "vulnerability_applicability",
    "renewal_plans",
    "operational_alerts",
    "operational_incidents",
    "operational_audit_log",
    "assurance_outbox",
    "site_assurance_projection",
    "fleet_operations_projection",
    "incident_projection",
    "schema_migrations",
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_database_integrity(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Runs SQLite PRAGMA integrity_check and PRAGMA foreign_key_check on a connection."""
    cur = conn.cursor()
    cur.execute("PRAGMA integrity_check;")
    integrity_rows = [r[0] for r in cur.fetchall()]
    integrity_ok = integrity_rows == ["ok"]

    cur.execute("PRAGMA foreign_key_check;")
    fk_violations = [dict(zip(["table", "rowid", "parent", "fkid"], r)) for r in cur.fetchall()]

    return {
        "integrity_check": "ok" if integrity_ok else integrity_rows,
        "integrity_ok": integrity_ok,
        "foreign_key_violations": len(fk_violations),
        "foreign_key_details": fk_violations,
    }


def _collect_table_counts(conn: sqlite3.Connection) -> Dict[str, int]:
    cur = conn.cursor()
    counts: Dict[str, int] = {}
    for table in VERIFICATION_TABLES:
        cur.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (table,),
        )
        if cur.fetchone():
            cur.execute(f"SELECT COUNT(*) FROM {table}")
            counts[table] = int(cur.fetchone()[0])
        else:
            counts[table] = 0
    return counts


def create_rc_backup(
    source_db_path: Path,
    backup_dir: Path,
    *,
    config_files: Optional[List[Path]] = None,
    evidence_files: Optional[List[Path]] = None,
    release_version: str = "rc-1.0.0",
) -> Dict[str, Any]:
    """
    Creates an atomic SQLite backup + manifest with SHA-256 checksums in `backup_dir`.
    Never mutates `source_db_path`.
    """
    source_db_path = Path(source_db_path)
    backup_dir = Path(backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)

    db_backup_path = backup_dir / "naica_backup.db"
    src_conn = sqlite3.connect(f"file:{source_db_path.as_posix()}?mode=ro", uri=True)
    dst_conn = sqlite3.connect(str(db_backup_path))
    try:
        src_conn.backup(dst_conn)
        table_counts = _collect_table_counts(src_conn)
        cur = src_conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='schema_migrations'")
        migrations: List[str] = []
        if cur.fetchone():
            cur.execute("SELECT version FROM schema_migrations ORDER BY version ASC")
            migrations = [r[0] for r in cur.fetchall()]
    finally:
        dst_conn.close()
        src_conn.close()

    copied_configs: List[Dict[str, str]] = []
    if config_files:
        cfg_dir = backup_dir / "config"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        for cfg in config_files:
            cfg_p = Path(cfg)
            if cfg_p.exists():
                target = cfg_dir / cfg_p.name
                shutil.copy2(cfg_p, target)
                copied_configs.append({"name": cfg_p.name, "sha256": _sha256_file(target)})

    copied_evidence: List[Dict[str, str]] = []
    if evidence_files:
        ev_dir = backup_dir / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        for ev in evidence_files:
            ev_p = Path(ev)
            if ev_p.exists():
                target = ev_dir / ev_p.name
                shutil.copy2(ev_p, target)
                copied_evidence.append({"name": ev_p.name, "sha256": _sha256_file(target)})

    db_sha256 = _sha256_file(db_backup_path)
    manifest = {
        "release_version": release_version,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "database_file": db_backup_path.name,
        "database_size_bytes": db_backup_path.stat().st_size,
        "database_sha256": db_sha256,
        "schema_migrations": migrations,
        "table_counts": table_counts,
        "config_files": copied_configs,
        "evidence_files": copied_evidence,
    }
    manifest_path = backup_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

    return {
        "BACKUP_CREATED": True,
        "backup_dir": str(backup_dir),
        "db_backup_path": str(db_backup_path),
        "manifest_path": str(manifest_path),
        "database_sha256": db_sha256,
        "table_counts": table_counts,
        "schema_migrations": migrations,
    }


def restore_and_verify_rc_backup(
    backup_dir: Path,
    restore_target_dir: Path,
) -> Dict[str, Any]:
    """
    Restores a backup created by `create_rc_backup` into `restore_target_dir`
    and verifies SHA-256, SQLite integrity, foreign keys, and row counts across all 14 domains.
    """
    t0 = time.perf_counter()
    backup_dir = Path(backup_dir)
    restore_target_dir = Path(restore_target_dir)
    restore_target_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = backup_dir / "manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Missing backup manifest: {manifest_path}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    backup_db_path = backup_dir / manifest["database_file"]
    if not backup_db_path.exists():
        raise FileNotFoundError(f"Missing backup database file: {backup_db_path}")

    actual_backup_sha = _sha256_file(backup_db_path)
    if actual_backup_sha != manifest["database_sha256"]:
        raise ValueError(
            f"Backup checksum mismatch: expected {manifest['database_sha256']}, got {actual_backup_sha}"
        )

    restored_db_path = restore_target_dir / "naica_restored.db"
    src_conn = sqlite3.connect(f"file:{backup_db_path.as_posix()}?mode=ro", uri=True)
    dst_conn = sqlite3.connect(str(restored_db_path))
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()

    verify_conn = sqlite3.connect(f"file:{restored_db_path.as_posix()}?mode=ro", uri=True)
    try:
        integrity = verify_database_integrity(verify_conn)
        restored_counts = _collect_table_counts(verify_conn)
        cur = verify_conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='schema_migrations'")
        restored_migrations: List[str] = []
        if cur.fetchone():
            cur.execute("SELECT version FROM schema_migrations ORDER BY version ASC")
            restored_migrations = [r[0] for r in cur.fetchall()]
    finally:
        verify_conn.close()

    expected_counts = manifest.get("table_counts", {})
    counts_match = restored_counts == expected_counts
    migrations_match = restored_migrations == manifest.get("schema_migrations", [])
    restored_sha = _sha256_file(restored_db_path)
    restore_ok = bool(
        integrity["integrity_ok"]
        and integrity["foreign_key_violations"] == 0
        and counts_match
        and migrations_match
    )
    duration_sec = round(max(0.001, time.perf_counter() - t0), 4)

    return {
        "RESTORE_TESTED": True,
        "RESTORE_SUCCESS": restore_ok,
        "RESTORE_DURATION": duration_sec,
        "restored_db_path": str(restored_db_path),
        "restored_sha256": restored_sha,
        "integrity": integrity,
        "counts_match": counts_match,
        "migrations_match": migrations_match,
        "table_counts": restored_counts,
        "schema_migrations": restored_migrations,
    }

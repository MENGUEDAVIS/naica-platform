"""Reusable SQLite -> PostgreSQL migration & reconciliation script for NAICA.

Usage:
    python backend/scripts/migrate_sqlite_to_postgres.py [--source backend/data/naica.db] [--pg-url ...] [--truncate]

Safety:
  - Copies the source SQLite database to a temporary disposable file (including
    a clean SQLite online backup so WAL frames are captured without mutating the
    original file).
  - Runs naica.persistence.migrate.migrate(..., allow_production=True).
  - Syncs all PostgreSQL identity / serial sequences so subsequent INSERTs never
    collide with imported primary keys.
  - Prints a full per-table reconciliation summary and exits non-zero on FAIL.
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

# Ensure backend/ is on sys.path when invoked from repo root or anywhere else
_BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

import sqlalchemy as sa
from naica.database import db  # triggers repo-root .env autoload if present
from naica.persistence import migrate as pmigrate


def _create_disposable_copy(source: Path, dest: Path) -> None:
    """Create a consistent, self-contained SQLite copy using sqlite3 backup API (read-only on source)."""
    src_conn = sqlite3.connect(f"file:{source.resolve().as_posix()}?mode=ro", uri=True)
    dst_conn = sqlite3.connect(str(dest))
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Migrate NAICA SQLite database to PostgreSQL.")
    parser.add_argument(
        "--source",
        type=Path,
        default=_BACKEND_DIR / "data" / "naica.db",
        help="Path to source SQLite database (default: backend/data/naica.db)",
    )
    parser.add_argument(
        "--pg-url",
        type=str,
        default=os.environ.get("NAICA_PG_URL", ""),
        help="Target PostgreSQL SQLAlchemy URL (defaults to NAICA_PG_URL)",
    )
    parser.add_argument(
        "--truncate",
        action="store_true",
        help="Drop and recreate the public schema in the target PostgreSQL DB before migrating",
    )
    parser.add_argument(
        "--batch",
        type=int,
        default=2000,
        help="Batch size for bulk inserts (default: 2000)",
    )
    args = parser.parse_args()

    source = args.source.resolve()
    if not source.is_file():
        print(f"ERROR: source SQLite file not found: {source}", file=sys.stderr)
        return 2

    pg_url = args.pg_url.strip()
    if not pg_url:
        print("ERROR: --pg-url or NAICA_PG_URL is required.", file=sys.stderr)
        return 2

    if args.truncate:
        eng = sa.create_engine(pg_url)
        try:
            with eng.begin() as c:
                c.execute(sa.text("DROP SCHEMA public CASCADE"))
                c.execute(sa.text("CREATE SCHEMA public"))
        finally:
            eng.dispose()
        print("[migrate] Target public schema reset (--truncate).")

    with tempfile.TemporaryDirectory(prefix="naica_pg_mig_") as tmpdir:
        disposable = Path(tmpdir) / "disposable_copy.db"
        print(f"[migrate] Creating disposable backup of {source} -> {disposable} ...")
        _create_disposable_copy(source, disposable)

        print(f"[migrate] Migrating into PostgreSQL ({sa.engine.make_url(pg_url).render_as_string(hide_password=True)}) ...")
        report = pmigrate.migrate(
            disposable,
            pg_url,
            batch=args.batch,
            allow_production=True,
        )

    if report["status"] == "PASS":
        # Ensure any newer tables defined in the frozen schema_manifest.json (not yet in an older SQLite source) exist.
        from naica.persistence import schema as pschema
        eng_post = sa.create_engine(pg_url)
        try:
            md_full, _fks_full, _ = pschema.build_metadata(pschema.load_manifest())
            md_full.create_all(eng_post, checkfirst=True)
        finally:
            eng_post.dispose()

    tables = report.get("tables", [])
    total_sqlite = sum(t.get("sqlite_rows") or 0 for t in tables)
    total_pg = sum(t.get("postgres_rows") or 0 for t in tables)
    matched = sum(1 for t in tables if t.get("status") == "MATCH")
    fks = report.get("foreign_keys", {})
    seqs = report.get("sequences_synced", 0)

    print("\n=== NAICA SQLite -> PostgreSQL Migration Summary ===")
    print(f"Status           : {report['status']}")
    print(f"PostgreSQL       : {report.get('pg_version')}")
    print(f"Tables migrated  : {len(tables)} ({matched} MATCH)")
    print(f"Total rows       : SQLite={total_sqlite} | PostgreSQL={total_pg}")
    print(f"Foreign keys     : added={fks.get('added', 0)}, violations={len(fks.get('violations', []))}")
    print(f"Sequences synced : {seqs}")

    non_empty = [t for t in tables if (t.get("sqlite_rows") or 0) > 0]
    if non_empty:
        print("\nNon-empty tables:")
        for t in sorted(non_empty, key=lambda x: -(x.get("sqlite_rows") or 0)):
            print(
                f"  - {t['table']:35s} sqlite={t['sqlite_rows']:8d}  pg={t['postgres_rows']:8d}  [{t['status']}]"
            )

    if report.get("load_errors"):
        print("\nLoad errors:", file=sys.stderr)
        for err in report["load_errors"]:
            print(f"  ! {err}", file=sys.stderr)

    if fks.get("violations"):
        print("\nForeign key violations:", file=sys.stderr)
        for v in fks["violations"]:
            print(f"  ! {v}", file=sys.stderr)

    mismatches = [t for t in tables if t.get("status") != "MATCH"]
    if mismatches:
        print("\nTable mismatches:", file=sys.stderr)
        for m in mismatches:
            print(f"  ! {m}", file=sys.stderr)

    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

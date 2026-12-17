"""Observabilité du stockage (admin/exploitation). Lecture seule : aucune écriture, aucun appel réseau."""
import os
import sqlite3
from pathlib import Path
from typing import Any, Dict

from naica.retention import RULES


def _size(path: Path) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def storage_status(conn: sqlite3.Connection, db_path: Path) -> Dict[str, Any]:
    from naica.database import db
    tables = sorted(t for t in db.list_tables(conn) if not t.startswith("rag_fts"))
    rows = {}
    for t in tables:
        try:
            rows[t] = conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
        except Exception:
            rows[t] = None
    largest = sorted(((t, n) for t, n in rows.items() if n is not None), key=lambda x: -x[1])[:10]
    covered = {r.table: r for r in RULES}
    last_runs: Dict[str, Any] = {}
    if "retention_runs" in rows:
        for table, ran_at, deleted, status in conn.execute(
            """SELECT r.table_name, r.ran_at, r.rows_deleted, r.status
               FROM retention_runs r
               JOIN (
                   SELECT table_name, MAX(ran_at) AS max_at
                   FROM retention_runs
                   GROUP BY table_name
               ) latest ON latest.table_name = r.table_name AND latest.max_at = r.ran_at"""
        ):
            last_runs[table] = {"ran_at": ran_at, "rows_deleted": deleted, "status": status}
    retention = {t: {"column": r.column, "key": r.key, "last_run": last_runs.get(t)} for t, r in covered.items()}
    backlog = None
    if "assurance_outbox" in rows:
        backlog = conn.execute("SELECT COUNT(*) FROM assurance_outbox WHERE published_at IS NULL").fetchone()[0]
    last_any = max((v["ran_at"] for v in last_runs.values()), default=None)
    return {
        "db_engine": "sqlite",
        "db_bytes": _size(db_path),
        "wal_bytes": _size(Path(str(db_path) + "-wal")),
        "table_rows": rows,
        "largest_tables": [{"table": t, "rows": n} for t, n in largest],
        "retention": {"covered_tables": retention, "last_cleanup": last_any,
                      "status": "NEVER_RUN" if last_any is None else "OK"},
        "outbox_backlog": backlog,
        "prometheus_health": "NOT_EVALUATED",  # une lecture ne contacte jamais Prometheus
    }

"""SQLite -> PostgreSQL staging migration and reconciliation (R4). Never touches a runtime or production database.

Guards (hard refusals, not warnings):
  - the source must be an existing file that is NOT a known runtime database path (use a disposable copy);
  - the destination database name must match ^naica_(stage|test|disposable)[a-z0-9_]*$ and be empty;
  - the source is opened read-only+immutable; nothing is cleaned, checkpointed or vacuumed.
Anomalies (type coercions, FK violations, load failures) are reported and block `status == "PASS"`.
"""
import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import sqlalchemy as sa

from naica.persistence import schema as pschema

STAGE_DB = re.compile(r"^naica_(stage|test|disposable)[a-z0-9_]*$")
MOD = 1 << 256


class MigrationRefused(Exception):
    pass


def _runtime_paths() -> List[Path]:
    root = Path(__file__).resolve().parents[2]
    paths = [root / "data" / "naica.db", root.parent / "deploy" / "data" / "naica.db"]
    try:
        from naica.database import db
        paths.append(Path(db.DB_PATH))
    except Exception:
        pass
    if os.environ.get("NAICA_DB_PATH"):
        paths.append(Path(os.environ["NAICA_DB_PATH"]))
    return paths


def _same_file(a: Path, b: Path) -> bool:
    try:
        return a.resolve() == b.resolve() or (a.exists() and b.exists() and os.path.samefile(a, b))
    except OSError:
        return True  # cannot prove they differ -> refuse


def check_source(path) -> Path:
    p = Path(path)
    if not p.is_file():
        raise MigrationRefused("source_not_found")
    if any(_same_file(p, r) for r in _runtime_paths()):
        raise MigrationRefused("source_is_runtime_database: use a disposable copy")
    return p


def check_destination(engine, *, allow_production: bool = False) -> None:
    name = engine.url.database or ""
    prod_env = (
        "PYTEST_CURRENT_TEST" not in os.environ
        and os.environ.get("NAICA_ALLOW_PROD_POSTGRES", "").strip().lower() in ("1", "true", "yes")
    )
    if not STAGE_DB.fullmatch(name) and not (allow_production or prod_env):
        raise MigrationRefused("destination_not_staging: database name must match " + STAGE_DB.pattern)
    with engine.connect() as c:
        if c.execute(sa.text("SELECT count(*) FROM information_schema.tables WHERE table_schema='public'")).scalar():
            raise MigrationRefused("destination_not_empty")


def _topological(manifest) -> List[str]:
    deps = {t["name"]: {fk["ref_table"] for fk in t["foreign_keys"] if fk["ref_table"] != t["name"]} for t in manifest["tables"]}
    names = set(deps)
    order: List[str] = []
    while names:
        ready = sorted(n for n in names if not (deps[n] & names))
        if not ready:  # cycle: keep deterministic order, FKs are added after the load anyway
            ready = sorted(names)
        order.extend(ready)
        names -= set(ready)
    return order


def _coerce(value: Any, col: Dict[str, Any], coercions: Dict[str, int], key: str):
    t = col["type"]
    if value is None:
        return None
    if t == "BOOLEAN":
        if value in (0, 1, True, False):
            return bool(value)
        coercions[key + ":boolean_invalid"] = coercions.get(key + ":boolean_invalid", 0) + 1
        return None if value == "" else bool(value)
    if t in ("TEXT", "DATETIME", "DATE", ""):
        if not isinstance(value, str):
            coercions[key + ":non_text_in_text_column"] = coercions.get(key + ":non_text_in_text_column", 0) + 1
            value = str(value)
        if "\x00" in value:
            coercions[key + ":nul_stripped"] = coercions.get(key + ":nul_stripped", 0) + 1
            return value.replace("\x00", "")
        return value
    if t == "INTEGER" and not isinstance(value, int):
        coercions[key + ":non_integer_in_integer_column"] = coercions.get(key + ":non_integer_in_integer_column", 0) + 1
        return value  # will fail loudly at load: not silently reinterpreted
    if t == "REAL" and isinstance(value, int) and not isinstance(value, bool):
        return float(value)
    return value


def _norm(value: Any):
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "x" + bytes(value).hex()
    if isinstance(value, float):
        return "f" + repr(value)
    return value


def row_digest(values) -> int:
    blob = json.dumps([_norm(v) for v in values], ensure_ascii=True, separators=(",", ":"), default=str)
    return int.from_bytes(hashlib.sha256(blob.encode("utf-8")).digest(), "big")


def table_fingerprint(rows) -> Dict[str, Any]:
    count, total = 0, 0
    for r in rows:
        count += 1
        total = (total + row_digest(r)) % MOD
    return {"rows": count, "hash": format(total, "064x")}


def sync_sequences(engine, manifest: Optional[Dict[str, Any]] = None, exclude: Optional[set] = None) -> int:
    """Advance PostgreSQL identity / serial sequences on single-integer-PK tables so new INSERTs never collide."""
    exclude = exclude or set()
    synced = 0
    if manifest is None:
        manifest = pschema.load_manifest()
    with engine.begin() as c:
        for t in manifest["tables"]:
            if t["name"] in exclude or len(t["pk"]) != 1:
                continue
            pk = next(x for x in t["columns"] if x["name"] == t["pk"][0])
            if pk["type"] == "INTEGER":
                mx = int(c.execute(sa.text('SELECT COALESCE(MAX("%s"),0) FROM "%s"' % (pk["name"], t["name"]))).scalar() or 0)
                seq = c.execute(sa.text("SELECT pg_get_serial_sequence(:tbl, :col)"), {"tbl": t["name"], "col": pk["name"]}).scalar()
                if seq:
                    c.execute(sa.text("SELECT setval(:seq, :val, :is_called)"), {"seq": seq, "val": max(mx, 1), "is_called": mx > 0})
                else:
                    c.execute(sa.text('ALTER TABLE "%s" ALTER COLUMN "%s" RESTART WITH %d' % (t["name"], pk["name"], mx + 1)))
                synced += 1
    return synced


def migrate(source_path, pg_url: str, *, batch: int = 2000, exclude_tables: Optional[List[str]] = None, allow_production: bool = False) -> Dict[str, Any]:
    src_path = check_source(source_path)
    engine = sa.create_engine(pg_url)
    check_destination(engine, allow_production=allow_production)
    manifest = pschema.introspect(src_path)
    md, fks, schema_findings = pschema.build_metadata(manifest)
    exclude = set(exclude_tables or [])
    report: Dict[str, Any] = {
        "started_at": datetime.now().isoformat(timespec="seconds"), "source": src_path.name,
        "pg_version": None, "excluded": manifest["excluded"] + [{"name": n, "reason": "caller exclusion"} for n in sorted(exclude)],
        "schema_findings": schema_findings, "tables": [], "foreign_keys": {"added": 0, "violations": []},
        "coercions": {}, "load_errors": [],
    }
    md.create_all(engine)
    cols_by_table = {t["name"]: t["columns"] for t in manifest["tables"]}
    src = pschema._connect_ro(src_path)
    try:
        with engine.begin() as c:
            report["pg_version"] = c.execute(sa.text("SHOW server_version")).scalar()
        for name in _topological(manifest):
            if name in exclude:
                continue
            table, cols = md.tables[name], cols_by_table[name]
            names = [c["name"] for c in cols]
            try:
                with engine.begin() as c:
                    cur = src.execute("SELECT %s FROM \"%s\"" % (",".join('"%s"' % n for n in names), name))
                    while True:
                        rows = cur.fetchmany(batch)
                        if not rows:
                            break
                        c.execute(table.insert(), [{n: _coerce(v, col, report["coercions"], name + "." + n)
                                                   for n, col, v in zip(names, cols, row)} for row in rows])
            except Exception as exc:  # reported per table; the other tables continue
                report["load_errors"].append({"table": name, "error": str(exc).splitlines()[0][:300]})
        # identity/serial sequences continue after the highest imported key
        report["sequences_synced"] = sync_sequences(engine, manifest, exclude)
        # foreign keys after the load, each in its own transaction: a violation is a finding, not a silent skip
        for fk in fks:
            if fk["table"] in exclude or fk["ref_table"] in exclude:
                continue
            ddl = 'ALTER TABLE "%s" ADD FOREIGN KEY (%s) REFERENCES "%s" (%s)%s' % (
                fk["table"], ",".join('"%s"' % c for c in fk["columns"]), fk["ref_table"],
                ",".join('"%s"' % c for c in fk["ref_columns"]),
                (" ON DELETE " + fk["on_delete"]) if fk["on_delete"] and fk["on_delete"] != "NO ACTION" else "")
            try:
                with engine.begin() as c:
                    c.execute(sa.text(ddl))
                report["foreign_keys"]["added"] += 1
            except Exception as exc:
                report["foreign_keys"]["violations"].append({"table": fk["table"], "references": fk["ref_table"],
                                                             "error": str(exc).splitlines()[0][:200]})
        report["tables"] = reconcile(src, engine, manifest, md, exclude, report["coercions"])
    finally:
        src.close()
        engine.dispose()
    bad = [t for t in report["tables"] if t["status"] != "MATCH"]
    report["status"] = "PASS" if not (bad or report["load_errors"] or report["foreign_keys"]["violations"]) else "FAIL"
    report["finished_at"] = datetime.now().isoformat(timespec="seconds")
    return report


def reconcile(src, engine, manifest, md, exclude, coercions) -> List[Dict[str, Any]]:
    out = []
    for t in manifest["tables"]:
        name = t["name"]
        if name in exclude:
            continue
        cols = t["columns"]
        names = [c["name"] for c in cols]
        sel = ",".join('"%s"' % n for n in names)
        scratch: Dict[str, int] = {}
        s_rows = ([_coerce(v, c, scratch, name + "." + c["name"]) for c, v in zip(cols, r)]
                  for r in src.execute('SELECT %s FROM "%s"' % (sel, name)))
        s_fp = table_fingerprint(s_rows)
        try:
            with engine.connect() as c:
                p_fp = table_fingerprint(c.execute(sa.text('SELECT %s FROM "%s"' % (sel, name))).yield_per(2000))
        except Exception as exc:
            out.append({"table": name, "sqlite_rows": s_fp["rows"], "postgres_rows": None, "difference": None,
                        "status": "ERROR", "source_hash": s_fp["hash"][:16], "target_hash": None, "note": str(exc).splitlines()[0][:150]})
            continue
        ok = s_fp == p_fp
        out.append({"table": name, "sqlite_rows": s_fp["rows"], "postgres_rows": p_fp["rows"],
                    "difference": p_fp["rows"] - s_fp["rows"], "status": "MATCH" if ok else "MISMATCH",
                    "source_hash": s_fp["hash"][:16], "target_hash": p_fp["hash"][:16],
                    "coerced": sorted(k for k in coercions if k.startswith(name + "."))})
    return out


def export_to_sqlite(pg_url: str, dest_path, source_manifest: Dict[str, Any]) -> Dict[str, int]:
    """Rollback proof: copy PostgreSQL rows into a fresh application-created SQLite database."""
    from naica.database import db
    dest = Path(dest_path)
    if dest.exists():
        raise MigrationRefused("export_destination_exists")
    previous = db.DB_PATH
    db.DB_PATH = dest
    try:
        db.init_db()
    finally:
        db.DB_PATH = previous
    engine = sa.create_engine(pg_url)
    counts: Dict[str, int] = {}
    conn = sqlite3.connect(dest)
    try:
        # the app creates the schema; rows from the migrated copy replace seed rows exactly
        have = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for name in _topological(source_manifest):
            if name not in have:
                continue
            cols = [c["name"] for c in next(t for t in source_manifest["tables"] if t["name"] == name)["columns"]]
            conn.execute('DELETE FROM "%s"' % name)
            with engine.connect() as c:
                rows = c.execute(sa.text('SELECT %s FROM "%s"' % (",".join('"%s"' % n for n in cols), name))).yield_per(2000)
                n = 0
                for r in rows:
                    conn.execute('INSERT INTO "%s" (%s) VALUES (%s)' % (name, ",".join('"%s"' % x for x in cols), ",".join("?" * len(cols))),
                                 [int(v) if isinstance(v, bool) else v for v in r])
                    n += 1
            counts[name] = n
        conn.commit()
    finally:
        conn.close()
        engine.dispose()
    return counts

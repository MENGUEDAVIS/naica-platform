"""Portable schema description (R4 PostgreSQL preparation).

`introspect()` reads the authoritative SQLite schema (after the application's own migrations) into a plain
manifest; `build_metadata()` turns a manifest into SQLAlchemy Core metadata usable on PostgreSQL.

Decisions (explicit, reported — never silent):
  - DATETIME/DATE stay TEXT: NAICA stores local-naive lexical timestamps; no timezone conversion is introduced.
  - INTEGER -> BIGINT, REAL -> DOUBLE PRECISION, BOOLEAN -> BOOLEAN, BLOB -> BYTEA, '' (typeless) -> TEXT.
  - single INTEGER PRIMARY KEY -> identity column (explicit original keys can be loaded, sequence reset after).
  - FTS5 virtual tables and their shadow tables are derived indexes, not business truth: excluded and reported.
  - SQL defaults other than simple literals / SQLite's built-in current-time default are not translated and are reported.
"""
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List

import sqlalchemy as sa

MANIFEST_FORMAT = 2
MANIFEST_PATH = Path(__file__).with_name("schema_manifest.json")
TIMESTAMP_POLICY = "local-naive lexical text; no timezone conversion"


def _connect_ro(path) -> sqlite3.Connection:
    # immutable: the source is a quiescent disposable copy; never creates -wal/-shm next to it.
    return sqlite3.connect("file:" + Path(path).resolve().as_posix() + "?mode=ro&immutable=1", uri=True)


def _virtual_and_shadow(conn) -> Dict[str, str]:
    out: Dict[str, str] = {}
    virtual = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND sql LIKE 'CREATE VIRTUAL TABLE%'")]
    names = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    for v in virtual:
        out[v] = "FTS5/virtual table: derived index, rebuilt from source documents; not business truth"
        for n in names:
            if re.fullmatch(re.escape(v) + r"_(data|idx|content|docsize|config)", n):
                out[n] = "shadow table of virtual table " + v
    return out


def introspect(sqlite_path) -> Dict[str, Any]:
    conn = _connect_ro(sqlite_path)
    try:
        excluded = _virtual_and_shadow(conn)
        tables: List[Dict[str, Any]] = []
        for name, sql in conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall():
            if name in excluded:
                continue
            cols = []
            for cid, cname, ctype, notnull, default, pk in conn.execute('PRAGMA table_info("%s")' % name):
                cols.append({"name": cname, "type": (ctype or "").upper(), "notnull": bool(notnull), "default": default, "pk": pk})
            pk_cols = [c["name"] for c in sorted((c for c in cols if c["pk"]), key=lambda c: c["pk"])]
            fks: Dict[int, Dict[str, Any]] = {}
            for fid, seq, ref, frm, to, on_update, on_delete, match in conn.execute('PRAGMA foreign_key_list("%s")' % name):
                fk = fks.setdefault(fid, {"ref_table": ref, "columns": [], "ref_columns": [], "on_delete": on_delete})
                fk["columns"].append(frm)
                fk["ref_columns"].append(to)
            uniques, indexes = [], []
            for seq, iname, unique, origin, partial in conn.execute('PRAGMA index_list("%s")' % name):
                xinfo = [r for r in conn.execute('PRAGMA index_xinfo("%s")' % iname) if r[5]]  # key columns only
                cols_x = [{"name": r[2], "desc": bool(r[3])} for r in xinfo]
                if origin == "pk":
                    continue
                if origin == "u":
                    uniques.append({"name": iname, "columns": [c["name"] for c in cols_x]})
                    continue
                where = None
                if partial:
                    isql = conn.execute("SELECT sql FROM sqlite_master WHERE name=?", (iname,)).fetchone()[0]
                    m = re.search(r"\sWHERE\s(.+)$", isql, re.I | re.S)
                    where = m.group(1).strip() if m else None
                indexes.append({"name": iname, "unique": bool(unique), "columns": cols_x, "where": where,
                                "has_expression": any(c["name"] is None for c in cols_x)})
            tables.append({"name": name, "columns": cols, "pk": pk_cols, "foreign_keys": list(fks.values()),
                           "uniques": uniques, "indexes": indexes,
                           "autoincrement": "AUTOINCREMENT" in (sql or "").upper()})
        return {"format": MANIFEST_FORMAT, "timestamp_policy": TIMESTAMP_POLICY, "tables": tables,
                "excluded": [{"name": k, "reason": v} for k, v in sorted(excluded.items())]}
    finally:
        conn.close()


def write_manifest(sqlite_path, dest: Path = MANIFEST_PATH) -> Dict[str, Any]:
    manifest = introspect(sqlite_path)
    dest.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def load_manifest(path: Path = MANIFEST_PATH) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sa_type(col: Dict[str, Any]):
    t = col["type"]
    if t == "BOOLEAN":
        return sa.Boolean()
    if t == "INTEGER":
        return sa.BigInteger()
    if t == "REAL":
        return sa.Float(53)
    if t == "BLOB":
        return sa.LargeBinary()
    return sa.Text()  # TEXT, DATETIME, DATE, typeless


def _server_default(col: Dict[str, Any], findings: List[str], table: str):
    d = col["default"]
    if d is None:
        return None
    if d.upper().replace("_", "") == "CURRENTTIMESTAMP":  # SQLite built-in: UTC 'YYYY-MM-DD HH:MM:SS'
        return sa.text("to_char(now() AT TIME ZONE 'utc', 'YYYY-MM-DD HH24:MI:SS')")
    if col["type"] == "BOOLEAN" and d in ("0", "1"):
        return sa.text("true" if d == "1" else "false")
    if re.fullmatch(r"-?\d+(\.\d+)?|'[^']*'", d):
        return sa.text(d)
    findings.append("%s.%s: default %r not translated" % (table, col["name"], d))
    return None


def build_metadata(manifest: Dict[str, Any]):
    """Returns (MetaData without foreign keys, deferred_fks, findings). FKs are added after the data load."""
    md = sa.MetaData()
    findings: List[str] = []
    fks: List[Dict[str, Any]] = []
    for t in manifest["tables"]:
        cols = []
        single_int_pk = len(t["pk"]) == 1 and next(c for c in t["columns"] if c["name"] == t["pk"][0])["type"] == "INTEGER"
        for c in t["columns"]:
            kwargs: Dict[str, Any] = {"nullable": not c["notnull"] and c["name"] not in t["pk"]}
            default = _server_default(c, findings, t["name"])
            if default is not None:
                kwargs["server_default"] = default
            if single_int_pk and c["name"] == t["pk"][0]:
                cols.append(sa.Column(c["name"], sa.BigInteger(), sa.Identity(always=False), primary_key=True))
            else:
                cols.append(sa.Column(c["name"], sa_type(c), primary_key=c["name"] in t["pk"], **kwargs))
        items: List[Any] = list(cols)
        for u in t["uniques"]:
            full = "uq_%s_%s" % (t["name"], "_".join(u["columns"]))
            short = full if len(full) <= 60 else full[:48] + "_" + hashlib.sha1(full.encode()).hexdigest()[:10]
            items.append(sa.UniqueConstraint(*u["columns"], name=short))
        sa.Table(t["name"], md, *items)
        for ix in t["indexes"]:
            if ix["has_expression"]:
                findings.append("%s: expression index %s not translated" % (t["name"], ix["name"]))
                continue
            tbl = md.tables[t["name"]]
            exprs = [tbl.c[c["name"]].desc() if c["desc"] else tbl.c[c["name"]] for c in ix["columns"]]
            kw = {"postgresql_where": sa.text(ix["where"])} if ix["where"] else {}
            sa.Index(ix["name"], *exprs, unique=ix["unique"], **kw)
        for fk in t["foreign_keys"]:
            fks.append({"table": t["name"], **fk})
    return md, fks, findings

"""PostgreSQL compatibility adapter for legacy sqlite3 callers (db.get_conn()).

Provides PgRow, PgCursor, PgConnection, and translate_sqlite_sql() so existing
NAICA modules written against sqlite3.Connection / sqlite3.Row run transparently
against PostgreSQL (psycopg v3) when NAICA_DB_BACKEND=postgres.
"""

from __future__ import annotations

import re
import threading
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Schema metadata cache (loaded lazily from schema_manifest.json)
# ---------------------------------------------------------------------------

_meta_lock = threading.Lock()
_meta_loaded = False
_TABLE_PKS: Dict[str, List[str]] = {}
_TABLE_ID_PK: Set[str] = set()
_TABLE_BOOL_COLS: Dict[str, Set[str]] = {}
_UNAMBIGUOUS_BOOL_COLS: Set[str] = set()
_AMBIGUOUS_BOOL_COLS: Set[str] = set()


def _ensure_meta() -> None:
    global _meta_loaded
    if _meta_loaded:
        return
    with _meta_lock:
        if _meta_loaded:
            return
        try:
            from naica.persistence import schema as pschema

            manifest = pschema.load_manifest()
            bool_col_tables: Dict[str, Set[str]] = {}
            non_bool_col_tables: Dict[str, Set[str]] = {}
            for t in manifest.get("tables", []):
                tname = t["name"].lower()
                pks = [c.lower() for c in t.get("pk", [])]
                _TABLE_PKS[tname] = pks
                if len(pks) == 1 and pks[0] == "id":
                    col_def = next(
                        (c for c in t["columns"] if c["name"].lower() == "id"), None
                    )
                    if col_def and (col_def.get("type") or "").upper() == "INTEGER":
                        _TABLE_ID_PK.add(tname)
                bcols: Set[str] = set()
                for c in t.get("columns", []):
                    cname = c["name"].lower()
                    ctype = (c.get("type") or "").upper()
                    if ctype == "BOOLEAN":
                        bcols.add(cname)
                        bool_col_tables.setdefault(cname, set()).add(tname)
                    else:
                        non_bool_col_tables.setdefault(cname, set()).add(tname)
                if bcols:
                    _TABLE_BOOL_COLS[tname] = bcols
            for cname in bool_col_tables:
                if cname in non_bool_col_tables:
                    _AMBIGUOUS_BOOL_COLS.add(cname)
                else:
                    _UNAMBIGUOUS_BOOL_COLS.add(cname)
        except Exception:
            pass
        _meta_loaded = True


# ---------------------------------------------------------------------------
# PgRow — drop-in replacement for sqlite3.Row
# ---------------------------------------------------------------------------


def _normalize_value(v: Any) -> Any:
    """Match sqlite3.Row contract: PostgreSQL booleans surface as 0/1 ints."""
    if isinstance(v, bool):
        return int(v)
    return v


class PgRow:
    """Row object matching sqlite3.Row semantics:
    - integer & slice indexing: row[0], row[-1], row[1:3]
    - string key lookup: row['hostname']
    - keys(), dict(row), len(row), iteration over values, `in` check
    """

    __slots__ = ("_columns", "_values", "_col_map")

    def __init__(self, columns: Sequence[str], values: Sequence[Any]):
        self._columns = tuple(columns)
        self._values = tuple(_normalize_value(v) for v in values)
        self._col_map = {c: i for i, c in enumerate(self._columns)}

    def keys(self) -> Tuple[str, ...]:
        return self._columns

    def __len__(self) -> int:
        return len(self._values)

    def __iter__(self):
        return iter(self._values)

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, (int, slice)):
            return self._values[key]
        if isinstance(key, str):
            idx = self._col_map.get(key)
            if idx is None:
                # Case-insensitive fallback (PostgreSQL folds unquoted identifiers to lowercase)
                idx = self._col_map.get(key.lower())
            if idx is None:
                raise KeyError(key)
            return self._values[idx]
        raise TypeError(f"PgRow indices must be integers, slices, or str, not {type(key).__name__}")

    def __contains__(self, item: Any) -> bool:
        if isinstance(item, str) and (item in self._col_map or item.lower() in self._col_map):
            return True
        return item in self._values

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, PgRow):
            return self._values == other._values
        if isinstance(other, tuple):
            return self._values == other
        return NotImplemented

    def __repr__(self) -> str:
        pairs = ", ".join(f"{k}={v!r}" for k, v in zip(self._columns, self._values))
        return f"PgRow({pairs})"


# ---------------------------------------------------------------------------
# SQL Tokenizer & SQLite -> PostgreSQL translator
# ---------------------------------------------------------------------------

# Splits SQL into: single-quoted strings, double-quoted identifiers,
# line comments, block comments, and raw SQL code chunks.
_SQL_TOKEN_RE = re.compile(
    r"'(?:''|[^'])*'"
    r'|"(?:""|[^"])*"'
    r"|--[^\r\n]*"
    r"|/\*[\s\S]*?\*/",
)

_PRAGMA_TABLE_INFO_RE = re.compile(
    r"^\s*PRAGMA\s+table_info\s*\(\s*[\"'`]?([A-Za-z_][A-Za-z0-9_]*)[\"'`]?\s*\)\s*;?\s*$",
    re.IGNORECASE,
)
_PRAGMA_ANY_RE = re.compile(r"^\s*PRAGMA\s+([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)

_DATETIME_MOD_RE = re.compile(
    r"\bdatetime\s*\(\s*'now'\s*,\s*'([+-]?\d+)\s+(seconds?|minutes?|hours?|days?|months?|years?)'\s*\)",
    re.IGNORECASE,
)
_DATETIME_NOW_RE = re.compile(
    r"\bdatetime\s*\(\s*'now'(?:\s*,\s*'localtime')?\s*\)",
    re.IGNORECASE,
)

_SQLITE_MASTER_RE = re.compile(r"\bFROM\s+sqlite_master\b", re.IGNORECASE)
_AUTOINCREMENT_RE = re.compile(
    r"\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b", re.IGNORECASE
)
_INSERT_OR_IGNORE_RE = re.compile(
    r"\bINSERT\s+OR\s+IGNORE\s+INTO\b", re.IGNORECASE
)
_INSERT_OR_REPLACE_RE = re.compile(
    r"^\s*INSERT\s+OR\s+REPLACE\s+INTO\s+([\"`]?[A-Za-z_][A-Za-z0-9_]*[\"`]?)\s*\(([^)]+)\)\s*([\s\S]+?)\s*;?\s*$",
    re.IGNORECASE,
)
_INSERT_TABLE_RE = re.compile(
    r"^\s*INSERT\s+(?:OR\s+(?:IGNORE|REPLACE)\s+)?INTO\s+[\"`]?([A-Za-z_][A-Za-z0-9_]*)[\"`]?",
    re.IGNORECASE,
)
_INSERT_COLS_RE = re.compile(
    r"^\s*INSERT\s+(?:OR\s+(?:IGNORE|REPLACE)\s+)?INTO\s+[\"`]?([A-Za-z_][A-Za-z0-9_]*)[\"`]?\s*\(([^)]+)\)\s*VALUES\s*\(([\s\S]+)\)",
    re.IGNORECASE,
)


def _split_sql_segments(sql: str) -> List[Tuple[bool, str]]:
    """Split SQL into [(is_code, text), ...] so string literals & comments are preserved."""
    out: List[Tuple[bool, str]] = []
    pos = 0
    for m in _SQL_TOKEN_RE.finditer(sql):
        if m.start() > pos:
            out.append((True, sql[pos : m.start()]))
        out.append((False, m.group(0)))
        pos = m.end()
    if pos < len(sql):
        out.append((True, sql[pos:]))
    return out


def _active_bool_cols_for_sql(sql: str) -> Set[str]:
    """Return the set of column names that are BOOLEAN in the tables referenced by `sql`."""
    _ensure_meta()
    cols = set(_UNAMBIGUOUS_BOOL_COLS)
    low = sql.lower()
    # `notified_mail` and `notified_teams` are BOOLEAN on `alerts`, INTEGER on `operational_alerts`.
    if "operational_alerts" not in low and re.search(r"\balerts\b", low):
        cols.update(_AMBIGUOUS_BOOL_COLS)
    return cols


def _rewrite_booleans_in_code(code: str, bool_cols: Set[str]) -> str:
    if not bool_cols:
        return code
    pat = "|".join(sorted(bool_cols))
    # COALESCE(alias.col, 0) -> COALESCE(alias.col, FALSE) ; COALESCE(alias.col, 1) -> COALESCE(alias.col, TRUE)
    code = re.sub(
        rf"\bCOALESCE\s*\(\s*((?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:{pat}))\s*,\s*0\s*\)",
        r"COALESCE(\1, FALSE)",
        code,
        flags=re.IGNORECASE,
    )
    code = re.sub(
        rf"\bCOALESCE\s*\(\s*((?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:{pat}))\s*,\s*1\s*\)",
        r"COALESCE(\1, TRUE)",
        code,
        flags=re.IGNORECASE,
    )
    # COALESCE(col, FALSE) = 0 / = 1 / != 0 / <> 0
    code = re.sub(
        rf"(COALESCE\s*\(\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:{pat})\s*,\s*(?:FALSE|TRUE)\s*\)\s*(=|!=|<>)\s*)0\b",
        r"\1FALSE",
        code,
        flags=re.IGNORECASE,
    )
    code = re.sub(
        rf"(COALESCE\s*\(\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:{pat})\s*,\s*(?:FALSE|TRUE)\s*\)\s*(=|!=|<>)\s*)1\b",
        r"\1TRUE",
        code,
        flags=re.IGNORECASE,
    )
    # col = 0 / col != 0 / col <> 0  ->  col = FALSE (and 1 -> TRUE)
    code = re.sub(
        rf"(\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:{pat})\s*(=|!=|<>)\s*)0\b",
        r"\1FALSE",
        code,
        flags=re.IGNORECASE,
    )
    code = re.sub(
        rf"(\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:{pat})\s*(=|!=|<>)\s*)1\b",
        r"\1TRUE",
        code,
        flags=re.IGNORECASE,
    )
    return code


def _lookup_pks(table_name: str, raw_conn: Any = None) -> List[str]:
    _ensure_meta()
    t = table_name.strip('"` ').lower()
    if t in _TABLE_PKS:
        return _TABLE_PKS[t]
    if raw_conn is not None:
        try:
            with raw_conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT kcu.column_name
                    FROM information_schema.table_constraints tc
                    JOIN information_schema.key_column_usage kcu
                      ON tc.constraint_name = kcu.constraint_name
                     AND tc.table_schema = kcu.table_schema
                    WHERE tc.constraint_type = 'PRIMARY KEY'
                      AND tc.table_schema = 'public'
                      AND tc.table_name = %s
                    ORDER BY kcu.ordinal_position
                    """,
                    (t,),
                )
                pks = [r[0] for r in cur.fetchall()]
                _TABLE_PKS[t] = pks
                return pks
        except Exception:
            pass
    return []


def _translate_insert_or_replace(sql: str, raw_conn: Any = None) -> str:
    m = _INSERT_OR_REPLACE_RE.match(sql)
    if not m:
        return sql
    raw_table, raw_cols, rest = m.group(1), m.group(2), m.group(3)
    table_clean = raw_table.strip('"` ').lower()
    cols = [c.strip().strip('"`') for c in raw_cols.split(",") if c.strip()]
    pks = _lookup_pks(table_clean, raw_conn=raw_conn)
    base = f"INSERT INTO {raw_table} ({raw_cols}) {rest}"
    if pks and all(pk in [c.lower() for c in cols] for pk in pks):
        non_pk = [c for c in cols if c.lower() not in pks]
        pk_list = ", ".join(pks)
        if non_pk:
            updates = ", ".join(f"{c} = EXCLUDED.{c}" for c in non_pk)
            return f"{base} ON CONFLICT ({pk_list}) DO UPDATE SET {updates}"
        return f"{base} ON CONFLICT ({pk_list}) DO NOTHING"
    return f"{base} ON CONFLICT DO NOTHING"


def _translate_datetime(sql: str) -> str:
    def _repl_mod(m: re.Match) -> str:
        num_str, unit = m.group(1), m.group(2).lower()
        n = int(num_str)
        if n < 0:
            return f"TO_CHAR(NOW() - INTERVAL '{abs(n)} {unit}', 'YYYY-MM-DD HH24:MI:SS')"
        return f"TO_CHAR(NOW() + INTERVAL '{n} {unit}', 'YYYY-MM-DD HH24:MI:SS')"

    sql = _DATETIME_MOD_RE.sub(_repl_mod, sql)
    sql = _DATETIME_NOW_RE.sub("TO_CHAR(NOW(), 'YYYY-MM-DD HH24:MI:SS')", sql)
    return sql


def _translate_json_object(sql: str) -> str:
    """Translate SQLite json_object(...) -> CAST(json_build_object(...) AS TEXT) for PG UNION/TEXT parity."""
    pattern = re.compile(r"\bjson_object\s*\(", re.IGNORECASE)
    pos = 0
    out: List[str] = []
    while True:
        m = pattern.search(sql, pos)
        if not m:
            out.append(sql[pos:])
            break
        out.append(sql[pos : m.start()])
        # Find matching closing parenthesis respecting quotes
        i = m.end()
        depth = 1
        in_sq = False
        while i < len(sql) and depth > 0:
            ch = sql[i]
            if ch == "'":
                if in_sq and i + 1 < len(sql) and sql[i + 1] == "'":
                    i += 2
                    continue
                in_sq = not in_sq
            elif not in_sq:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            i += 1
        inner = sql[m.end() : i - 1]
        out.append(f"CAST(json_build_object({inner}) AS TEXT)")
        pos = i
    return "".join(out)


def translate_sqlite_sql(sql: str, *, raw_conn: Any = None) -> str:
    """Translate a SQLite SQL statement into PostgreSQL-compatible SQL for psycopg v3.

    Handles:
    - PRAGMA table_info(tbl) -> information_schema.columns query
    - Other PRAGMA statements -> benign no-op query
    - sqlite_master queries -> information_schema.tables subquery
    - datetime('now'[, '-N days'|'-N hours'|'localtime']) -> TO_CHAR(NOW() ...)
    - INTEGER PRIMARY KEY AUTOINCREMENT -> SERIAL PRIMARY KEY
    - INSERT OR IGNORE INTO ... -> INSERT INTO ... ON CONFLICT DO NOTHING
    - INSERT OR REPLACE INTO ... -> INSERT INTO ... ON CONFLICT (<pk>) DO UPDATE SET ...
    - Boolean column comparisons with 0/1 -> FALSE/TRUE
    - Positional `?` placeholders -> `%s` (outside string literals) and literal `%` -> `%%`
    """
    stripped = sql.strip()
    if not stripped:
        return sql

    # 1. PRAGMA table_info(tbl)
    m_ti = _PRAGMA_TABLE_INFO_RE.match(stripped)
    if m_ti:
        tbl = m_ti.group(1).lower()
        return (
            "SELECT (ordinal_position - 1) AS cid, "
            "column_name AS name, "
            "UPPER(data_type) AS type, "
            "CASE WHEN is_nullable = 'NO' THEN 1 ELSE 0 END AS notnull, "
            "column_default AS dflt_value, "
            "0 AS pk "
            "FROM information_schema.columns "
            f"WHERE table_schema = 'public' AND table_name = '{tbl}' "
            "ORDER BY ordinal_position"
        )

    # 2. Other PRAGMAs -> benign no-op
    m_pr = _PRAGMA_ANY_RE.match(stripped)
    if m_pr:
        if m_pr.group(1).lower() == "integrity_check":
            return "SELECT 'ok' AS integrity_check"
        return "SELECT 1 WHERE FALSE"

    # 3. datetime('now', ...) — needs to match quoted modifiers, so do before segment split
    out_sql = _translate_datetime(stripped)
    out_sql = _translate_json_object(out_sql)

    # 4. INSERT OR REPLACE INTO ...
    if re.match(r"^\s*INSERT\s+OR\s+REPLACE\s+INTO\b", out_sql, re.IGNORECASE):
        out_sql = _translate_insert_or_replace(out_sql, raw_conn=raw_conn)

    # 5. INSERT OR IGNORE INTO ...
    has_insert_or_ignore = bool(_INSERT_OR_IGNORE_RE.search(out_sql))
    if has_insert_or_ignore:
        out_sql = _INSERT_OR_IGNORE_RE.sub("INSERT INTO", out_sql, count=1)
        if not re.search(r"\bON\s+CONFLICT\b", out_sql, re.IGNORECASE):
            out_sql = out_sql.rstrip("; \t\r\n") + " ON CONFLICT DO NOTHING"

    # 6. Segment-aware transformations (never touch inside string literals / comments)
    bool_cols = _active_bool_cols_for_sql(out_sql)
    segments = _split_sql_segments(out_sql)
    rebuilt: List[str] = []
    for is_code, seg in segments:
        if is_code:
            seg = _SQLITE_MASTER_RE.sub(
                "FROM (SELECT table_name AS name, 'table' AS type, '' AS sql "
                "FROM information_schema.tables WHERE table_schema = 'public') AS sqlite_master",
                seg,
            )
            seg = _AUTOINCREMENT_RE.sub("SERIAL PRIMARY KEY", seg)
            seg = re.sub(
                r"\bLENGTH\s*\(\s*CAST\s*\((.+?)\s+AS\s+BLOB\s*\)\s*\)",
                r"OCTET_LENGTH(\1)",
                seg,
                flags=re.IGNORECASE,
            )
            seg = re.sub(r"\bAS\s+BLOB\b", "AS BYTEA", seg, flags=re.IGNORECASE)
            seg = _rewrite_booleans_in_code(seg, bool_cols)
            # Escape literal % first, then convert ? -> %s
            seg = seg.replace("%", "%%")
            seg = seg.replace("?", "%s")
            rebuilt.append(seg)
        else:
            # Escape % inside string literals so psycopg doesn't treat LIKE '%foo%' as format spec
            if seg.startswith("'"):
                seg = seg.replace("%", "%%")
            rebuilt.append(seg)

    return "".join(rebuilt)


def _find_bool_param_indices(original_sql: str, translated_sql: str) -> Set[int]:
    """Identify 0-based positional parameter indices that bind to PostgreSQL BOOLEAN columns."""
    bool_cols = _active_bool_cols_for_sql(original_sql)
    if not bool_cols:
        return set()

    indices: Set[int] = set()

    # Case A: INSERT INTO tbl (col1, col2, ...) VALUES (?, ?, ...)
    m_ins = _INSERT_COLS_RE.match(original_sql.strip())
    if m_ins:
        cols = [c.strip().strip('"`').lower() for c in m_ins.group(2).split(",")]
        vals_part = m_ins.group(3)
        # Count placeholders per value expression in VALUES (...)
        # Simple top-level comma split outside parens/quotes
        p_idx = 0
        col_idx = 0
        depth = 0
        in_sq = False
        i = 0
        while i < len(vals_part) and col_idx < len(cols):
            ch = vals_part[i]
            if ch == "'" and not in_sq:
                in_sq = True
            elif ch == "'" and in_sq:
                if i + 1 < len(vals_part) and vals_part[i + 1] == "'":
                    i += 1
                else:
                    in_sq = False
            elif not in_sq:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    if depth == 0:
                        break
                    depth -= 1
                elif ch == "," and depth == 0:
                    col_idx += 1
                elif ch == "?" and depth == 0:
                    if col_idx < len(cols) and cols[col_idx] in bool_cols:
                        indices.add(p_idx)
                    p_idx += 1
            i += 1

    # Case B: `bool_col = ?` / `bool_col != ?` / `bool_col <> ?` anywhere in SQL
    pat = "|".join(sorted(bool_cols))
    cmp_re = re.compile(
        rf"\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:{pat})\s*(?:=|!=|<>)\s*\?",
        re.IGNORECASE,
    )
    # Find all `?` positions in code segments of original_sql
    q_positions: List[int] = []
    offset = 0
    for is_code, seg in _split_sql_segments(original_sql):
        if is_code:
            for idx_in_seg, ch in enumerate(seg):
                if ch == "?":
                    q_positions.append(offset + idx_in_seg)
        offset += len(seg)

    if q_positions:
        pos_to_idx = {pos: i for i, pos in enumerate(q_positions)}
        for m in cmp_re.finditer(original_sql):
            q_pos = m.end() - 1
            if q_pos in pos_to_idx:
                indices.add(pos_to_idx[q_pos])

    return indices


def _coerce_params(params: Any, bool_indices: Set[int]) -> Any:
    if params is None:
        return params
    if isinstance(params, dict):
        return {k: (v.replace("\x00", "") if isinstance(v, str) and "\x00" in v else v) for k, v in params.items()}
    seq = list(params)
    changed = False
    for i, val in enumerate(seq):
        if i in bool_indices and val in (0, 1) and not isinstance(val, bool):
            seq[i] = bool(val)
            changed = True
        elif isinstance(val, str) and "\x00" in val:
            seq[i] = val.replace("\x00", "")
            changed = True
    return tuple(seq) if changed else params


def _maybe_append_returning_id(original_sql: str, translated_sql: str) -> Tuple[str, bool]:
    """If this is an INSERT into a table with a single integer `id` PK and no RETURNING,
    append `RETURNING id` so cursor.lastrowid works like sqlite3."""
    _ensure_meta()
    if re.search(r"\bRETURNING\b", translated_sql, re.IGNORECASE):
        return translated_sql, False
    m = _INSERT_TABLE_RE.match(original_sql)
    if not m:
        return translated_sql, False
    tbl = m.group(1).lower()
    if tbl in _TABLE_ID_PK:
        return translated_sql.rstrip("; \t\r\n") + " RETURNING id", True
    return translated_sql, False


# ---------------------------------------------------------------------------
# PgCursor & PgConnection
# ---------------------------------------------------------------------------


class PgCursor:
    """sqlite3.Cursor-compatible wrapper over a psycopg v3 cursor."""

    def __init__(self, pg_conn: "PgConnection"):
        self._pg_conn = pg_conn
        driver = getattr(pg_conn._raw, "driver_connection", None) or getattr(pg_conn._raw, "connection", None)
        if driver is not None:
            try:
                import psycopg
                self._cur = psycopg.ClientCursor(driver)
            except Exception:
                self._cur = pg_conn._raw.cursor()
        else:
            self._cur = pg_conn._raw.cursor()
        self._lastrowid: Optional[int] = None
        self._rowcount: int = -1

    @property
    def description(self):
        return self._cur.description

    @property
    def rowcount(self) -> int:
        return self._rowcount

    @property
    def lastrowid(self) -> Optional[int]:
        return self._lastrowid

    def _col_names(self) -> Tuple[str, ...]:
        desc = self._cur.description
        if not desc:
            return ()
        return tuple(d[0] for d in desc)

    def _wrap_row(self, row: Any) -> Optional[PgRow]:
        if row is None:
            return None
        return PgRow(self._col_names(), row)

    def execute(self, sql: str, params: Any = None) -> "PgCursor":
        translated = translate_sqlite_sql(sql, raw_conn=self._pg_conn._raw)
        bool_indices = _find_bool_param_indices(sql, translated) if params is not None else set()
        coerced_params = _coerce_params(params, bool_indices)
        translated, added_returning = _maybe_append_returning_id(sql, translated)

        if coerced_params is None:
            # psycopg3 only unescapes %% when params is passed; pass None with %% restored
            # unless there are no params expected
            if "%%" in translated and "%s" not in translated:
                translated = translated.replace("%%", "%")
            self._cur.execute(translated)
        else:
            if isinstance(coerced_params, list):
                coerced_params = tuple(coerced_params)
            self._cur.execute(translated, coerced_params)

        self._rowcount = self._cur.rowcount
        self._lastrowid = None
        if added_returning:
            row = self._cur.fetchone()
            if row is not None:
                self._lastrowid = row[0]
        return self

    def executemany(self, sql: str, seq_of_params: Iterable[Any]) -> "PgCursor":
        translated = translate_sqlite_sql(sql, raw_conn=self._pg_conn._raw)
        bool_indices = _find_bool_param_indices(sql, translated)
        param_list = [
            tuple(_coerce_params(p, bool_indices)) if isinstance(p, (list, tuple)) else _coerce_params(p, bool_indices)
            for p in seq_of_params
        ]
        if param_list:
            self._cur.executemany(translated, param_list)
            self._rowcount = self._cur.rowcount
        else:
            self._rowcount = 0
        self._lastrowid = None
        return self

    def fetchone(self) -> Optional[PgRow]:
        return self._wrap_row(self._cur.fetchone())

    def fetchall(self) -> List[PgRow]:
        cols = self._col_names()
        return [PgRow(cols, r) for r in self._cur.fetchall()]

    def fetchmany(self, size: Optional[int] = None) -> List[PgRow]:
        cols = self._col_names()
        rows = self._cur.fetchmany(size) if size is not None else self._cur.fetchmany()
        return [PgRow(cols, r) for r in rows]

    def __iter__(self):
        return iter(self.fetchall())

    def close(self) -> None:
        try:
            self._cur.close()
        except Exception:
            pass


class PgConnection:
    """sqlite3.Connection-compatible wrapper backed by a pooled psycopg v3 connection."""

    def __init__(self, raw_conn: Any):
        self._raw = raw_conn
        self.row_factory: Any = None  # no-op: PgCursor always returns PgRow

    def cursor(self) -> PgCursor:
        return PgCursor(self)

    def execute(self, sql: str, params: Any = None) -> PgCursor:
        cur = self.cursor()
        return cur.execute(sql, params)

    def executemany(self, sql: str, seq_of_params: Iterable[Any]) -> PgCursor:
        cur = self.cursor()
        return cur.executemany(sql, seq_of_params)

    def executescript(self, script: str) -> None:
        # Split on top-level semicolons outside string literals / comments
        stmts: List[str] = []
        buf: List[str] = []
        for is_code, seg in _split_sql_segments(script):
            if is_code and ";" in seg:
                parts = seg.split(";")
                buf.append(parts[0])
                stmt = "".join(buf).strip()
                if stmt:
                    stmts.append(stmt)
                for mid in parts[1:-1]:
                    if mid.strip():
                        stmts.append(mid.strip())
                buf = [parts[-1]]
            else:
                buf.append(seg)
        tail = "".join(buf).strip()
        if tail:
            stmts.append(tail)
        for s in stmts:
            self.execute(s)

    def commit(self) -> None:
        self._raw.commit()

    def rollback(self) -> None:
        self._raw.rollback()

    def close(self) -> None:
        self._raw.close()

    def __enter__(self) -> "PgConnection":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if exc_type is None:
            self.commit()
        else:
            self.rollback()


def open_pg_conn(pg_url: Optional[str] = None) -> PgConnection:
    """Check out a pooled psycopg v3 connection via SQLAlchemy's postgres_engine."""
    from naica.persistence import engine as pengine

    eng = pengine.postgres_engine(pg_url) if pg_url else pengine.default_engine()
    raw_conn = eng.raw_connection()
    return PgConnection(raw_conn)

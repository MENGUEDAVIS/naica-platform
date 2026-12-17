"""Engine, transactions and dialect helpers for the persistence layer (R4).

Backend selection is explicit and conservative:
  - default `sqlite`: the existing database file (db.DB_PATH), opened mode=rw, never initialised here;
  - `postgres` (NAICA_DB_BACKEND=postgres + NAICA_PG_URL): refused unless the database name is a staging name.
    A production PostgreSQL cutover is a separate, explicit decision and is deliberately not possible from here.

Repositories receive an Engine; they never open sqlite3 connections and never write dialect-specific SQL strings.
"""
import os
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, Optional

import sqlalchemy as sa
from sqlalchemy import event
from sqlalchemy.pool import NullPool

from naica.persistence import schema as pschema

_lock = threading.Lock()
_engines: Dict[str, sa.Engine] = {}
_metadata: Optional[sa.MetaData] = None


def backend_name() -> str:
    name = (os.environ.get("NAICA_DB_BACKEND") or "sqlite").strip().lower()
    if name not in ("sqlite", "postgres"):
        raise RuntimeError("NAICA_DB_BACKEND must be 'sqlite' or 'postgres'")
    return name


def sqlite_engine(path) -> sa.Engine:
    resolved = Path(path).resolve()
    key = "sqlite:" + str(resolved)
    with _lock:
        eng = _engines.get(key)
        if eng is None:
            # NullPool: one short-lived connection per transaction, like db.get_conn(); no file handle outlives a test.
            eng = sa.create_engine("sqlite:///" + resolved.as_uri() + "?mode=rw&uri=true",
                                   poolclass=NullPool, connect_args={"timeout": 60})

            @event.listens_for(eng, "connect")
            def _pragmas(dbapi, _rec):
                cur = dbapi.cursor()
                cur.execute("PRAGMA busy_timeout = 60000")
                cur.execute("PRAGMA foreign_keys = ON")
                try:
                    cur.execute("PRAGMA synchronous = NORMAL")
                except Exception:
                    pass
                cur.close()
            _engines[key] = eng
        return eng


def allow_prod_postgres() -> bool:
    return os.environ.get("NAICA_ALLOW_PROD_POSTGRES", "").strip().lower() in ("1", "true", "yes")


def postgres_engine(url: str) -> sa.Engine:
    from naica.persistence.migrate import STAGE_DB
    eng_url = sa.engine.make_url(url)
    if not STAGE_DB.fullmatch(eng_url.database or "") and not allow_prod_postgres():
        raise RuntimeError("refused: PostgreSQL backend is limited to staging databases (naica_stage*/naica_test*/naica_disposable*)")
    with _lock:
        eng = _engines.get(url)
        if eng is None:
            eng = _engines[url] = sa.create_engine(url, pool_pre_ping=True)
        return eng


def default_engine() -> sa.Engine:
    """Engine for the configured backend; the SQLite path is read at call time (tests repoint db.DB_PATH)."""
    if backend_name() == "postgres":
        url = os.environ.get("NAICA_PG_URL")
        if not url:
            raise RuntimeError("NAICA_PG_URL is required when NAICA_DB_BACKEND=postgres")
        return postgres_engine(url)
    from naica.database import db
    return sqlite_engine(db.DB_PATH)


def metadata() -> sa.MetaData:
    global _metadata
    if _metadata is None:
        _metadata = pschema.build_metadata(pschema.load_manifest())[0]
    return _metadata


def table(name: str) -> sa.Table:
    return metadata().tables[name]


@contextmanager
def transaction(engine: Optional[sa.Engine] = None) -> Iterator[sa.Connection]:
    """One unit of work: commit on success, rollback on any exception."""
    with (engine or default_engine()).begin() as conn:
        yield conn


def upsert(conn: sa.Connection, tbl: sa.Table, values: Dict[str, Any], conflict: list, update: Dict[str, Any]):
    """INSERT ... ON CONFLICT (conflict) DO UPDATE SET update — rendered for the connection's dialect.

    `update` maps column -> expression; use `excluded(stmt)` style by passing a callable taking the insert statement.
    """
    if conn.dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    else:
        from sqlalchemy.dialects.sqlite import insert
    stmt = insert(tbl).values(**values)
    set_ = {k: (v(stmt) if callable(v) else v) for k, v in update.items()}
    return conn.execute(stmt.on_conflict_do_update(index_elements=conflict, set_=set_))


def insert_ignore(conn: sa.Connection, tbl: sa.Table, values: Dict[str, Any], conflict: list, where: Optional[str] = None) -> bool:
    """INSERT ... ON CONFLICT (conflict) [WHERE where] DO NOTHING. True only if a row was actually inserted (RETURNING, not rowcount:
    psycopg reports -1 for ON CONFLICT statements). `where` is REQUIRED when the target is a PARTIAL unique index: the conflict
    target must repeat the index predicate (SQLite and PostgreSQL both refuse it otherwise)."""
    if conn.dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    else:
        from sqlalchemy.dialects.sqlite import insert
    pk = list(tbl.primary_key.columns)[0]
    kw = {"index_where": sa.text(where)} if where else {}
    stmt = insert(tbl).values(**values).on_conflict_do_nothing(index_elements=conflict, **kw).returning(pk)
    return conn.execute(stmt).first() is not None


def plain_row(row, bool_columns=()) -> Dict[str, Any]:
    """Row -> dict with the legacy SQLite value contract: boolean columns surface as 0/1 on every backend."""
    d = dict(row._mapping)
    for c in bool_columns:
        if d.get(c) is not None:
            d[c] = int(d[c])
    return d


def bool_columns(tbl: sa.Table):
    return tuple(c.name for c in tbl.columns if isinstance(c.type, sa.Boolean))

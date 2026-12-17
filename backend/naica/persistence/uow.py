"""Unit of work (R4 persistence layer): one transactional scope that works for BOTH kinds of caller.

Why it exists: the operational write path (tickets, service, worker) writes domain rows and outbox events in the SAME transaction,
and many functions receive the caller's `sqlite3.Connection`. To port that code to SQLAlchemy without splitting transactions, a
repository must be able to run on the caller's connection and leave commit/rollback/close to the caller.

`Unit(conn)` yields `.sc` (a SQLAlchemy Connection) in three modes:
  - conn is None            -> own transaction on the default engine (SQLite or PostgreSQL); `.commit()` commits, exit commits/rolls back;
  - conn is a sqlite3 conn  -> SHARED: statements run on that very connection, inside the caller's transaction. SQLAlchemy's own
                               commit/rollback/close on it are inert (a proxy swallows them); `.commit()` commits the caller's
                               connection explicitly, because the legacy code did so at that point;
  - conn is a SA Connection -> used as is (the caller owns it).
`.target` is what legacy helpers that still expect a raw connection (e.g. the outbox) must receive: the raw sqlite3 connection in
shared mode, the SA connection otherwise.
"""
import sqlite3
from typing import Any, Optional

import sqlalchemy as sa
from sqlalchemy.pool import StaticPool

from naica.persistence import engine as eng


class _SharedRaw:
    """DBAPI connection proxy: everything is delegated except the transaction-ending calls, which belong to the caller."""

    def __init__(self, raw: sqlite3.Connection):
        object.__setattr__(self, "_raw", raw)

    def commit(self) -> None:          # inert: only the owner of the connection ends its transaction
        return None

    def rollback(self) -> None:
        return None

    def close(self) -> None:
        return None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self._raw, name, value)


def _shared_engine(raw: sqlite3.Connection) -> sa.Engine:
    proxy = _SharedRaw(raw)
    return sa.create_engine("sqlite://", creator=lambda: proxy, poolclass=StaticPool, pool_reset_on_return=None)


class Unit:
    def __init__(self, conn: Any = None, engine: Optional[sa.Engine] = None):
        self._conn, self._engine = conn, engine
        self.sc: Optional[sa.Connection] = None
        self.raw: Optional[sqlite3.Connection] = None
        self._owned = False
        self._tmp_engine: Optional[sa.Engine] = None

    def __enter__(self) -> "Unit":
        if isinstance(self._conn, sa.Connection):
            self.sc = self._conn
        elif self._conn is not None:
            self.raw = self._conn
            self._tmp_engine = _shared_engine(self._conn)
            self.sc = self._tmp_engine.connect()
        else:
            self.sc = (self._engine or eng.default_engine()).connect()
            self._owned = True
        return self

    @property
    def target(self) -> Any:
        return self.raw if self.raw is not None else self.sc

    def commit(self) -> None:
        if self.raw is not None:
            self.raw.commit()
        else:
            self.sc.commit()

    def __exit__(self, exc_type, exc, tb) -> bool:
        try:
            if self._owned:
                if exc_type is None:
                    self.sc.commit()
                else:
                    self.sc.rollback()
        finally:
            if self._owned or self.raw is not None:
                self.sc.close()                       # shared mode: closes only the SA wrapper, never the caller's connection
            if self._tmp_engine is not None:
                self._tmp_engine.dispose()
        return False

"""Alembic environment for the PostgreSQL staging schema (R4).

Directory is named migrations_pg (not "alembic") so it never shadows the alembic package.
The URL comes from NAICA_PG_URL and the same staging-name guard as the migration utility applies.
"""
import os
import re

from alembic import context
import sqlalchemy as sa

from naica.persistence import schema as pschema
from naica.persistence.migrate import STAGE_DB

url = os.environ.get("NAICA_PG_URL")
if not url:
    raise RuntimeError("NAICA_PG_URL is required (staging database only)")
engine = sa.create_engine(url)
if not STAGE_DB.fullmatch(engine.url.database or ""):
    raise RuntimeError("refused: database name must match " + STAGE_DB.pattern)
target_metadata = pschema.build_metadata(pschema.load_manifest())[0]

with engine.connect() as connection:
    context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()

"""Baseline equal to NAICA SQLite migrations 0001-0008 (frozen schema manifest).

Foreign keys are created last, mirroring the staging migration utility (data is loaded between).
Forward-only: downgrade is intentionally not provided for a baseline.
"""
from alembic import op

from naica.persistence import schema as pschema

revision = "0001_baseline"
down_revision = None


def upgrade():
    manifest = pschema.load_manifest()
    md, fks, _findings = pschema.build_metadata(manifest)
    md.create_all(op.get_bind())
    for fk in fks:
        op.create_foreign_key(None, fk["table"], fk["ref_table"], fk["columns"], fk["ref_columns"],
                              ondelete=fk["on_delete"] if fk["on_delete"] not in (None, "NO ACTION") else None)


def downgrade():
    raise NotImplementedError("baseline is forward-only")

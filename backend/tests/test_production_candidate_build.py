"""Construction de la base candidate de production : source intacte, migration déterministe, exercice sauvegarde/restauration.

La source est une copie jetable de la base de référence (lue, jamais modifiée) ; tout se passe dans tmp_path.
"""

import hashlib
import importlib.util
import os
import shutil
from pathlib import Path

import pytest

from naica.database import db

BACKEND = Path(__file__).resolve().parent.parent
REF = BACKEND / "data" / "naica.db"


def _load_script():
    spec = importlib.util.spec_from_file_location("build_production_candidate", BACKEND / "scripts" / "build_production_candidate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def isolated():
    original, env = db.DB_PATH, os.environ.get("NAICA_DB_PATH")
    yield
    db.DB_PATH = original
    if env is None:
        os.environ.pop("NAICA_DB_PATH", None)
    else:
        os.environ["NAICA_DB_PATH"] = env


@pytest.mark.skipif(not REF.exists(), reason="base de référence indisponible")
def test_candidate_build_end_to_end(tmp_path, isolated):
    mod = _load_script()
    source = tmp_path / "source.db"
    shutil.copy2(REF, source)
    src_hash = hashlib.sha256(source.read_bytes()).hexdigest()

    rep = mod.build(source, tmp_path / "out" / "candidate.db", tmp_path / "work")

    assert hashlib.sha256(source.read_bytes()).hexdigest() == src_hash and rep["source_unchanged"] is True
    assert rep["copy_identical_to_source"] is True
    assert rep["migration"]["up_to_date"] is True and rep["migration_deterministic"] is True
    assert rep["migration_dry_run_pass"] is True
    assert rep["migration"]["integrity_check"] == "ok" and rep["migration"]["foreign_key_violations"] == 0
    assert "assurance_outbox" in rep["new_tables"] or "assurance_outbox" in rep["source"]["counts"]
    # la migration est additive : aucune ligne d'une table existante n'est perdue
    for t, (before, after) in rep["row_changes_in_existing_tables"].items():
        assert after is None or after >= before, t
    # sauvegarde → restauration valide ; retour arrière == source octet pour octet
    assert rep["backup_restore_drill"]["restored_db_valid"] is True
    assert rep["rollback_drill"]["identical_to_source"] is True and rep["rollback_drill"]["rc2_tables_absent"] is True
    # aucun compte de validation dans le candidat
    import sqlite3
    c = sqlite3.connect(str(tmp_path / "out" / "candidate.db"))
    try:
        users = [r[0] for r in c.execute("SELECT username FROM users")] if c.execute(
            "SELECT 1 FROM sqlite_master WHERE name='users'").fetchone() else []
    finally:
        c.close()
    assert not [u for u in users if str(u).startswith("rc2test_")]


@pytest.mark.skipif(not REF.exists(), reason="base de référence indisponible")
def test_candidate_build_refuses_to_overwrite_or_alias(tmp_path, isolated):
    mod = _load_script()
    source = tmp_path / "s.db"
    shutil.copy2(REF, source)
    existing = tmp_path / "exists.db"
    existing.write_bytes(b"x")
    with pytest.raises(SystemExit):
        mod.build(source, existing, tmp_path / "w")
    with pytest.raises(SystemExit):
        mod.build(source, source, tmp_path / "w")
    assert existing.read_bytes() == b"x"

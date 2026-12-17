"""PostgreSQL staging migration: schema freeze, guards (always run) and live integration (needs NAICA_PG_TEST_URL).

Integration tests only ever touch a database whose name matches naica_(stage|test|disposable)*; the fixture empties
its public schema first. Set e.g. NAICA_PG_TEST_URL=postgresql+psycopg://postgres:***@127.0.0.1:55432/naica_stage_r4
"""
import os
import sqlite3
import pytest
import sqlalchemy as sa

from naica.database import db
from naica.persistence import migrate, schema

PG_URL = os.environ.get("NAICA_PG_TEST_URL")


@pytest.fixture
def source_db(tmp_path, monkeypatch):
    path = tmp_path / "copy.db"
    monkeypatch.setattr(db, "DB_PATH", path)
    db.init_db()
    db.upsert_device({"hostname": "SW1", "ip": "10.0.0.1", "site": "S1", "role": "access", "model": "WS-C2960X-24TS-L"})
    db.upsert_device({"hostname": "SW2", "ip": "10.0.0.2", "site": "S1", "role": "access"})
    with db.get_conn() as c:
        c.execute("INSERT INTO sessions (token,username,role,created_at,expires_at) VALUES ('t','u','viewer','2026-01-01 00:00:00','2026-01-02 00:00:00')") \
            if c.execute("SELECT 1 FROM sqlite_master WHERE name='sessions'").fetchone() else None
        c.commit()
    monkeypatch.undo()  # the source is a plain file now; runtime DB_PATH is restored
    return path


def test_frozen_manifest_matches_a_freshly_migrated_database(tmp_path, monkeypatch):
    """Drift guard: adding a SQLite migration without regenerating schema_manifest.json fails here."""
    fresh = tmp_path / "fresh.db"
    monkeypatch.setattr(db, "DB_PATH", fresh)
    db.init_db()
    assert schema.introspect(fresh) == schema.load_manifest(), "regenerate with naica.persistence.schema.write_manifest()"


def test_portable_metadata_translates_everything():
    md, fks, findings = schema.build_metadata(schema.load_manifest())
    assert findings == [] and len(md.tables) >= 62 and len(fks) >= 20
    assert str(md.tables["devices"].c.id.type) == "BIGINT"
    assert md.tables["devices"].c.last_seen.type.__class__.__name__ == "Text"  # local-naive text preserved


def test_source_must_not_be_a_runtime_database(tmp_path, monkeypatch):
    runtime = tmp_path / "runtime.db"
    runtime.write_bytes(b"")
    monkeypatch.setattr(db, "DB_PATH", runtime)
    with pytest.raises(migrate.MigrationRefused, match="runtime_database"):
        migrate.check_source(runtime)
    with pytest.raises(migrate.MigrationRefused, match="source_not_found"):
        migrate.check_source(tmp_path / "missing.db")


@pytest.mark.parametrize("name", ["naica", "naica_prod", "postgres", "naica_staging", "stage"])
def test_destination_name_guard(name):
    engine = sa.create_engine("postgresql+psycopg://u:p@127.0.0.1:1/" + name)  # never connects: refused first
    with pytest.raises(migrate.MigrationRefused, match="destination_not_staging"):
        migrate.check_destination(engine)


def test_fingerprint_is_order_independent_and_value_sensitive():
    a = migrate.table_fingerprint([(1, "a", None), (2, "b", 1.5)])
    assert a == migrate.table_fingerprint([(2, "b", 1.5), (1, "a", None)])
    assert a != migrate.table_fingerprint([(1, "a", None), (2, "b", 1.6)])
    assert migrate.table_fingerprint([(True,)]) == migrate.table_fingerprint([(1,)])  # SQLite stores booleans as ints


@pytest.mark.skipif(not PG_URL, reason="NAICA_PG_TEST_URL not set (needs a disposable PostgreSQL)")
class TestLivePostgres:
    @pytest.fixture(autouse=True)
    def empty_stage_db(self):
        engine = sa.create_engine(PG_URL)
        assert migrate.STAGE_DB.fullmatch(engine.url.database or ""), "refusing: not a staging database"
        with engine.begin() as c:
            c.execute(sa.text("DROP SCHEMA public CASCADE"))
            c.execute(sa.text("CREATE SCHEMA public"))
        engine.dispose()

    def test_migration_reconciles_and_detects_tampering(self, source_db):
        report = migrate.migrate(source_db, PG_URL)
        assert report["status"] == "PASS", report["load_errors"] + report["foreign_keys"]["violations"]
        assert all(t["status"] == "MATCH" and t["difference"] == 0 for t in report["tables"])
        engine = sa.create_engine(PG_URL)
        with engine.begin() as c:
            c.execute(sa.text("UPDATE devices SET site='TAMPERED' WHERE hostname='SW1'"))
        src = schema._connect_ro(source_db)
        manifest = schema.introspect(source_db)
        md, _, _ = schema.build_metadata(manifest)
        results = {t["table"]: t["status"] for t in migrate.reconcile(src, engine, manifest, md, set(), {})}
        assert results["devices"] == "MISMATCH" and results["alerts"] == "MATCH"
        engine.dispose()

    def test_non_empty_destination_is_refused(self, source_db):
        assert migrate.migrate(source_db, PG_URL)["status"] == "PASS"
        with pytest.raises(migrate.MigrationRefused, match="destination_not_empty"):
            migrate.migrate(source_db, PG_URL)

    def test_identity_continues_after_original_keys(self, source_db):
        migrate.migrate(source_db, PG_URL)
        engine = sa.create_engine(PG_URL)
        with engine.begin() as c:
            top = c.execute(sa.text("SELECT max(id) FROM devices")).scalar()
            new = c.execute(sa.text("INSERT INTO devices (hostname, ip, site) VALUES ('NEW','10.9.9.9','S1') RETURNING id")).scalar()
        assert new == top + 1
        engine.dispose()

    def test_rollback_roundtrip_is_identical(self, source_db, tmp_path):
        migrate.migrate(source_db, PG_URL)
        manifest = schema.introspect(source_db)
        back = tmp_path / "back.db"
        migrate.export_to_sqlite(PG_URL, back, manifest)
        a, b = schema._connect_ro(source_db), schema._connect_ro(back)
        for t in manifest["tables"]:
            cols = ",".join('"%s"' % c["name"] for c in t["columns"])
            q = 'SELECT %s FROM "%s"' % (cols, t["name"])
            assert migrate.table_fingerprint(a.execute(q)) == migrate.table_fingerprint(b.execute(q)), t["name"]

    def test_foreign_key_violation_is_reported_not_hidden(self, source_db):
        raw = sqlite3.connect(source_db)
        fk = next(t for t in schema.load_manifest()["tables"] if t["foreign_keys"] and t["name"] == "watch_runs")
        raw.execute("INSERT INTO watch_runs (id,source_id,started_at,status,mode) VALUES ('orphan','no_such_source','2026-01-01','OK','X')")
        raw.commit(); raw.close()
        report = migrate.migrate(source_db, PG_URL)
        assert report["status"] == "FAIL"
        assert any(v["table"] == "watch_runs" for v in report["foreign_keys"]["violations"])

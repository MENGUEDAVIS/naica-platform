"""Cold storage/settings reads must not provision files; only disposable paths."""
import sqlite3

import pytest

from config import loader, vault
from naica.database import db


def test_get_conn_does_not_create_missing_database_or_parent(tmp_path, monkeypatch):
    target = tmp_path / "missing" / "database.db"
    monkeypatch.setattr(db, "DB_PATH", target)
    with pytest.raises(sqlite3.OperationalError):
        with db.get_conn():
            pass
    assert not target.parent.exists()


def test_get_conn_does_not_change_existing_journal_mode(tmp_path, monkeypatch):
    target = tmp_path / "existing.db"
    with sqlite3.connect(target) as conn:
        conn.execute("CREATE TABLE example(value TEXT)")
    monkeypatch.setattr(db, "DB_PATH", target)
    monkeypatch.setattr(db, "_ensure_wal", lambda *a: pytest.fail("read initialized WAL"))
    with db.get_conn() as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
        assert conn.execute("SELECT COUNT(*) FROM example").fetchone()[0] == 0
    assert not target.with_name(target.name + "-wal").exists()


def test_explicit_initialization_still_provisions_and_writer_works(tmp_path, monkeypatch):
    target = tmp_path / "new" / "database.db"
    monkeypatch.setattr(db, "DB_PATH", target)
    db.init_db()
    with db.get_conn() as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        conn.execute("INSERT INTO devices(hostname, ip, site) VALUES (?, ?, ?)", ("fixture", "192.0.2.1", "fixture"))
    assert db.get_device_by_hostname("fixture")["ip"] == "192.0.2.1"


def test_read_only_vault_missing_key_does_not_provision(tmp_path, monkeypatch):
    monkeypatch.setenv("NAICA_CONFIG_DIR", str(tmp_path / "missing"))
    monkeypatch.delenv("NAICA_VAULT_KEY", raising=False)
    reader = vault.Vault(read_only=True)
    assert reader.resolve("plain") == "plain"
    assert reader.get("missing") is None
    with pytest.raises(vault.VaultError):
        reader.save_vault({"secret": "value"})
    assert not (tmp_path / "missing").exists()


def test_settings_cold_load_and_existing_secret_are_read_only(tmp_path, monkeypatch):
    monkeypatch.setenv("NAICA_CONFIG_DIR", str(tmp_path))
    monkeypatch.delenv("NAICA_VAULT_KEY", raising=False)
    (tmp_path / "settings.yaml").write_text("cisco_eox:\n  enabled: false\n", encoding="utf-8")
    monkeypatch.setattr(loader.Settings, "_instance", None)
    settings = loader.load_settings()
    assert settings.get("cisco_eox.enabled") is False
    assert not (tmp_path / ".vault_key").exists()
    writer = vault.Vault()
    writer.save_vault({"fixture": "value"})
    reader = vault.Vault(read_only=True)
    before = (tmp_path / ".vault_key").read_bytes()
    assert reader.resolve("VAULT:fixture") == "value"
    assert (tmp_path / ".vault_key").read_bytes() == before

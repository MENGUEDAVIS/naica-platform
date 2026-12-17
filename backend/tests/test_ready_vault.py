"""`/ready` : état du coffre honnête, en lecture seule (RC2 A3.5).

Constat live A3 : `degraded: 'Vault' object has no attribute 'vault_file'` — la sonde appelait un attribut inexistant et,
via `Vault()`, aurait en plus généré une clé. Aucune clé ni secret n'est créé ni exposé ici ; tout se passe dans tmp_path.
"""
import json

import pytest
from cryptography.fernet import Fernet

from config import vault as vault_mod


@pytest.fixture
def paths(tmp_path, monkeypatch):
    vf, kf = tmp_path / "vault.yaml.enc", tmp_path / ".vault_key"
    monkeypatch.setattr(vault_mod, "_vault_file", lambda: vf)
    monkeypatch.setattr(vault_mod, "_key_file", lambda: kf)
    monkeypatch.delenv("NAICA_VAULT_KEY", raising=False)
    return vf, kf


def test_not_configured_and_no_key_generated(paths):
    vf, kf = paths
    assert vault_mod.inspect_vault() == {"status": "not_configured", "reason": "no_vault_file"}
    assert not kf.exists() and not vf.exists(), "la sonde ne doit rien créer"


def test_configured_readable(paths):
    vf, kf = paths
    key = Fernet.generate_key()
    kf.write_bytes(key)
    vf.write_bytes(Fernet(key).encrypt(b"a: b"))
    assert vault_mod.inspect_vault() == {"status": "configured_readable", "reason": "ok"}


def test_configured_readable_with_env_key(paths, monkeypatch):
    vf, _ = paths
    key = Fernet.generate_key()
    vf.write_bytes(Fernet(key).encrypt(b"a: b"))
    monkeypatch.setenv("NAICA_VAULT_KEY", key.decode())
    assert vault_mod.inspect_vault()["status"] == "configured_readable"


def test_vault_without_key_is_unavailable_and_creates_no_key(paths):
    vf, kf = paths
    vf.write_bytes(b"x")
    assert vault_mod.inspect_vault() == {"status": "unavailable", "reason": "key_missing"}
    assert not kf.exists()


def test_wrong_key_is_unavailable(paths):
    vf, kf = paths
    vf.write_bytes(Fernet(Fernet.generate_key()).encrypt(b"a: b"))
    kf.write_bytes(Fernet.generate_key())
    assert vault_mod.inspect_vault() == {"status": "unavailable", "reason": "decrypt_failed"}


def test_invalid_key_is_unavailable(paths):
    vf, kf = paths
    vf.write_bytes(b"x")
    kf.write_bytes(b"pas-une-cle")
    assert vault_mod.inspect_vault() == {"status": "unavailable", "reason": "key_invalid"}


def test_implementation_error_is_reported_as_error(monkeypatch):
    def boom():
        raise RuntimeError("secret-path /x")
    monkeypatch.setattr(vault_mod, "_vault_file", boom)
    out = vault_mod.inspect_vault()
    assert out == {"status": "error", "reason": "implementation_error"}


def test_ready_endpoint_vault_field_is_safe(paths):
    import asyncio
    from api import server
    vf, kf = paths
    key = Fernet.generate_key()
    kf.write_bytes(key)
    vf.write_bytes(Fernet(key).encrypt(b"pass: SUPERSECRET"))
    resp = asyncio.run(server.ready())
    body = json.loads(resp.body)
    v = body["checks"]["vault_status"]
    assert v == {"status": "configured_readable", "reason": "ok"}
    blob = resp.body.decode()
    assert "SUPERSECRET" not in blob and key.decode() not in blob and str(vf) not in blob and "has no attribute" not in blob

"""Tests de non-régression pour le durcissement sécurité P0/P1 (version grand public)."""

import os
import stat
from pathlib import Path

import pytest


def test_guardrails_blocks_do_prefix_abbreviations_and_interface_range():
    from naica.edit import guardrails

    # Bypass via `do ` et abréviations Cisco IOS
    for cmd in [
        "do reload",
        "do write erase",
        "do delete flash:config.text",
        "rel",
        "wr er",
        "era startup-config",
        "no ip rout",
        "no en sec",
        "no user admin",
        "no int vl 1",
        "end",
        "hostname sw1\nreload",
    ]:
        v = guardrails.check_commands([cmd])
        assert v, f"Commande dangereuse non bloquée : {cmd!r}"

    # Commande légitime acceptée
    assert guardrails.check_commands(["service password-encryption", "reload in 5"]) == []


def test_guardrails_blocks_protected_uplinks_on_range_spaced_abbrev_and_default(monkeypatch):
    from naica.edit import guardrails

    monkeypatch.setattr(guardrails, "get_protected_ports", lambda _id: {"Gi0/24": "uplink trunk"})

    # `sh` / `shut` avec espace dans le nom d'interface
    v1 = guardrails.check_commands(["interface GigabitEthernet 0/24", "shut"], device_id=1)
    assert any("Gi0/24" in m for m in v1)

    # `interface range` couvrant Gi0/24
    v2 = guardrails.check_commands(["interface range Gi0/20 - 24", "sh"], device_id=1)
    assert any("Gi0/24" in m for m in v2)

    # `default interface` sur un uplink protégé
    v3 = guardrails.check_commands(["default interface Gi0/24"], device_id=1)
    assert any("Gi0/24" in m for m in v3)

    # `no switchport` sur un uplink protégé
    v4 = guardrails.check_commands(["interface Gi0/24", "no switchport"], device_id=1)
    assert any("Gi0/24" in m for m in v4)

    # Port d'accès non protégé reste autorisé
    assert guardrails.check_commands(["interface Gi0/5", "shutdown"], device_id=1) == []


def test_readonly_command_rejects_multiline_redirection_and_more():
    try:
        from naica.collect.config_collector import ConfigCollector
    except ModuleNotFoundError:
        pytest.skip("netmiko non installé dans cet environnement")

    assert ConfigCollector.is_readonly_command("show version") is True
    assert ConfigCollector.is_readonly_command("show ip interface brief") is True
    assert ConfigCollector.is_readonly_command("ping 192.0.2.1") is True

    for bad in [
        "show version\nconfigure terminal",
        "show version\rreload",
        "show running-config | redirect tftp://192.0.2.1/cfg",
        "show version | tee flash:out.txt",
        "show version | append flash:out.txt",
        "more nvram:startup-config",
        "configure terminal",
    ]:
        assert ConfigCollector.is_readonly_command(bad) is False, f"Devrait être refusé : {bad!r}"


def test_pdf_html_sanitization_and_fail_closed_link_callback():
    from naica.reports.renderer import sanitize_html_for_pdf, _deny_pdf_links

    dirty = (
        '<p>OK</p><script>alert(1)</script>'
        '<link rel="stylesheet" href="file:///etc/passwd">'
        '<style>@import url("http://169.254.169.254/latest/meta-data"); body{background:url(file:///etc/shadow);}</style>'
        '<img src="file:///etc/passwd">'
        '<img src="http://attacker.invalid/pixel.png">'
    )
    clean = sanitize_html_for_pdf(dirty)
    assert "<script" not in clean.lower()
    assert "<link" not in clean.lower()
    assert "@import" not in clean.lower()
    assert "file:///" not in clean.lower()
    assert "attacker.invalid" not in clean.lower()
    assert "<p>OK</p>" in clean

    with pytest.raises(ValueError):
        _deny_pdf_links("file:///etc/passwd", "")
    with pytest.raises(ValueError):
        _deny_pdf_links("http://169.254.169.254/", "")


def test_prometheus_label_escaping():
    from api.metrics_exporter import _esc

    escaped = _esc('host"\nfake_metric 1\r\\end')
    assert "\n" not in escaped
    assert "\r" not in escaped
    assert '\\"' in escaped
    assert "\\n" in escaped


def test_session_tokens_are_hashed_and_inactive_users_rejected(tmp_path, monkeypatch):
    from naica.database import db

    monkeypatch.setattr(db, "DB_PATH", tmp_path / "sec_test.db")
    db.init_db()
    db.create_user("alice", "hash_dummy", role="viewer")
    raw_token = "super_secret_bearer_token_12345"
    db.create_session(raw_token, "alice", "viewer", ttl_hours=1)

    with db.get_conn() as conn:
        row = conn.execute("SELECT token FROM sessions WHERE username = ?", ("alice",)).fetchone()
        assert row is not None
        assert row["token"] != raw_token
        assert row["token"].startswith("sha256:")

    sess = db.get_session(raw_token)
    assert sess is not None and sess["username"] == "alice"

    # Désactivation de l'utilisateur → session immédiatement rejetée
    with db.get_conn() as conn:
        conn.execute("UPDATE users SET active = 0 WHERE username = ?", ("alice",))
    assert db.get_session(raw_token) is None

    db.delete_session(raw_token)


def test_vault_writes_0600_and_preserves_multiline_secrets(tmp_path, monkeypatch):
    try:
        from config.vault import Vault
        import config.vault as vault_mod
    except ModuleNotFoundError:
        pytest.skip("cryptography non installé dans cet environnement")

    monkeypatch.delenv("NAICA_VAULT_KEY", raising=False)
    monkeypatch.setattr(vault_mod, "_key_file", lambda: tmp_path / ".vault_key")
    monkeypatch.setattr(vault_mod, "_vault_file", lambda: tmp_path / "vault.yaml.enc")

    v = Vault()
    v.save_vault({"pass_with_spaces": "  abc:def  ", "multiline": "line1\nline2"})

    key_mode = stat.S_IMODE(os.stat(tmp_path / ".vault_key").st_mode)
    vault_mode = stat.S_IMODE(os.stat(tmp_path / "vault.yaml.enc").st_mode)
    assert key_mode == 0o600
    assert vault_mode == 0o600

    v2 = Vault(read_only=True)
    loaded = v2.load_encrypted_vault()
    assert loaded["pass_with_spaces"] == "  abc:def  "
    assert loaded["multiline"] == "line1\nline2"

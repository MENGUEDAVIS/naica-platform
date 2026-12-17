"""
Tests de non-régression du bootstrap administrateur (Lot 2 — P0).

Vérifie que :
  1. Base vide + aucun secret configuré -> aucun compte créé (BOOTSTRAP_ADMIN_SECRET_MISSING).
  2. Base vide + secret faible 'naica' -> refusé (aucun compte créé).
  3. Base vide + secret explicite valide (env ou Vault) -> compte admin créé.
  4. Base non vide -> le bootstrap est ignoré (aucune écrasement ou duplication).
"""

import os
import pytest
from naica import auth as naica_auth
from naica.database import db


def test_empty_users_no_bootstrap_secret_creates_no_admin(monkeypatch):
    """P0 : Si aucun secret n'est fourni, aucun compte n'est créé et BOOTSTRAP_ADMIN_SECRET_MISSING est retourné."""
    db.init_db()
    with db.get_conn() as conn:
        conn.execute("DELETE FROM users")
        conn.commit()

    monkeypatch.delenv("NAICA_BOOTSTRAP_ADMIN_PASSWORD", raising=False)
    # Moquer load_settings pour renvoyer une config ui vide
    from config import loader
    monkeypatch.setattr(loader, "load_settings", lambda: type("Settings", (), {"raw": lambda self: {"ui": {}}})())

    result = naica_auth.ensure_default_admin()
    assert result == naica_auth.BOOTSTRAP_ADMIN_SECRET_MISSING
    assert db.count_users() == 0


def test_empty_users_weak_default_naica_refused(monkeypatch):
    """P0 : Le fallback historique 'naica' est formellement refusé (fail-closed)."""
    db.init_db()
    with db.get_conn() as conn:
        conn.execute("DELETE FROM users")
        conn.commit()

    monkeypatch.delenv("NAICA_BOOTSTRAP_ADMIN_PASSWORD", raising=False)
    from config import loader
    monkeypatch.setattr(loader, "load_settings", lambda: type("Settings", (), {"raw": lambda self: {"ui": {"password": "naica"}}})())

    result = naica_auth.ensure_default_admin()
    assert result == naica_auth.BOOTSTRAP_ADMIN_SECRET_MISSING
    assert db.count_users() == 0


def test_empty_users_valid_explicit_secret_creates_admin(monkeypatch):
    """P0 : Un secret explicite valide (via env NAICA_BOOTSTRAP_ADMIN_PASSWORD) crée le compte admin."""
    db.init_db()
    with db.get_conn() as conn:
        conn.execute("DELETE FROM users")
        conn.commit()

    monkeypatch.setenv("NAICA_BOOTSTRAP_ADMIN_PASSWORD", "SuperSecure_CFAO_Admin_2026!")
    monkeypatch.setenv("NAICA_BOOTSTRAP_ADMIN_USERNAME", "admin_sec")

    result = naica_auth.ensure_default_admin()
    assert result == "admin_sec"
    assert db.count_users() == 1

    user = naica_auth.authenticate("admin_sec", "SuperSecure_CFAO_Admin_2026!")
    assert user is not None
    assert user["role"] == "admin"


def test_existing_users_bootstrap_ignored(monkeypatch):
    """P0 : Si des utilisateurs existent déjà en base, le bootstrap est ignoré (retourne None)."""
    db.init_db()
    with db.get_conn() as conn:
        conn.execute("DELETE FROM users")
        conn.commit()

    # Créer un premier utilisateur existant
    db.create_user("existing_operator", naica_auth.hash_password("operator_pass"), role="operator")
    assert db.count_users() == 1

    monkeypatch.setenv("NAICA_BOOTSTRAP_ADMIN_PASSWORD", "NewAdminSecret_2026!")
    result = naica_auth.ensure_default_admin()

    assert result is None
    # L'utilisateur existant n'a pas été écrasé et aucun compte additionnel n'est créé
    assert db.count_users() == 1
    assert db.get_user("existing_operator") is not None
    assert db.get_user("admin") is None

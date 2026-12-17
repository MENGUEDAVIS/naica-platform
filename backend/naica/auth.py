"""
NAICA — Authentification et contrôle d'accès par rôles (RBAC).

Trois rôles hiérarchiques :
  - viewer   : lecture seule (consultation des tableaux de bord, cartes, rapports) ;
  - operator : viewer + collectes et mode édition (remédiation contrôlée) ;
  - admin    : operator + paramètres et gestion des comptes.

Mots de passe hachés (bcrypt si disponible, sinon PBKDF2-HMAC-SHA256 de la
bibliothèque standard). Sessions persistées en base (survivent au redémarrage).
"""

import hashlib
import os
import secrets as _secrets
from typing import Optional, Dict, Any

from naica.database import db

ROLES = ("viewer", "operator", "admin")
ROLE_LEVEL = {"viewer": 1, "operator": 2, "admin": 3}

# Persona = ce que l'utilisateur doit voir EN PREMIER (UX). Le rôle = ce qu'il a le DROIT de faire (sécurité).
# Aucune persona n'élève ni ne réduit un droit : `require_*` ne lit jamais la persona. None = comportement historique.
PERSONAS = ("dsi", "it_manager", "network_operator", "security_auditor")
PERSONA_HOME = {"dsi": "/direction", "it_manager": "/pilotage", "security_auditor": "/audit"}


def normalize_persona(persona: Optional[str]) -> Optional[str]:
    p = (persona or "").strip().lower()
    return p if p in PERSONAS else None


def home_for_persona(persona: Optional[str]) -> str:
    return PERSONA_HOME.get(normalize_persona(persona) or "", "/")

# bcrypt si présent (recommandé), sinon repli PBKDF2 (stdlib, sans dépendance)
try:
    import bcrypt  # type: ignore
    _HAS_BCRYPT = True
except Exception:
    _HAS_BCRYPT = False

_PBKDF2_ROUNDS = 240000


def hash_password(password: str) -> str:
    if _HAS_BCRYPT:
        return "bcrypt$" + bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ROUNDS)
    return f"pbkdf2${_PBKDF2_ROUNDS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        if stored.startswith("bcrypt$") and _HAS_BCRYPT:
            return bcrypt.checkpw(password.encode("utf-8"), stored[len("bcrypt$"):].encode("utf-8"))
        if stored.startswith("pbkdf2$"):
            _, rounds, salt_hex, dk_hex = stored.split("$")
            dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(rounds))
            return _secrets.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False
    return False


def has_min_role(role: Optional[str], minimum: str) -> bool:
    return ROLE_LEVEL.get(role or "", 0) >= ROLE_LEVEL.get(minimum, 99)


BOOTSTRAP_ADMIN_SECRET_MISSING = "BOOTSTRAP_ADMIN_SECRET_MISSING"


def ensure_default_admin() -> Optional[str]:
    """Au premier démarrage, crée le compte admin initial UNIQUEMENT si un secret explicite et fort est configuré.

    Précédence :
      1. Variable d'environnement NAICA_BOOTSTRAP_ADMIN_PASSWORD
      2. Référence Vault explicite dans settings.yaml (ui.password = 'VAULT:bootstrap_admin_password')

    Règles de sécurité :
      - Si la base contient déjà des utilisateurs : le bootstrap est ignoré (retourne None).
      - Si aucun mot de passe explicite n'est fourni ou s'il s'agit du fallback faible 'naica' :
        génère BOOTSTRAP_ADMIN_SECRET_MISSING, aucun compte n'est créé (fail-closed).
      - Ne jamais générer silencieusement un compte avec un mot de passe faible connu.
    """
    db.init_db()
    if db.count_users() > 0:
        return None

    username = os.environ.get("NAICA_BOOTSTRAP_ADMIN_USERNAME", "admin").strip()
    password = (os.environ.get("NAICA_BOOTSTRAP_ADMIN_PASSWORD") or "").strip()

    if not password:
        try:
            from config.loader import load_settings
            ui = load_settings().raw().get("ui", {})
            username = str(ui.get("username") or username).strip()
            raw_pass = str(ui.get("password") or "").strip()
            if raw_pass.startswith("VAULT:"):
                from config.vault import Vault
                password = Vault().resolve(raw_pass) or ""
            elif raw_pass and raw_pass.lower() != "naica":
                password = raw_pass
        except Exception:
            password = ""

    # Interdiction formelle de créer un compte avec mot de passe vide ou faible par défaut
    if not password or password.lower() == "naica":
        print(f"[AUTH] {BOOTSTRAP_ADMIN_SECRET_MISSING} : aucun secret fort configuré (NAICA_BOOTSTRAP_ADMIN_PASSWORD ou Vault). Aucun compte admin créé.")
        return BOOTSTRAP_ADMIN_SECRET_MISSING

    db.create_user(username, hash_password(password), role="admin")
    print(f"[AUTH] Compte admin initial créé : '{username}'.")
    return username


def authenticate(username: str, password: str) -> Optional[Dict[str, Any]]:
    user = db.get_user(username)
    if not user or not user.get("active"):
        return None
    if verify_password(password, user["password_hash"]):
        try:
            db.touch_user_login(username)
        except Exception as e:
            print(f"[AUTH] touch_user_login (non-bloquant): {e}")
        return user
    return None


def open_session(username: str, role: str, ttl_hours: int = 24) -> str:
    token = _secrets.token_urlsafe(32)
    db.create_session(token, username, role, ttl_hours=ttl_hours)
    return token


def resolve_session(token: Optional[str]) -> Optional[Dict[str, Any]]:
    if not token:
        return None
    return db.get_session(token)

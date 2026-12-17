"""
NAICA — Fabrique centralisée du client LLM (Ollama local ou Ollama Cloud/Turbo).

Un seul point de création du client pour l'assistant, l'analyse contextuelle et la
météo des liens. Gère :
  - l'URL du service (`ollama.base_url`) : local (http://localhost:11434) ou
    hébergé (https://ollama.com pour Ollama Cloud/Turbo) ;
  - l'authentification par clé d'API envoyée en en-tête `Authorization: Bearer …`,
    résolue depuis le coffre Fernet (clé `ollama_api_key`) — jamais en clair ;
  - un timeout, pour qu'un service lent ne bloque pas indéfiniment un worker.

Frontière de données (RC2 Phase 0) : `provider_info()` dit honnêtement si le modèle est
LOCAL (ce réseau) ou DISTANT (hors réseau). Dans les deux cas, TOUT message envoyé au
modèle traverse `redact_messages()` (client enveloppé) : une configuration brute, un secret
ou un jeton ne part jamais en clair, quel que soit l'appelant.
"""

import ipaddress
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from config.loader import load_settings

try:
    import ollama
except ImportError:
    ollama = None


def _resolve_secret(value: str) -> str:
    if isinstance(value, str) and value.startswith("VAULT:"):
        try:
            from config.vault import Vault
            return Vault(read_only=True).resolve(value)
        except Exception:
            return ""
    return value or ""


def _policy_status() -> Dict[str, Any]:
    """État IA selon la politique de déploiement (`deployment.ai_profile`, défaut A = désactivée)."""
    from naica import deploy_policy as dp
    try:
        raw = load_settings().raw()
        base = (raw.get("ollama") or {}).get("base_url") or "http://localhost:11434"
        host = urlparse(base if "://" in base else f"http://{base}").hostname or ""
        remote = not _is_local_host(host)
        return dp.ai_status(raw, remote, enabled_in_settings=bool((raw.get("ollama") or {}).get("enabled", True)))
    except Exception:
        return {"profile": "A", "active": False, "disabled_by_policy": True, "reason": "deployment_policy",
                "status_label": "IA désactivée par la politique de déploiement (profil A) — repli déterministe actif"}


def is_enabled() -> bool:
    try:
        if not _policy_status()["active"]:
            return False      # politique de déploiement : aucun appel IA, aucun client, aucune donnée sortante
        cfg = load_settings().raw().get("ollama", {})
        return bool(cfg.get("enabled", True)) and ollama is not None
    except Exception:
        return False


def get_api_key() -> str:
    cfg = load_settings().raw().get("ollama", {})
    return _resolve_secret(cfg.get("api_key", "")) or _resolve_secret("VAULT:ollama_api_key")


DEFAULT_BASE_URL = "http://localhost:11434"
DEFAULT_MODEL = "qwen2.5-coder:7b"


def get_model() -> str:
    return (load_settings().raw().get("ollama", {}) or {}).get("model") or DEFAULT_MODEL


def is_cloud() -> bool:
    base = load_settings().raw().get("ollama", {}).get("base_url", "")
    return "ollama.com" in base or bool(get_api_key())


_LOCAL_HOSTNAMES = frozenset({"localhost", "host.docker.internal", "ollama", "gateway.docker.internal"})


def _is_local_host(host: str) -> bool:
    """Vrai si l'hôte est la machine locale ou une adresse privée/LAN (RFC1918, loopback, link-local)."""
    host = (host or "").strip().lower().strip("[]")
    if not host:
        return True  # défaut du client Ollama : http://localhost:11434
    if host in _LOCAL_HOSTNAMES or host.endswith(".local") or host.endswith(".lan") or host.endswith(".internal"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private or ip.is_link_local
    except ValueError:
        return False  # nom public (ex. ollama.com) : distant


def provider_info() -> Dict[str, Any]:
    """Mode du fournisseur IA : `local` (traitement sur ce réseau) ou `remote` (hors réseau).

    N'expose jamais la clé d'API. `data_leaves_network` est la vérité à afficher à
    l'utilisateur : en mode distant, les prompts (déjà expurgés) quittent le LAN.
    """
    try:
        cfg = load_settings().raw().get("ollama", {}) or {}
    except Exception:
        cfg = {}
    base = cfg.get("base_url") or DEFAULT_BASE_URL
    host = urlparse(base if "://" in base else f"http://{base}").hostname or ""
    remote = not _is_local_host(host)
    return {
        "enabled": is_enabled(),
        "provider_mode": "remote" if remote else "local",
        "base_host": host,
        "model": cfg.get("model") or DEFAULT_MODEL,
        "data_leaves_network": remote,
        "api_key_configured": bool(get_api_key()) if cfg else False,
        "redaction_enforced": True,
        # Politique de déploiement : « désactivée par politique » n'est pas « cassée ».
        "deployment_profile": _policy_status()["profile"],
        "disabled_by_policy": _policy_status()["disabled_by_policy"],
        "status_label": _policy_status()["status_label"],
    }


def is_remote_host() -> bool:
    """Vrai si le fournisseur IA configuré est hors du réseau local (voir `provider_info`)."""
    return provider_info()["provider_mode"] == "remote"


def redact_messages(messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Copie des messages avec secrets/configurations sensibles expurgés (idempotent)."""
    from naica.security.redaction import redact_sensitive_text
    out = []
    for m in messages or []:
        if isinstance(m, dict) and isinstance(m.get("content"), str):
            m = {**m, "content": redact_sensitive_text(m["content"])}
        out.append(m)
    return out


class _RedactingClient:
    """Enveloppe du client Ollama : expurge chaque prompt avant l'appel au modèle
    et applique par défaut `think=False` + `keep_alive='30m'` (configurables)."""

    def __init__(self, inner: Any, *, default_think: Any = False, default_keep_alive: Any = "30m"):
        self._inner = inner
        self._default_think = default_think
        self._default_keep_alive = default_keep_alive

    def chat(self, *args: Any, **kwargs: Any) -> Any:
        if "messages" in kwargs:
            kwargs["messages"] = redact_messages(kwargs["messages"])
        elif len(args) >= 2:
            args = (args[0], redact_messages(args[1])) + tuple(args[2:])
        if "think" not in kwargs and self._default_think is not None:
            kwargs["think"] = self._default_think
        if "keep_alive" not in kwargs and self._default_keep_alive is not None:
            kwargs["keep_alive"] = self._default_keep_alive
        try:
            return self._inner.chat(*args, **kwargs)
        except TypeError as exc:
            # Compatibilité avec d'anciennes versions du SDK Python `ollama` sans paramètre `think`.
            if "think" in kwargs and "think" in str(exc):
                kwargs.pop("think", None)
                return self._inner.chat(*args, **kwargs)
            raise

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def get_client(timeout: int = 60):
    """Retourne un client Ollama prêt à l'emploi (local ou cloud), ou None si désactivé.

    Le client retourné expurge systématiquement les prompts (voir `_RedactingClient`)."""
    if not is_enabled():
        return None
    cfg = load_settings().raw().get("ollama", {}) or {}
    base = cfg.get("base_url") or DEFAULT_BASE_URL
    default_think = cfg.get("think", False)
    default_keep_alive = cfg.get("keep_alive", "30m")
    headers = {}
    key = get_api_key()
    if key:
        headers["Authorization"] = f"Bearer {key}"
    try:
        return _RedactingClient(
            ollama.Client(host=base, headers=headers or None, timeout=timeout),
            default_think=default_think,
            default_keep_alive=default_keep_alive,
        )
    except Exception:
        return None

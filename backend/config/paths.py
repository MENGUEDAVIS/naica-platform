"""Chemin des fichiers de configuration runtime (YAML, vault)."""

import os
from pathlib import Path


def get_config_dir() -> Path:
    """Répertoire settings/inventory/vault sur le disque.

    En local : ``backend/config/`` ou ``config/`` à la racine du backend ou dossier du module.
    En Docker : ``NAICA_CONFIG_DIR`` (ex. ``/app/etc/naica``).
    """
    env = os.environ.get("NAICA_CONFIG_DIR")
    if env:
        return Path(env)
    p_backend = Path("backend/config")
    if p_backend.exists() and ((p_backend / "settings.yaml").exists() or (p_backend / "vault.yaml.enc").exists()):
        return p_backend.resolve()
    p = Path("config")
    if p.exists() and ((p / "settings.yaml").exists() or (p / "vault.yaml.enc").exists()):
        return p.resolve()
    return Path(__file__).resolve().parent

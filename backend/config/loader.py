"""
NAICA Configuration Loader
Loads settings.yaml + inventory.yaml and resolves VAULT: references.
Also supports falling back to devices stored in the SQLite DB (e.g. devices added via UI).
"""

import yaml
from pathlib import Path
from typing import Dict, Any, List, Optional

from .paths import get_config_dir
from .vault import Vault, resolve_vault_value
from naica.database import db as naica_db


def _settings_file() -> Path:
    return get_config_dir() / "settings.yaml"


def _inventory_file() -> Path:
    return get_config_dir() / "inventory.yaml"


class Settings:
    """Singleton-style settings with vault resolution on access."""

    _instance = None
    _data: Dict[str, Any] = {}
    _vault: Vault = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._load()
        return cls._instance

    def _load(self):
        settings_file = _settings_file()
        if not settings_file.exists():
            raise FileNotFoundError(f"Missing {settings_file}")
        raw = yaml.safe_load(settings_file.read_text(encoding="utf-8")) or {}
        self._data = raw
        self._vault = Vault(read_only=True)

    def get(self, path: str, default=None):
        """Dot-path access e.g. 'collection.config_interval_hours'"""
        cur = self._data
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return default
        if isinstance(cur, str):
            return self._vault.resolve(cur)
        return cur

    def raw(self) -> Dict[str, Any]:
        return self._data

    @property
    def vault(self) -> Vault:
        return self._vault


def load_settings() -> Settings:
    return Settings()


def save_settings(data: Dict[str, Any]) -> None:
    """Write the full settings dict back to settings.yaml and invalidate the singleton."""
    _settings_file().write_text(
        yaml.safe_dump(data, allow_unicode=True, sort_keys=False, default_flow_style=False),
        encoding="utf-8",
    )
    Settings._instance = None
    Settings._data = {}


def load_inventory() -> Dict[str, Any]:
    """Load inventory and resolve any VAULT values inside device entries."""
    inventory_file = _inventory_file()
    if not inventory_file.exists():
        raise FileNotFoundError(f"Missing {inventory_file}")
    data = yaml.safe_load(inventory_file.read_text(encoding="utf-8")) or {}
    vault = Vault(read_only=True)

    for site in data.get("sites", []):
        jh = site.get("jump_host")
        if jh:
            for k in ("password", "enable_password"):
                if k in jh and isinstance(jh[k], str):
                    try:
                        jh[k] = vault.resolve(jh[k])
                    except Exception:
                        jh[k] = None

        for dev in site.get("devices", []):
            for k in ("snmp_community", "password", "enable_password"):
                if k in dev and isinstance(dev[k], str) and dev[k].startswith("VAULT:"):
                    try:
                        dev[k] = vault.resolve(dev[k])
                    except Exception:
                        dev[k] = None  # will be handled as 'public' fallback later
    return data


def _resolve_per_host_creds(dev: Dict[str, Any]) -> Dict[str, Any]:
    """For devices coming from DB (added via UI), resolve credentials using the per-host vault convention:
    {hostname_lower}_pass, {hostname_lower}_enable, {hostname_lower}_snmp
    """
    if not dev:
        return dev
    vault = Vault(read_only=True)
    h = dev.get("hostname", "").lower()
    if not h:
        return dev
    for field, vkey in [
        ("username", f"{h}_user"),
        ("password", f"{h}_pass"),
        ("enable_password", f"{h}_enable"),
        ("snmp_community", f"{h}_snmp"),
    ]:
        if not dev.get(field):
            try:
                val = vault.get(vkey)
                if val:
                    dev[field] = val
            except Exception:
                pass
    return dev


def _get_device_from_db(hostname: str) -> Optional[Dict[str, Any]]:
    dev = naica_db.get_device_by_hostname(hostname)
    if not dev:
        return None
    dev = dict(dev)
    dev = _resolve_per_host_creds(dev)
    # Note: jump_host info is not fully stored for DB devices yet.
    # If requires_jump and no jump_host, collector may need the jump info from YAML or settings.
    return dev


def get_all_devices(flat: bool = True) -> List[Dict[str, Any]]:
    """Return flattened list of devices.
    Primary source: inventory.yaml (with resolved VAULT: and jump_host).
    Additional: devices only present in DB (e.g. added via web UI) with per-host creds resolved.
    """
    devices: List[Dict[str, Any]] = []
    seen: set = set()

    # 1. From YAML (authoritative for most, including jump hosts)
    try:
        inv = load_inventory()
        for site in inv.get("sites", []):
            site_name = site["name"]
            jump = site.get("jump_host")
            for d in site.get("devices", []):
                dev = dict(d)
                dev["site"] = site_name
                if jump and dev.get("requires_jump"):
                    dev["jump_host"] = jump
                devices.append(dev)
                seen.add(dev["hostname"].lower())
    except Exception as e:
        print(f"[loader] Warning: failed to load inventory.yaml: {e}")

    # 2. Add DB-only devices (not in YAML)
    try:
        db_devs = naica_db.list_devices()
        for d in db_devs:
            h = d.get("hostname", "").lower()
            if h and h not in seen:
                dev = _get_device_from_db(d["hostname"])
                if dev:
                    # Try to attach jump_host info from YAML if this device requires jump
                    # (UI currently doesn't store full jump details)
                    if dev.get("requires_jump"):
                        try:
                            inv = load_inventory()
                            for site in inv.get("sites", []):
                                if site["name"] == dev.get("site"):
                                    jh = site.get("jump_host")
                                    if jh:
                                        dev["jump_host"] = jh
                                    break
                        except Exception:
                            pass
                    devices.append(dev)
                    seen.add(h)
    except Exception as e:
        print(f"[loader] Warning: failed to load devices from DB: {e}")

    return devices


# Champs éditables depuis l'UI : la valeur en base PRIME sur inventory.yaml quand elle
# est renseignée (sinon une modification faite dans l'app resterait sans effet sur la
# collecte). On n'inclut PAS requires_jump / jump_host : la topologie de rebond reste
# décrite par l'inventaire YAML.
_DB_OVERRIDE_FIELDS = ("ip", "site", "role", "protocol", "username", "note")


def _yaml_device(hostname: str) -> Optional[Dict[str, Any]]:
    """Équipement tel que décrit dans inventory.yaml (avec jump_host résolu), ou None."""
    try:
        inv = load_inventory()
        for site in inv.get("sites", []):
            for d in site.get("devices", []):
                if d["hostname"] == hostname:
                    dev = dict(d)
                    dev["site"] = site["name"]
                    jump = site.get("jump_host")
                    if jump and dev.get("requires_jump"):
                        dev["jump_host"] = jump
                    return dev
    except Exception:
        pass
    return None


def _overlay_ui_credentials(dev: Dict[str, Any], hostname: str) -> Dict[str, Any]:
    """Identifiants saisis via l'UI (coffre, convention par hôte) : ils priment sur le YAML."""
    h = (hostname or "").lower()
    if not h:
        return dev
    try:
        vault = Vault(read_only=True)
    except Exception:
        return dev
    for field, vkey in (("username", f"{h}_user"),
                        ("password", f"{h}_pass"),
                        ("enable_password", f"{h}_enable"),
                        ("snmp_community", f"{h}_snmp")):
        try:
            val = vault.get(vkey)
        except Exception:
            val = None
        if val:
            dev[field] = val
    return dev


def get_device(hostname: str) -> Dict[str, Any]:
    """Get a single device.

    Fusion inventaire + base : inventory.yaml sert de base (identifiants et jump_host),
    mais toute valeur modifiée depuis l'application (base + coffre) prime — sinon une
    édition dans l'UI n'aurait aucun effet sur la collecte des équipements du YAML.
    """
    yaml_dev = _yaml_device(hostname)
    db_row = naica_db.get_device_by_hostname(hostname)

    # Équipement hors inventaire (ajouté via l'UI)
    if yaml_dev is None:
        dev = _get_device_from_db(hostname)
        if dev:
            return dev
        raise KeyError(f"Device not found in inventory.yaml or DB: {hostname}")

    if not db_row:
        return yaml_dev

    merged = dict(yaml_dev)
    for k in _DB_OVERRIDE_FIELDS:
        v = db_row.get(k)
        if v not in (None, ""):
            merged[k] = v
    return _overlay_ui_credentials(merged, hostname)

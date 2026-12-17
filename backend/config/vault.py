"""
NAICA Vault - Fernet encrypted credential store.
Never commit plaintext credentials. All secrets in inventory/settings use VAULT:key_name syntax.

Usage:
    from config.vault import Vault
    vault = Vault()
    password = vault.get("beach_jump_pass")
"""

import os
import base64
from pathlib import Path
from typing import Optional, Dict

from cryptography.fernet import Fernet, InvalidToken

from .paths import get_config_dir


def _vault_file() -> Path:
    return get_config_dir() / "vault.yaml.enc"


def _key_file() -> Path:
    return get_config_dir() / ".vault_key"


class VaultError(Exception):
    pass


class Vault:
    def __init__(self, key: Optional[bytes] = None, *, read_only: bool = False):
        self._read_only = read_only
        self._fernet: Optional[Fernet] = None
        self._cache: Dict[str, str] = {}
        if key:
            self._fernet = Fernet(key)
        else:
            self._load_key()

    def _load_key(self) -> None:
        env_key = os.environ.get("NAICA_VAULT_KEY")
        if env_key:
            try:
                self._fernet = Fernet(env_key.encode() if isinstance(env_key, str) else env_key)
                return
            except Exception:
                pass

        key_file = _key_file()
        if key_file.exists():
            try:
                key = key_file.read_bytes().strip()
                self._fernet = Fernet(key)
                return
            except Exception as e:
                raise VaultError(f"Invalid vault key in {key_file}: {e}")

        if self._read_only:
            return
        # Generate new key only for an explicit provisioning/writing caller.
        key = Fernet.generate_key()
        key_file.parent.mkdir(parents=True, exist_ok=True)
        key_file.write_bytes(key)
        self._fernet = Fernet(key)
        print(f"[VAULT] New key generated at {key_file}. BACKUP THIS FILE SECURELY.")

    def _get_fernet(self) -> Fernet:
        if not self._fernet:
            self._load_key()
        if not self._fernet:
            raise VaultError("Vault key unavailable in read-only mode")
        return self._fernet

    def encrypt(self, plaintext: str) -> bytes:
        return self._get_fernet().encrypt(plaintext.encode("utf-8"))

    def decrypt(self, token: bytes) -> str:
        try:
            return self._get_fernet().decrypt(token).decode("utf-8")
        except InvalidToken as e:
            raise VaultError("Failed to decrypt vault value (wrong key or corrupted data)") from e

    def load_encrypted_vault(self) -> Dict[str, str]:
        """Load and decrypt the entire vault.yaml.enc into a dict."""
        vault_file = _vault_file()
        if not vault_file.exists():
            return {}
        try:
            encrypted = vault_file.read_bytes()
            decrypted = self._get_fernet().decrypt(encrypted)
            # Expect YAML-like KEY: value lines
            result = {}
            for line in decrypted.decode("utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if ":" in line:
                    k, v = line.split(":", 1)
                    result[k.strip()] = v.strip()
            self._cache = result
            return result
        except Exception as e:
            raise VaultError(f"Failed to load vault: {e}")

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        """Get a single decrypted secret."""
        if key in self._cache:
            return self._cache[key]
        vault = self.load_encrypted_vault()
        return vault.get(key, default)

    def resolve(self, value: str) -> str:
        """
        Resolve a value that may contain VAULT: references.
        Example: "VAULT:opennms_pass" -> actual password
        Plain values are returned as-is.
        """
        if isinstance(value, str) and value.startswith("VAULT:"):
            key = value.split(":", 1)[1]
            resolved = self.get(key)
            if resolved is None:
                raise VaultError(f"Vault key not found: {key}")
            return resolved
        return value

    def save_vault(self, secrets: Dict[str, str]) -> None:
        """Encrypt and save a dict of secrets to vault.yaml.enc."""
        if self._read_only:
            raise VaultError("Cannot write a read-only vault")
        content = "\n".join(f"{k}: {v}" for k, v in sorted(secrets.items()))
        encrypted = self.encrypt(content)
        vault_file = _vault_file()
        vault_file.parent.mkdir(parents=True, exist_ok=True)
        vault_file.write_bytes(encrypted)
        self._cache = secrets


def inspect_vault() -> Dict[str, str]:
    """État du coffre en LECTURE SEULE, pour la sonde `/ready` : ne crée aucune clé, n'écrit rien, n'expose ni secret, ni chemin.

    status : configured_readable | not_configured | unavailable | error
      - configured_readable : fichier de coffre présent ET déchiffrable avec la clé disponible ;
      - not_configured      : pas de fichier de coffre (reason : no_vault_file) — rien à lire ;
      - unavailable         : coffre présent mais illisible (key_missing | key_invalid | decrypt_failed | read_failed) ;
      - error               : défaut d'implémentation inattendu (implementation_error).
    `Vault()` n'est volontairement PAS instancié : son constructeur génère et écrit une clé à la première utilisation."""
    try:
        vault_file = _vault_file()
        if not vault_file.exists():
            return {"status": "not_configured", "reason": "no_vault_file"}
        key: Optional[bytes] = None
        env_key = os.environ.get("NAICA_VAULT_KEY")
        key_file = _key_file()
        if env_key:
            key = env_key.encode()
        elif key_file.exists():
            try:
                key = key_file.read_bytes().strip()
            except OSError:
                return {"status": "unavailable", "reason": "read_failed"}
        if not key:
            return {"status": "unavailable", "reason": "key_missing"}
        try:
            fernet = Fernet(key)
        except Exception:
            return {"status": "unavailable", "reason": "key_invalid"}
        try:
            fernet.decrypt(vault_file.read_bytes())
        except InvalidToken:
            return {"status": "unavailable", "reason": "decrypt_failed"}
        except OSError:
            return {"status": "unavailable", "reason": "read_failed"}
        return {"status": "configured_readable", "reason": "ok"}
    except Exception:
        return {"status": "error", "reason": "implementation_error"}


def resolve_vault_value(value: str) -> str:
    """Convenience wrapper: resolve a possibly VAULT: value."""
    return Vault(read_only=True).resolve(value)


def init_vault_interactive() -> None:
    """Helper to bootstrap / update the vault with secrets (interactive).
    
    Loads existing secrets first (merge/update mode).
    Enter a key name, then its value (hidden).
    Empty key name to finish and save.
    """
    from getpass import getpass

    print("NAICA Vault initialization / update")
    vault = Vault()
    secrets = vault.load_encrypted_vault() or {}

    print(f"\nCurrent keys in vault: {sorted(secrets.keys()) if secrets else '(none)'}")
    print("Enter key name to add or update (empty line to finish and save):")

    while True:
        key = input("  Key name (e.g. core_pass, bonaberi_snmp, beach_jump_pass): ").strip()
        if not key:
            break
        val = getpass(f"  Value for {key}: ")
        if val:
            secrets[key] = val
            print(f"  [set] {key}")

    if secrets:
        vault.save_vault(secrets)
        print(f"\n[OK] Vault updated and written to {_vault_file()}")
        print(f"Keys now: {sorted(secrets.keys())}")
    else:
        print("No secrets provided.")


if __name__ == "__main__":
    init_vault_interactive()

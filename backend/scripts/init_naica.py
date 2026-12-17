#!/usr/bin/env python
"""
One-time bootstrap script for NAICA.
- Creates data dir
- Inits DB
- Optionally creates a demo vault (WARNING: demo only — replace with real values)
"""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))

from naica.database.db import init_db
from config.vault import Vault

def main():
    print("NAICA bootstrap")
    Path("data").mkdir(exist_ok=True)
    Path("logs").mkdir(exist_ok=True)

    print("  - Initializing SQLite schema...")
    init_db()

    v = Vault()
    if not (Path("config") / "vault.yaml.enc").exists():
        print("  - No vault yet. Creating demo vault with placeholder secrets (CHANGE THEM!).")
        demo = {
            "bonaberi_snmp": "public",
            "beach_snmp": "public",
            "beach_jump_pass": "cisco",
            "beach_enable_pass": "cisco",
            "opennms_pass": "admin",
        }
        v.save_vault(demo)
        print("    Demo vault written. Use `python -m cli.naica_cli init-vault` to replace values.")
    else:
        print("  - Vault already exists.")

    print("Bootstrap complete. Now run: python main.py or python -m cli.naica_cli --help")


if __name__ == "__main__":
    main()

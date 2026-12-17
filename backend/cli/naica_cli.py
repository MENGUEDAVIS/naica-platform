"""
NAICA CLI - coquille de compatibilité quand le répertoire courant est `backend/`.

Deux packages portent le nom `cli` : `<racine>/cli` (implémentation) et `backend/cli` (cette coquille).
Depuis `backend/`, `python -m cli.naica_cli` résout vers la coquille ; l'ancien `from cli.naica_cli import *`
se réimportait donc lui-même (module partiellement initialisé, `main` indéfini). L'implémentation est maintenant
chargée par chemin explicite, sous un nom distinct, indépendamment du répertoire courant et de `sys.path`.
"""
import importlib.util
import sys
from pathlib import Path

_IMPL = Path(__file__).resolve().parent.parent.parent / "cli" / "naica_cli.py"
_spec = importlib.util.spec_from_file_location("naica_cli_impl", _IMPL)
_impl = importlib.util.module_from_spec(_spec)
sys.modules["naica_cli_impl"] = _impl
_spec.loader.exec_module(_impl)

main = _impl.main
globals().update({k: v for k, v in vars(_impl).items() if not k.startswith("__")})

if __name__ == "__main__":
    main()

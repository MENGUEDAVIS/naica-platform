"""
NAICA — Résolution de constructeur par OUI (base IEEE complète).

Charge une seule fois `naica/data/oui.tsv` (préfixe 6 hexa → nom du constructeur,
~39 000 entrées issues du registre IEEE) et résout le fabricant d'une adresse MAC.
"""

from pathlib import Path
from typing import Optional, Dict

_CACHE: Optional[Dict[str, str]] = None


def _load() -> Dict[str, str]:
    global _CACHE
    if _CACHE is None:
        _CACHE = {}
        p = Path(__file__).resolve().parent.parent / "data" / "oui.tsv"
        try:
            for line in p.read_text(encoding="utf-8").splitlines():
                if "\t" in line:
                    pref, name = line.split("\t", 1)
                    _CACHE[pref] = name
        except Exception:
            pass
    return _CACHE


def vendor(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    h = mac.replace(".", "").replace(":", "").replace("-", "").lower()
    if len(h) < 6:
        return None
    return _load().get(h[:6])

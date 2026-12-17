"""
NAICA — Garde-fous du mode édition.

Trois niveaux de protection avant toute écriture sur un équipement :
1. Liste noire de commandes destructrices (jamais exécutées, même par un admin).
2. Ports protégés : interdiction de `shutdown` sur un uplink (trunk ou voisin CDP
   switch/routeur) — pour ne pas se couper l'accès à distance ni isoler un site.
3. Le backup du running-config est imposé par l'executor avant chaque job.
"""

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from naica.database import db
from naica.parsers import parse_trunks, parse_cdp, normalize_ifname

# Commandes refusées quel que soit le contexte (regex sur la ligne, insensible à la casse)
BLACKLIST = [
    (r"^\s*erase\b",                        "Effacement de la mémoire (erase) interdit"),
    (r"^\s*write\s+erase\b",                "write erase interdit"),
    (r"^\s*format\b",                       "Formatage interdit"),
    (r"^\s*delete\s+(flash|nvram)",         "Suppression flash/nvram interdite"),
    (r"^\s*reload\b(?!\s+in\s)",            "reload sec interdit — utiliser 'reload in <min>' annulable"),
    (r"^\s*no\s+ip\s+routing\b",            "Désactivation du routage interdite"),
    (r"^\s*no\s+vlan\s+1\b",                "Suppression du VLAN 1 interdite"),
    (r"^\s*no\s+enable\s+(secret|password)","Suppression du mot de passe enable interdite"),
    (r"^\s*no\s+username\b",                "Suppression d'un compte local interdite"),
    (r"^\s*no\s+line\s+vty\b",              "Suppression des lignes VTY interdite"),
    (r"^\s*no\s+interface\s+vlan",          "Suppression d'une SVI (interface Vlan) interdite"),
    (r"^\s*boot\s+system\b",                "Changement d'image de boot interdit"),
    (r"^\s*archive\s+download",             "Téléchargement d'image interdit via NAICA"),
    (r"^\s*tclsh\b",                        "Shell TCL interdit"),
    (r"^\s*(no\s+)?crypto\s+key\s+zeroize", "Destruction des clés crypto interdite"),
]

# Placeholders laissés tels quels depuis les textes de remédiation CIS
# (ex. « enable secret <MOTDEPASSE> ») — ne doivent jamais partir sur l'équipement.
_PLACEHOLDER = re.compile(
    r"<[^>\n]{1,40}>|\bMOTDEPASSE\b|\bPASSWORD\b|\bVOTRE[_-]?MDP\b|\bCHANGE[_-]?ME\b",
    re.IGNORECASE,
)

# Plateformes CDP considérées comme infrastructure (uplink à protéger)
_INFRA_PLATFORM = re.compile(r"cisco|catalyst|router|switch|nexus", re.IGNORECASE)


_PROTECTED_PORTS_CACHE: Dict[Tuple[str, int], Dict[str, str]] = {}


def clear_guardrails_cache() -> None:
    _PROTECTED_PORTS_CACHE.clear()


def get_protected_ports(device_id: int, cfg: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    """Ports à ne jamais couper : trunks + ports avec un voisin CDP d'infrastructure.
    Retourne {port_court: raison}."""
    cache_key = (str(db.DB_PATH), device_id)
    if cache_key in _PROTECTED_PORTS_CACHE and cfg is None:
        return _PROTECTED_PORTS_CACHE[cache_key]
    protected: Dict[str, str] = {}
    if cfg is None:
        cfg = db.get_latest_config(device_id)
    if not cfg:
        _PROTECTED_PORTS_CACHE[cache_key] = protected
        return protected

    for t in parse_trunks(cfg.get("show_trunk") or ""):
        protected[normalize_ifname(t["port"])] = "port trunk (uplink probable)"

    try:
        extra = json.loads(cfg.get("extra_shows") or "{}")
    except Exception:
        extra = {}
    for n in parse_cdp(extra.get("show_cdp_neighbors", "")):
        if _INFRA_PLATFORM.search(n.get("platform", "")):
            protected[normalize_ifname(n["local_port"])] = f"lien vers {n['device']} ({n['platform']})"

    _PROTECTED_PORTS_CACHE[cache_key] = protected
    return protected


def check_commands(commands: List[str], device_id: Optional[int] = None) -> List[str]:
    """Valide une liste de commandes de configuration.
    Retourne la liste des violations (vide = autorisé)."""
    violations: List[str] = []
    protected = get_protected_ports(device_id) if device_id else {}
    current_iface: Optional[str] = None

    for raw in commands:
        line = raw.strip()
        if not line or line.startswith("!"):
            continue

        if _PLACEHOLDER.search(line):
            violations.append(
                f"« {line} » — placeholder non remplacé "
                f"(ex. <MOTDEPASSE>) : saisissez la vraie valeur avant d'appliquer"
            )

        for pattern, reason in BLACKLIST:
            if re.search(pattern, line, re.IGNORECASE):
                violations.append(f"« {line} » — {reason}")
                break

        # Suivi du contexte interface pour bloquer shutdown sur un port protégé
        m = re.match(r"^interface\s+(\S+)", line, re.IGNORECASE)
        if m:
            current_iface = normalize_ifname(m.group(1))
            continue
        if re.match(r"^exit\b", line, re.IGNORECASE):
            current_iface = None
            continue
        if re.match(r"^shutdown\s*$", line, re.IGNORECASE):
            if current_iface is None:
                violations.append(f"« {line} » — shutdown hors contexte interface interdit")
            elif current_iface in protected:
                violations.append(
                    f"« shutdown » sur {current_iface} refusé — port protégé : {protected[current_iface]}"
                )

    return violations


def extract_plaintext_enable_secret(commands: List[str]) -> Optional[str]:
    """Si les commandes contiennent `enable secret <clair>`, retourne le mot de passe.

    Ignore les formes hachées Cisco (`enable secret 5 $1$…`, type 4/8/9).
    Utile pour mettre à jour le coffre après application réussie — sinon la
    re-collecte suivante échoue en mode enable avec l'ancien secret.
    """
    # enable secret [0] <password>  — type 0 optionnel = clair
    # enable secret 5|4|8|9 <hash>  — ne pas stocker le hash comme secret de session
    plain = re.compile(
        r"^\s*enable\s+secret\s+(?:0\s+)?(\S+)\s*$",
        re.IGNORECASE,
    )
    hashed = re.compile(
        r"^\s*enable\s+secret\s+[4589]\s+\S+",
        re.IGNORECASE,
    )
    found: Optional[str] = None
    for raw in commands:
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        if hashed.match(line):
            continue
        m = plain.match(line)
        if m:
            candidate = m.group(1)
            # Type numérique seul mal parsé : ignore
            if candidate in ("0", "4", "5", "8", "9"):
                continue
            found = candidate
    return found

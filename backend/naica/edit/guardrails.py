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

# Commandes refusées quel que soit le contexte (regex sur la ligne normalisée sans préfixe `do`, insensible à la casse)
# Couvre également les abréviations Cisco IOS courantes (rel, wr er, era, del, no ip rout, etc.).
BLACKLIST = [
    (r"^\s*era(?:s(?:e)?)?\b",                                              "Effacement de la mémoire (erase) interdit"),
    (r"^\s*wr(?:i(?:t(?:e)?)?)?\s+er(?:a(?:s(?:e)?)?)?\b",                  "write erase interdit"),
    (r"^\s*form(?:a(?:t)?)?\b",                                             "Formatage interdit"),
    (r"^\s*del(?:e(?:t(?:e)?)?)?\s+(?:flash|nvram|bootflash|disk|usbflash)","Suppression flash/nvram interdite"),
    (r"^\s*rel(?:o(?:a(?:d)?)?)?\b(?!\s+in\s+\d+)",                         "reload sec interdit — utiliser 'reload in <min>' annulable"),
    (r"^\s*no\s+ip\s+rout(?:i(?:n(?:g)?)?)?\b",                             "Désactivation du routage interdite"),
    (r"^\s*no\s+vl(?:a(?:n)?)?\s+1\b",                                      "Suppression du VLAN 1 interdite"),
    (r"^\s*no\s+en(?:a(?:b(?:l(?:e)?)?)?)?\s+(?:sec(?:r(?:e(?:t)?)?)?|pass(?:w(?:o(?:r(?:d)?)?)?)?)\b",
                                                                             "Suppression du mot de passe enable interdite"),
    (r"^\s*no\s+user(?:n(?:a(?:m(?:e)?)?)?)?\b",                            "Suppression d'un compte local interdite"),
    (r"^\s*no\s+lin(?:e)?\s+vty\b",                                         "Suppression des lignes VTY interdite"),
    (r"^\s*no\s+int(?:e(?:r(?:f(?:a(?:c(?:e)?)?)?)?)?)?\s+vl(?:a(?:n)?)?",  "Suppression d'une SVI (interface Vlan) interdite"),
    (r"^\s*boot\s+sys(?:t(?:e(?:m)?)?)?\b",                                 "Changement d'image de boot interdit"),
    (r"^\s*arch(?:i(?:v(?:e)?)?)?\s+down(?:l(?:o(?:a(?:d)?)?)?)?",          "Téléchargement d'image interdit via NAICA"),
    (r"^\s*tclsh\b",                                                        "Shell TCL interdit"),
    (r"^\s*(?:no\s+)?cry(?:p(?:t(?:o)?)?)?\s+key\s+zero(?:i(?:z(?:e)?)?)?", "Destruction des clés crypto interdite"),
    (r"^\s*end\s*$",                                                        "Sortie anticipée 'end' interdite dans un lot de configuration"),
]

_CTRL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_DO_PREFIX = re.compile(r"^(?:do\s+)+", re.IGNORECASE)
_SHUTDOWN_CMD = re.compile(r"^sh(?:u(?:t(?:d(?:o(?:w(?:n)?)?)?)?)?)?\s*$", re.IGNORECASE)
_IFACE_RANGE = re.compile(r"^int(?:e(?:r(?:f(?:a(?:c(?:e)?)?)?)?)?)?\s+range\s+(.+)$", re.IGNORECASE)
_IFACE_SINGLE = re.compile(
    r"^int(?:e(?:r(?:f(?:a(?:c(?:e)?)?)?)?)?)?\s+([A-Za-z-]+)\s*([\d/.,:]+)$",
    re.IGNORECASE,
)
_DEFAULT_IFACE = re.compile(
    r"^def(?:a(?:u(?:l(?:t)?)?)?)?\s+int(?:e(?:r(?:f(?:a(?:c(?:e)?)?)?)?)?)?\s+(.+)$",
    re.IGNORECASE,
)
_DANGEROUS_UPLINK_CMD = re.compile(
    r"^(?:no\s+switchport\b|switchport\s+trunk\s+allowed\s+vlan\s+none\b)",
    re.IGNORECASE,
)


def _expand_interface_spec(spec: str) -> List[str]:
    """Développe une spécification d'interface ou de plage (`Gi0/1 - 4, Gi0/24`) en noms courts."""
    results: List[str] = []
    for part in spec.split(","):
        chunk = part.strip()
        if not chunk:
            continue
        m_range = re.match(
            r"^([A-Za-z-]+)\s*([\d/]+/)(\d+)\s*-\s*(?:[A-Za-z-]*\s*[\d/]+/)?(\d+)$",
            chunk,
        )
        if m_range:
            kind, prefix, start_s, end_s = m_range.groups()
            start, end = int(start_s), int(end_s)
            if 0 <= start <= end and (end - start) <= 128:
                for num in range(start, end + 1):
                    results.append(normalize_ifname(f"{kind}{prefix}{num}"))
                continue
        compact = re.sub(r"\s+", "", chunk)
        results.append(normalize_ifname(compact))
    return results

# Placeholders laissés tels quels depuis les textes de remédiation CIS
# (ex. « enable secret <MOTDEPASSE> ») — ne doivent jamais partir sur l'équipement.
# Ne doit PAS bloquer la commande Cisco légitime `service password-encryption`.
_PLACEHOLDER = re.compile(
    r"<[^>\n]{1,40}>|\bMOTDEPASSE\b|(?<!service\s)\bPASSWORD\b(?!-)|\bVOTRE[_-]?MDP\b|\bCHANGE[_-]?ME\b",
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
    current_ifaces: List[str] = []

    for raw in commands:
        if not isinstance(raw, str):
            violations.append("Commande non textuelle interdite")
            continue
        if _CTRL_CHARS.search(raw):
            violations.append("Caractères de contrôle (retour ligne / Ctrl-Z) interdits dans une commande")
            continue
        line = raw.strip()
        if not line or line.startswith("!"):
            continue

        if _PLACEHOLDER.search(line):
            violations.append(
                f"« {line} » — placeholder non remplacé "
                f"(ex. <MOTDEPASSE>) : saisissez la vraie valeur avant d'appliquer"
            )

        # Supprime tout préfixe `do ` (y compris répété) avant contrôle de liste noire
        normalized = _DO_PREFIX.sub("", line).strip()

        for pattern, reason in BLACKLIST:
            if re.search(pattern, normalized, re.IGNORECASE):
                violations.append(f"« {line} » — {reason}")
                break

        # `default interface <uplink>` réinitialise un port protégé
        m_def = _DEFAULT_IFACE.match(normalized)
        if m_def:
            for iface in _expand_interface_spec(m_def.group(1)):
                if iface in protected:
                    violations.append(
                        f"« {line} » sur {iface} refusé — port protégé : {protected[iface]}"
                    )
            continue

        # Suivi du contexte interface (simple ou `interface range`)
        m_rng = _IFACE_RANGE.match(normalized)
        if m_rng:
            current_ifaces = _expand_interface_spec(m_rng.group(1))
            continue

        m_single = _IFACE_SINGLE.match(normalized)
        if m_single:
            current_ifaces = [normalize_ifname(f"{m_single.group(1)}{m_single.group(2)}")]
            continue

        m_fallback = re.match(r"^int(?:e(?:r(?:f(?:a(?:c(?:e)?)?)?)?)?)?\s+(\S+)", normalized, re.IGNORECASE)
        if m_fallback:
            current_ifaces = [normalize_ifname(m_fallback.group(1))]
            continue

        if re.match(r"^exit\b", normalized, re.IGNORECASE):
            current_ifaces = []
            continue

        if _SHUTDOWN_CMD.match(normalized):
            if not current_ifaces:
                violations.append(f"« {line} » — shutdown hors contexte interface interdit")
            else:
                for iface in current_ifaces:
                    if iface in protected:
                        violations.append(
                            f"« shutdown » sur {iface} refusé — port protégé : {protected[iface]}"
                        )
            continue

        if _DANGEROUS_UPLINK_CMD.match(normalized) and current_ifaces:
            for iface in current_ifaces:
                if iface in protected:
                    violations.append(
                        f"« {line} » sur {iface} refusé — port protégé : {protected[iface]}"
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

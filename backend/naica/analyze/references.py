"""
NAICA — Références normatives par règle.

Associe chaque `rule_id` (CIS / ANSSI / ISO) à une **référence documentaire précise et
publiquement accessible** (guide de durcissement Cisco, benchmark CIS, publications ANSSI),
plutôt qu'une page d'accueil générique.
"""

from typing import Dict, Optional

# Documents de référence stables
_CISCO_HARDEN = "https://www.cisco.com/c/en/us/support/docs/ip/access-lists/13608-21.html"
_CISCO_BPDU = "https://www.cisco.com/c/en/us/support/docs/lan-switching/spanning-tree-protocol/10586-65.html"
_CISCO_PORTFAST = "https://www.cisco.com/c/en/us/support/docs/lan-switching/spanning-tree-protocol/5592-tips.html"
_CIS_CISCO = "https://www.cisecurity.org/benchmark/cisco"
_ANSSI = "https://cyber.gouv.fr/publications"

REFERENCES: Dict[str, Dict[str, str]] = {
    "CIS-1.1.2":         {"label": "Cisco — Durcissement (mots de passe / enable secret)", "url": _CISCO_HARDEN},
    "CIS-PWD-ENC":       {"label": "Cisco — Durcissement (service password-encryption)", "url": _CISCO_HARDEN},
    "CIS-1.5.1":         {"label": "Cisco — Sessions d'administration (VTY login local)", "url": _CISCO_HARDEN},
    "CIS-1.5.2":         {"label": "Cisco — Durcissement (désactiver Telnet sur VTY)", "url": _CISCO_HARDEN},
    "CIS-1.5.3":         {"label": "Cisco — Restreindre l'accès VTY par ACL", "url": _CISCO_HARDEN},
    "CIS-3.2.1":         {"label": "Cisco — Durcissement SNMP (communautés)", "url": _CISCO_HARDEN},
    "CIS-CDP-ACCESS":    {"label": "Cisco — Cisco Discovery Protocol (désactivation)", "url": _CISCO_HARDEN},
    "CIS-2.1.1":         {"label": "CIS Cisco IOS Benchmark — VLAN 1 / trunks", "url": _CIS_CISCO},
    "CIS-BPDUGUARD":     {"label": "Cisco — Spanning Tree PortFast BPDU Guard", "url": _CISCO_BPDU},
    "CIS-PORTFAST-TRUNK": {"label": "Cisco — PortFast (ports d'accès uniquement)", "url": _CISCO_PORTFAST},
    "ANSSI-R15":         {"label": "ANSSI — Recommandations réseau (VLAN d'administration)", "url": _ANSSI},
    "ANSSI-VLAN-PRUNE":  {"label": "ANSSI — Recommandations réseau (cloisonnement VLAN)", "url": _ANSSI},
    "ISO-A.8.14":        {"label": "Cisco — Spanning Tree (Rapid-PVST / MSTP)", "url": _CISCO_BPDU},
}

# Repli par famille de référentiel
_DEFAULTS = {
    "CIS": {"label": "CIS Cisco IOS Benchmark", "url": _CIS_CISCO},
    "ANSSI": {"label": "ANSSI — Publications", "url": _ANSSI},
    "ISO": {"label": "Cisco — Guide de durcissement IOS", "url": _CISCO_HARDEN},
}


def reference_for(rule_id: Optional[str]) -> Dict[str, str]:
    if not rule_id:
        return _DEFAULTS["CIS"]
    if rule_id in REFERENCES:
        return REFERENCES[rule_id]
    prefix = rule_id.split("-", 1)[0].upper()
    return _DEFAULTS.get(prefix, _DEFAULTS["CIS"])

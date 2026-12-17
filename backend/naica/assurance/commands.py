"""
Catalogue des commandes de découverte (LECTURE SEULE) et garde-fou.

Chaque entrée : clé de stockage, variantes ordonnées (repli pour vieux IOS), couche de découverte, condition de pertinence.
`assert_read_only` est appelé avant TOUT envoi : une commande qui n'est pas un `show` statique est refusée (jamais envoyée,
jamais en mode configuration, aucun appel à l'exécuteur d'édition). Les commandes `show` à sortie potentiellement énorme
(`show ip bgp`) sont conditionnées à un volume connu.
"""

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

LAYERS = {
    0: "Inventaire déclaré", 1: "Joignabilité", 2: "Identité de l'équipement", 3: "Inventaire des interfaces",
    4: "Découverte des voisins (CDP/LLDP)", 5: "VLAN / L2", 6: "Sous-réseaux / L3", 7: "Routage",
    8: "Pare-feu / WAN", 9: "Terminaux (endpoints)", 10: "Cycle de vie / vulnérabilités",
}

_FORBIDDEN = re.compile(
    r"\b(configure|conf\s+t|write|copy|reload|erase|delete|format|clear|debug|undebug|archive|boot|no\s|shutdown|enable\s+secret|"
    r"username|crypto\s+key|request|install|license\s+(install|smart\s+(register|deregister))|tclsh|telnet|ssh\s|ping|traceroute|"
    r"upgrade|setup|test|send|monitor\s+session|snmp-server)\b", re.I)
_ALLOWED_PIPE = re.compile(r"\|\s*(include|exclude|begin|section|count)\s+[\w.\-/ ]+$", re.I)


class ReadOnlyViolation(ValueError):
    """Commande refusée par le garde-fou lecture seule."""


def assert_read_only(command: str) -> str:
    """Retourne la commande normalisée ou lève ReadOnlyViolation. Seuls `show …` (et `terminal length 0`, géré par la session) passent."""
    c = (command or "").strip()
    if not c or "\n" in c or "\r" in c or ";" in c:
        raise ReadOnlyViolation(f"commande vide ou multi-lignes refusée : {command!r}")
    if not re.match(r"^show\s+\S", c, re.I):
        raise ReadOnlyViolation(f"seules les commandes « show » sont autorisées : {c!r}")
    base = c.split("|")[0]
    if "|" in c and not _ALLOWED_PIPE.search(c):
        raise ReadOnlyViolation(f"filtre de sortie non autorisé : {c!r}")
    if _FORBIDDEN.search(base):
        raise ReadOnlyViolation(f"mot-clé interdit dans une commande de consultation : {c!r}")
    return c


@dataclass
class CommandSpec:
    key: str
    variants: List[str]
    layer: int
    purpose: str
    when: Optional[Callable[[Dict[str, str]], bool]] = None     # None = toujours ; reçoit les sorties déjà collectées
    optional: bool = False                                       # absence/non-support = UNKNOWN attendu, jamais une erreur

    def relevant(self, outputs: Dict[str, str]) -> bool:
        try:
            return True if self.when is None else bool(self.when(outputs))
        except Exception:
            return False


def _has(rx: str, key: str):
    return lambda o: bool(re.search(rx, o.get(key) or "", re.I | re.M))


def _stack(o: Dict[str, str]) -> bool:
    v = o.get("show_version") or ""
    return len(re.findall(r"^\s*\*?\s*\d+\s+\d+\s+\S+\s+", v, re.M)) > 1 or "Switch Ports Model" in v


def _modular(o: Dict[str, str]) -> bool:
    v = (o.get("show_version") or "") + (o.get("show_inventory") or "")
    return bool(re.search(r"WS-C(45|65)\d\d|C94\d\d|C68\d\d|C9400|Supervisor|ISR\d{4}|ASR\d|CISCO(19|29|39)\d\d|Slot \d", v))


def _iosxe(o: Dict[str, str]) -> bool:
    return bool(re.search(r"IOS[ -]XE", o.get("show_version") or "", re.I))


def _lacp(o: Dict[str, str]) -> bool:
    return bool(re.search(r"LACP|channel-group \d+ mode (active|passive)", (o.get("show_etherchannel") or "") + (o.get("running_config") or ""), re.I))


def _ospf(o: Dict[str, str]) -> bool:
    return bool(re.search(r"^router ospf", o.get("running_config") or "", re.M))


def _bgp(o: Dict[str, str]) -> bool:
    return bool(re.search(r"^router bgp", o.get("running_config") or "", re.M))


def _vrf_hint(o: Dict[str, str]) -> bool:
    return True      # `show vrf` est peu coûteux ; une plate-forme sans VRF répond « Invalid » -> unknown, pas d'alerte


COMMANDS: List[CommandSpec] = [
    # --- couche 2 : identité
    CommandSpec("show_version", ["show version"], 2, "famille d'OS, version, image, modèle, série"),
    CommandSpec("show_inventory", ["show inventory"], 2, "PID exact, VID, série par châssis/module", optional=True),
    CommandSpec("show_switch", ["show switch"], 2, "membres de pile", when=_stack, optional=True),
    CommandSpec("show_module", ["show module", "show module all"], 2, "modules d'un châssis modulaire", when=_modular, optional=True),
    CommandSpec("show_license", ["show license summary"], 2, "licences (IOS-XE uniquement)", when=_iosxe, optional=True),
    CommandSpec("show_ip_ssh", ["show ip ssh"], 2, "état SSH (prérequis Telnet→SSH, applicabilité d'avis)", optional=True),
    # --- couche 3 : interfaces
    CommandSpec("show_int_status", ["show interfaces status", "show interface status"], 3, "état des ports"),
    CommandSpec("show_int_desc", ["show interfaces description", "show interface description"], 3, "descriptions", optional=True),
    CommandSpec("show_int_errors", ["show interfaces counters errors", "show interface counters errors"], 3, "compteurs d'erreurs et OutDiscards par port", optional=True),
    CommandSpec("show_interfaces", ["show interfaces", "show interface"], 3, "débits 5 min, broadcasts, drops et erreurs détaillées par port", optional=True),
    CommandSpec("show_storm_control", ["show storm-control"], 3, "seuils storm-control par port", optional=True),
    CommandSpec("show_ip_int_brief", ["show ip interface brief"], 3, "interfaces L3"),
    # --- couche 4 : voisins
    CommandSpec("show_cdp_neighbors", ["show cdp neighbors detail", "show cdp neighbors"], 4, "voisins CDP", optional=True),
    CommandSpec("show_lldp_neighbors", ["show lldp neighbors detail"], 4, "voisins LLDP", optional=True),
    # --- couche 5 : VLAN / L2
    CommandSpec("show_vlan", ["show vlan brief", "show vlan-switch brief"], 5, "VLAN"),
    CommandSpec("show_trunk", ["show interfaces trunk"], 5, "trunks"),
    CommandSpec("show_stp", ["show spanning-tree summary", "show spanning-tree"], 5, "spanning-tree", optional=True),
    CommandSpec("show_stp_root", ["show spanning-tree root"], 5, "Root Bridge STP, coût et port racine par VLAN", optional=True),
    CommandSpec("show_stp_active", ["show spanning-tree active", "show spanning-tree"], 5, "état STP par VLAN et par port (FWD/BLK, Root/Altn)", optional=True),
    CommandSpec("show_stp_tcn", ["show spanning-tree detail | include topology changes"], 5, "compteur et fraîcheur des changements de topologie STP (TCN)", optional=True),
    CommandSpec("show_vtp_status", ["show vtp status"], 5, "rôle VTP (Server/Client/Transparent), domaine et révision", optional=True),
    CommandSpec("show_etherchannel", ["show etherchannel summary"], 5, "port-channels (configuration + état)", optional=True),
    CommandSpec("show_lacp_neighbor", ["show lacp neighbor detail", "show lacp neighbor"], 5, "partenaires LACP opérationnels", when=_lacp, optional=True),
    CommandSpec("show_mac_table", ["show mac address-table", "show mac-address-table"], 9, "MAC apprises (attachement terminaux)", optional=True),
    # --- couche 6 : L3
    CommandSpec("running_config", ["show running-config", "show running-config full"], 6, "configuration en cours (L3, services)"),
    CommandSpec("show_ip_arp", ["show ip arp"], 6, "IP ↔ MAC", optional=True),
    CommandSpec("show_standby", ["show standby", "show standby brief"], 6, "HSRP opérationnel", optional=True),
    CommandSpec("show_vrrp", ["show vrrp", "show vrrp brief"], 6, "VRRP opérationnel", optional=True),
    CommandSpec("show_vrf", ["show vrf", "show ip vrf"], 6, "VRF", when=_vrf_hint, optional=True),
    # --- couche 7 : routage
    CommandSpec("show_ip_route", ["show ip route"], 7, "table de routage globale (jamais envoyée au frontend)", optional=True),
    CommandSpec("show_ospf_neighbor", ["show ip ospf neighbor"], 7, "voisins OSPF", when=_ospf, optional=True),
    CommandSpec("show_ospf_interface", ["show ip ospf interface brief"], 7, "interfaces OSPF", when=_ospf, optional=True),
    CommandSpec("show_ospf_routes", ["show ip route ospf"], 7, "routes apprises en OSPF (comptées)", when=_ospf, optional=True),
    CommandSpec("show_bgp_summary", ["show ip bgp summary", "show bgp ipv4 unicast summary"], 7, "voisins BGP", when=_bgp, optional=True),
]

COMMANDS_BY_KEY = {c.key: c for c in COMMANDS}

# Rejeu complet pour le garde-fou : toutes les variantes déclarées passent le contrôle (testé).
ALL_VARIANTS = [v for c in COMMANDS for v in c.variants]


def plan(outputs_so_far: Dict[str, str], layers: Optional[List[int]] = None, only_keys: Optional[List[str]] = None) -> List[CommandSpec]:
    return [c for c in COMMANDS if (layers is None or c.layer in layers) and (only_keys is None or c.key in only_keys)
            and c.relevant(outputs_so_far)]

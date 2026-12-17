"""
Objets de domaine du modèle réseau. Chaque classe correspond à une future table PostgreSQL
(voir docs/architecture/network-truth-model.md) ; chaque relation porte `evidence`.

Les classes ne contiennent pas de logique : les normaliseurs (netmodel/*.py) les produisent,
`to_dict()` les sérialise pour l'API.
"""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

from naica.netmodel.evidence import UNKNOWN_EVIDENCE


def _ev() -> Dict[str, Any]:
    return dict(UNKNOWN_EVIDENCE)


class _Model:
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Site(_Model):
    name: str
    role: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=_ev)


@dataclass
class Device(_Model):
    hostname: str
    site: str
    kind: str                          # firewall | router | core | distribution | access | ap | server | unknown
    ip: Optional[str] = None
    role: Optional[str] = None         # rôle d'INVENTAIRE (déclaré), jamais une preuve de topologie
    managed: bool = True               # False = voisin hors inventaire vu en CDP/LLDP
    evidence: Dict[str, Any] = field(default_factory=_ev)


@dataclass
class Interface(_Model):
    device: str
    name: str                          # forme courte (Gi0/1, Po1, Vl30, port2, port2.30)
    kind: str                          # physical | port-channel | svi | routed | loopback | vlan-sub | aggregate | tunnel | other
    description: Optional[str] = None
    admin_state: Optional[str] = None  # up | down | None (inconnu)
    oper_state: Optional[str] = None
    ip: Optional[str] = None
    prefixlen: Optional[int] = None
    cidr: Optional[str] = None
    vlan_id: Optional[str] = None
    parent: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=_ev)


@dataclass
class PortChannelMember(_Model):
    port: str
    state: str                         # bundled | down | stand-alone | suspended | hot-standby | waiting | unsuitable | unknown
    flags: str = ""


@dataclass
class PortChannel(_Model):
    device: str
    name: str                          # Po1
    group: str
    protocol: Optional[str]            # lacp | pagp | static | None (= non établi : jamais deviné)
    layer: Optional[str]               # L2 | L3 | None
    state: str                         # up | down | unknown
    members: List[PortChannelMember] = field(default_factory=list)
    remote_devices: List[str] = field(default_factory=list)   # déduits de CDP/LLDP sur les membres
    remote_ports: List[str] = field(default_factory=list)
    remote_channel: Optional[str] = None                       # Po vu de l'autre côté, si observé
    multi_chassis: bool = False        # membres vus vers plusieurs voisins (stack/VSS/vPC ou erreur)
    link_ids: List[str] = field(default_factory=list)          # liens physiques L2 constitutifs
    evidence: Dict[str, Any] = field(default_factory=_ev)


@dataclass
class L2Link(_Model):
    id: str
    a_device: str
    a_port: str
    b_device: str
    b_port: str
    kind: str = "physical"             # physical | port-channel-member
    bundle: Optional[str] = None       # id du port-channel côté observé
    evidence: Dict[str, Any] = field(default_factory=_ev)


@dataclass
class L3Adjacency(_Model):
    id: str
    a_device: str
    a_interface: str
    a_ip: str
    b_device: str
    b_interface: str
    b_ip: str
    subnet: str
    evidence: Dict[str, Any] = field(default_factory=_ev)


@dataclass
class VLAN(_Model):
    id: str
    name: Optional[str] = None
    name_consistency: str = "unknown"  # consistent | conflict | unknown
    names: Dict[str, int] = field(default_factory=dict)
    evidence: Dict[str, Any] = field(default_factory=_ev)


@dataclass
class Subnet(_Model):
    cidr: str
    vlan_ids: List[str] = field(default_factory=list)
    evidence: Dict[str, Any] = field(default_factory=_ev)


@dataclass
class FHRPState(_Model):
    """État opérationnel d'un groupe HSRP/VRRP vu PAR un équipement, à un instant donné."""
    device: str
    protocol: str                      # hsrp | vrrp
    group: str
    interface: str
    virtual_ip: Optional[str]
    local_state: str                   # active | standby | speak | listen | init | learn | master | backup | disabled | unknown
    priority: Optional[int] = None
    preempt: Optional[bool] = None
    active_peer: Optional[str] = None  # IP rapportée ; None si « local » ou non rapporté
    standby_peer: Optional[str] = None
    active_is_local: bool = False
    standby_is_local: bool = False
    observed_at: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=_ev)


@dataclass
class Gateway(_Model):
    ip: str
    type: str                          # svi | hsrp | vrrp | firewall
    owners: List[str] = field(default_factory=list)
    vlan: Optional[str] = None
    subnet: Optional[str] = None
    operational: Optional[Dict[str, Any]] = None   # synthèse FHRP ; None = jamais observé
    evidence: Dict[str, Any] = field(default_factory=_ev)


@dataclass
class RouteNextHop(_Model):
    ip: Optional[str] = None
    interface: Optional[str] = None


@dataclass
class Route(_Model):
    device: str
    prefix: Optional[str]              # CIDR ; None si le masque n'a pas pu être établi
    kind: str                          # connected | static | default | dynamic | local
    protocol: str
    next_hops: List[RouteNextHop] = field(default_factory=list)
    distance: Optional[int] = None
    metric: Optional[int] = None
    evidence: Dict[str, Any] = field(default_factory=_ev)


@dataclass
class FirewallInterface(_Model):
    device: str
    name: str
    type: str                          # physical | vlan | aggregate | loopback | tunnel | redundant | other
    alias: Optional[str] = None
    description: Optional[str] = None
    role: Optional[str] = None         # wan | lan | dmz | undefined (rôle FortiOS)
    vlan_id: Optional[str] = None
    parent: Optional[str] = None
    members: List[str] = field(default_factory=list)
    ip: Optional[str] = None
    prefixlen: Optional[int] = None
    cidr: Optional[str] = None
    admin_status: Optional[str] = None
    link: Optional[bool] = None        # None = non rapporté
    speed: Optional[str] = None
    mac: Optional[str] = None
    vdom: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=_ev)


@dataclass
class WANLink(_Model):
    site: str
    local_interface: Optional[str] = None
    operator: Optional[str] = None
    operator_evidence: Dict[str, Any] = field(default_factory=_ev)
    technology: Optional[str] = None   # TOUJOURS None tant qu'aucune source explicite ne le fournit
    gateway: Optional[str] = None
    probe_target: Optional[str] = None
    status: Optional[str] = None
    latency_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    loss_pct: Optional[float] = None
    declared: Optional[Dict[str, Any]] = None    # donnée déclarée (table wan_links)
    observed: Optional[Dict[str, Any]] = None    # donnée mesurée (FortiGate SD-WAN)
    technology_evidence: Dict[str, Any] = field(default_factory=_ev)   # toujours « unknown » tant qu'aucune source
    interface_info: Optional[Dict[str, Any]] = None                    # alias / IP / lien physique côté pare-feu
    evidence: Dict[str, Any] = field(default_factory=_ev)


@dataclass
class Endpoint(_Model):
    mac: str
    ip: Optional[str] = None
    vlan: Optional[str] = None
    device: Optional[str] = None       # équipement d'accès où la MAC est apprise
    port: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=_ev)


@dataclass
class KnowledgeGap(_Model):
    """Ce que NAICA ne sait pas. N'est PAS une alerte (voir docs/architecture/network-truth-model.md)."""
    id: str
    scope: str                         # site | device | vlan | firewall | wan | routing | fhrp
    kind: str
    subject: str
    message: str
    impact: str = "info"               # info | limits_analysis


@dataclass
class RoutingContext(_Model):
    """Contexte de routage : deux sous-réseaux identiques dans deux contextes distincts sont deux réseaux distincts.
    kind = global | vrf | vdom. La clé d'identité d'un réseau est (context_id, cidr) ; `vdom` est prévu (FortiGate) mais non collecté."""
    id: str                            # "global" | "vrf:<nom>" | "vdom:<nom>"
    kind: str
    name: Optional[str] = None
    device: Optional[str] = None
    rd: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=_ev)


def network_key(context_id: str, cidr: str) -> str:
    """Identité d'un réseau L3 : le contexte de routage fait partie de la clé."""
    return f"{context_id}|{cidr}"

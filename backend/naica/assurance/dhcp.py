"""
DHCP comme preuve de passerelle cliente — abstraction de fournisseurs (lecture seule ; aucune identité Windows requise).

Normalisation : scope · subnet · default_router · dns · lease_range · source · observed_at.
Le routeur par défaut d'un scope DHCP dit ce que les clients REÇOIVENT, pas ce qu'ils utilisent (adresses statiques possibles) :
c'est une preuve complémentaire de la passerelle, jamais une confirmation.
Fournisseurs : FortiGate (API GET déjà collectée), IPAM/manuel (déclaré), Windows DHCP (squelette désactivé : exige un accès
lecture seule futur, non requis par cette branche).
"""

import ipaddress
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

from naica.netmodel.evidence import evidence


@dataclass
class DhcpScope:
    scope: str
    subnet: Optional[str]
    default_router: Optional[str]
    dns: List[str] = field(default_factory=list)
    lease_range: List[str] = field(default_factory=list)
    source: str = "manual"
    observed_at: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class DhcpProvider(ABC):
    id: str = "dhcp"
    enabled: bool = True

    @abstractmethod
    def scopes(self) -> List[DhcpScope]: ...


def _net(router: Optional[str], mask: Optional[str], cidr: Optional[str]) -> Optional[str]:
    if cidr:
        return cidr
    if router and mask:
        try:
            return str(ipaddress.ip_interface(f"{router}/{mask}").network)
        except ValueError:
            return None
    return None


class FortiGateDhcpProvider(DhcpProvider):
    id = "dhcp_fortigate"

    def __init__(self, fw_snaps: List[Dict[str, Any]]):
        self.snaps = fw_snaps

    def scopes(self) -> List[DhcpScope]:
        out = []
        for s in self.snaps:
            d = s.get("data") or {}
            ifc = {i["name"]: i for i in d.get("interfaces") or []}
            for e in d.get("dhcp") or []:
                cidr = _net(e.get("default_router"), e.get("netmask"), (ifc.get(e.get("interface")) or {}).get("cidr"))
                out.append(DhcpScope(scope=f"{s['hostname']}:{e.get('interface')}", subnet=cidr, default_router=e.get("default_router"),
                                     dns=e.get("dns") or [], lease_range=e.get("lease_range") or [], source="dhcp_fortigate",
                                     observed_at=s.get("collected_at"),
                                     evidence=evidence("confirmed", "dhcp_fortigate", s.get("collected_at"), 0.9, "cmdb system.dhcp/server")))
        return out


class ManualIpamDhcpProvider(DhcpProvider):
    """Entrées déclarées (IPAM/CMDB/saisie) : [{scope, subnet, default_router, dns, lease_range}] — état `declared`."""
    id = "ipam"

    def __init__(self, entries: Optional[List[Dict[str, Any]]] = None):
        self.entries = entries or []

    def scopes(self) -> List[DhcpScope]:
        return [DhcpScope(scope=e.get("scope") or e.get("subnet") or "?", subnet=e.get("subnet"), default_router=e.get("default_router"),
                          dns=e.get("dns") or [], lease_range=e.get("lease_range") or [], source="ipam", observed_at=e.get("observed_at"),
                          evidence=evidence("confirmed", "ipam", e.get("observed_at"), 0.6, "saisie IPAM/manuelle")) for e in self.entries]


class WindowsDhcpProvider(DhcpProvider):
    """Squelette : lecture seule future (Get-DhcpServerv4Scope/OptionValue). Désactivé : aucun identifiant n'est requis ni lu."""
    id = "dhcp_windows"
    enabled = False

    def scopes(self) -> List[DhcpScope]:
        return []


def gateway_corroboration(subnets: List[Dict[str, Any]], scopes: List[DhcpScope]) -> List[Dict[str, Any]]:
    """Pour chaque scope : le routeur par défaut DHCP corrobore-t-il la passerelle identifiée du sous-réseau ?
    status : corroborates | mismatch | candidate (sous-réseau sans passerelle connue) | no_subnet."""
    by_cidr = {s["cidr"]: s for s in subnets}
    out = []
    for sc in scopes:
        if not sc.default_router:
            continue
        sub = by_cidr.get(sc.subnet) if sc.subnet else None
        if sub is None and sc.subnet is None:
            for s in subnets:
                try:
                    if ipaddress.ip_address(sc.default_router) in ipaddress.ip_network(s["cidr"], strict=False):
                        sub = s
                        break
                except ValueError:
                    pass
        if sub is None:
            out.append({"scope": sc.scope, "subnet": sc.subnet, "default_router": sc.default_router, "status": "no_subnet", "source": sc.source,
                        "evidence": evidence("inferred", "subnet_match", sc.observed_at, 0.4, "scope DHCP sans sous-réseau connu dans le modèle")})
            continue
        gw = (sub.get("gateway") or {}).get("ip")
        if gw is None:
            st, ev = "candidate", evidence("inferred", "subnet_match", sc.observed_at, 0.75,
                                           f"les clients de {sub['cidr']} reçoivent {sc.default_router} comme routeur (DHCP {sc.source}) ; aucune passerelle autrement identifiée")
        elif gw == sc.default_router:
            st, ev = "corroborates", evidence("inferred", "subnet_match", sc.observed_at, 0.9,
                                              f"le routeur DHCP {sc.default_router} correspond à la passerelle identifiée ({sc.source}) ; les clients à IP statique ne sont pas couverts")
        else:
            st, ev = "mismatch", evidence("inferred", "subnet_match", sc.observed_at, 0.7,
                                          f"DHCP distribue {sc.default_router}, la passerelle identifiée est {gw} : à arbitrer")
        out.append({"scope": sc.scope, "subnet": sub["cidr"], "default_router": sc.default_router, "identified_gateway": gw, "status": st,
                    "source": sc.source, "evidence": ev})
    return out

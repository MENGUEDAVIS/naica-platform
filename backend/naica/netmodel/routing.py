"""
Routage : routes Cisco (show ip route) et FortiGate normalisées dans le même objet Route, plus la
chaîne « d'où sort ce sous-réseau ? ».

Pas de simulateur : on suit uniquement les routes par défaut collectées d'un saut à l'autre
(passerelle propriétaire du sous-réseau -> prochain saut -> propriétaire de ce prochain saut -> …),
et chaque maillon porte sa preuve. Le résultat est une explication « selon les routes collectées »,
jamais une vérification formelle du chemin réel.
"""

import ipaddress
from typing import Any, Dict, List, Optional, Tuple

from naica.netmodel.evidence import evidence
from naica.netmodel.types import Route, RouteNextHop

MAX_HOPS = 5


def cisco_routes(host: str, route: Optional[Dict[str, Any]], observed_at: Optional[str]) -> List[Dict[str, Any]]:
    """Sortie de parse_ip_route -> [Route]. Les routes locales /32 (« L ») sont écartées du bruit."""
    if not route:
        return []
    out = []
    for r in route["routes"]:
        if r["proto"] == "local":
            continue
        kind = ("default" if r["default"] else "connected" if r["proto"] == "connected"
                else "static" if r["proto"] == "static" else "dynamic")
        out.append(Route(
            device=host, prefix=r["prefix"], kind=kind, protocol=r["proto"],
            next_hops=[RouteNextHop(ip=h["ip"], interface=h["interface"]) for h in r["next_hops"]],
            distance=r["distance"], metric=r["metric"],
            evidence=evidence("confirmed", "show_ip_route", observed_at, 0.9,
                              "show ip route" + ("" if r["prefix"] else " (masque non établi)")),
        ).to_dict())
    return out


def default_next_hops(routes: List[Dict[str, Any]], gateway_of_last_resort: Optional[str] = None) -> List[Dict[str, Any]]:
    hops = []
    for r in routes:
        if r["kind"] == "default":
            hops.extend(r["next_hops"])
    if not hops and gateway_of_last_resort:
        hops.append({"ip": gateway_of_last_resort, "interface": None})
    seen, uniq = set(), []
    for h in hops:
        k = (h.get("ip"), h.get("interface"))
        if k not in seen:
            seen.add(k)
            uniq.append(h)
    return uniq


def _contains(cidr: Optional[str], ip: Optional[str]) -> bool:
    try:
        return bool(cidr and ip) and ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


def owner_of_ip(ip: str, l3_by_host: Dict[str, List[Dict[str, Any]]], fw_ifaces: Dict[str, List[Dict[str, Any]]]
                ) -> Optional[Dict[str, Any]]:
    """Qui porte `ip` ? Égalité exacte avec une adresse d'interface (Cisco ou FortiGate) = « confirmed »
    (deux faits observés concordent) ; simple appartenance à un sous-réseau connecté = « inferred »."""
    for host, ifs in l3_by_host.items():
        for i in ifs:
            if i.get("ip") == ip:
                return {"device": host, "interface": i["name"], "kind": "cisco",
                        "evidence": evidence("confirmed", "running-config", None, 0.9, f"{ip} = adresse de {host} {i['name']}")}
    for host, ifs in fw_ifaces.items():
        for i in ifs:
            if i.get("ip") == ip:
                return {"device": host, "interface": i["name"], "kind": "firewall",
                        "evidence": evidence("confirmed", "fortigate_api", None, 0.9, f"{ip} = adresse de {host} {i['name']}")}
    for host, ifs in fw_ifaces.items():
        for i in ifs:
            if _contains(i.get("cidr"), ip):
                return {"device": host, "interface": i["name"], "kind": "firewall",
                        "evidence": evidence("inferred", "subnet_match", None, 0.5,
                                             f"{ip} appartient au sous-réseau {i['cidr']} de {host} {i['name']} (équipement exact non établi)")}
    return None


def egress_chains(subnet_owners: Dict[str, List[Dict[str, Any]]], defaults: Dict[str, List[Dict[str, Any]]],
                  l3_by_host: Dict[str, List[Dict[str, Any]]], fw_ifaces: Dict[str, List[Dict[str, Any]]],
                  fw_exits: Dict[str, List[Dict[str, Any]]],
                  observed: Optional[Dict[str, Optional[str]]] = None) -> List[Dict[str, Any]]:
    """Pour chaque sous-réseau : chaîne de routes par défaut depuis son/ses propriétaire(s).

    subnet_owners : {cidr: [{device, interface}]}   (passerelles portées par Cisco ou FortiGate)
    defaults      : {device cisco: [{ip, interface}]}  prochains sauts par défaut collectés
    fw_exits      : {firewall: [{interface, gateway, member}]}  sorties par défaut du pare-feu
    observed      : {device: horodatage de l'observation} (Cisco : collecte ; pare-feu : instantané API)
    """
    observed = observed or {}
    owner_cache: Dict[str, Optional[Dict[str, Any]]] = {}

    def owner(ip: str):
        if ip not in owner_cache:
            owner_cache[ip] = owner_of_ip(ip, l3_by_host, fw_ifaces)
        return owner_cache[ip]
    out = []
    for cidr, owners in sorted(subnet_owners.items()):
        for ow in owners[:2]:      # au plus 2 propriétaires par sous-réseau (paire HSRP) — borne la taille
            steps: List[Dict[str, Any]] = []
            cur = ow["device"]
            seen = set()
            exit_: Dict[str, Any] = {"type": "unknown", "device": None, "interfaces": []}
            while cur not in seen and len(steps) < MAX_HOPS:
                seen.add(cur)
                if cur in fw_ifaces:
                    exits = fw_exits.get(cur) or []
                    exit_ = {"type": "firewall", "device": cur, "interfaces": exits,
                             "evidence": evidence("confirmed", "fortigate_api", observed.get(cur), 0.9, "routes par défaut du pare-feu")
                             if exits else evidence("unknown", "none", None, None, "aucune route par défaut collectée sur le pare-feu")}
                    break
                hops = defaults.get(cur) or []
                if not hops:
                    steps.append({"device": cur, "next_hop": None,
                                  "evidence": evidence("unknown", "none", None, None, "aucune route par défaut collectée")})
                    break
                h = hops[0]
                nh_owner = owner(h["ip"]) if h.get("ip") else None
                steps.append({"device": cur, "next_hop": h.get("ip"), "interface": h.get("interface"),
                              "alternatives": [x.get("ip") for x in hops[1:]] or None,
                              "next_hop_owner": nh_owner,
                              "evidence": evidence("confirmed", "show_ip_route", observed.get(cur), 0.9, "route par défaut")})
                if not nh_owner:
                    exit_ = {"type": "external", "device": None, "interfaces": [], "next_hop": h.get("ip"),
                             "evidence": evidence("unknown", "none", None, None, f"prochain saut {h.get('ip')} non rattaché à un équipement du site")}
                    break
                cur = nh_owner["device"]
            out.append({"subnet": cidr, "from": ow["device"], "from_interface": ow.get("interface"),
                        "steps": steps, "exit": exit_,
                        "method": "chaîne de routes par défaut collectées — non vérifiée"})
    return out

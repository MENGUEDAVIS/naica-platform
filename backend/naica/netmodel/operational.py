"""
Modélisation de l'état opérationnel complémentaire d'un site (Infrastructure Assurance v4) :
contextes de routage (VRF), voisinages OSPF/BGP, LACP opérationnel. Fonctions pures, lecture seule.

Règles : un protocole non configuré est `not_applicable` ; une commande non prise en charge est `unknown` ; ni l'un ni l'autre
n'est une alerte. Une table de routage complète n'est jamais stockée ici (comptes seulement).
"""

from typing import Any, Dict, List, Optional, Tuple

from naica.netmodel.evidence import evidence
from naica.netmodel.types import RoutingContext, network_key
from naica.parsers_ext import lacp_operational, parse_vrf_config


def build_routing_contexts(vrf_ifaces: Dict[str, List[Dict[str, Any]]], parsed: Dict[str, Dict[str, Any]],
                           prun: Dict[str, Dict[str, Any]], obs: Dict[str, Optional[str]],
                           l3_obs: Dict[str, Optional[str]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """(contextes, réseaux par contexte). Le contexte « global » est toujours présent ; les VRF viennent du running-config
    (configuration, `declared`) et de `show vrf` (observation, `confirmed`)."""
    ctx: Dict[str, Dict[str, Any]] = {}
    if prun:    # le contexte global n'existe dans le modèle que si une configuration L3 a été lue
        first = next(iter(sorted(prun)))
        ctx["global"] = RoutingContext(id="global", kind="global", name="global",
                                       evidence=evidence("confirmed", "running-config", l3_obs.get(first), 0.9, "table de routage globale")).to_dict()
    for h in sorted(set(vrf_ifaces) | set(parsed)):
        show = (parsed.get(h) or {}).get("vrf")
        observed = {v["name"]: v for v in (show or {}).get("vrfs", [])} if show and show.get("supported") else {}
        configured = set()
        for i in vrf_ifaces.get(h, []):
            configured.add(i["vrf"])
        for name in sorted(set(observed) | configured):
            cid = f"vrf:{name}"
            e = ctx.get(cid)
            ev = (evidence("confirmed", "show_vrf", obs.get(h), 0.9, "listé par `show vrf`") if name in observed
                  else evidence("declared", "running-config", l3_obs.get(h), 0.7, "interface avec « vrf forwarding » ; `show vrf` non collecté"))
            ctx[f"{cid}@{h}"] = RoutingContext(id=cid, kind="vrf", name=name, device=h, rd=(observed.get(name) or {}).get("rd"), evidence=ev).to_dict()
    nets: List[Dict[str, Any]] = []
    for h, ifs in sorted(vrf_ifaces.items()):
        for i in ifs:
            if not i.get("cidr") or (i.get("prefixlen") or 0) >= 32:
                continue
            nets.append({"context": f"vrf:{i['vrf']}", "key": network_key(f"vrf:{i['vrf']}", i["cidr"]), "cidr": i["cidr"], "device": h,
                         "interface": i["name"], "ip": i["ip"], "shutdown": i["shutdown"],
                         "evidence": evidence("confirmed" if not i["shutdown"] else "declared", "running-config", l3_obs.get(h), 0.9,
                                              f"interface L3 dans le VRF {i['vrf']}")})
    return list(ctx.values()), nets


def build_dynamic_routing(parsed: Dict[str, Dict[str, Any]], prun: Dict[str, Dict[str, Any]], obs: Dict[str, Optional[str]]) -> Dict[str, Any]:
    """Voisinages OSPF/BGP normalisés par équipement. État par protocole : observed | not_applicable | unknown | not_collected."""
    out: Dict[str, Any] = {"ospf": [], "bgp": [], "status": {}}
    for h in sorted(set(parsed) | set(prun)):
        p = parsed.get(h) or {}
        cfg = (prun.get(h) or {}).get("routing") or {}
        for proto, key in (("ospf", "ospf"), ("bgp", "bgp")):
            configured = bool(cfg.get(proto))
            data = p.get(key)
            if data is None:
                st = "not_collected" if configured else "not_applicable"
            elif proto == "ospf":
                n = data["neighbors"]
                st = ("not_applicable" if not n.get("applicable", True) else "unknown" if not n.get("supported", True) else "observed")
                for nb in n.get("neighbors", []):
                    out["ospf"].append({"device": h, **nb, "observed_at": obs.get(h),
                                        "evidence": evidence("confirmed", "show_ospf", obs.get(h), 0.9, "show ip ospf neighbor")})
                ifc = data["interfaces"]
                out.setdefault("ospf_interfaces", []).extend({"device": h, **i} for i in ifc.get("interfaces", []))
            else:
                st = ("not_applicable" if not data.get("applicable", True) else "unknown" if not data.get("supported", True) else "observed")
                for nb in data.get("neighbors", []):
                    out["bgp"].append({"device": h, **nb, "local_as": data.get("local_as"), "observed_at": obs.get(h),
                                       "evidence": evidence("confirmed", "show_bgp", obs.get(h), 0.9, "show ip bgp summary")})
            out["status"][f"{h}:{proto}"] = {"device": h, "protocol": proto, "state": st, "configured": configured}
    return out


def annotate_port_channels_operational(port_channels: List[Dict[str, Any]], links: List[Dict[str, Any]],
                                       parsed: Dict[str, Dict[str, Any]], obs: Dict[str, Optional[str]]) -> List[Dict[str, Any]]:
    """Ajoute à chaque port-channel `operational` (voir parsers_ext.lacp_operational). Retourne la liste à plat pour l'API."""
    flat: List[Dict[str, Any]] = []
    by_dev: Dict[str, List[Dict[str, Any]]] = {}
    for pc in port_channels:
        by_dev.setdefault(pc["device"], []).append(pc)
    for dev, pcs in by_dev.items():
        lacp = (parsed.get(dev) or {}).get("lacp")
        expected = {pc["name"]: ", ".join(pc.get("remote_devices") or []) or None for pc in pcs}
        res = lacp_operational(pcs, lacp, expected, obs.get(dev))
        for pc in pcs:
            op = res.get(pc["name"], {"state": "configured_only", "detail": "non évalué", "partner_system_ids": [], "members": []})
            pc["operational"] = op
            flat.append({"device": dev, "port_channel": pc["name"], "protocol": pc.get("protocol"), "configured": True,
                         "operational_state": op["state"], "detail": op["detail"], "partner_system_ids": op.get("partner_system_ids", []),
                         "expected_partner": op.get("expected_partner"), "observed_at": obs.get(dev)})
    return flat

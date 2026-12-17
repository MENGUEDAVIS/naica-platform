"""
HSRP / VRRP : configuration (running-config) et ÉTAT opérationnel (show standby / show vrrp).

Règles :
  - la configuration (VIP, priorité, preempt) n'établit JAMAIS qui est actif : sans sortie
    `show standby/vrrp` exploitable, le groupe reste « configured_only » et `active` vaut None ;
  - l'actif est celui qu'un équipement déclare être lui-même (« Active … local ») ou que ses pairs
    désignent (« Active router is 10.x ») ; deux identités différentes = « conflict », pas un choix ;
  - une observation plus vieille que FHRP_STALE_HOURS reste affichée mais n'est plus « confirmed »
    (dernier état connu).
"""

import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from naica.netmodel.evidence import evidence, age_hours
from naica.netmodel.types import FHRPState

FHRP_STALE_HOURS = 24.0
_ACTIVE = ("active", "master")
_STANDBY = ("standby", "backup")


def _vlan_of(interface: str) -> Optional[str]:
    m = re.match(r"^Vl(?:an)?(\d+)$", interface or "", re.I)
    return m.group(1) if m else None


def ip_owners(l3_by_host: Dict[str, List[Dict[str, Any]]], mgmt: Dict[str, Optional[str]]) -> Dict[str, Tuple[str, str]]:
    """IP -> (hôte, interface) pour toutes les adresses connues du site (primaires, secondaires, gestion)."""
    out: Dict[str, Tuple[str, str]] = {}
    for host, ip in mgmt.items():
        if ip:
            out.setdefault(ip, (host, "mgmt"))
    for host, ifs in l3_by_host.items():
        for i in ifs:
            if i.get("ip"):
                out[i["ip"]] = (host, i["name"])
            for s in i.get("secondary") or []:
                out.setdefault(s["ip"], (host, i["name"]))
    return out


def _observation(host: str, proto: str, g: Dict[str, Any], observed_at: Optional[str],
                 now: Optional[datetime]) -> FHRPState:
    age = age_hours(observed_at, now)
    stale = age is not None and age > FHRP_STALE_HOURS
    src = "show_standby" if proto == "hsrp" else "show_vrrp"
    if stale:
        ev = evidence("inferred", src, observed_at, 0.5, f"dernier état connu, observé il y a {int(age)} h (obsolète)")
    else:
        ev = evidence("confirmed", src, observed_at, 0.9, f"{src.replace('_', ' ')} sur {host}")
    return FHRPState(
        device=host, protocol=proto, group=g["group"], interface=g["interface"], virtual_ip=g.get("virtual_ip"),
        local_state=g.get("state") or "unknown", priority=g.get("priority"), preempt=g.get("preempt"),
        active_peer=g.get("active_peer"), standby_peer=g.get("standby_peer"),
        active_is_local=bool(g.get("active_is_local")), standby_is_local=bool(g.get("standby_is_local")),
        observed_at=observed_at, evidence=ev)


def _resolve_role(observations: List[FHRPState], role: str, owners: Dict[str, Tuple[str, str]]) -> Optional[Dict[str, Any]]:
    """role = « active » | « standby ». Déduit l'identité du rôle à partir des observations."""
    own_states = _ACTIVE if role == "active" else _STANDBY
    claims: Dict[str, Dict[str, Any]] = {}      # identité -> {device|None, ip|None, by: [...], self: bool, fresh: bool}
    for o in observations:
        fresh = o.evidence["state"] == "confirmed"
        if o.local_state in own_states:
            c = claims.setdefault(o.device, {"device": o.device, "ip": None, "by": [], "self": False, "fresh": False})
            c["self"] = True
            c["fresh"] = c["fresh"] or fresh
            c["by"].append(o.device)
        peer = o.active_peer if role == "active" else o.standby_peer
        is_local = o.active_is_local if role == "active" else o.standby_is_local
        if peer and not is_local:
            owner = owners.get(peer)
            ident = owner[0] if owner else peer
            c = claims.setdefault(ident, {"device": owner[0] if owner else None, "ip": peer, "by": [], "self": False, "fresh": False})
            c["ip"] = c["ip"] or peer
            c["fresh"] = c["fresh"] or fresh
            c["by"].append(o.device)
    if not claims:
        return None
    if len(claims) > 1:
        return {"conflict": True, "claims": [{"device": c["device"], "ip": c["ip"], "reported_by": sorted(set(c["by"]))}
                                              for c in claims.values()],
                "device": None, "ip": None,
                "evidence": evidence("unknown", "none", None, None,
                                     "observations contradictoires (split-brain ou instantanés décalés) : rôle non établi")}
    c = next(iter(claims.values()))
    observers = sorted(set(c["by"]))
    n = len(observers)
    state = "confirmed" if c["fresh"] else "inferred"
    conf = 0.95 if n >= 2 else (0.9 if c["self"] else 0.8)
    if not c["fresh"]:
        conf = 0.5
    return {"conflict": False, "device": c["device"], "ip": c["ip"], "reported_by": observers,
            "evidence": evidence(state, "show_standby" if observations[0].protocol == "hsrp" else "show_vrrp",
                                 max((o.observed_at for o in observations if o.observed_at), default=None), conf,
                                 f"déclaré par {', '.join(observers)}" + ("" if c["fresh"] else " (obsolète)"))}


def build_fhrp(config_ifs: Dict[str, List[Dict[str, Any]]], parsed_by_host: Dict[str, Dict[str, Any]],
               observed_at_by_host: Dict[str, Optional[str]], owners: Dict[str, Tuple[str, str]],
               now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    """Fusionne configuration et observations par groupe (protocole, interface, n° de groupe)."""
    groups: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def slot(proto: str, iface: str, group: str) -> Dict[str, Any]:
        return groups.setdefault((proto, iface, group), {
            "protocol": proto, "group": group, "interface": iface, "vlan": _vlan_of(iface),
            "virtual_ip": None, "vip_conflict": False, "configured_on": [], "_obs": []})

    for host, ifs in config_ifs.items():
        for i in ifs:
            for proto, key in (("hsrp", "hsrp"), ("vrrp", "vrrp")):
                for g in i.get(key) or []:
                    s = slot(proto, i["name"], g["group"])
                    if g.get("vip"):
                        if s["virtual_ip"] and s["virtual_ip"] != g["vip"]:
                            s["vip_conflict"] = True
                        s["virtual_ip"] = s["virtual_ip"] or g["vip"]
                    s["configured_on"].append({"device": host, "interface_ip": i.get("ip"), "priority": g.get("priority"),
                                               "preempt": g.get("preempt"), "shutdown": bool(i.get("shutdown"))})

    for host, p in parsed_by_host.items():
        obs_at = observed_at_by_host.get(host)
        for proto, key in (("hsrp", "standby"), ("vrrp", "vrrp")):
            for g in p.get(key) or []:
                s = slot(proto, g["interface"], g["group"])
                if g.get("virtual_ip") and not s["virtual_ip"]:
                    s["virtual_ip"] = g["virtual_ip"]
                s["_obs"].append(_observation(host, proto, g, obs_at, now))

    out: List[Dict[str, Any]] = []
    for (proto, iface, group), s in sorted(groups.items(), key=lambda kv: (kv[0][1], kv[0][0], int(kv[0][2]) if kv[0][2].isdigit() else 0)):
        obs: List[FHRPState] = s.pop("_obs")
        if obs:
            active = _resolve_role(obs, "active", owners)
            standby = _resolve_role(obs, "standby", owners)
            state = "conflict" if (active or {}).get("conflict") else "observed"
        else:
            active = standby = None
            state = "configured_only"
        s.update({
            "state": state, "active": active, "standby": standby,
            "observations": [o.to_dict() for o in obs],
            "evidence": (evidence("declared", "running-config", None, 0.5,
                                  "groupe configuré ; état opérationnel non collecté — actif inconnu")
                         if state == "configured_only"
                         else evidence("confirmed" if any(o.evidence["state"] == "confirmed" for o in obs) else "inferred",
                                       "show_standby" if proto == "hsrp" else "show_vrrp",
                                       max((o.observed_at for o in obs if o.observed_at), default=None), 0.9)),
        })
        out.append(s)
    return out

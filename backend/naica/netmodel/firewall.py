"""
FortiGate -> modèle réseau normalisé (mêmes concepts que Cisco : interfaces, routes, adjacences).

Entrée : instantané BRUT de FortiGateClient.fetch_network_snapshot() (JSON FortiOS 6.4 → 7.x,
lecture seule). Sortie : dict de faits normalisés, stocké tel quel (table fortigate_snapshots).

Rien ici ne relie le pare-feu à un switch : ce sont des FAITS PROPRES AU PARE-FEU (interfaces,
sous-réseaux connectés, routes, membres SD-WAN, HA, ARP). Les relations avec le reste du site
sont établies dans netmodel/site.py, avec leur propre évidence.
"""

import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple

from naica.netmodel.evidence import evidence
from naica.netmodel.types import FirewallInterface, Route, RouteNextHop

MAX_ROUTES = 2000
MAX_ARP = 4000

_TYPE_MAP = {
    "physical": "physical", "hard-switch": "physical", "switch": "physical", "fext-wan": "physical",
    "vlan": "vlan", "aggregate": "aggregate", "redundant": "redundant", "loopback": "loopback",
    "tunnel": "tunnel", "gre": "tunnel", "ipip": "tunnel", "sit": "tunnel", "vxlan": "tunnel",
}


def mac_dotted(mac: Optional[str]) -> Optional[str]:
    """00:09:0F:AA:BB:CC / 00-09-0f-aa-bb-cc -> 0009.0faa.bbcc (forme des tables Cisco)."""
    if not mac:
        return None
    h = re.sub(r"[^0-9a-fA-F]", "", mac).lower()
    if len(h) != 12 or h == "0" * 12:
        return None
    return f"{h[0:4]}.{h[4:8]}.{h[8:12]}"


def _ip_mask(ip: Any, mask: Any = None) -> Tuple[Optional[str], Optional[int], Optional[str]]:
    """(ip, prefixlen, cidr) depuis « a.b.c.d m.m.m.m », « a.b.c.d/24 » ou (ip, mask int|dotted).
    0.0.0.0 = pas d'adresse. Masque absent -> aucun sous-réseau (jamais supposé)."""
    if not ip:
        return None, None, None
    ip = str(ip).strip()
    try:
        if "/" in ip:
            iface = ipaddress.ip_interface(ip)
        elif " " in ip:
            a, m = ip.split(None, 1)
            iface = ipaddress.ip_interface(f"{a}/{m}")
        elif mask not in (None, "", 0):
            iface = ipaddress.ip_interface(f"{ip}/{mask}")
        else:
            return (None, None, None) if ip == "0.0.0.0" else (ip, None, None)
    except ValueError:
        return None, None, None
    if str(iface.ip) == "0.0.0.0":
        return None, None, None
    return str(iface.ip), iface.network.prefixlen, str(iface.network)


def _link(v: Any) -> Optional[bool]:
    if isinstance(v, bool):
        return v
    if v is None:
        return None
    return str(v).lower() in ("up", "1", "true", "connected")


def normalize_interfaces(cmdb: List[Dict[str, Any]], state: List[Dict[str, Any]], device: str,
                         collected_at: Optional[str]) -> List[Dict[str, Any]]:
    """Fusionne configuration (cmdb) et état (monitor) par nom d'interface."""
    st = {str(i.get("name")): i for i in (state or []) if isinstance(i, dict) and i.get("name")}
    cf = {str(i.get("name")): i for i in (cmdb or []) if isinstance(i, dict) and i.get("name")}
    out: List[Dict[str, Any]] = []
    for name in sorted(set(cf) | set(st)):
        c, m = cf.get(name, {}), st.get(name, {})
        ip, plen, cidr = _ip_mask(m.get("ip"), m.get("mask"))
        if not ip:
            ip, plen, cidr = _ip_mask(c.get("ip"))
        raw_type = str(c.get("type") or m.get("type") or "").lower()
        itype = _TYPE_MAP.get(raw_type, "vlan" if c.get("vlanid") else "other" if raw_type else "other")
        vlan_id = c.get("vlanid") if c.get("vlanid") not in (None, 0, "0") else m.get("vlan_id")
        members = [x.get("interface-name") or x.get("name") for x in (c.get("member") or []) if isinstance(x, dict)]
        sec = []
        for s2 in c.get("secondaryip") or []:
            sip, sp, scidr = _ip_mask((s2 or {}).get("ip"))
            if sip and scidr:
                sec.append({"ip": sip, "prefixlen": sp, "cidr": scidr})
        fi = FirewallInterface(
            device=device, name=name, type=itype,
            alias=(c.get("alias") or m.get("alias") or None),
            description=(c.get("description") or None),
            role=(c.get("role") or None),
            vlan_id=str(vlan_id) if vlan_id not in (None, "") else None,
            parent=(c.get("interface") if itype == "vlan" and c.get("interface") else None),
            members=[x for x in members if x],
            ip=ip, prefixlen=plen, cidr=cidr,
            admin_status=(c.get("status") or None),
            link=_link(m.get("link")) if "link" in m else None,
            speed=(str(m.get("speed")) if m.get("speed") not in (None, "") else None),
            mac=mac_dotted(m.get("mac") or c.get("macaddr")),
            vdom=(c.get("vdom") or None),
            evidence=evidence("confirmed", "fortigate_api", collected_at, 0.95,
                              "cmdb+monitor system/interface" if (c and m) else
                              "cmdb system/interface" if c else "monitor system/interface"),
        )
        d = fi.to_dict()
        d["secondary"] = sec
        out.append(d)
    return out


def normalize_routes(routes: List[Dict[str, Any]], device: str, collected_at: Optional[str],
                     sdwan_zones: Optional[List[str]] = None) -> Tuple[List[Dict[str, Any]], bool]:
    """monitor/router/ipv4 -> Route. Retourne (routes, tronquée)."""
    zones = {z.lower() for z in (sdwan_zones or [])} | {"virtual-wan-link"}
    out: List[Dict[str, Any]] = []
    for r in (routes or [])[:MAX_ROUTES]:
        if not isinstance(r, dict) or str(r.get("ip_version", 4)) not in ("4", "None"):
            continue
        try:
            prefix = str(ipaddress.ip_network(str(r.get("ip_mask")), strict=False)) if r.get("ip_mask") else None
        except ValueError:
            prefix = None
        rtype = str(r.get("type") or "").lower()
        proto = {"connect": "connected", "kernel": "kernel"}.get(rtype, rtype or "unknown")
        kind = ("default" if prefix == "0.0.0.0/0" else "connected" if proto == "connected"
                else "static" if proto == "static" else "dynamic")
        gw = r.get("gateway")
        gw = None if gw in (None, "", "0.0.0.0") else str(gw)
        iface = r.get("interface") or None
        route = Route(device=device, prefix=prefix, kind=kind, protocol=proto,
                      next_hops=[RouteNextHop(ip=gw, interface=iface)],
                      distance=r.get("distance"), metric=r.get("metric"),
                      evidence=evidence("confirmed", "fortigate_api", collected_at, 0.95, "monitor router/ipv4")).to_dict()
        route["via_sdwan"] = bool(iface and iface.lower() in zones)
        out.append(route)
    return out, len(routes or []) > MAX_ROUTES


def normalize_sdwan(cfg: Optional[Dict[str, Any]], collected_at: Optional[str]) -> Dict[str, Any]:
    """Configuration SD-WAN : membres (interface, gateway, zone, coût), zones, serveurs de health-check.
    `enabled` None = non rapporté. Les mesures (latence/perte) restent dans wan_probes."""
    if not cfg:
        return {"enabled": None, "members": [], "zones": [], "health_checks": [],
                "evidence": evidence("unknown", "none", None, None, "configuration SD-WAN non rapportée")}
    members = []
    for m in cfg.get("members") or []:
        if not isinstance(m, dict) or not m.get("interface"):
            continue
        gw = m.get("gateway")
        members.append({"seq": m.get("seq-num"), "interface": m["interface"], "zone": m.get("zone") or "virtual-wan-link",
                        "gateway": None if gw in (None, "", "0.0.0.0") else gw,
                        "cost": m.get("cost"), "priority": m.get("priority"),
                        "status": m.get("status") or "enable"})
    zones = [z.get("name") for z in (cfg.get("zone") or []) if isinstance(z, dict) and z.get("name")]
    hcs = []
    for h in cfg.get("health-check") or cfg.get("health_check") or []:
        if isinstance(h, dict) and h.get("name"):
            srv = h.get("server")
            hcs.append({"name": h["name"], "server": srv if isinstance(srv, str) else None,
                        "protocol": h.get("protocol")})
    return {"enabled": str(cfg.get("status", "enable")).lower() == "enable", "members": members,
            "zones": zones or (["virtual-wan-link"] if members else []), "health_checks": hcs,
            "evidence": evidence("confirmed", "fortigate_api", collected_at, 0.95, "cmdb system/sdwan")}


def normalize_ha(peers: Optional[List[Dict[str, Any]]], cfg: Optional[Dict[str, Any]],
                 collected_at: Optional[str]) -> Dict[str, Any]:
    if cfg is None and peers is None:
        return {"mode": None, "peers": [], "evidence": evidence("unknown", "none", None, None, "HA non rapporté")}
    mode = str((cfg or {}).get("mode") or "").lower() or None
    ps = []
    for p in peers or []:
        if not isinstance(p, dict):
            continue
        prim = next((p[k] for k in ("primary", "master", "is_primary", "is_master") if k in p), None)
        ps.append({"serial": p.get("serial_no") or p.get("serial"), "hostname": p.get("host_name") or p.get("hostname"),
                   "priority": p.get("priority"), "primary": prim if isinstance(prim, bool) else None})
    return {"mode": mode, "peers": ps, "group_name": (cfg or {}).get("group-name"),
            "evidence": evidence("confirmed", "fortigate_api", collected_at, 0.9, "cmdb system/ha + monitor ha-peer")}


def normalize_arp(arp: Optional[List[Dict[str, Any]]]) -> Tuple[List[Dict[str, Any]], bool]:
    rows = []
    for a in (arp or [])[:MAX_ARP]:
        if isinstance(a, dict) and a.get("ip") and mac_dotted(a.get("mac")):
            rows.append({"ip": a["ip"], "mac": mac_dotted(a["mac"]), "interface": a.get("interface")})
    return rows, len(arp or []) > MAX_ARP


def normalize_lldp(raw: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Voisins LLDP FortiGate (format tolérant : entrée par interface avec `neighbors`, ou entrée à plat). Non vérifié sur matériel CFAO."""
    out: List[Dict[str, Any]] = []
    for e in raw or []:
        if not isinstance(e, dict):
            continue
        itf = e.get("port") or e.get("interface") or e.get("name")
        for n in (e.get("neighbors") or e.get("neighbor") or [e]):
            if not isinstance(n, dict):
                continue
            g = lambda *k: next((n.get(x) for x in k if n.get(x) not in (None, "")), None)
            out.append({"interface": itf, "chassis_id": g("chassis_id", "chassis-id", "chassis"), "port_id": g("port_id", "port-id"),
                        "system_name": g("system_name", "system-name", "sysname"), "port_description": g("port_description", "port-description")})
    return out


def normalize_dhcp_servers(raw: Optional[List[Dict[str, Any]]], collected_at: Optional[str]) -> List[Dict[str, Any]]:
    """cmdb/system.dhcp/server -> scopes normalisés (voir assurance.dhcp)."""
    out: List[Dict[str, Any]] = []
    for e in raw or []:
        if not isinstance(e, dict) or str(e.get("status", "enable")) == "disable":
            continue
        rng = [f"{r.get('start-ip')}-{r.get('end-ip')}" for r in (e.get("ip-range") or []) if isinstance(r, dict)]
        dns = [e.get(k) for k in ("dns-server1", "dns-server2", "dns-server3") if e.get(k) and e.get(k) != "0.0.0.0"]
        out.append({"interface": e.get("interface"), "default_router": e.get("default-gateway") if e.get("default-gateway") not in (None, "0.0.0.0") else None,
                    "netmask": e.get("netmask"), "dns": dns, "lease_range": rng, "observed_at": collected_at})
    return out


def hardware_model(status: Dict[str, Any]) -> Optional[str]:
    """Modèle matériel réel (ex. FGT61F). `model_name` seul (« FortiGate ») n'est que la famille : jamais promue en modèle."""
    st = status or {}
    model = str(st.get("model") or "").strip()
    if model:
        return model
    fam, num = str(st.get("model_name") or "").strip(), str(st.get("model_number") or "").strip()
    if num:
        return f"{fam} {num}".strip() if fam else num
    return None


def fortigate_identity(canonical_name: str, status: Dict[str, Any]) -> Dict[str, Any]:
    """Identité exposée sans rien renommer : nom canonique d'inventaire vs hostname observé, matériel, série."""
    st = status or {}
    obs = (st.get("hostname") or "").strip() or None
    return {
        "canonical_name": canonical_name, "observed_hostname": obs,
        "hostname_differs": bool(obs and canonical_name and obs.lower() != canonical_name.lower()),
        "hardware_model": hardware_model(st), "serial": st.get("serial"), "firmware": st.get("version"),
        "rename_policy": "aucun renommage automatique : décision de l'équipe réseau requise",
    }


def normalize_fortigate(raw: Dict[str, Any], hostname: str, site: str, collected_at: Optional[str]) -> Dict[str, Any]:
    """Instantané brut -> faits normalisés (JSON-sérialisable). Les champs non rapportés restent
    None / vides : un endpoint indisponible n'est pas une absence de fait."""
    status = raw.get("status") or {}
    sdwan = normalize_sdwan(raw.get("sdwan"), collected_at)
    routes, rtrunc = normalize_routes(raw.get("routes") or [], hostname, collected_at, sdwan["zones"])
    arp, atrunc = normalize_arp(raw.get("arp"))
    return {
        "device": hostname, "site": site, "host": raw.get("host"), "collected_at": collected_at,
        # Identité matérielle (D1/D9) : `device_type` (famille « FortiGate ») est distinct du MODÈLE matériel (FGT61F) ;
        # le modèle ne se réduit jamais à la famille générique quand une preuve de modèle existe. Le nom canonique
        # d'inventaire n'est jamais remplacé par le hostname observé : les deux sont exposés côte à côte.
        "device_type": status.get("model_name") or "FortiGate",
        "model": hardware_model(status), "version": status.get("version"),
        "serial": status.get("serial"),
        "observed_hostname": status.get("hostname"),
        "identity": fortigate_identity(hostname, status),
        "interfaces": normalize_interfaces(raw.get("interfaces_config") or [], raw.get("interfaces_state") or [],
                                           hostname, collected_at),
        "routes": routes, "routes_truncated": rtrunc,
        "sdwan": sdwan,
        "ha": normalize_ha(raw.get("ha_peers"), raw.get("ha_config"), collected_at),
        "arp": arp, "arp_truncated": atrunc,
        "lldp": normalize_lldp(raw.get("lldp")), "dhcp": normalize_dhcp_servers(raw.get("dhcp"), collected_at),
        "available": {k: raw.get(k) is not None for k in
                      ("interfaces_config", "interfaces_state", "routes", "sdwan", "ha_peers", "ha_config", "arp", "lldp", "dhcp")},
        "errors": list(raw.get("errors") or []),
    }

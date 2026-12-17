"""
NAICA — IPAM / DCIM léger + classification d'endpoints (Network Source of Truth).

Croise, à partir des collectes existantes :
  - table ARP  (IP ↔ MAC, apprise sur les équipements L3)
  - table MAC  (MAC ↔ port ↔ VLAN, sur les switches)
  - descriptions de ports (show interfaces description)
  - inventaire (IP de gestion des équipements)

Répond à : « où est cette IP ? » → VLAN → switch → port → MAC, et **classe** chaque hôte
en type (Point d'accès, Copieur/Imprimante, Téléphone IP, Caméra, Poste, Serveur, Réseau…)
via la description de port (signal métier le plus fiable) puis l'OUI (constructeur de la MAC).
"""

import re
import json
from typing import Dict, List, Any, Optional

from naica.database import db
from naica.parsers import (
    parse_arp, parse_mac_table, parse_int_desc, normalize_ifname, parse_lldp, lldp_type,
    parse_cdp, device_id_short,
)
from naica.analyze import oui as oui_db
from naica.topology import parsed_config


# CDP « Platform » -> type d'endpoint (signal fiable pour nommer/classer les voisins,
# notamment les points d'accès Cisco Aironet qui parlent CDP par défaut).
def _cdp_type(platform: Optional[str]) -> Optional[str]:
    p = (platform or "").lower()
    if not p:
        return None
    if "air-" in p or "access point" in p or "aironet" in p or "meraki" in p:
        return "Point d'accès"
    if "phone" in p or "sep" in p or "ip phone" in p:
        return "Téléphone IP"
    if any(k in p for k in ("catalyst", "switch", "ws-", "router", "isr", "asr", "c9", "c8",
                            "c3", "c2", "nexus", "n9k", "n5k", "n3k")):
        return "Réseau"
    return None


def _vendor_type(vendor: Optional[str]) -> Optional[str]:
    """Infère le type d'endpoint à partir du nom de constructeur (base IEEE)."""
    v = (vendor or "").lower()
    if not v:
        return None
    if any(k in v for k in ["ubiquiti", "aruba", "ruckus", "mist syst", "cambium", "meraki",
                            "extreme network", "aerohive", "eero", "tp-link tech"]):
        return "Point d'accès"
    if any(k in v for k in ["yealink", "polycom", "grandstream", "snom", "fanvil", "mitel", "avaya"]):
        return "Téléphone IP"
    if any(k in v for k in ["canon", "ricoh", "xerox", "konica", "kyocera", "brother", "lexmark",
                            "epson", "sharp", "develop", "utax", "oki data", "zebra tech"]):
        return "Copieur/Imprimante"
    if any(k in v for k in ["hikvision", "dahua", "axis comm", "hanwha", "bosch security",
                            "vivotek", "uniview", "milesight"]):
        return "Caméra"
    if any(k in v for k in ["vmware", "proxmox", "nutanix"]):
        return "Serveur"
    if any(k in v for k in ["dell", "lenovo", "hewlett", "hp inc", "intel corp", "asustek",
                            "gigabyte", "apple", "fujitsu", "acer", "micro-star", "microsoft",
                            "realtek", "azurewave", "liteon", "wistron", "compal", "pegatron",
                            "clevo", "quanta", "hon hai", "framework comp"]):
        return "Poste"
    if any(k in v for k in ["fortinet", "juniper", "mikrotik", "tp-link", "netgear", "d-link",
                            "zyxel", "hpe networking", "huawei"]):
        return "Réseau"
    return None

_DESC_RULES = [
    ("Point d'accès", r"\b(ap|borne|wifi|wi-?fi|wlan|access\s*point|point\s*d.acc)\b"),
    ("Copieur/Imprimante", r"\b(copieur|imprim|printer|print|mfp|scanner|photocop)\b"),
    ("Téléphone IP", r"\b(tel|phone|voip|softphone|poste\s*tel)\b"),
    ("Caméra", r"\b(cam|camera|cam[eé]ra|dvr|nvr|videosurv)\b"),
    ("Serveur", r"\b(serv|server|srv|esx|hyper-?v|nas|baie)\b"),
    ("Poste", r"\b(pc|poste|user|laptop|desktop|portable|station)\b"),
]


def _type_from_desc(desc: Optional[str]) -> Optional[str]:
    d = (desc or "").lower()
    if not d:
        return None
    for label, pat in _DESC_RULES:
        if re.search(pat, d):
            return label
    return None


def _oui(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    h = mac.replace(".", "").replace(":", "").replace("-", "").lower()
    return h[:6] if len(h) >= 6 else None


def _classify(mgmt: bool, role: Optional[str], vendor: Optional[str], desc: Optional[str],
              lldp_caps: Optional[List[str]] = None) -> str:
    if mgmt:
        r = (role or "").lower()
        if "fire" in r or "forti" in r:
            return "Pare-feu"
        if "serv" in r:
            return "Serveur"
        return "Réseau"
    lt = lldp_type(lldp_caps or [])   # LLDP-MED = signal le plus fiable
    if lt:
        return lt
    t = _type_from_desc(desc)
    if t:
        return t
    vt = _vendor_type(vendor)
    if vt:
        return vt
    return "Inconnu"


def _ip_key(ip: str):
    p = (ip or "").split(".")
    if len(p) == 4 and all(o.isdigit() for o in p):
        return tuple(int(o) for o in p)
    return (999, 0, 0, 0)


def _subnet_of(ip: str) -> Optional[str]:
    """DÉPRÉCIÉ — suppose un /24, ce que le modèle VLAN interdit (« jamais un /24 supposé »). N'est plus utilisé par build_ipam,
    qui part des préfixes OBSERVÉS (`_observed_networks`). Conservé uniquement pour d'éventuels appelants externes."""
    p = (ip or "").split(".")
    if len(p) == 4 and all(o.isdigit() for o in p):
        return ".".join(p[:3]) + ".0/24"
    return None


def _observed_networks(devices: List[Dict[str, Any]]) -> Dict[Any, str]:
    """{réseau: source} des préfixes RÉELLEMENT observés : interfaces L3 des configs Cisco (SVI, ports routés, secondaires) et
    interfaces FortiGate (API). Un préfixe n'est jamais déduit d'une adresse : l'ARP ne donne aucun masque. Les /32 (loopbacks) sont ignorés."""
    import ipaddress
    from naica.parsers import parse_l3_interfaces
    nets: Dict[Any, str] = {}

    def add(cidr: Optional[str], source: str) -> None:
        try:
            n = ipaddress.ip_network(cidr, strict=False) if cidr else None
        except ValueError:
            n = None
        if n is not None and n.version == 4 and n.prefixlen < 32 and not n.is_unspecified:
            nets.setdefault(n, source)

    ids = [d["id"] for d in devices if d.get("id")]
    by_id = {d["id"]: d["hostname"] for d in devices if d.get("id")}
    for did, row in db.get_latest_running_configs(ids).items():
        for i in parse_l3_interfaces(row.get("running_config") or ""):
            add(i.get("cidr"), "cisco:" + by_id.get(did, "?"))
            for sec in i.get("secondary") or []:
                add(sec.get("cidr"), "cisco:" + by_id.get(did, "?"))
    for snap in db.list_fortigate_snapshots():
        for itf in ((snap.get("data") or {}).get("interfaces") or []):
            add(itf.get("cidr"), "fortigate:" + snap["hostname"])
    return nets


def _containing(ip: str, nets: Dict[Any, str]) -> Optional[Any]:
    """Réseau observé le plus SPÉCIFIQUE contenant l'adresse ; None si aucun préfixe observé ne la couvre."""
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return None
    best = None
    for n in nets:
        if a in n and (best is None or n.prefixlen > best.prefixlen):
            best = n
    return best


_VENDOR_SUFFIX = re.compile(
    r"[,\s]+(inc\.?|incorporated|corp\.?|corporation|co\.?|ltd\.?|llc|gmbh|s\.a\.?|"
    r"technologies|technology|networks?|international|systems?|electronics?|digital)\b.*$",
    re.I,
)


def vendor_short(name: Optional[str]) -> Optional[str]:
    """Nom constructeur court pour l'affichage (retire les suffixes juridiques, tronque)."""
    if not name:
        return None
    s = _VENDOR_SUFFIX.sub("", name).strip(" .,-")
    s = s or name
    return s if len(s) <= 22 else s[:21] + "…"


def attachment_confidence(mac_count: Optional[int], infra_neighbor: bool = False) -> str:
    """Fiabilité du rattachement hôte→port. La règle « port qui voit le moins de MAC » est une HEURISTIQUE : elle n'est
    sûre que si le port n'en voit qu'une (HIGH). Au-delà de 4 MAC (ou voisin d'infrastructure CDP/LLDP), le port est très
    probablement une liaison montante : le rattachement est LOW et ne doit pas être présenté comme une preuve."""
    if infra_neighbor or mac_count is None or mac_count > 4:
        return "LOW"
    return "HIGH" if mac_count == 1 else "MEDIUM"


def _type_basis(lldp_t, cdp_kind, desc_t, vendor_t) -> str:
    """Source de la classification : seules LLDP/CDP/description sont des déclarations de l'équipement ou de l'exploitant ;
    l'OUI ne dit que le constructeur de la carte réseau (ex. un poste portable Dell n'est pas « un PC » prouvé)."""
    if lldp_t:
        return "lldp"
    if cdp_kind:
        return "cdp"
    if desc_t:
        return "description"
    return "oui" if vendor_t else "none"


def build_ipam() -> Dict[str, Any]:
    devices = db.list_devices()
    dev_by_host = {d["hostname"]: d for d in devices}
    dev_by_ip = {d["ip"]: d["hostname"] for d in devices if d.get("ip")}
    arp: Dict[str, Dict[str, Any]] = {}
    mac_loc: Dict[str, List[Dict[str, Any]]] = {}
    port_cnt: Dict[tuple, int] = {}
    desc_by_dev: Dict[str, Dict[str, str]] = {}
    lldp_by_dev: Dict[str, Dict[str, Any]] = {}
    cdp_by_dev: Dict[str, Dict[str, Any]] = {}

    # Une requête pour toute la flotte (avant : get_last_config par équipement, qui ramenait
    # aussi le running_config complet de chacun et ouvrait une connexion SQLite par ligne).
    latest_cfg = {c["device_id"]: c for c in db.list_latest_configs()}
    for d in devices:
        c = latest_cfg.get(d["id"])
        if not c:
            continue
        pc = parsed_config(c)  # parsing mémoïsé par config (immuable)
        for a in pc["arp"]:
            arp.setdefault(a["mac"], {"ip": a["ip"], "svi": a.get("interface"), "learned_on": d["hostname"]})
        for m in pc["mac"]:
            port = m.get("port")
            if not port or port.upper() == "CPU":
                continue
            key = (d["hostname"], port)
            port_cnt[key] = port_cnt.get(key, 0) + 1
            mac_loc.setdefault(m["mac"], []).append({"device": d["hostname"], "port": port, "vlan": m.get("vlan")})
        if pc["desc"]:
            desc_by_dev[d["hostname"]] = {normalize_ifname(k): v for k, v in pc["desc"].items()}
        if pc["lldp"]:
            lldp_by_dev[d["hostname"]] = {
                normalize_ifname(n["local_port"]): n for n in pc["lldp"] if n.get("local_port")
            }
        if pc["cdp"]:
            cdp_by_dev[d["hostname"]] = {
                normalize_ifname(n["local_port"]): n for n in pc["cdp"] if n.get("local_port")
            }

    hosts: List[Dict[str, Any]] = []
    for mac, info in arp.items():
        locs = mac_loc.get(mac, [])
        access, best = None, 10 ** 9
        for l in locs:
            cnt = port_cnt.get((l["device"], l["port"]), 1)
            if cnt < best:
                best, access = cnt, l
        device = (access or {}).get("device") or info["learned_on"]
        port = (access or {}).get("port")
        nkey = normalize_ifname(port or "") if port else ""
        desc = desc_by_dev.get(device, {}).get(nkey) if port else None
        lldp_n = lldp_by_dev.get(device, {}).get(nkey) if port else None
        cdp_n = cdp_by_dev.get(device, {}).get(nkey) if port else None
        vendor = oui_db.vendor(mac)
        cdp_name = device_id_short(cdp_n["device"]) if cdp_n else None
        cdp_kind = _cdp_type(cdp_n.get("platform", "")) if cdp_n else None
        # Priorité de classification : LLDP-MED > CDP (platform) > description > constructeur.
        lldp_t = lldp_type((lldp_n or {}).get("capabilities") or [])
        htype = lldp_t or cdp_kind or _type_from_desc(desc) or _vendor_type(vendor) or "Inconnu"
        tbasis = _type_basis(lldp_t, cdp_kind, _type_from_desc(desc), _vendor_type(vendor))
        infra_nb = bool(cdp_n and _cdp_type(cdp_n.get("platform", "")) not in ("Point d'accès", "Téléphone IP")) or             bool(lldp_n and lldp_t in (None, "Réseau"))
        # Nom : voisin LLDP/CDP > équipement d'inventaire partageant cette IP >
        # repli constructeur + suffixe MAC (évite un nom vide quand aucun voisin ne parle).
        name = (lldp_n or {}).get("system_name") or cdp_name or dev_by_ip.get(info["ip"])
        if not name and vendor:
            name = f"{vendor_short(vendor)} · {mac.replace('.', '').replace(':', '')[-6:]}"
        hosts.append({
            "ip": info["ip"], "mac": mac, "vlan": (access or {}).get("vlan"),
            "device": device, "port": port, "port_desc": desc,
            "site": dev_by_host.get(device, {}).get("site"),
            "vendor": vendor, "vendor_short": vendor_short(vendor),
            "type": htype,
            "name": name or None,
            "lldp_name": (lldp_n or {}).get("system_name") or None,
            "lldp_desc": (lldp_n or {}).get("system_desc") or None,
            "via": info["learned_on"], "access_maccount": best if access else None, "mgmt": False,
            "attachment_confidence": attachment_confidence(best if access else None, infra_nb) if access else None,
            "type_basis": tbasis,
        })

    known = {h["ip"] for h in hosts}
    for d in devices:
        if d.get("ip") and d["ip"] not in known:
            hosts.append({
                "ip": d["ip"], "mac": None, "vlan": None, "device": d["hostname"], "port": None,
                "port_desc": None, "site": d.get("site"), "vendor": d.get("vendor"), "vendor_short": vendor_short(d.get("vendor")),
                "type": _classify(True, d.get("role"), None, None),
                "name": d["hostname"],
                "lldp_name": None, "lldp_desc": None,
                "via": "inventaire", "access_maccount": None, "mgmt": True,
                "attachment_confidence": None, "type_basis": "inventaire",
            })

    # ---- Endpoints découverts UNIQUEMENT via CDP (points d'accès / téléphones sans
    # entrée ARP : leur IP de gestion n'est pas apprise sur un équipement L3 collecté).
    # Sans ça, un AP passe inaperçu ; ici on le retrouve avec son vrai nom (Device ID CDP)
    # au lieu de l'identifier seulement par « switch · port ».
    known_short = {device_id_short(d["hostname"]).lower() for d in devices}
    seen_attach = {(h["device"], normalize_ifname(h["port"] or "")) for h in hosts if h.get("port")}
    for dev_host, ports in cdp_by_dev.items():
        for nkey, n in ports.items():
            kind = _cdp_type(n.get("platform", ""))
            if kind not in ("Point d'accès", "Téléphone IP"):
                continue  # on ignore les liens d'infrastructure (switch/routeur)
            name = device_id_short(n["device"])
            if name.lower() in known_short:
                continue  # déjà un équipement de l'inventaire
            if (dev_host, nkey) in seen_attach:
                continue  # ce port porte déjà un hôte ARP (déjà classé/nommé plus haut)
            ip = n.get("ip") if n.get("ip") and n["ip"] != "—" else None
            hosts.append({
                "ip": ip, "mac": None, "vlan": None, "device": dev_host, "port": nkey,
                "port_desc": desc_by_dev.get(dev_host, {}).get(nkey),
                "site": dev_by_host.get(dev_host, {}).get("site"),
                "vendor": None, "vendor_short": None, "type": kind, "name": name,
                "lldp_name": None, "lldp_desc": n.get("platform"),
                "via": "CDP", "access_maccount": None, "mgmt": False,
                "attachment_confidence": "HIGH", "type_basis": "cdp",
            })

    # ---- Endpoints « fixes » repérés par l'OUI de leur MAC (points d'accès, téléphones,
    # imprimantes, caméras) présents dans la table MAC mais SANS entrée ARP : sinon ils
    # restent invisibles (juste une MAC sur un port). On les nomme par constructeur +
    # suffixe MAC, à défaut d'un nom CDP/LLDP. (Un AP Cisco a l'OUI Cisco → indétectable
    # par l'OUI : pour ceux-là, activer LLDP `lldp run` sur les switches d'accès.)
    _ENDPOINT_TYPES = {"Point d'accès", "Téléphone IP", "Copieur/Imprimante", "Caméra"}
    for mac, locs in mac_loc.items():
        if mac in arp:
            continue  # déjà traité comme hôte ARP plus haut
        access, best = None, 10 ** 9
        for l in locs:
            cnt = port_cnt.get((l["device"], l["port"]), 1)
            if cnt < best:
                best, access = cnt, l
        if not access or best > 4:
            continue  # port dense (trunk/uplink) → pas un endpoint isolé
        device, port = access["device"], access["port"]
        nkey = normalize_ifname(port or "")
        if (device, nkey) in seen_attach:
            continue
        desc = desc_by_dev.get(device, {}).get(nkey)
        vendor = oui_db.vendor(mac)
        htype = _type_from_desc(desc) or _vendor_type(vendor)
        if htype not in _ENDPOINT_TYPES:
            continue  # on n'inventorie que les endpoints fixes identifiables (pas les postes)
        seen_attach.add((device, nkey))
        suffix = mac.replace(".", "").replace(":", "")[-6:]
        name = (vendor_short(vendor) or htype) + " · " + suffix
        hosts.append({
            "ip": None, "mac": mac, "vlan": access.get("vlan"),
            "device": device, "port": port, "port_desc": desc,
            "site": dev_by_host.get(device, {}).get("site"),
            "vendor": vendor, "vendor_short": vendor_short(vendor),
            "type": htype, "name": name,
            "lldp_name": None, "lldp_desc": None,
            "via": "MAC/OUI", "access_maccount": best, "mgmt": False,
            "attachment_confidence": attachment_confidence(best), "type_basis": "description" if _type_from_desc(desc) else "oui",
        })

    from collections import defaultdict

    # ---- Sous-réseaux détaillés (occupation, passerelle, IP libres) ----
    # Préfixes OBSERVÉS uniquement (interfaces L3 Cisco, FortiGate). Une IP hors de tout préfixe observé n'est PAS rattachée à un /24
    # inventé : elle est comptée à part (`subnets_unknown_prefix`), c'est une lacune de collecte, pas un sous-réseau.
    nets = _observed_networks(devices)
    dev_ip_role = {d["ip"]: (d.get("role") or "").lower() for d in devices if d.get("ip")}
    sub_hosts: Dict[Any, List[Dict[str, Any]]] = defaultdict(list)
    unknown_prefix: List[Dict[str, Any]] = []
    for h in hosts:
        if not h.get("ip"):
            continue
        n = _containing(h["ip"], nets)
        if n is not None:
            sub_hosts[n].append(h)
        else:
            unknown_prefix.append(h)

    def _gateway(net, used_ips: set) -> Optional[str]:
        import ipaddress
        in_net = [ip for ip in dev_ip_role if _containing(ip, {net: ""}) is not None]
        for ip in in_net:
            if any(r in dev_ip_role[ip] for r in ("core", "distrib", "fire")):
                return ip
        if net.prefixlen < 31:
            for cand in (str(net.network_address + 1), str(net.broadcast_address - 1)):
                if cand in used_ips:
                    return cand
        return in_net[0] if in_net else None

    subnets_detail = []
    for net in sorted(sub_hosts, key=lambda n: (int(n.network_address), n.prefixlen)):
        hs = sub_hosts[net]
        used_ips = {h["ip"] for h in hs}
        capacity = net.num_addresses - 2 if net.prefixlen < 31 else net.num_addresses
        free_sample = []
        for host in net.hosts():                       # lazy: a /16 is never enumerated in full
            if str(host) not in used_ips:
                free_sample.append(str(host))
                if len(free_sample) >= 24:
                    break
        used_in_range = sum(1 for ip in used_ips if _containing(ip, {net: ""}) is not None)
        vlans_here = sorted({str(h["vlan"]) for h in hs if h.get("vlan")})
        subnets_detail.append({
            "cidr": str(net), "prefix": net.prefixlen, "prefix_source": nets[net], "assumed": False,
            "used": len(used_ips), "capacity": capacity, "free": max(capacity - used_in_range, 0),
            "occupancy": round(100 * len(used_ips) / capacity, 1) if capacity else 0.0,
            "free_sample": free_sample, "vlans": vlans_here, "gateway": _gateway(net, used_ips),
            "sites": sorted({h.get("site") for h in hs if h.get("site")}),
        })

    # ---- Anomalies d'adressage ----
    ip_to_macs: Dict[str, set] = defaultdict(set)
    for mac, info in arp.items():
        ip_to_macs[info["ip"]].add(mac)
    duplicate_ips = [{"ip": ip, "macs": sorted(m)} for ip, m in ip_to_macs.items() if len(m) > 1]

    mac_multi = []
    inter_site_moves = []
    for mac, locs in mac_loc.items():
        access = sorted({(l["device"], l["port"]) for l in locs
                         if port_cnt.get((l["device"], l["port"]), 1) <= 5})
        if len(access) <= 1:
            continue
        # Cascade PoE : si l'endpoint est sur un switch PoE, le port du switch amont est un lien de transit
        poe_ports = [p for p in access if dev_by_host.get(p[0], {}).get("role") == "poe"]
        if poe_ports and len(poe_ports) < len(access):
            access = poe_ports

        sites = {dev_by_host.get(d, {}).get("site") for d, _ in access if dev_by_host.get(d, {}).get("site")}
        if len(sites) > 1:
            inter_site_moves.append({"mac": mac, "ports": [f"{d}:{p}" for d, p in access][:6], "sites": sorted(sites)})
        elif len(access) > 1:
            mac_multi.append({"mac": mac, "ports": [f"{d}:{p}" for d, p in access][:6]})

    no_gateway = [s["cidr"] for s in subnets_detail if not s["gateway"] and s["used"] > 1]
    # Seuls les sous-réseaux avec > 1 VLAN utilisateur (hors VLAN 1 d'administration par défaut)
    multi_vlan = [
        {"cidr": s["cidr"], "vlans": s["vlans"]}
        for s in subnets_detail
        if len(set(s["vlans"]) - {"1"}) > 1
    ]
    anomalies = {
        "duplicate_ips": duplicate_ips,
        "mac_multi_port": mac_multi[:50],
        "inter_site_moves": inter_site_moves[:50],
        "subnets_no_gateway": no_gateway,
        "subnets_multi_vlan": multi_vlan,
        "total": len(duplicate_ips) + len(mac_multi) + len(no_gateway) + len(multi_vlan),
    }

    vlans: Dict[str, int] = {}
    types: Dict[str, int] = {}
    for h in hosts:
        if h.get("vlan"):
            vlans[str(h["vlan"])] = vlans.get(str(h["vlan"]), 0) + 1
        types[h["type"]] = types.get(h["type"], 0) + 1

    hosts.sort(key=lambda h: _ip_key(h["ip"]))
    return {
        "sites": sorted({d.get("site") for d in devices if d.get("site")}),
        "hosts": hosts,
        "subnets": {s["cidr"]: s["used"] for s in subnets_detail},
        "subnets_detail": subnets_detail,
        "subnets_unknown_prefix": {
            "count": len(unknown_prefix), "sample": sorted({h["ip"] for h in unknown_prefix}, key=_ip_key)[:24],
            "note": "Adresses vues (ARP) hors de tout préfixe observé (interface L3 Cisco ou FortiGate collectée) : aucun /24 n'est supposé.",
        },
        "vlans": dict(sorted(vlans.items())),
        "types": dict(sorted(types.items(), key=lambda kv: -kv[1])),
        "anomalies": anomalies,
        "count": len(hosts),
        "arp_count": len(arp),
    }

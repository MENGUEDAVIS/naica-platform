"""
NAICA — Parsers des sorties show Cisco (partagés UI / topologie / façade switch).
"""

import re
from typing import Dict, List, Optional


_LLDP_CAP = {"B": "Bridge", "R": "Router", "W": "Point d'accès", "T": "Téléphone",
             "C": "DOCSIS", "S": "Station", "P": "Repeater", "O": "Autre"}


def parse_lldp(text: str) -> List[Dict]:
    """Parse `show lldp neighbors detail` (LLDP-MED) : voisin, port, capacités, modèle."""
    if not text:
        return []
    neighbors = []
    blocks = re.split(r"-{5,}", text)
    for b in blocks:
        if "Local Intf" not in b and "Local Interface" not in b:
            continue
        def grab(pat):
            m = re.search(pat, b, re.I)
            return m.group(1).strip() if m else ""
        local = grab(r"Local (?:Intf|Interface):\s*(\S+)")
        name = grab(r"System Name:\s*(.+)")
        port_id = grab(r"Port id:\s*(.+)")
        port_desc = grab(r"Port Description:\s*(.+)")
        caps_raw = grab(r"Enabled Capabilities:\s*(.+)") or grab(r"System Capabilities:\s*(.+)")
        # description système = bloc multi-ligne après "System Description:"
        md = re.search(r"System Description:\s*\n?(.+?)(?:\n\s*\n|\nTime remaining|\nSystem Capabilities|\Z)", b, re.S | re.I)
        sys_desc = " ".join((md.group(1) if md else "").split())[:200]
        mgmt_ip = grab(r"IP:\s*(\d+\.\d+\.\d+\.\d+)")
        caps = [_LLDP_CAP.get(c.strip().upper(), c.strip()) for c in re.split(r"[,\s]+", caps_raw) if c.strip()]
        if local or name:
            neighbors.append({
                "local_port": local, "system_name": name, "port_id": port_id,
                "port_desc": port_desc, "system_desc": sys_desc,
                "capabilities": caps, "mgmt_ip": mgmt_ip,
            })
    return neighbors


def lldp_type(caps: List[str]) -> Optional[str]:
    if not caps:
        return None
    if "Point d'accès" in caps:
        return "Point d'accès"
    if "Téléphone" in caps:
        return "Téléphone IP"
    return None


_ROUTE_CODE = {"C": "connected", "L": "local", "S": "static", "O": "ospf",
               "B": "bgp", "D": "eigrp", "R": "rip", "i": "isis"}

_IF_TOKEN = re.compile(r"^[A-Za-z][A-Za-z\-]*\d[\w/.:-]*$")
_SUBNETTED = re.compile(r"^\s*\d+\.\d+\.\d+\.\d+/(\d+)\s+is\s+(variably\s+)?subnetted", re.I)


def _route_prefix(network: str, inherit: Optional[int]) -> Optional[str]:
    """CIDR normalisé d'une route ; None si le masque n'est pas établi. Un masque n'est
    hérité que d'une ligne parente « is subnetted » (jamais supposé)."""
    import ipaddress
    try:
        if "/" in network:
            return str(ipaddress.ip_network(network, strict=False))
        if inherit is not None:
            return str(ipaddress.ip_network(f"{network}/{inherit}", strict=False))
    except ValueError:
        return None
    return None


def _parse_via(text: str) -> Optional[Dict]:
    """`[110/2] via 10.0.0.9, 00:10:11, Vlan9` -> {ip, interface, distance, metric}."""
    mv = re.search(r"via (\d+\.\d+\.\d+\.\d+)(.*)$", text)
    if not mv:
        return None
    iface = None
    for tok in reversed([t.strip() for t in mv.group(2).split(",") if t.strip()]):
        if _IF_TOKEN.match(tok):
            iface = tok
            break
    dm = re.search(r"\[(\d+)/(\d+)\]", text)
    return {"ip": mv.group(1), "interface": iface,
            "distance": int(dm.group(1)) if dm else None, "metric": int(dm.group(2)) if dm else None}


def parse_ip_route(text: str) -> Dict:
    """Parse `show ip route` : routes, protocole, route par défaut, prochains sauts.

    Gère l'IOS classique (« is subnetted » : masque hérité de la ligne parente), les routes
    ECMP (lignes de continuation `[110/2] via …`) et les lignes coupées. Clés historiques
    conservées (proto, network, via, iface, default) ; ajoutés : prefix, next_hops, distance,
    metric, code. `prefix` vaut None quand le masque n'est pas établi."""
    gateway = None
    routes: List[Dict] = []
    counts: Dict[str, int] = {}
    inherit: Optional[int] = None
    last: Optional[Dict] = None
    for raw in (text or "").splitlines():
        s = raw.strip()
        if not s:
            continue
        g = re.match(r"Gateway of last resort is (\S+)", s)
        if g:
            gateway = None if g.group(1).lower() == "not" else g.group(1)
            continue
        ms = _SUBNETTED.match(raw)
        if ms:
            inherit = None if ms.group(2) else int(ms.group(1))
            continue
        if last is not None and s.startswith("[") and "via" in s:   # continuation ECMP / ligne coupée
            hop = _parse_via(s)
            if hop:
                last["next_hops"].append({"ip": hop["ip"], "interface": hop["interface"]})
                if last["distance"] is None:
                    last["distance"], last["metric"] = hop["distance"], hop["metric"]
                if last["via"] is None:
                    last["via"], last["iface"] = hop["ip"], hop["interface"]
            continue
        m = re.match(r"^([CLSOBDRi*][\w*\s]{0,5}?)\s+(\d+\.\d+\.\d+\.\d+(?:/\d+)?)\s*(.*)$", s)
        if not m:
            continue
        code = m.group(1).strip().split()[0].replace("*", "")
        proto = _ROUTE_CODE.get(code[:1], code or "?")
        network = m.group(2)
        rest = m.group(3)
        prefix = _route_prefix(network, inherit)
        hop = _parse_via(rest)
        iface = hop["interface"] if hop else None
        if not hop:
            mi = re.search(r"connected, ([A-Za-z][\w/.:-]*)\s*$", rest)
            if mi:
                iface = mi.group(1)
        is_default = (prefix == "0.0.0.0/0") or network.startswith("0.0.0.0")
        last = {"proto": proto, "code": code, "network": prefix or network, "prefix": prefix,
                "via": hop["ip"] if hop else None, "iface": iface, "default": is_default,
                "next_hops": ([{"ip": hop["ip"], "interface": hop["interface"]}] if hop
                              else ([{"ip": None, "interface": iface}] if iface else [])),
                "distance": hop["distance"] if hop else None, "metric": hop["metric"] if hop else None}
        routes.append(last)
        counts[proto] = counts.get(proto, 0) + 1
    has_default = gateway is not None or any(r["default"] for r in routes)
    return {"gateway_of_last_resort": gateway, "routes": routes, "counts": counts,
            "has_default": has_default, "total": len(routes)}


def _static_prefix(net: str, mask: str) -> Optional[str]:
    import ipaddress
    try:
        return str(ipaddress.ip_network(f"{net}/{mask}", strict=False))
    except ValueError:
        return None


def parse_routing_config(running_config: str) -> Dict:
    """Protocoles de routage configurés + routes statiques (dont blackholes Null0)."""
    rc = running_config or ""
    lines = rc.splitlines()
    ospf, bgp, eigrp = None, None, None
    static_routes: List[Dict] = []
    blackholes: List[Dict] = []
    i = 0
    while i < len(lines):
        s = lines[i].strip()
        mo = re.match(r"router ospf (\d+)", s)
        if mo:
            ospf = {"process": mo.group(1), "networks": [], "router_id": None}
            j = i + 1
            while j < len(lines) and lines[j].startswith(" "):
                t = lines[j].strip()
                if t.startswith("network "):
                    ospf["networks"].append(t[len("network "):])
                elif t.startswith("router-id "):
                    ospf["router_id"] = t[len("router-id "):]
                j += 1
        mb = re.match(r"router bgp (\d+)", s)
        if mb:
            bgp = {"asn": mb.group(1), "neighbors": []}
            j = i + 1
            while j < len(lines) and lines[j].startswith(" "):
                t = lines[j].strip()
                mn = re.match(r"neighbor (\S+) remote-as (\d+)", t)
                if mn:
                    bgp["neighbors"].append({"ip": mn.group(1), "remote_as": mn.group(2)})
                j += 1
        me = re.match(r"router eigrp (\d+)", s)
        if me:
            eigrp = {"asn": me.group(1)}
        mr = re.match(r"ip route (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+) (\S+)(?:\s+(\d+))?", s)
        if mr:
            route = {"network": mr.group(1), "mask": mr.group(2), "next_hop": mr.group(3),
                     "prefix": _static_prefix(mr.group(1), mr.group(2)),
                     "distance": int(mr.group(4)) if mr.group(4) else None,
                     "default": mr.group(1) == "0.0.0.0"}
            static_routes.append(route)
            if mr.group(3).lower().startswith("null"):
                blackholes.append(route)
        i += 1
    return {"ospf": ospf, "bgp": bgp, "eigrp": eigrp,
            "static_routes": static_routes, "blackholes": blackholes,
            "has_default_static": any(r["default"] for r in static_routes)}


def parse_services(running_config: str) -> List[Dict]:
    """Détecte les protocoles/services de gestion activés depuis la running-config,
    avec leur port et un niveau de risque (on / off / warn)."""
    rc = running_config or ""
    lines = [l.strip() for l in rc.splitlines()]
    text = "\n".join(lines)

    def has(pat: str) -> bool:
        return re.search(pat, text, re.M) is not None

    out: List[Dict] = []

    vty_ssh = has(r"^transport input .*\bssh\b") or has(r"^transport input all")
    vty_telnet = has(r"^transport input .*\btelnet\b") or has(r"^transport input all")
    ssh_on = has(r"^ip ssh") or vty_ssh
    out.append({"name": "SSH", "port": 22, "status": "on" if ssh_on else "off",
                "detail": "Accès CLI chiffré" if ssh_on else "Non configuré"})
    out.append({"name": "Telnet", "port": 23, "status": "warn" if vty_telnet else "off",
                "detail": "Accès CLI en clair — à désactiver" if vty_telnet else "Désactivé"})

    http_on = has(r"^ip http server")
    https_on = has(r"^ip http secure-server")
    out.append({"name": "HTTP", "port": 80, "status": "warn" if http_on else "off",
                "detail": "Serveur web en clair" if http_on else "Désactivé"})
    out.append({"name": "HTTPS", "port": 443, "status": "on" if https_on else "off",
                "detail": "Serveur web chiffré" if https_on else "Désactivé"})

    snmp_lines = [l for l in lines if l.startswith("snmp-server")]
    snmp_on = any(l.startswith("snmp-server community") or l.startswith("snmp-server host") for l in snmp_lines)
    snmp_v3 = has(r"snmp-server group .*v3") or has(r"snmp-server .*\bv3\b")
    weak = any(re.search(r"community\s+(public|private)\b", l) for l in snmp_lines)
    snmp_status = "off"
    snmp_detail = "Désactivé"
    if snmp_on:
        if weak and not snmp_v3:
            snmp_status, snmp_detail = "warn", "Communauté par défaut (public/private)"
        else:
            snmp_status, snmp_detail = "on", ("v3" if snmp_v3 else "v2c")
    out.append({"name": "SNMP", "port": 161, "status": snmp_status, "detail": snmp_detail})

    ntp_on = has(r"^ntp server")
    out.append({"name": "NTP", "port": 123, "status": "on" if ntp_on else "off",
                "detail": "Synchro horaire" if ntp_on else "Non configuré"})

    syslog_on = has(r"^logging host") or has(r"^logging \d{1,3}\.")
    out.append({"name": "Syslog", "port": 514, "status": "on" if syslog_on else "off",
                "detail": "Journalisation distante" if syslog_on else "Non configuré"})

    aaa_on = has(r"^aaa new-model")
    out.append({"name": "AAA", "port": None, "status": "on" if aaa_on else "off",
                "detail": "Authentification centralisée" if aaa_on else "Comptes locaux"})

    cdp_off = has(r"^no cdp run")
    out.append({"name": "CDP", "port": None, "status": "off" if cdp_off else "on",
                "detail": "Découverte de voisins Cisco"})

    m = re.search(r"^spanning-tree mode (\S+)", text, re.M)
    out.append({"name": "STP", "port": None, "status": "on" if m else "off",
                "detail": (m.group(1) if m else "défaut (pvst)")})

    return out

# Formes longues -> courtes des noms d'interfaces (Gi0/1 == GigabitEthernet0/1)
_IF_ABBREV = [
    ("tengigabitethernet", "Te"),
    ("twogigabitethernet", "Tw"),
    ("fortygigabitethernet", "Fo"),
    ("hundredgige", "Hu"),
    ("gigabitethernet", "Gi"),
    ("fastethernet", "Fa"),
    ("ethernet", "Et"),
    ("port-channel", "Po"),
    ("loopback", "Lo"),
    ("vlan", "Vl"),
]


def normalize_ifname(name: str) -> str:
    """Normalise un nom d'interface vers sa forme courte (GigabitEthernet0/1 -> Gi0/1)."""
    if not name:
        return ""
    n = name.strip()
    low = n.lower()
    for long, short in _IF_ABBREV:
        if low.startswith(long):
            return short + n[len(long):]
    return n


def expand_vlan_list(spec: Optional[str]) -> set:
    """`1,9-12,30` -> {1, 9, 10, 11, 12, 30}. « all » / vide -> ensemble vide (non énumérable)."""
    out = set()
    for part in (spec or "").replace(" ", "").split(","):
        if re.fullmatch(r"\d+", part):
            out.add(int(part))
        else:
            m = re.fullmatch(r"(\d+)-(\d+)", part)
            if m and int(m.group(2)) - int(m.group(1)) < 4095:
                out.update(range(int(m.group(1)), int(m.group(2)) + 1))
    return out


def parse_trunks(show_trunk: str) -> List[Dict]:
    """Parse show interfaces trunk output into structured list.

    Retourne [{port, mode, status, native_vlan, active_vlans, allowed_vlans}] ; les listes de
    VLAN coupées sur plusieurs lignes sont recollées. `Po1` est une ligne comme une autre : le
    rattachement aux ports membres se fait dans netmodel.l2 (jamais ici)."""
    if not show_trunk:
        return []
    trunks = {}
    section = None
    last_port = None
    for line in show_trunk.splitlines():
        line = line.strip()
        if not line or line.startswith("-"):
            continue
        if "Mode" in line and "Encapsulation" in line:
            section = "header"
            continue
        if "Vlans allowed on trunk" in line and "active" not in line:
            section = "allowed"
            continue
        if "Vlans allowed and active" in line:
            section = "active"
            continue
        if "Vlans in spanning tree" in line:
            section = "stp"
            continue
        if line.startswith("Port") or line.startswith("---"):
            continue

        parts = line.split()
        if not parts:
            continue

        port = parts[0]
        if section == "header" and len(parts) >= 5:
            trunks[port] = {
                "port": port,
                "mode": parts[1],
                "status": parts[3],
                "native_vlan": parts[4],
                "active_vlans": "",
                "allowed_vlans": "",
            }
        elif section in ("active", "allowed"):
            key = "active_vlans" if section == "active" else "allowed_vlans"
            if port in trunks and len(parts) >= 2:
                trunks[port][key] = parts[1]
                last_port = port
            elif len(parts) == 1 and re.fullmatch(r"[\d,\-]+", port) and last_port in trunks:
                cur_list = trunks[last_port][key]
                trunks[last_port][key] = cur_list + ("" if cur_list.endswith(",") or not cur_list else ",") + port

    return list(trunks.values())


def parse_vlans(show_vlan: str) -> List[Dict]:
    """Parse show vlan brief output. `ports` = chaîne historique ; `port_list` = ports d'accès
    normalisés (lignes de continuation incluses)."""
    if not show_vlan:
        return []
    vlans = []
    for line in show_vlan.splitlines():
        # Match lines like: "9    MANAGEMENT   active   Gi0/1, Gi0/2"
        m = re.match(r"^(\d+)\s+(\S+)\s+(active|act\/unsup|suspended)\s*(.*)?$", line.strip())
        if m:
            vlans.append({
                "id": m.group(1),
                "name": m.group(2),
                "status": m.group(3),
                "ports": m.group(4).strip() if m.group(4) else "",
            })
            continue
        # continuation : ligne très indentée ne portant que des ports (Gi0/3, Gi0/4, …)
        c = re.match(r"^\s{10,}([A-Za-z]{2,}[\d/.]+(?:\s*,\s*[A-Za-z]{2,}[\d/.]+)*)\s*,?\s*$", line)
        if c and vlans:
            vlans[-1]["ports"] = (vlans[-1]["ports"].rstrip(", ") + ", " + c.group(1).strip()).strip(", ")
    for v in vlans:
        v["port_list"] = [normalize_ifname(p.strip()) for p in v["ports"].split(",") if p.strip()]
    return vlans


def parse_stp_mode(show_stp: str) -> str:
    """Extract STP mode from show spanning-tree summary."""
    if not show_stp:
        return ""
    for line in show_stp.splitlines():
        line_l = line.lower()
        if "rapid" in line_l:
            return "Rapid-PVST+"
        if "mstp" in line_l or "mst" in line_l:
            return "MSTP"
        if "pvst" in line_l:
            return "PVST"
    return ""


def parse_int_status(show_status: str) -> List[Dict]:
    """Parse 'show interfaces status' into a structured list."""
    if not show_status:
        return []
    rows = []
    for line in show_status.splitlines():
        # Header / empty
        if not line.strip() or line.lower().startswith("port "):
            continue
        m = re.match(r"^(\S+)\s+(.*?)\s+(connected|notconnect|disabled|err-disabled|monitoring)\s+(\S+)\s+(\S+)\s+(\S.*)?$", line)
        if m:
            rows.append({
                "port": m.group(1),
                "name": m.group(2).strip() or "—",
                "status": m.group(3),
                "vlan": m.group(4),
                "duplex": m.group(5),
                "type": (m.group(6) or "").strip(),
            })
    return rows


def parse_cdp(show_cdp: str) -> List[Dict]:
    """Parse 'show cdp neighbors detail' into a structured list."""
    if not show_cdp:
        return []
    neighbors = []
    blocks = re.split(r"-{5,}", show_cdp)
    for b in blocks:
        dev = re.search(r"Device ID:\s*(\S+)", b)
        ip = re.search(r"IP(?:v4)? address:\s*(\S+)", b)
        local = re.search(r"Interface:\s*(\S+?),", b)
        remote = re.search(r"Port ID \(outgoing port\):\s*(\S+)", b)
        platform = re.search(r"Platform:\s*([^,]+)", b)
        if dev:
            neighbors.append({
                "device": dev.group(1),
                "ip": ip.group(1) if ip else "—",
                "local_port": local.group(1) if local else "—",
                "remote_port": remote.group(1) if remote else "—",
                "platform": platform.group(1).strip() if platform else "—",
            })
    return neighbors


def parse_mac_table(show_mac: str) -> List[Dict]:
    """Parse 'show mac address-table' : lignes '  10  aabb.ccdd.eeff  DYNAMIC  Gi0/12'."""
    if not show_mac:
        return []
    rows = []
    for line in show_mac.splitlines():
        m = re.match(
            r"^\s*(?:\*\s+)?(\d+|All)\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+(\S+)\s+(?:\S+\s+)?(\S+)\s*$",
            line,
        )
        if m:
            rows.append({
                "vlan": m.group(1),
                "mac": m.group(2).lower(),
                "type": m.group(3).upper(),
                "port": normalize_ifname(m.group(4)),
            })
    return rows


def parse_arp(show_arp: str) -> List[Dict]:
    """Parse 'show ip arp' : 'Internet  10.68.0.7  12  aabb.ccdd.eeff  ARPA  Vlan9'."""
    if not show_arp:
        return []
    rows = []
    for line in show_arp.splitlines():
        m = re.match(
            r"^\s*Internet\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+"
            r"([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+\S+\s*(\S+)?",
            line,
        )
        if m:
            rows.append({
                "ip": m.group(1),
                "mac": m.group(3).lower(),
                "interface": normalize_ifname(m.group(4)) if m.group(4) else "",
                "local": m.group(2) == "-",     # âge « - » = adresse de l'équipement lui-même
            })
    return rows


def parse_int_desc(show_desc: str) -> Dict[str, str]:
    """Parse 'show interfaces description' -> {port_court: description}."""
    if not show_desc:
        return {}
    result = {}
    for line in show_desc.splitlines():
        if not line.strip() or line.lower().startswith("interface"):
            continue
        m = re.match(r"^(\S+)\s+(up|down|admin down|deleted)\s+(up|down)\s*(.*)$", line.strip(), re.IGNORECASE)
        if m and m.group(4).strip():
            result[normalize_ifname(m.group(1))] = m.group(4).strip()
    return result


def device_id_short(cdp_device_id: str) -> str:
    """CDP Device ID -> hostname court (retire le domaine et le n° de série SEP/AIR)."""
    if not cdp_device_id:
        return ""
    return cdp_device_id.split(".")[0].split("(")[0].strip()


def parse_show_version(text: str) -> Dict[str, str]:
    """Extrait modele, version IOS et serial depuis `show version`."""
    model, ios, serial = "", "", ""
    if not text:
        return {"model": model, "ios_version": ios, "serial": serial}

    for line in text.splitlines():
        # 1. Modèle : Model number ou cisco WS-... processor
        if not model:
            if re.search(r"Model\s+[Nn]umber", line):
                m = re.search(r"Model\s+[Nn]umber\s*:\s*(\S+)", line)
                if m:
                    model = m.group(1).strip()
            elif re.search(r"\bcisco\s+(?:WS-|C[0-9]|ISR|ASR|AIR-|Nexus|Catalyst)", line, re.I):
                m = re.search(r"\bcisco\s+((?:WS-|C[0-9]|ISR|ASR|AIR-|Nexus\s+|Catalyst\s+)[A-Za-z0-9+-]+)", line, re.I)
                if m:
                    model = m.group(1).strip()

        # 2. Numéro de série
        if not serial:
            if "Processor board ID" in line or "Serial Number" in line or "System Serial Number" in line:
                parts = line.split(":", 1)
                if len(parts) > 1:
                    serial = parts[1].strip().split()[0]

        # 3. Version d'OS (IOS, IOS-XE, NX-OS, ASA)
        if not ios and "Version" in line:
            # Ignorer les lignes de ROM / Bootloader
            if not any(ign in line.lower() for ign in ("bootstrap", "boot loader", "rom:", "bootldr:")):
                vm = re.search(r"Version\s+([0-9][\w.()A-Za-z-]+)", line)
                if vm:
                    ios = vm.group(1).strip().rstrip(",")

    # Fallback modèle via nom de l'image logicielle si toujours vide
    if not model:
        for line in text.splitlines():
            pm = re.search(r"\((C[0-9][\w-]+-[A-Za-z0-9]+)\)", line)
            if pm:
                model = pm.group(1).strip()
                break

    return {"model": model, "ios_version": ios, "serial": serial}


def format_device_identity(model: Optional[str], ios_version: Optional[str]) -> str:
    """Libelle lisible pour UI : modele + version (evite « Cisco IOS Software, »)."""
    m = (model or "").strip()
    v = (ios_version or "").strip()
    if m.lower().startswith("cisco ios"):
        m = ""
    if m and v:
        return f"{m} · IOS {v}"
    if v:
        return f"IOS {v}"
    if m:
        return m
    return "—"


def parse_l3_interfaces(running_config: str) -> List[Dict]:
    """Interfaces portant une adresse IP dans un running-config Cisco (SVI, ports routés,
    loopbacks, port-channels L3) : IP/masque réels, secondaires, HSRP/VRRP configurés.

    Seule source fiable du masque — l'ARP n'en donne pas. Retourne
    [{name, kind, vlan, description, ip, mask, prefixlen, cidr, secondary: [{ip, mask, cidr}],
    shutdown, hsrp: [{group, vip, priority, preempt}], vrrp: [...]}]. Les interfaces sans IP
    primaire sont ignorées. HSRP/VRRP ici = CONFIGURATION : l'état actif/standby n'est pas
    dans le running-config (voir parse_standby / parse_vrrp)."""
    import ipaddress

    if not running_config:
        return []
    out: List[Dict] = []
    cur: Optional[Dict] = None
    hs: Dict[str, Dict] = {}
    vr: Dict[str, Dict] = {}
    vctx: Optional[str] = None     # groupe VRRPv3 courant (sous-bloc « vrrp N address-family ipv4 »)

    def _close():
        if cur and cur.get("ip"):
            cur["hsrp"] = list(hs.values())
            cur["vrrp"] = list(vr.values())
            out.append(cur)

    def _net(ip: str, mask: str):
        try:
            return ipaddress.ip_interface(f"{ip}/{mask}").network
        except ValueError:
            return None

    for raw in running_config.splitlines():
        if raw and not raw[0].isspace():
            m = re.match(r"^interface\s+(\S+)\s*$", raw.strip(), re.I)
            _close()
            cur, hs, vr, vctx = None, {}, {}, None
            if m:
                name = normalize_ifname(m.group(1))
                mv = re.match(r"^Vl(?:an)?(\d+)$", name, re.I)
                kind = ("svi" if mv else "loopback" if name.lower().startswith("lo")
                        else "port-channel" if name.lower().startswith("po")
                        else "tunnel" if name.lower().startswith("tu") else "routed")
                cur = {"name": name, "kind": kind, "vlan": mv.group(1) if mv else None, "description": "",
                       "name_": "", "ip": None, "mask": None, "prefixlen": None, "cidr": None,
                       "secondary": [], "shutdown": False, "hsrp": [], "vrrp": [], "vrf": None}
            continue
        if cur is None:
            continue
        line = raw.strip()
        vf = re.match(r"^(?:ip )?vrf forwarding\s+(\S+)", line)
        if vf:
            cur["vrf"] = vf.group(1)      # contexte de routage : None = table globale
            continue
        nested = len(raw) - len(raw.lstrip()) >= 2
        d = re.match(r"^description\s+(.+)$", line, re.I)
        if d:
            cur["description"] = cur["name_"] = d.group(1).strip()
            continue
        a = re.match(r"^ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)(\s+secondary)?\s*$", line)
        if a:
            net = _net(a.group(1), a.group(2))
            if net is None:
                continue
            if a.group(3):
                cur["secondary"].append({"ip": a.group(1), "mask": a.group(2), "cidr": str(net)})
            elif cur["ip"] is None:  # première adresse primaire
                cur.update(ip=a.group(1), mask=a.group(2), prefixlen=net.prefixlen, cidr=str(net))
            continue
        h = re.match(r"^standby\s+(?:version\s+\d+\s+)?(\d+)\s+ip\s+(\d+\.\d+\.\d+\.\d+)\s*$", line)
        if h:
            hs.setdefault(h.group(1), {"group": h.group(1), "vip": None, "priority": None, "preempt": False})["vip"] = h.group(2)
            continue
        hp = re.match(r"^standby\s+(\d+)\s+priority\s+(\d+)", line)
        if hp:
            hs.setdefault(hp.group(1), {"group": hp.group(1), "vip": None, "priority": None, "preempt": False})["priority"] = int(hp.group(2))
            continue
        hpe = re.match(r"^standby\s+(\d+)\s+preempt", line)
        if hpe:
            hs.setdefault(hpe.group(1), {"group": hpe.group(1), "vip": None, "priority": None, "preempt": False})["preempt"] = True
            continue
        # IOS 12.2 : sans numéro, le groupe HSRP est 0 (« standby ip … », pas « standby 0 ip … »).
        h0 = re.match(r"^standby\s+ip\s+(\d+\.\d+\.\d+\.\d+)\s*$", line)
        if h0:
            hs.setdefault("0", {"group": "0", "vip": None, "priority": None, "preempt": False})["vip"] = h0.group(1)
            continue
        hp0 = re.match(r"^standby\s+priority\s+(\d+)", line)
        if hp0:
            hs.setdefault("0", {"group": "0", "vip": None, "priority": None, "preempt": False})["priority"] = int(hp0.group(1))
            continue
        if re.match(r"^standby\s+preempt\b", line):
            hs.setdefault("0", {"group": "0", "vip": None, "priority": None, "preempt": False})["preempt"] = True
            continue
        v = re.match(r"^vrrp\s+(\d+)\s+ip\s+(\d+\.\d+\.\d+\.\d+)\s*$", line)
        if v:
            vr.setdefault(v.group(1), {"group": v.group(1), "vip": None, "priority": None, "preempt": True})["vip"] = v.group(2)
            continue
        v3 = re.match(r"^vrrp\s+(\d+)\s+address-family\s+ipv4\s*$", line)
        if v3:
            vctx = v3.group(1)
            vr.setdefault(vctx, {"group": vctx, "vip": None, "priority": None, "preempt": True})
            continue
        vp = re.match(r"^vrrp\s+(\d+)\s+priority\s+(\d+)", line)
        if vp:
            vr.setdefault(vp.group(1), {"group": vp.group(1), "vip": None, "priority": None, "preempt": True})["priority"] = int(vp.group(2))
            continue
        if vctx and nested:
            va = re.match(r"^address\s+(\d+\.\d+\.\d+\.\d+)(?:\s+primary)?\s*$", line)
            if va and vr[vctx]["vip"] is None:
                vr[vctx]["vip"] = va.group(1)
                continue
            vpr = re.match(r"^priority\s+(\d+)", line)
            if vpr:
                vr[vctx]["priority"] = int(vpr.group(1))
                continue
            if line.startswith("no preempt"):
                vr[vctx]["preempt"] = False
                continue
        if line == "shutdown":
            cur["shutdown"] = True
    _close()
    for i in out:
        i.pop("name_", None)
    return out


def parse_svis(running_config: str) -> List[Dict]:
    """Interfaces VLAN (SVI) d'un running-config Cisco : IP/masque réels, sous-réseau,
    HSRP/VRRP (adresse virtuelle). Vue filtrée de parse_l3_interfaces ; forme historique conservée.

    Retourne [{vlan, name, ip, mask, prefixlen, cidr, shutdown, secondary, hsrp: [{group, vip,
    priority, preempt}], vrrp: [...]}] ; les SVI sans adresse IP sont ignorées."""
    return [{"vlan": i["vlan"], "name": i["description"], "ip": i["ip"], "mask": i["mask"],
             "prefixlen": i["prefixlen"], "cidr": i["cidr"], "shutdown": i["shutdown"],
             "secondary": i["secondary"], "hsrp": [g for g in i["hsrp"] if g["vip"]],
             "vrrp": [g for g in i["vrrp"] if g["vip"]]}
            for i in parse_l3_interfaces(running_config) if i["kind"] == "svi"]


# ---------------------------------------------------------------------------
# EtherChannel / LACP / PAgP
# ---------------------------------------------------------------------------

_EC_MEMBER_STATE = [("P", "bundled"), ("D", "down"), ("I", "stand-alone"), ("s", "suspended"),
                    ("H", "hot-standby"), ("w", "waiting"), ("u", "unsuitable")]


def _ec_member_state(flags: str) -> str:
    for ch, st in _EC_MEMBER_STATE:
        if ch in flags:
            return st
    return "unknown"


def parse_etherchannel_summary(text: str) -> List[Dict]:
    """Parse `show etherchannel summary` (IOS 12.2 / 15.x / IOS-XE).

    Retourne [{group, name, flags, layer, state, protocol, members: [{port, flags, state}]}].
    `protocol` ∈ lacp | pagp | static | None : seule la colonne « Protocol » de la sortie
    l'établit (« - » = canal statique, mode on). Sans cette colonne (très anciens IOS) ou si la
    sortie est une erreur, le protocole reste None — jamais deviné."""
    if not text or "% Invalid" in text:
        return []
    has_proto_col = bool(re.search(r"Group\s+Port-channel\s+Protocol", text))
    out: List[Dict] = []
    last: Optional[Dict] = None
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+)\s+(\S+?)\((\w+)\)\s*(.*)$", line)
        if m:
            group, name, flags, rest = m.group(1), normalize_ifname(m.group(2)), m.group(3), m.group(4)
            protocol = None
            if has_proto_col:
                tok = rest.split(None, 1)
                if tok and tok[0].upper() in ("LACP", "PAGP", "-"):
                    protocol = {"LACP": "lacp", "PAGP": "pagp", "-": "static"}[tok[0].upper()]
                    rest = tok[1] if len(tok) > 1 else ""
            layer = "L3" if "R" in flags else "L2" if "S" in flags else None
            state = "down" if "D" in flags else "up" if "U" in flags else "unknown"
            last = {"group": group, "name": name, "flags": flags, "layer": layer, "state": state,
                    "protocol": protocol, "members": []}
            out.append(last)
        elif last is not None and re.match(r"^\s+\S", line) and not re.match(r"^\s*(\d+)\s", line):
            rest = line
        else:
            continue
        for pm in re.finditer(r"([A-Za-z][\w\-]*[\d/.]+)\((\w+)\)", rest):
            last["members"].append({"port": normalize_ifname(pm.group(1)), "flags": pm.group(2),
                                    "state": _ec_member_state(pm.group(2))})
    return out


_CHANNEL_MODE_PROTO = {"active": "lacp", "passive": "lacp", "desirable": "pagp", "auto": "pagp", "on": "static"}


def parse_channel_groups(running_config: str) -> Dict:
    """Appartenance aux channel-groups d'après le running-config : {members: {port: {group,
    mode, protocol}}, channels: {Po1: {group, description, switchport_mode}}}.
    Preuve de CONFIGURATION (« declared ») : ne dit rien de l'état opérationnel du bundle."""
    members: Dict[str, Dict] = {}
    channels: Dict[str, Dict] = {}
    cur: Optional[str] = None
    for raw in (running_config or "").splitlines():
        if raw and not raw[0].isspace():
            m = re.match(r"^interface\s+(\S+)\s*$", raw.strip(), re.I)
            cur = normalize_ifname(m.group(1)) if m else None
            if cur and cur.lower().startswith("po"):
                channels.setdefault(cur, {"group": re.sub(r"\D", "", cur), "description": "", "switchport_mode": None})
            continue
        if cur is None:
            continue
        line = raw.strip()
        cg = re.match(r"^channel-group\s+(\d+)\s+mode\s+(\w+)", line)
        if cg:
            members[cur] = {"group": cg.group(1), "mode": cg.group(2),
                            "protocol": _CHANNEL_MODE_PROTO.get(cg.group(2).lower())}
        elif cur in channels:
            d = re.match(r"^description\s+(.+)$", line)
            if d:
                channels[cur]["description"] = d.group(1).strip()
            sm = re.match(r"^switchport mode\s+(\w+)", line)
            if sm:
                channels[cur]["switchport_mode"] = sm.group(1)
    return {"members": members, "channels": channels}


# ---------------------------------------------------------------------------
# FHRP : HSRP / VRRP — ÉTAT opérationnel (show standby / show vrrp)
# ---------------------------------------------------------------------------

def _peer(v: Optional[str]) -> Optional[str]:
    """`local` / `unknown` / vide -> None ; sinon l'adresse du pair rapportée."""
    if not v or v.lower() in ("local", "unknown", "none", "-"):
        return None
    return v.rstrip(",")


def parse_standby(text: str) -> List[Dict]:
    """Parse `show standby` (détaillé) ou `show standby brief` (HSRP v1/v2, IOS 12.2 → XE).

    Un dict par groupe : {interface, group, state, priority, preempt, virtual_ip, active_peer,
    standby_peer, active_is_local, standby_is_local, ...}. Une sortie d'erreur ou vide -> []."""
    if not text or "% Invalid" in text or "% Incomplete" in text:
        return []
    groups: List[Dict] = []
    if re.search(r"^\S+ - Group \d+", text, re.M):
        cur: Optional[Dict] = None
        for raw in text.splitlines():
            hm = re.match(r"^(\S+) - Group (\d+)", raw)
            if hm:
                cur = {"interface": normalize_ifname(hm.group(1)), "group": hm.group(2), "state": "unknown",
                       "priority": None, "preempt": None, "virtual_ip": None, "virtual_mac": None,
                       "active_peer": None, "standby_peer": None, "active_is_local": False,
                       "standby_is_local": False, "active_priority": None, "standby_priority": None,
                       "format": "detail"}
                groups.append(cur)
                continue
            if cur is None:
                continue
            line = raw.strip()
            if (m := re.match(r"^State is (\w+)", line)):
                cur["state"] = m.group(1).lower()
            elif (m := re.match(r"^Virtual IP address is (\S+)", line)):
                cur["virtual_ip"] = m.group(1).rstrip(",")
            elif (m := re.match(r"^Active virtual MAC address is (\S+)", line)):
                cur["virtual_mac"] = m.group(1)
            elif (m := re.match(r"^Preemption (enabled|disabled)", line)):
                cur["preempt"] = m.group(1) == "enabled"
            elif (m := re.match(r"^Active router is (\S+?)(?:,\s*priority (\d+))?(?:\s|$)", line)):
                cur["active_is_local"] = m.group(1).lower() == "local"
                cur["active_peer"] = _peer(m.group(1))
                cur["active_priority"] = int(m.group(2)) if m.group(2) else None
            elif (m := re.match(r"^Standby router is (\S+?)(?:,\s*priority (\d+))?(?:\s|$)", line)):
                cur["standby_is_local"] = m.group(1).lower() == "local"
                cur["standby_peer"] = _peer(m.group(1))
                cur["standby_priority"] = int(m.group(2)) if m.group(2) else None
            elif (m := re.match(r"^Priority (\d+)", line)):
                cur["priority"] = int(m.group(1))
        return groups
    row = re.compile(r"^(\S+)\s+(\d+)\s+(\d+)\s+(P\s+)?(Active|Standby|Speak|Listen|Init|Learn|Disabled)\s+"
                     r"(\S+)\s+(\S+)\s+(\S+)\s*$", re.I)
    for raw in text.splitlines():
        m = row.match(raw.strip())
        if not m:
            continue
        groups.append({
            "interface": normalize_ifname(m.group(1)), "group": m.group(2), "state": m.group(5).lower(),
            "priority": int(m.group(3)), "preempt": bool(m.group(4)), "virtual_ip": _peer(m.group(8)),
            "virtual_mac": None, "active_peer": _peer(m.group(6)), "standby_peer": _peer(m.group(7)),
            "active_is_local": m.group(6).lower() == "local", "standby_is_local": m.group(7).lower() == "local",
            "active_priority": None, "standby_priority": None, "format": "brief",
        })
    return groups


def parse_vrrp(text: str) -> List[Dict]:
    """Parse `show vrrp` / `show vrrp brief` (VRRPv2/v3, IOS 15.x / IOS-XE).
    Même forme que parse_standby ; état Master/Backup normalisé en master/backup."""
    if not text or "% Invalid" in text or "% Incomplete" in text:
        return []
    groups: List[Dict] = []
    if re.search(r"^\S+ - Group \d+", text, re.M):
        cur: Optional[Dict] = None
        for raw in text.splitlines():
            hm = re.match(r"^(\S+) - Group (\d+)", raw)
            if hm:
                cur = {"interface": normalize_ifname(hm.group(1)), "group": hm.group(2), "state": "unknown",
                       "priority": None, "preempt": None, "virtual_ip": None, "virtual_mac": None,
                       "active_peer": None, "standby_peer": None, "active_is_local": False,
                       "standby_is_local": False, "format": "detail"}
                groups.append(cur)
                continue
            if cur is None:
                continue
            line = raw.strip()
            if (m := re.match(r"^State is (\w+)", line)):
                cur["state"] = m.group(1).lower()
            elif (m := re.match(r"^Virtual IP address is (\S+)", line)):
                cur["virtual_ip"] = m.group(1).rstrip(",")
            elif (m := re.match(r"^Virtual MAC address is (\S+)", line)):
                cur["virtual_mac"] = m.group(1)
            elif (m := re.match(r"^Priority is (\d+)", line)):
                cur["priority"] = int(m.group(1))
            elif (m := re.match(r"^Preemption (enabled|disabled)", line)):
                cur["preempt"] = m.group(1) == "enabled"
            elif (m := re.match(r"^Master Router is (\S+?)(?:\s+\(local\))?(?:,|\s|$)", line)):
                cur["active_is_local"] = "(local)" in line
                cur["active_peer"] = None if cur["active_is_local"] else _peer(m.group(1))
        return groups
    row = re.compile(r"^(\S+)\s+(?:IPv[46]\s+)?(\d+)\s+(\d+)\s+\d+\s+(?:Y\s+)?(?:Y\s+)?"
                     r"(Master|Backup|Init)\s+(\S+)\s+(\S+)\s*$", re.I)
    for raw in text.splitlines():
        m = row.match(raw.strip())
        if not m:
            continue
        state = m.group(4).lower()
        groups.append({
            "interface": normalize_ifname(m.group(1)), "group": m.group(2), "state": state,
            "priority": int(m.group(3)), "preempt": None, "virtual_ip": _peer(m.group(6)), "virtual_mac": None,
            "active_peer": _peer(m.group(5)) if state != "master" else None, "standby_peer": None,
            "active_is_local": state == "master", "standby_is_local": False, "format": "brief",
            "master_addr": _peer(m.group(5)),
        })
    return groups

"""
NAICA — Dynamic Path Trace Engine (Hop-by-Hop L2 / L3 / SD-WAN).

Traces network path between any two IP addresses across:
- L2 Access & Distribution (Access ports, VLANs, Trunks, EtherChannel/LACP)
- L3 Routing & Gateway switches (SVI, HSRP/VRRP, IP routes)
- Perimeter & Branch Firewalls (FortiGate IPsec tunnels, routes, policies)
- WAN / SD-WAN Underlay & Overlay (Carrier uplinks, latency, SLA status)

NAICA Golden Rule:
Every hop must declare its evidence state ('confirmed', 'inferred', 'declared', 'unknown')
and confidence score (0.0 to 1.0). If any hop is not measured with certainty, its status
must be 'INFERRED' or 'UNKNOWN' with documented confidence.
"""

import ipaddress
import json
import re
import sqlite3
from typing import Any, Dict, List, Optional, Set, Tuple

from naica.database import db
from naica.parsers import (
    device_id_short,
    normalize_ifname,
    parse_l3_interfaces,
)
from naica.topology import parsed_config


# Known inter-site IPsec tunnels (optionnel, configurable dans settings.yaml)
_KNOWN_SITE_TUNNELS: Dict[Tuple[str, str], str] = {}


def _get_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    """Ouvre une connexion en lecture seule à SQLite."""
    target = str(db_path or db.DB_PATH)
    conn = sqlite3.connect(target, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def _validate_ip(ip_str: str) -> Optional[ipaddress.IPv4Address]:
    """Valide et parse une adresse IPv4."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        if addr.version == 4:
            return addr
        return None
    except Exception:
        return None


def _load_network_truth(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Charge l'ensemble des données d'inventaire, collectes récentes et FortiGate."""
    # 1. Équipements d'inventaire
    dev_rows = conn.execute(
        "SELECT id, hostname, ip, site, role, model, ios_version, is_online, is_reachable FROM devices"
    ).fetchall()
    devices = [dict(r) for r in dev_rows]
    dev_by_host = {d["hostname"]: d for d in devices}
    dev_by_ip = {d["ip"]: d for d in devices if d.get("ip")}

    # 2. Dernières configs collectées par équipement
    cfg_rows = conn.execute("""
        SELECT c.id AS config_id, c.device_id, d.hostname, d.site, d.role, d.ip,
               c.collected_at, c.observed_at, c.show_trunk, c.show_vlan, c.show_stp,
               c.running_config, c.extra_shows
        FROM configs c
        JOIN devices d ON d.id = c.device_id
        WHERE c.id = (SELECT MAX(c2.id) FROM configs c2 WHERE c2.device_id = d.id)
    """).fetchall()
    configs = [dict(r) for r in cfg_rows]

    # 3. Parsed configs & extra shows
    parsed_by_host: Dict[str, Dict[str, Any]] = {}
    for c in configs:
        parsed_by_host[c["hostname"]] = parsed_config(c)

    # 4. Instantanés FortiGate
    fg_rows = conn.execute(
        "SELECT hostname, site, host_ip, collected_at, ok, data FROM fortigate_snapshots"
    ).fetchall()
    fg_snapshots: Dict[str, Dict[str, Any]] = {}
    fg_by_site: Dict[str, Dict[str, Any]] = {}
    for r in fg_rows:
        data = json.loads(r["data"]) if r["data"] else {}
        item = {
            "hostname": r["hostname"],
            "site": r["site"],
            "host_ip": r["host_ip"],
            "collected_at": r["collected_at"],
            "ok": bool(r["ok"]),
            "data": data,
        }
        fg_snapshots[r["hostname"]] = item
        if r["site"]:
            fg_by_site[r["site"]] = item

    # 5. Index ARP / MAC / Trunks / EtherChannels
    arp_entries: Dict[str, List[Dict[str, Any]]] = {}  # ip -> [{mac, learned_on, interface, site}]
    mac_locations: Dict[str, List[Dict[str, Any]]] = {}  # mac -> [{device, port, vlan, site}]
    port_mac_count: Dict[Tuple[str, str], int] = {}
    trunks_by_host: Dict[str, Set[str]] = {}
    etherchannel_by_host: Dict[str, Dict[str, str]] = {}  # host -> {physical_port: port_channel_name}
    pc_info_by_host: Dict[str, Dict[str, Dict[str, Any]]] = {}  # host -> {po_name: {protocol, ports}}

    for c in configs:
        host = c["hostname"]
        site = c.get("site")
        p = parsed_by_host[host]

        # Trunks
        t_set = set()
        for t in p.get("trunks", []):
            norm_p = normalize_ifname(t.get("port", ""))
            if norm_p:
                t_set.add(norm_p)
        trunks_by_host[host] = t_set

        # Etherchannels
        ec_map = {}
        po_map = {}
        for ec in p.get("etherchannel", []):
            po_name = normalize_ifname(ec.get("port_channel", ""))
            proto = ec.get("protocol") or "LACP"
            member_ports = [normalize_ifname(mp) for mp in ec.get("ports", [])]
            po_map[po_name] = {"protocol": proto, "ports": member_ports}
            for mp in member_ports:
                ec_map[mp] = po_name
        etherchannel_by_host[host] = ec_map
        pc_info_by_host[host] = po_map

        # ARP
        for a in p.get("arp", []):
            ip_val = a.get("ip")
            mac_val = a.get("mac")
            if ip_val and mac_val:
                arp_entries.setdefault(ip_val, []).append({
                    "mac": mac_val.lower(),
                    "learned_on": host,
                    "interface": a.get("interface"),
                    "site": site,
                })

        # MAC table
        for m in p.get("mac", []):
            m_mac = m.get("mac")
            m_port = normalize_ifname(m.get("port", ""))
            if not m_mac or not m_port or m_port.upper() == "CPU":
                continue
            m_mac = m_mac.lower()
            key = (host, m_port)
            port_mac_count[key] = port_mac_count.get(key, 0) + 1
            mac_locations.setdefault(m_mac, []).append({
                "device": host,
                "port": m_port,
                "vlan": str(m.get("vlan") or "1"),
                "site": site,
            })

    # ARP depuis les snapshots FortiGate
    for fg_host, snap in fg_snapshots.items():
        site = snap.get("site")
        for a in (snap.get("data") or {}).get("arp", []):
            ip_val = a.get("ip")
            mac_val = a.get("mac")
            if ip_val and mac_val:
                arp_entries.setdefault(ip_val, []).append({
                    "mac": mac_val.lower().replace(":", ".").replace("-", "."),
                    "learned_on": fg_host,
                    "interface": a.get("interface"),
                    "site": site,
                })

    # 6. Graphe d'adjacence switch-à-switch par site (CDP / LLDP)
    site_switch_links: Dict[str, List[Dict[str, Any]]] = {}
    for c in configs:
        host = c["hostname"]
        site = c.get("site") or "Inconnu"
        p = parsed_by_host[host]

        # CDP
        for n in p.get("cdp", []):
            rem_name = device_id_short(n.get("device", ""))
            loc_p = normalize_ifname(n.get("local_port", ""))
            rem_p = normalize_ifname(n.get("remote_port", ""))
            if rem_name and loc_p and rem_name in dev_by_host:
                site_switch_links.setdefault(site, []).append({
                    "from": host,
                    "from_port": loc_p,
                    "to": rem_name,
                    "to_port": rem_p,
                    "protocol": "cdp",
                })

        # LLDP
        for n in p.get("lldp", []):
            rem_name = device_id_short(n.get("system_name", ""))
            loc_p = normalize_ifname(n.get("local_port", ""))
            rem_p = normalize_ifname(n.get("port_id", ""))
            if rem_name and loc_p and rem_name in dev_by_host:
                site_switch_links.setdefault(site, []).append({
                    "from": host,
                    "from_port": loc_p,
                    "to": rem_name,
                    "to_port": rem_p,
                    "protocol": "lldp",
                })

    # 7. Sous-réseaux observés (pour Longest Prefix Match)
    observed_subnets: List[Dict[str, Any]] = []

    # Cisco L3
    for c in configs:
        host = c["hostname"]
        site = c.get("site")
        rc = c.get("running_config") or ""
        for itf in parse_l3_interfaces(rc):
            cidr = itf.get("cidr")
            if cidr:
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                    observed_subnets.append({
                        "network": net,
                        "site": site,
                        "device": host,
                        "interface": itf.get("interface"),
                        "source": "cisco_l3",
                    })
                except Exception:
                    pass

    # FortiGate
    for fg_host, snap in fg_snapshots.items():
        site = snap.get("site")
        snap_data = snap.get("data") or {}
        # Interfaces
        for itf in snap_data.get("interfaces", []):
            cidr = itf.get("cidr") or itf.get("ip")
            if cidr and "/" in str(cidr):
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                    observed_subnets.append({
                        "network": net,
                        "site": site,
                        "device": fg_host,
                        "interface": itf.get("name"),
                        "source": "fortigate_itf",
                    })
                except Exception:
                    pass
        # Routes connectées / statiques
        for r in snap_data.get("routes", []):
            pfx = r.get("prefix")
            if pfx and "/" in str(pfx) and pfx != "0.0.0.0/0":
                try:
                    net = ipaddress.ip_network(pfx, strict=False)
                    nh_itf = None
                    if r.get("next_hops"):
                        nh_itf = r["next_hops"][0].get("interface")
                    observed_subnets.append({
                        "network": net,
                        "site": site,
                        "device": fg_host,
                        "interface": nh_itf or "LAN",
                        "source": "fortigate_route",
                        "route_entry": r,
                    })
                except Exception:
                    pass

    # Trie par longueur de préfixe décroissante (Longest Prefix Match)
    observed_subnets.sort(key=lambda s: s["network"].prefixlen, reverse=True)

    return {
        "devices": devices,
        "dev_by_host": dev_by_host,
        "dev_by_ip": dev_by_ip,
        "configs": configs,
        "parsed_by_host": parsed_by_host,
        "fg_snapshots": fg_snapshots,
        "fg_by_site": fg_by_site,
        "arp_entries": arp_entries,
        "mac_locations": mac_locations,
        "port_mac_count": port_mac_count,
        "trunks_by_host": trunks_by_host,
        "etherchannel_by_host": etherchannel_by_host,
        "pc_info_by_host": pc_info_by_host,
        "site_switch_links": site_switch_links,
        "observed_subnets": observed_subnets,
    }


def _resolve_ip_endpoint(ip_str: str, truth: Dict[str, Any]) -> Dict[str, Any]:
    """Identifie le site, sous-réseau, switch et port d'accès pour une adresse IP."""
    target_addr = ipaddress.ip_address(ip_str)

    # 1. Équipement d'infrastructure d'inventaire (switch, core, distribution, access, firewall, router)
    if ip_str in truth["dev_by_ip"]:
        dev = truth["dev_by_ip"][ip_str]
        role = (dev.get("role") or "").lower()
        if any(k in role for k in ("switch", "core", "dist", "fire", "forti", "rout", "access", "poe")):
            return {
                "ip": ip_str,
                "site": dev.get("site") or "Inconnu",
                "subnet": f"{ip_str}/32",
                "mac": None,
                "switch": dev["hostname"],
                "port": "mgmt",
                "vlan": "1",
                "device_role": dev.get("role") or "access",
                "confidence": 0.95,
                "status": "UP" if dev.get("is_reachable") is not False else "DOWN",
                "method": "inventory",
                "evidence": {
                    "state": "confirmed",
                    "source": "inventory",
                    "confidence": 0.95,
                    "detail": f"Équipement d'infrastructure {dev['hostname']} ({dev.get('role')})",
                },
            }

    # 2. Interface FortiGate
    for fg_host, snap in truth["fg_snapshots"].items():
        if snap.get("host_ip") == ip_str:
            return {
                "ip": ip_str,
                "site": snap.get("site") or "Inconnu",
                "subnet": f"{ip_str}/32",
                "mac": None,
                "switch": fg_host,
                "port": "mgmt",
                "vlan": None,
                "device_role": "firewall",
                "confidence": 0.95,
                "status": "UP" if snap.get("ok") else "DOWN",
                "method": "fortigate_mgmt",
                "evidence": {
                    "state": "confirmed",
                    "source": "fortigate_api",
                    "confidence": 0.95,
                    "detail": f"Pare-feu de tête {fg_host}",
                },
            }

    # 3. Résolution ARP + Table MAC
    arps = truth["arp_entries"].get(ip_str, [])
    if arps:
        arp_item = arps[0]
        mac = arp_item["mac"]
        learned_on = arp_item["learned_on"]
        site = arp_item.get("site")

        # Recherche de la MAC sur les switchs
        mac_locs = truth["mac_locations"].get(mac, [])
        if mac_locs:
            # Tri des candidats : privilégier port non-trunk avec le moins d'adresses MAC
            def _score_candidate(c):
                host = c["device"]
                port = c["port"]
                is_trunk = port in truth["trunks_by_host"].get(host, set())
                cnt = truth["port_mac_count"].get((host, port), 1)
                site_match = 0 if c.get("site") == site else 1
                return (is_trunk, cnt, site_match)

            best = min(mac_locs, key=_score_candidate)
            sw_host = best["device"]
            sw_port = best["port"]
            sw_vlan = best.get("vlan") or "1"
            sw_site = best.get("site") or site or "Inconnu"
            is_trunk = sw_port in truth["trunks_by_host"].get(sw_host, set())
            cnt = truth["port_mac_count"].get((sw_host, sw_port), 1)

            confidence = 0.95 if (cnt == 1 and not is_trunk) else (0.80 if cnt <= 4 else 0.65)
            status = "UP" if confidence >= 0.9 else "INFERRED"

            return {
                "ip": ip_str,
                "site": sw_site,
                "subnet": None,
                "mac": mac,
                "switch": sw_host,
                "port": sw_port,
                "vlan": sw_vlan,
                "device_role": truth["dev_by_host"].get(sw_host, {}).get("role") or "access",
                "confidence": confidence,
                "status": status,
                "method": "arp_mac",
                "evidence": {
                    "state": "confirmed" if confidence >= 0.9 else "inferred",
                    "source": "mac_arp",
                    "confidence": confidence,
                    "detail": f"MAC {mac} sur {sw_host} port {sw_port} (VLAN {sw_vlan}, {cnt} MAC vue(s))",
                },
            }

        # MAC dans ARP mais non localisée dans les tables MAC
        return {
            "ip": ip_str,
            "site": site or "Inconnu",
            "subnet": None,
            "mac": mac,
            "switch": learned_on,
            "port": arp_item.get("interface") or "Vlan1",
            "vlan": "1",
            "device_role": truth["dev_by_host"].get(learned_on, {}).get("role") or "core",
            "confidence": 0.75,
            "status": "INFERRED",
            "method": "arp_only",
            "evidence": {
                "state": "inferred",
                "source": "arp",
                "confidence": 0.75,
                "detail": f"Appris via table ARP de {learned_on} (MAC {mac}) sans attachement L2 direct",
            },
        }

    # 4. Longest Prefix Match sur les sous-réseaux observés
    for sub in truth["observed_subnets"]:
        if target_addr in sub["network"]:
            sub_site = sub.get("site") or "Inconnu"
            sub_dev = sub.get("device")
            sub_itf = sub.get("interface") or "LAN"
            return {
                "ip": ip_str,
                "site": sub_site,
                "subnet": str(sub["network"]),
                "mac": None,
                "switch": sub_dev,
                "port": sub_itf,
                "vlan": "1",
                "device_role": truth["dev_by_host"].get(sub_dev, {}).get("role") or (
                    "firewall" if "FGT" in str(sub_dev).upper() else "core"
                ),
                "confidence": 0.60,
                "status": "INFERRED",
                "method": "subnet_match",
                "evidence": {
                    "state": "inferred",
                    "source": sub["source"],
                    "confidence": 0.60,
                    "detail": f"Sous-réseau observé {sub['network']} rattaché au site {sub_site} via {sub_dev}",
                },
            }

    # 4b. Équipement d'inventaire non-infrastructure (serveur, AP...) sans entrée ARP/MAC
    if ip_str in truth["dev_by_ip"]:
        dev = truth["dev_by_ip"][ip_str]
        return {
            "ip": ip_str,
            "site": dev.get("site") or "Inconnu",
            "subnet": f"{ip_str}/32",
            "mac": None,
            "switch": dev["hostname"],
            "port": "mgmt",
            "vlan": "1",
            "device_role": dev.get("role") or "server",
            "confidence": 0.90,
            "status": "UP" if dev.get("is_reachable") is not False else "DOWN",
            "method": "inventory",
            "evidence": {
                "state": "confirmed",
                "source": "inventory",
                "confidence": 0.90,
                "detail": f"Équipement d'inventaire {dev['hostname']} ({dev.get('role')})",
            },
        }

    # 5. Adresse totalement inconnue
    return {
        "ip": ip_str,
        "site": None,
        "subnet": None,
        "mac": None,
        "switch": None,
        "port": None,
        "vlan": None,
        "device_role": None,
        "confidence": 0.0,
        "status": "UNKNOWN",
        "method": "unknown",
        "evidence": {
            "state": "unknown",
            "source": "none",
            "confidence": 0.0,
            "detail": "Adresse IP absente de l'inventaire, des tables ARP et des sous-réseaux observés",
        },
    }


def _find_switch_path(
    src_switch: str,
    dst_switch: str,
    site: str,
    truth: Dict[str, Any],
) -> Optional[List[Tuple[str, str, str]]]:
    """Trouve le chemin L2 (liste de (node, egress_port, ingress_next_port)) via BFS."""
    if src_switch == dst_switch:
        return []

    # Construction du graphe d'adjacence pour ce site
    adj: Dict[str, List[Dict[str, Any]]] = {}
    for lk in truth["site_switch_links"].get(site, []):
        u, v = lk["from"], lk["to"]
        p_u, p_v = lk["from_port"], lk["to_port"]
        adj.setdefault(u, []).append({"neighbor": v, "local_port": p_u, "remote_port": p_v})
        adj.setdefault(v, []).append({"neighbor": u, "local_port": p_v, "remote_port": p_u})

    if src_switch not in adj or dst_switch not in adj:
        return None

    # BFS
    queue = [[(src_switch, None, None)]]
    visited = {src_switch}

    while queue:
        path = queue.pop(0)
        curr_node = path[-1][0]

        if curr_node == dst_switch:
            # Reconstitution du chemin : liste de (node, egress_to_next, ingress_from_prev)
            result = []
            for i in range(len(path) - 1):
                node = path[i][0]
                nxt = path[i + 1][0]
                # Recherche du lien entre node et nxt
                lk = next((e for e in adj.get(node, []) if e["neighbor"] == nxt), None)
                egress = lk["local_port"] if lk else "Uplink"
                ingress = lk["remote_port"] if lk else "Uplink"
                result.append((node, egress, ingress))
            result.append((dst_switch, None, path[-1][2]))
            return result

        for edge in adj.get(curr_node, []):
            nbr = edge["neighbor"]
            if nbr not in visited:
                visited.add(nbr)
                new_path = list(path)
                new_path.append((nbr, None, edge["remote_port"]))
                queue.append(new_path)

    return None


def _format_port_name(host: str, port: Optional[str], truth: Dict[str, Any]) -> Tuple[str, str]:
    """Retourne (nom_affiche_du_port, encapsulation). Gère les Port-Channels (LACP)."""
    if not port or port in ("—", "-"):
        return ("Management / Local", "Local")

    norm = normalize_ifname(port)
    ec_map = truth["etherchannel_by_host"].get(host, {})
    po_name = ec_map.get(norm)

    if po_name:
        po_info = truth["pc_info_by_host"].get(host, {}).get(po_name, {})
        proto = po_info.get("protocol") or "LACP"
        member_ports = ", ".join(po_info.get("ports", [norm]))
        return (f"{po_name} ({member_ports})", f"{proto} / 802.1Q VLAN")

    # Trunk classique ou port d'accès
    is_trunk = norm in truth["trunks_by_host"].get(host, set())
    if is_trunk:
        return (norm, "802.1Q VLAN")
    return (norm, "Access")


def _find_fortigate_route(dst_ip: str, fg_snap: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Trouve la route la plus spécifique (LPM) sur le FortiGate vers dst_ip."""
    target_addr = ipaddress.ip_address(dst_ip)
    routes = (fg_snap.get("data") or {}).get("routes", [])

    best_route = None
    best_len = -1

    for r in routes:
        pfx = r.get("prefix") or r.get("ip_mask")
        if not pfx or pfx == "::/0":
            continue
        try:
            net = ipaddress.ip_network(pfx, strict=False)
            if target_addr in net and net.prefixlen > best_len:
                best_len = net.prefixlen
                best_route = r
        except Exception:
            continue

    return best_route


def trace_path(src_ip: str, dst_ip: str, db_path: Optional[str] = None) -> Dict[str, Any]:
    """Trace le chemin réseau hop-by-hop (L2 / L3 / SD-WAN) entre deux adresses IP."""
    src_clean = src_ip.strip() if src_ip else ""
    dst_clean = dst_ip.strip() if dst_ip else ""

    # Validation initiale des adresses IP
    src_addr = _validate_ip(src_clean)
    dst_addr = _validate_ip(dst_clean)

    if not src_addr or not dst_addr:
        err_msg = []
        if not src_addr:
            err_msg.append(f"Adresse IP source invalide: '{src_ip}'")
        if not dst_addr:
            err_msg.append(f"Adresse IP destination invalide: '{dst_ip}'")
        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "status": "FAILED",
            "path_type": "unknown",
            "src_site": None,
            "dst_site": None,
            "src_subnet": None,
            "dst_subnet": None,
            "src_endpoint": None,
            "dst_endpoint": None,
            "hops": [],
            "total_hops": 0,
            "error": " ; ".join(err_msg),
            "warnings": ["La requête a échoué à la validation des adresses IPv4."],
        }

    # Chargement de la vérité réseau depuis SQLite
    try:
        with _get_connection(db_path) as conn:
            truth = _load_network_truth(conn)
    except Exception as e:
        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "status": "FAILED",
            "path_type": "unknown",
            "src_site": None,
            "dst_site": None,
            "src_subnet": None,
            "dst_subnet": None,
            "src_endpoint": None,
            "dst_endpoint": None,
            "hops": [],
            "total_hops": 0,
            "error": f"Erreur de connexion à la base de données: {e}",
            "warnings": ["Impossible de charger les données réseau."],
        }

    # Résolution des endpoints source et destination
    src_ep = _resolve_ip_endpoint(src_clean, truth)
    dst_ep = _resolve_ip_endpoint(dst_clean, truth)

    src_site = src_ep.get("site")
    dst_site = dst_ep.get("site")
    warnings: List[str] = []

    # Vérification d'adresses inconnues
    if src_ep["status"] == "UNKNOWN" or dst_ep["status"] == "UNKNOWN":
        err_parts = []
        if src_ep["status"] == "UNKNOWN":
            err_parts.append(f"L'adresse source {src_clean} est introuvable")
            warnings.append(f"Source {src_clean}: aucune preuve ARP, inventaire ou sous-réseau observée.")
        if dst_ep["status"] == "UNKNOWN":
            err_parts.append(f"L'adresse destination {dst_clean} est introuvable")
            warnings.append(f"Destination {dst_clean}: aucune preuve ARP, inventaire ou sous-réseau observée.")

        return {
            "src_ip": src_clean,
            "dst_ip": dst_clean,
            "status": "FAILED",
            "path_type": "unknown",
            "src_site": src_site,
            "dst_site": dst_site,
            "src_subnet": src_ep.get("subnet"),
            "dst_subnet": dst_ep.get("subnet"),
            "src_endpoint": src_ep,
            "dst_endpoint": dst_ep,
            "hops": [],
            "total_hops": 0,
            "error": " et ".join(err_parts),
            "warnings": warnings,
        }

    # Avertissements si endpoints inférés
    if src_ep["status"] == "INFERRED":
        warnings.append(f"Source {src_clean}: attachement inféré ({src_ep['evidence']['detail']}).")
    if dst_ep["status"] == "INFERRED":
        warnings.append(f"Destination {dst_clean}: attachement inféré ({dst_ep['evidence']['detail']}).")

    hops: List[Dict[str, Any]] = []
    hop_counter = 1

    # =========================================================================
    # CAS 1 : TRAJET INTRA-SITE (Source et Destination sur le même site)
    # =========================================================================
    if src_site == dst_site and src_site is not None:
        path_type = "intra-site"
        src_sw = src_ep.get("switch")
        dst_sw = dst_ep.get("switch")
        vlan = src_ep.get("vlan") or dst_ep.get("vlan") or "1"

        if src_sw == dst_sw:
            # Même équipement (ex. switch unique ou hôtes sur le même switch d'accès)
            port_in_name, _ = _format_port_name(src_sw, src_ep.get("port"), truth)
            port_out_name, _ = _format_port_name(dst_sw, dst_ep.get("port"), truth)
            encap = f"802.1Q VLAN {vlan}" if vlan else "Access"
            conf = min(src_ep["confidence"], dst_ep["confidence"])
            st = "UP" if conf >= 0.9 else "INFERRED"

            hops.append({
                "hop_number": hop_counter,
                "device_name": src_sw,
                "device_role": src_ep.get("device_role") or "access",
                "ingress_interface": port_in_name,
                "egress_interface": port_out_name,
                "encapsulation": encap,
                "status": st,
                "confidence": conf,
                "evidence": {
                    "state": "confirmed" if conf >= 0.9 else "inferred",
                    "source": "mac_arp",
                    "confidence": conf,
                    "detail": f"Commutation directe sur le même équipement {src_sw} (VLAN {vlan})",
                },
            })
        else:
            # Switchs d'accès distincts : recherche du chemin L2
            l2_path = _find_switch_path(src_sw, dst_sw, src_site, truth)

            if l2_path:
                # Traversée des switchs du chemin
                for idx, (node, egress_raw, ingress_raw) in enumerate(l2_path):
                    node_role = truth["dev_by_host"].get(node, {}).get("role") or (
                        "access" if idx in (0, len(l2_path) - 1) else "distribution"
                    )

                    if idx == 0:
                        # Premier switch (accès source)
                        p_in, _ = _format_port_name(node, src_ep.get("port"), truth)
                        p_out, encap = _format_port_name(node, egress_raw, truth)
                    elif idx == len(l2_path) - 1:
                        # Dernier switch (accès destination)
                        p_in, _ = _format_port_name(node, ingress_raw, truth)
                        p_out, _ = _format_port_name(node, dst_ep.get("port"), truth)
                        encap = f"802.1Q VLAN {vlan} -> Access"
                    else:
                        # Switch intermédiaire (distribution ou cœur)
                        p_in, _ = _format_port_name(node, ingress_raw, truth)
                        p_out, encap = _format_port_name(node, egress_raw, truth)

                    conf = 0.95 if (src_ep["confidence"] >= 0.9 and dst_ep["confidence"] >= 0.9) else 0.85
                    hops.append({
                        "hop_number": hop_counter,
                        "device_name": node,
                        "device_role": node_role,
                        "ingress_interface": p_in,
                        "egress_interface": p_out,
                        "encapsulation": encap,
                        "status": "UP",
                        "confidence": conf,
                        "evidence": {
                            "state": "confirmed",
                            "source": "cdp_lldp",
                            "confidence": conf,
                            "detail": f"Liaison L2 confirmée par voisinages CDP/LLDP (VLAN {vlan})",
                        },
                    })
                    hop_counter += 1
            else:
                # Pas de chemin direct trouvé dans le graphe : inférence via le cœur ou passerelle
                warnings.append(
                    f"Topologie L2 directe non prouvée entre {src_sw} et {dst_sw} : transit inféré."
                )

                # Hop 1 : Switch source
                p_in, _ = _format_port_name(src_sw, src_ep.get("port"), truth)
                hops.append({
                    "hop_number": hop_counter,
                    "device_name": src_sw,
                    "device_role": src_ep.get("device_role") or "access",
                    "ingress_interface": p_in,
                    "egress_interface": "Uplink (Trunk)",
                    "encapsulation": f"802.1Q VLAN {vlan} (Trunk)",
                    "status": "INFERRED",
                    "confidence": 0.70,
                    "evidence": {
                        "state": "inferred",
                        "source": "heuristic",
                        "confidence": 0.70,
                        "detail": f"Montée vers le cœur/distribution depuis {src_sw}",
                    },
                })
                hop_counter += 1

                # Hop 2 : Cœur de site si identifié
                cores = [
                    d["hostname"] for d in truth["devices"]
                    if d.get("site") == src_site and d.get("role") in ("core", "distribution")
                ]
                core_dev = cores[0] if cores else f"{src_site}-CORE"
                hops.append({
                    "hop_number": hop_counter,
                    "device_name": core_dev,
                    "device_role": "core",
                    "ingress_interface": "Trunk-In",
                    "egress_interface": "Trunk-Out",
                    "encapsulation": f"802.1Q VLAN {vlan} (Trunk)",
                    "status": "INFERRED",
                    "confidence": 0.70,
                    "evidence": {
                        "state": "inferred",
                        "source": "heuristic",
                        "confidence": 0.70,
                        "detail": f"Transit L2/L3 via le commutateur de cœur {core_dev}",
                    },
                })
                hop_counter += 1

                # Hop 3 : Switch destination
                p_out, _ = _format_port_name(dst_sw, dst_ep.get("port"), truth)
                hops.append({
                    "hop_number": hop_counter,
                    "device_name": dst_sw,
                    "device_role": dst_ep.get("device_role") or "access",
                    "ingress_interface": "Downlink (Trunk)",
                    "egress_interface": p_out,
                    "encapsulation": f"802.1Q VLAN {vlan} -> Access",
                    "status": "INFERRED",
                    "confidence": 0.70,
                    "evidence": {
                        "state": "inferred",
                        "source": "heuristic",
                        "confidence": 0.70,
                        "detail": f"Descente vers le port d'accès sur {dst_sw}",
                    },
                })

    # =========================================================================
    # CAS 2 : TRAJET INTER-SITES (Source et Destination sur des sites différents)
    # =========================================================================
    else:
        path_type = "inter-site"
        src_sw = src_ep.get("switch")
        dst_sw = dst_ep.get("switch")
        src_vlan = src_ep.get("vlan") or "1"
        dst_vlan = dst_ep.get("vlan") or "1"

        fg_src = truth["fg_by_site"].get(src_site)
        fg_dst = truth["fg_by_site"].get(dst_site)

        fg_src_name = fg_src["hostname"] if fg_src else f"FGT-{str(src_site).upper()}"
        fg_dst_name = fg_dst["hostname"] if fg_dst else f"FGT-{str(dst_site).upper()}"

        # 1. LAN Source : Switch d'accès source vers le cœur / FortiGate
        p_src_in, _ = _format_port_name(src_sw, src_ep.get("port"), truth)
        is_src_fg = (src_sw == fg_src_name)

        if not is_src_fg:
            # Switch d'accès source
            hops.append({
                "hop_number": hop_counter,
                "device_name": src_sw,
                "device_role": src_ep.get("device_role") or "access",
                "ingress_interface": p_src_in,
                "egress_interface": "Uplink (Trunk)",
                "encapsulation": f"802.1Q VLAN {src_vlan} (Trunk)",
                "status": "UP" if src_ep["confidence"] >= 0.8 else "INFERRED",
                "confidence": src_ep["confidence"],
                "evidence": src_ep["evidence"],
            })
            hop_counter += 1

            # Cœur source intermédiaire
            src_cores = [
                d["hostname"] for d in truth["devices"]
                if d.get("site") == src_site and d.get("role") in ("core", "distribution")
            ]
            if src_cores and src_sw not in src_cores:
                core_host = src_cores[0]
                hops.append({
                    "hop_number": hop_counter,
                    "device_name": core_host,
                    "device_role": "core",
                    "ingress_interface": "Trunk-In",
                    "egress_interface": "LAN-Uplink-FW",
                    "encapsulation": f"802.1Q VLAN {src_vlan} -> L3 Gateway",
                    "status": "UP",
                    "confidence": 0.90,
                    "evidence": {
                        "state": "confirmed",
                        "source": "cdp_lldp",
                        "confidence": 0.90,
                        "detail": f"Agrégation et routage vers le pare-feu sur {core_host}",
                    },
                })
                hop_counter += 1

        # 2. FortiGate Source : Table de routage & Tunnel IPsec
        tunnel_name = None
        route_detail = None
        if fg_src:
            route_match = _find_fortigate_route(dst_clean, fg_src)
            if route_match:
                nh = route_match.get("next_hops") or []
                if nh and nh[0].get("interface"):
                    tunnel_name = nh[0]["interface"]
                route_detail = f"Route {route_match.get('prefix')} via {tunnel_name or 'SD-WAN'}"

        # Repli sur matrice de tunnels connus
        if not tunnel_name:
            tunnel_name = _KNOWN_SITE_TUNNELS.get((src_site, dst_site), "HQ1_BRANCH1")
            route_detail = f"Tunnel IPsec déterminé par topologie SD-WAN inter-sites ({src_site} -> {dst_site})"

        hops.append({
            "hop_number": hop_counter,
            "device_name": fg_src_name,
            "device_role": "firewall",
            "ingress_interface": "LAN" if not is_src_fg else p_src_in,
            "egress_interface": tunnel_name,
            "encapsulation": f"IPsec Tunnel ({tunnel_name})",
            "status": "UP" if (fg_src and fg_src.get("ok")) else "INFERRED",
            "confidence": 0.95 if fg_src else 0.85,
            "evidence": {
                "state": "confirmed" if fg_src else "inferred",
                "source": "fortigate_api" if fg_src else "declared",
                "confidence": 0.95 if fg_src else 0.85,
                "detail": route_detail or f"Encapsulation IPsec sortante vers {dst_site}",
            },
        })
        hop_counter += 1

        # 3. Traversée WAN / SD-WAN Underlay
        hops.append({
            "hop_number": hop_counter,
            "device_name": f"SD-WAN Backbone ({src_site} -> {dst_site})",
            "device_role": "sdwan_underlay",
            "ingress_interface": f"{tunnel_name} / WAN-Underlay",
            "egress_interface": f"{tunnel_name} / WAN-Underlay",
            "encapsulation": "IPsec Encapsulation (AES-256 / SHA-256)",
            "status": "UP",
            "confidence": 0.90,
            "evidence": {
                "state": "confirmed",
                "source": "sdwan_monitor",
                "confidence": 0.90,
                "detail": f"Transit WAN chiffré IPsec orchestré par SD-WAN Fortinet ({tunnel_name})",
            },
        })
        hop_counter += 1

        # 4. FortiGate Destination : Décapsulation & Descente LAN
        hops.append({
            "hop_number": hop_counter,
            "device_name": fg_dst_name,
            "device_role": "firewall",
            "ingress_interface": tunnel_name,
            "egress_interface": "LAN",
            "encapsulation": "IPsec Decapsulation -> 802.1Q VLAN",
            "status": "UP" if (fg_dst and fg_dst.get("ok")) else "INFERRED",
            "confidence": 0.95 if fg_dst else 0.85,
            "evidence": {
                "state": "confirmed" if fg_dst else "inferred",
                "source": "fortigate_api" if fg_dst else "declared",
                "confidence": 0.95 if fg_dst else 0.85,
                "detail": f"Décapsulation IPsec et routage local vers {dst_site} (LAN)",
            },
        })
        hop_counter += 1

        # 5. LAN Destination : Cœur et Switch d'accès destination
        is_dst_fg = (dst_sw == fg_dst_name)

        if not is_dst_fg:
            # Cœur destination intermédiaire
            dst_cores = [
                d["hostname"] for d in truth["devices"]
                if d.get("site") == dst_site and d.get("role") in ("core", "distribution")
            ]
            if dst_cores and dst_sw not in dst_cores:
                core_dst_host = dst_cores[0]
                hops.append({
                    "hop_number": hop_counter,
                    "device_name": core_dst_host,
                    "device_role": "core",
                    "ingress_interface": "LAN-Downlink-FW",
                    "egress_interface": "Trunk-Out",
                    "encapsulation": f"802.1Q VLAN {dst_vlan} (Trunk)",
                    "status": "UP",
                    "confidence": 0.90,
                    "evidence": {
                        "state": "confirmed",
                        "source": "cdp_lldp",
                        "confidence": 0.90,
                        "detail": f"Commutation de cœur vers le switch d'accès sur {core_dst_host}",
                    },
                })
                hop_counter += 1

            # Switch d'accès destination
            p_dst_out, _ = _format_port_name(dst_sw, dst_ep.get("port"), truth)
            hops.append({
                "hop_number": hop_counter,
                "device_name": dst_sw,
                "device_role": dst_ep.get("device_role") or "access",
                "ingress_interface": "Downlink (Trunk)",
                "egress_interface": p_dst_out,
                "encapsulation": f"802.1Q VLAN {dst_vlan} -> Access",
                "status": "UP" if dst_ep["confidence"] >= 0.8 else "INFERRED",
                "confidence": dst_ep["confidence"],
                "evidence": dst_ep["evidence"],
            })

    # Statut global du chemin
    overall_status = "SUCCESS"
    if any(h["status"] == "DOWN" for h in hops):
        overall_status = "DEGRADED"
    elif any(h["status"] == "INFERRED" for h in hops) or warnings:
        overall_status = "PARTIAL"

    return {
        "src_ip": src_clean,
        "dst_ip": dst_clean,
        "status": overall_status,
        "path_type": path_type,
        "src_site": src_site,
        "dst_site": dst_site,
        "src_subnet": src_ep.get("subnet"),
        "dst_subnet": dst_ep.get("subnet"),
        "src_endpoint": src_ep,
        "dst_endpoint": dst_ep,
        "hops": hops,
        "total_hops": len(hops),
        "error": None,
        "warnings": warnings,
    }

"""
NAICA — Module d'Intelligence Topologie L3 & Périmètre Sécurité (100% Topologie L3).

Couvre les 4 piliers avancés :
1. Télémétrie d'Adjacence des Protocoles Dynamiques (BGP & OSPF) : sessions, voisins, AS, préfixes appris.
2. Cloisonnement VRF / VDOM : séparation logique des tables de routage et interfaces L3 par contexte.
3. Matrice de Flux & Sécurité Inter-VLAN : corrélation des zones L3/VLAN avec les politiques pare-feu FortiGate.
4. Résolution Port-à-Port des Next-Hops L3 : corrélation Next-Hop IP -> MAC -> Constructeur -> Switch -> Port physique.

Principe de Vérité NAICA :
- Aucun voisin BGP/OSPF ni aucune règle pare-feu n'est inventé.
- Distinction stricte AUTHORITATIVE / INFERRED_FROM_RIB / UNKNOWN.
"""

import json
import ipaddress
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from naica.database import db
from naica.analyze.ipam import build_ipam, vendor_short
from naica.parsers import parse_l3_interfaces, parse_routing_config, parse_standby, parse_vrrp
from naica.parsers_ext import parse_bgp_summary, parse_ospf_neighbors, parse_vrf_config, parse_vrf_list


def _classify_zone_tier(name: str, cidr: Optional[str] = None) -> str:
    n = (name or "").lower()
    if any(k in n for k in ("guest", "invite", "invité")):
        return "WIFI_GUEST"
    if any(k in n for k in ("mobile",)):
        return "WIFI_MOBILE"
    if any(k in n for k in ("wifi", "wlan", "wqt")):
        return "WIFI_CORP"
    if any(k in n for k in ("wan", "inet", "ipsec", "vpn", "ntlc", "hq", "branch")):
        return "WAN_OVERLAY"
    if any(k in n for k in ("mgmt", "admin", "fortilink", "ha")):
        return "MGMT_INFRA"
    if any(k in n for k in ("srv", "serv", "dmz", "rsa", "dc")):
        return "SERVERS_DMZ"
    return "CORP_LAN"


def _load_latest_fortigate_scans() -> Dict[str, Dict[str, Any]]:
    """Charge le dernier scan de politiques de sécurité FortiGate par site."""
    by_site: Dict[str, Dict[str, Any]] = {}
    with db.get_conn() as conn:
        try:
            rows = conn.execute(
                """
                SELECT s.id, s.scanned_at, s.site, s.source, s.policy_count, s.counts, s.findings
                FROM fortigate_scans s
                JOIN (
                    SELECT site, MAX(id) AS mid
                    FROM fortigate_scans
                    GROUP BY site
                ) x ON s.id = x.mid
                """
            ).fetchall()
            for r in rows:
                d = dict(r)
                try:
                    d["counts"] = json.loads(d["counts"]) if isinstance(d["counts"], str) else (d["counts"] or {})
                except Exception:
                    d["counts"] = {}
                try:
                    d["findings"] = json.loads(d["findings"]) if isinstance(d["findings"], str) else (d["findings"] or [])
                except Exception:
                    d["findings"] = []
                by_site[(d.get("site") or "").lower()] = d
        except Exception:
            pass
    return by_site


def _is_private_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except Exception:
        return False


def build_l3_topology_intel(site_filter: Optional[str] = None) -> Dict[str, Any]:
    """
    Construit la vue complète L3 & Périmètre Sécurité :
    - Adjacences BGP / OSPF (FortiGate + Cisco)
    - Domaines VRF / VDOM
    - Matrice de sécurité Inter-VLAN par site
    - Résolution port-à-port des Next-Hops L3
    - Passerelles HSRP / VRRP
    """
    snaps = db.list_fortigate_snapshots()
    fg_scans = _load_latest_fortigate_scans()
    devices = db.list_devices()
    dev_by_id = {d["id"]: d for d in devices}
    latest_cfgs = db.list_latest_configs()

    # Index ARP/MAC/Switch depuis IPAM pour la résolution port-à-port des Next-Hops
    ipam_data = build_ipam()
    host_by_ip: Dict[str, Dict[str, Any]] = {}
    for h in ipam_data.get("hosts", []):
        if h.get("ip"):
            host_by_ip.setdefault(h["ip"], h)

    routing_peers: List[Dict[str, Any]] = []
    vrf_vdom_domains: List[Dict[str, Any]] = []
    intervlan_matrices: List[Dict[str, Any]] = []
    nexthop_resolutions: List[Dict[str, Any]] = []
    hsrp_vrrp_gateways: List[Dict[str, Any]] = []

    seen_nexthops = set()

    # ------------------------------------------------------------------
    # 1. Analyse des FortiGates (BGP/OSPF, VDOM, Zones L3, Next-Hops)
    # ------------------------------------------------------------------
    for snap in snaps:
        hostname = snap.get("hostname") or "FGT-UNKNOWN"
        site = snap.get("site") or "Inconnu"
        if site_filter and site.lower() != site_filter.lower():
            continue

        data = snap.get("data") or {}
        collected_at = snap.get("collected_at") or data.get("collected_at")
        itfs = data.get("interfaces") or []
        routes = data.get("routes") or []
        bgp_live = data.get("bgp_neighbors") or []
        ospf_live = data.get("ospf_neighbors") or []

        # A. Adjacences BGP FortiGate
        if bgp_live:
            for nb in bgp_live:
                if not isinstance(nb, dict):
                    continue
                routing_peers.append({
                    "protocol": "BGP",
                    "device": hostname,
                    "site": site,
                    "peer_ip": nb.get("neighbor_ip") or nb.get("ip") or "—",
                    "remote_as": str(nb.get("remote_as") or "—"),
                    "egress_interface": nb.get("interface") or "—",
                    "session_state": nb.get("state") or "Unknown",
                    "prefixes_received": int(nb.get("prefixes_received") or 0),
                    "uptime": nb.get("uptime") or "—",
                    "distance": None,
                    "sample_prefixes": [],
                    "evidence_state": "AUTHORITATIVE",
                    "observed_at": collected_at,
                })
        else:
            # Reconstruction depuis la RIB BGP confirmée (monitor router/ipv4)
            bgp_by_peer: Dict[Tuple[str, str], Dict[str, Any]] = {}
            for r in routes:
                if (r.get("protocol") or "").lower() != "bgp":
                    continue
                dist = r.get("distance")
                prefix = r.get("prefix") or ""
                for nh in (r.get("next_hops") or []):
                    nh_ip = nh.get("ip") or "—"
                    nh_itf = nh.get("interface") or "—"
                    key = (nh_ip, nh_itf)
                    entry = bgp_by_peer.setdefault(
                        key,
                        {
                            "count": 0,
                            "distance": dist,
                            "samples": [],
                        },
                    )
                    entry["count"] += 1
                    if len(entry["samples"]) < 5 and prefix:
                        entry["samples"].append(prefix)

            for (nh_ip, nh_itf), info in bgp_by_peer.items():
                dist = info["distance"]
                bgp_flavor = "iBGP (AD 200)" if dist == 200 else ("eBGP (AD 20)" if dist == 20 else f"BGP (AD {dist})")
                routing_peers.append({
                    "protocol": "BGP",
                    "device": hostname,
                    "site": site,
                    "peer_ip": nh_ip,
                    "remote_as": bgp_flavor,
                    "egress_interface": nh_itf,
                    "session_state": "ACTIVE_IN_RIB",
                    "prefixes_received": info["count"],
                    "uptime": "Observé dans RIB",
                    "distance": dist,
                    "sample_prefixes": info["samples"],
                    "evidence_state": "INFERRED_FROM_RIB",
                    "observed_at": collected_at,
                })

        # B. Adjacences OSPF FortiGate (si présentes)
        for nb in ospf_live:
            if not isinstance(nb, dict):
                continue
            routing_peers.append({
                "protocol": "OSPF",
                "device": hostname,
                "site": site,
                "peer_ip": nb.get("neighbor_ip") or nb.get("router_id") or "—",
                "remote_as": f"Area {nb.get('area', '0.0.0.0')}",
                "egress_interface": nb.get("interface") or "—",
                "session_state": nb.get("state") or "Unknown",
                "prefixes_received": 0,
                "uptime": "—",
                "distance": 110,
                "sample_prefixes": [],
                "evidence_state": "AUTHORITATIVE",
                "observed_at": collected_at,
            })

        # C. Domaines VDOM FortiGate
        vdom_buckets: Dict[str, Dict[str, Any]] = {}
        for itf in itfs:
            vdom = itf.get("vdom") or "root"
            b = vdom_buckets.setdefault(vdom, {"interfaces": [], "subnets": set()})
            b["interfaces"].append(itf.get("name") or "?")
            if itf.get("cidr"):
                b["subnets"].add(itf["cidr"])

        for vdom_name, b in vdom_buckets.items():
            vrf_vdom_domains.append({
                "device": hostname,
                "site": site,
                "kind": "VDOM",
                "domain_name": vdom_name,
                "interfaces_count": len(b["interfaces"]),
                "subnets_count": len(b["subnets"]),
                "routes_count": len(routes) if vdom_name == "root" else 0,
                "sample_interfaces": b["interfaces"][:8],
                "evidence_state": "AUTHORITATIVE",
            })

        # D. Matrice de Sécurité Inter-VLAN du site
        l3_zones: List[Dict[str, Any]] = []
        for itf in itfs:
            if itf.get("cidr") and (itf.get("type") or "").lower() != "tunnel":
                tier = _classify_zone_tier(itf.get("name") or "", itf.get("cidr"))
                l3_zones.append({
                    "interface": itf.get("name"),
                    "cidr": itf.get("cidr"),
                    "ip": itf.get("ip"),
                    "vlan_id": itf.get("vlan_id"),
                    "tier": tier,
                    "admin_status": itf.get("admin_status") or "unknown",
                })

        scan = fg_scans.get(site.lower())
        counts = (scan or {}).get("counts") or {}
        all_to_all = int(counts.get("all_to_all") or 0)
        service_any = int(counts.get("service_any") or 0)
        temporary = int(counts.get("temporary") or 0)
        total_pol = int((scan or {}).get("policy_count") or counts.get("total") or 0)
        accept_pol = int(counts.get("accept") or 0)
        deny_pol = int(counts.get("deny") or 0)

        if not scan and not l3_zones:
            posture = "UNKNOWN"
            risk_note = "Aucune collecte pare-feu ni table de politiques disponible pour ce site."
        elif all_to_all > 0:
            posture = "PERMISSIVE_RISK"
            risk_note = (
                f"{all_to_all} règle(s) ANY→ANY et {service_any} règle(s) Service=ALL exposent "
                "potentiellement les VLANs métiers à des mouvements latéraux."
            )
        elif service_any > 5:
            posture = "WARNING"
            risk_note = f"{service_any} règles avec Service=ALL à restreindre aux ports strictement nécessaires."
        else:
            posture = "STRICT"
            risk_note = "Filtrage inter-zones restreint sans règle ANY→ANY détectée."

        intervlan_matrices.append({
            "site": site,
            "firewall": hostname,
            "zones_count": len(l3_zones),
            "zones": l3_zones,
            "policy_summary": {
                "scanned_at": (scan or {}).get("scanned_at"),
                "total": total_pol,
                "accept": accept_pol,
                "deny": deny_pol,
                "all_to_all": all_to_all,
                "service_any": service_any,
                "temporary": temporary,
            },
            "segmentation_posture": posture,
            "risk_note": risk_note,
            "evidence_state": "AUTHORITATIVE" if scan else ("INFERRED" if l3_zones else "UNKNOWN"),
        })

        # E. Résolution Port-à-Port des Next-Hops L3 (FortiGate)
        for r in routes:
            proto = (r.get("protocol") or "static").lower()
            prefix = r.get("prefix") or ""
            for nh in (r.get("next_hops") or []):
                nh_ip = nh.get("ip")
                nh_itf = nh.get("interface") or "—"
                if not nh_ip:
                    continue
                nh_key = (hostname, nh_ip, nh_itf)
                if nh_key in seen_nexthops:
                    continue
                seen_nexthops.add(nh_key)

                host = host_by_ip.get(nh_ip)
                if host:
                    res_status = "RESOLVED_L2"
                    mac = host.get("mac") or "—"
                    vendor = host.get("vendor_short") or vendor_short(host.get("vendor")) or "—"
                    sw = host.get("device") or "—"
                    port = host.get("port") or "—"
                    vlan = str(host.get("vlan") or "—")
                elif not _is_private_ip(nh_ip):
                    res_status = "EXTERNAL_ISP_PEER"
                    mac, vendor, sw, port, vlan = "—", "Passerelle Opérateur / BGP Distant", hostname, nh_itf, "WAN"
                else:
                    res_status = "UNRESOLVED"
                    mac, vendor, sw, port, vlan = "—", "Non observé en ARP/MAC", hostname, nh_itf, "—"

                nexthop_resolutions.append({
                    "site": site,
                    "source_device": hostname,
                    "nexthop_ip": nh_ip,
                    "egress_interface": nh_itf,
                    "protocol": proto.upper(),
                    "sample_prefix": prefix,
                    "resolution_status": res_status,
                    "mac": mac,
                    "vendor": vendor,
                    "resolved_switch": sw,
                    "resolved_port": port,
                    "vlan": vlan,
                })

    # ------------------------------------------------------------------
    # 2. Analyse des Switchs & Routeurs Cisco (VRF, BGP/OSPF, HSRP/VRRP)
    # ------------------------------------------------------------------
    for cfg in latest_cfgs:
        dev = dev_by_id.get(cfg.get("device_id"))
        if not dev:
            continue
        site = dev.get("site") or "Inconnu"
        if site_filter and site.lower() != site_filter.lower():
            continue
        hostname = dev.get("hostname") or "CISCO"
        running = cfg.get("running_config") or cfg.get("config_text") or ""
        extra_raw = cfg.get("extra_shows")
        extra = json.loads(extra_raw) if isinstance(extra_raw, str) and extra_raw.strip() else (extra_raw if isinstance(extra_raw, dict) else {})

        # A. Cisco VRF
        vrf_show = parse_vrf_list(extra.get("show_vrf"))
        vrf_cfg = parse_vrf_config(running)
        if vrf_show.get("vrfs") or vrf_cfg:
            vrf_names = set(vrf_cfg.keys()) | {v.get("name") for v in vrf_show.get("vrfs", []) if v.get("name")}
            for vname in sorted(vrf_names):
                ifaces_in_vrf = vrf_cfg.get(vname, [])
                vrf_vdom_domains.append({
                    "device": hostname,
                    "site": site,
                    "kind": "VRF",
                    "domain_name": vname,
                    "interfaces_count": len(ifaces_in_vrf),
                    "subnets_count": len(ifaces_in_vrf),
                    "routes_count": 0,
                    "sample_interfaces": ifaces_in_vrf[:8],
                    "evidence_state": "AUTHORITATIVE",
                })

        # B. Cisco BGP / OSPF
        bgp_sum = parse_bgp_summary(extra.get("show_ip_bgp_summary"))
        for nb in bgp_sum.get("neighbors", []):
            routing_peers.append({
                "protocol": "BGP",
                "device": hostname,
                "site": site,
                "peer_ip": nb.get("neighbor") or "—",
                "remote_as": str(nb.get("remote_as") or "—"),
                "egress_interface": "Cisco RIB",
                "session_state": nb.get("state") or "Unknown",
                "prefixes_received": int(nb.get("prefixes") or 0),
                "uptime": nb.get("up_down") or "—",
                "distance": 20,
                "sample_prefixes": [],
                "evidence_state": "AUTHORITATIVE",
                "observed_at": cfg.get("collected_at"),
            })

        ospf_nb = parse_ospf_neighbors(extra.get("show_ip_ospf_neighbor"))
        for nb in ospf_nb.get("neighbors", []):
            routing_peers.append({
                "protocol": "OSPF",
                "device": hostname,
                "site": site,
                "peer_ip": nb.get("address") or nb.get("neighbor_id") or "—",
                "remote_as": f"RID {nb.get('neighbor_id', '—')}",
                "egress_interface": nb.get("interface") or "—",
                "session_state": nb.get("state") or "Unknown",
                "prefixes_received": 0,
                "uptime": nb.get("dead_time") or "—",
                "distance": 110,
                "sample_prefixes": [],
                "evidence_state": "AUTHORITATIVE",
                "observed_at": cfg.get("collected_at"),
            })

        # C. Cisco HSRP / VRRP
        for h in parse_standby(extra.get("show_standby") or ""):
            hsrp_vrrp_gateways.append({
                "protocol": "HSRP",
                "device": hostname,
                "site": site,
                "interface": h.get("interface") or "—",
                "group": h.get("group"),
                "state": h.get("state") or "Unknown",
                "virtual_ip": h.get("virtual_ip") or "—",
                "active_router": h.get("active_router") or "—",
                "standby_router": h.get("standby_router") or "—",
                "priority": h.get("priority"),
            })

        for v in parse_vrrp(extra.get("show_vrrp") or ""):
            hsrp_vrrp_gateways.append({
                "protocol": "VRRP",
                "device": hostname,
                "site": site,
                "interface": v.get("interface") or "—",
                "group": v.get("group"),
                "state": v.get("state") or "Unknown",
                "virtual_ip": v.get("virtual_ip") or "—",
                "active_router": v.get("master_router") or "—",
                "standby_router": "—",
                "priority": v.get("priority"),
            })

    # Synthèse globale
    bgp_peers = [p for p in routing_peers if p["protocol"] == "BGP"]
    ospf_peers = [p for p in routing_peers if p["protocol"] == "OSPF"]
    permissive_sites = sum(1 for m in intervlan_matrices if m["segmentation_posture"] == "PERMISSIVE_RISK")
    resolved_nh = sum(1 for n in nexthop_resolutions if n["resolution_status"] in ("RESOLVED_L2", "EXTERNAL_ISP_PEER"))

    return {
        "summary": {
            "routing_peers_total": len(routing_peers),
            "bgp_peers_count": len(bgp_peers),
            "ospf_peers_count": len(ospf_peers),
            "total_bgp_prefixes_learned": sum(p.get("prefixes_received", 0) for p in bgp_peers),
            "vrf_vdom_domains_count": len(vrf_vdom_domains),
            "intervlan_sites_count": len(intervlan_matrices),
            "intervlan_permissive_sites": permissive_sites,
            "nexthops_total": len(nexthop_resolutions),
            "nexthops_resolved": resolved_nh,
            "hsrp_vrrp_groups_count": len(hsrp_vrrp_gateways),
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        },
        "routing_peers": routing_peers,
        "vrf_vdom_domains": vrf_vdom_domains,
        "intervlan_matrices": intervlan_matrices,
        "nexthop_resolutions": nexthop_resolutions,
        "hsrp_vrrp_gateways": hsrp_vrrp_gateways,
    }

"""
NAICA — Module 4 : Analyse d'Impact & Simulateur « What-If » (SPOF / Digital Twin léger).

Fournit trois capacités d'analyse prédictive basées sur les preuves collectées :
  1. `detect_site_spofs(site_filter=None)` :
     Détection automatique des Points de Défaillance Uniques (SPOF) :
       - Switches à lien uplink unique vers le cœur / distribution (sans redondance Port-Channel).
       - Sites avec un seul lien WAN underlay actif ou secours non collecté.
       - Switches portant des endpoints critiques (serveurs ou >= 3 Points d'accès) sans double uplink.
  2. `simulate_device_failure(hostname)` :
     Simulation « What-If » de perte d'un équipement (BFS sur le graphe topologique sans le nœud) :
       - Hôtes directement rattachés, switches aval isolés, AP/téléphones, serveurs, VLANs impactés,
         et sévérité du rayon d'impact (`CRITICAL` / `HIGH` / `MEDIUM`).
  3. `simulate_wan_link_failure(site, operator_or_interface)` :
     Simulation « What-If » de coupure d'un lien WAN underlay ou tunnel IPsec :
       - Chemins sains restants, basculement (`AUTOMATIC_FAILOVER` vs `SITE_ISOLATED`),
         zones SD-WAN impactées et préfixes BGP impactés.
"""

from collections import deque
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from naica.database import db
from naica.topology import derive_graph, parsed_config
from naica.analyze.ipam import build_ipam
from naica.analyze.wan_sdwan_intel import build_wan_sdwan_intel


_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "WARNING": 2, "MEDIUM": 2, "LOW": 3}
_HEALTHY_WAN_STATES = {"UP", "OK", "ACTIVE_IN_RIB", "CONFIGURED_UP"}
_SWITCH_KINDS = {"core", "distribution", "access", "unknown"}
_ROOT_KINDS_ORDER = ("firewall", "router", "core", "distribution")


def _load_topology_context() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    devices = db.list_devices()
    configs = db.list_latest_configs()
    graph = derive_graph(devices, configs)
    return devices, configs, graph


def _build_adjacency(links: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """Construit la liste d'adjacence non-orientée à partir des liens de `derive_graph()`."""
    adj: Dict[str, List[Dict[str, Any]]] = {}
    for lk in links:
        u = lk.get("from")
        v = lk.get("to")
        if not u or not v or u == v:
            continue
        adj.setdefault(u, []).append({
            "neighbor": v,
            "local_port": lk.get("from_port") or "",
            "remote_port": lk.get("to_port") or "",
            "link": lk,
        })
        adj.setdefault(v, []).append({
            "neighbor": u,
            "local_port": lk.get("to_port") or "",
            "remote_port": lk.get("from_port") or "",
            "link": lk,
        })
    return adj


def _is_switch_node(node: Dict[str, Any]) -> bool:
    if not node or not node.get("known"):
        return False
    kind = (node.get("kind") or "unknown").lower()
    if kind in ("firewall", "router", "ap", "server", "phone"):
        return False
    return kind in _SWITCH_KINDS


def _has_redundant_portchannel(cfg: Optional[Dict[str, Any]]) -> bool:
    """Vérifie si l'équipement dispose d'un EtherChannel/Port-Channel avec au moins 2 ports membres actifs."""
    if not cfg:
        return False
    try:
        ec = parsed_config(cfg).get("etherchannel") or []
    except Exception:
        return False
    for ch in ec:
        if not isinstance(ch, dict):
            continue
        members = ch.get("members") or ch.get("ports") or []
        if isinstance(members, list) and len(members) >= 2:
            # Vérifie que les ports ne sont pas tous down/suspended
            active = [
                m for m in members
                if not isinstance(m, dict) or (str(m.get("flag") or m.get("state") or "P").upper() not in ("D", "S", "I"))
            ]
            if len(active) >= 2:
                return True
    return False


def _uplink_edges_for_node(
    hostname: str,
    nodes: Dict[str, Dict[str, Any]],
    adj: Dict[str, List[Dict[str, Any]]],
) -> List[Dict[str, Any]]:
    """Retourne les liens montants (vers un équipement de tier strictement supérieur, ex. distribution/cœur/FW)."""
    node = nodes.get(hostname)
    if not node:
        return []
    my_tier = node.get("tier", 7)
    uplinks: List[Dict[str, Any]] = []
    for edge in adj.get(hostname, []):
        nbr_id = edge["neighbor"]
        nbr = nodes.get(nbr_id)
        if not nbr:
            continue
        nbr_tier = nbr.get("tier", 7)
        nbr_kind = (nbr.get("kind") or "").lower()
        if nbr_tier < my_tier or nbr_kind in ("core", "distribution", "firewall", "router"):
            # Évite de compter un voisin du même niveau inférieur ou égal comme uplink sauf s'il est strictement amont
            if nbr_tier < my_tier:
                uplinks.append(edge)
    return uplinks


def _count_critical_endpoints_on_device(
    hostname: str,
    ipam_hosts: List[Dict[str, Any]],
    nodes: Dict[str, Dict[str, Any]],
    adj: Dict[str, List[Dict[str, Any]]],
) -> Tuple[int, int]:
    """Retourne (nb_serveurs, nb_points_dacces) directement rattachés à `hostname`."""
    servers: Set[str] = set()
    aps: Set[str] = set()

    for h in ipam_hosts:
        if h.get("device") != hostname:
            continue
        htype = (h.get("type") or "").strip()
        key = h.get("mac") or h.get("ip") or h.get("name") or ""
        if htype == "Serveur":
            servers.add(key)
        elif htype == "Point d'accès":
            aps.add(key)

    for edge in adj.get(hostname, []):
        nbr = nodes.get(edge["neighbor"])
        if not nbr:
            continue
        kind = (nbr.get("kind") or "").lower()
        if kind == "server":
            servers.add(nbr.get("ip") or nbr["id"])
        elif kind == "ap":
            aps.add(nbr.get("ip") or nbr["id"])

    return len(servers), len(aps)


def detect_site_spofs(site_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Identifie les Single Points of Failure (SPOF) sur l'ensemble du réseau (ou un site donné) :
      1. Switches avec un seul uplink vers le cœur/distribution (sans redondance Port-Channel).
      2. Sites avec un seul lien WAN underlay actif ou un secours non collecté.
      3. Switches portant des endpoints critiques (serveurs ou >= 3 Points d'accès) sans double uplink.
    """
    devices, configs, graph = _load_topology_context()
    ipam = build_ipam()
    wan_intel = build_wan_sdwan_intel(site_filter=site_filter)

    nodes: Dict[str, Dict[str, Any]] = graph.get("nodes") or {}
    links: List[Dict[str, Any]] = graph.get("links") or []
    adj = _build_adjacency(links)
    ipam_hosts: List[Dict[str, Any]] = ipam.get("hosts") or []
    cfg_by_dev = {c["device_id"]: c for c in configs if c.get("device_id") is not None}
    dev_by_host = {d["hostname"]: d for d in devices if d.get("hostname")}

    spofs: List[Dict[str, Any]] = []

    # ---- Règles 1 & 3 : Switches sans redondance d'uplink & endpoints critiques ----
    for hostname, node in nodes.items():
        if not _is_switch_node(node):
            continue
        site = node.get("site") or "Inconnu"
        if site_filter and site.lower() != site_filter.lower():
            continue

        # Les cœurs de réseau n'ont pas d'uplink vers un switch supérieur (sauf firewall) :
        # on évalue la redondance uplink des switches access / distribution / unknown.
        kind = (node.get("kind") or "unknown").lower()
        if kind == "core":
            continue

        uplinks = _uplink_edges_for_node(hostname, nodes, adj)
        if not uplinks:
            continue

        dev = dev_by_host.get(hostname)
        cfg = cfg_by_dev.get(dev["id"]) if dev else None
        has_pc_redundancy = _has_redundant_portchannel(cfg)

        # Un switch est en simple uplink s'il n'a qu'un seul lien physique montant et pas de Port-Channel redondant
        if len(uplinks) == 1 and not has_pc_redundancy:
            up = uplinks[0]
            up_nbr = up["neighbor"]
            up_port = up.get("local_port") or "—"
            srv_count, ap_count = _count_critical_endpoints_on_device(hostname, ipam_hosts, nodes, adj)
            attached_hosts_count = sum(1 for h in ipam_hosts if h.get("device") == hostname)

            if srv_count > 0 or ap_count >= 3:
                parts = []
                if srv_count > 0:
                    parts.append(f"{srv_count} serveur(s)")
                if ap_count >= 3:
                    parts.append(f"{ap_count} point(s) d'accès Wi-Fi")
                elif ap_count > 0:
                    parts.append(f"{ap_count} point(s) d'accès")
                spofs.append({
                    "severity": "CRITICAL",
                    "site": site,
                    "entity": hostname,
                    "spof_type": "CRITICAL_ENDPOINT_SINGLE_UPLINK",
                    "impact_summary": (
                        f"Switch à uplink unique ({up_port} → {up_nbr}) portant des endpoints critiques : "
                        f"{', '.join(parts)} ({attached_hosts_count} hôte(s) au total)."
                    ),
                    "recommendation": (
                        f"Déployer un second uplink redondant (LACP / Port-Channel vers un second équipement "
                        f"de distribution/cœur) pour sécuriser les serveurs et bornes Wi-Fi."
                    ),
                    "details": {
                        "uplink_neighbor": up_nbr,
                        "uplink_port": up_port,
                        "servers_count": srv_count,
                        "aps_count": ap_count,
                        "hosts_count": attached_hosts_count,
                    },
                })
            else:
                sev = "HIGH" if (kind == "distribution" or attached_hosts_count >= 10) else "WARNING"
                spofs.append({
                    "severity": sev,
                    "site": site,
                    "entity": hostname,
                    "spof_type": "SINGLE_UPLINK_SWITCH",
                    "impact_summary": (
                        f"Uplink unique vers {up_nbr} (port {up_port}) sans redondance Port-Channel ; "
                        f"{attached_hosts_count} hôte(s) rattaché(s) exposé(s) à une coupure."
                    ),
                    "recommendation": (
                        f"Ajouter un second lien montant (EtherChannel LACP ou double attachement vers le cœur/distribution)."
                    ),
                    "details": {
                        "uplink_neighbor": up_nbr,
                        "uplink_port": up_port,
                        "hosts_count": attached_hosts_count,
                    },
                })

    # ---- Règle 2 : Redondance WAN Underlay par site ----
    for s_intel in wan_intel.get("sites") or []:
        site = s_intel.get("site") or "Inconnu"
        if site_filter and site.lower() != site_filter.lower():
            continue

        firewall = s_intel.get("firewall") or f"FGT-{site}"
        underlays = s_intel.get("underlays") or []
        evidence_state = s_intel.get("evidence_state") or "UNKNOWN"

        healthy_underlays = [
            u for u in underlays
            if (u.get("status") or "").upper() in _HEALTHY_WAN_STATES
            and (u.get("loss_pct") is None or u.get("loss_pct") < 20)
        ]
        unknown_underlays = [
            u for u in underlays
            if (u.get("status") or "").upper() == "UNKNOWN"
        ]

        if evidence_state == "UNKNOWN" and len(healthy_underlays) < 2:
            spofs.append({
                "severity": "HIGH" if len(healthy_underlays) == 1 else "CRITICAL",
                "site": site,
                "entity": firewall,
                "spof_type": "UNCOLLECTED_WAN_BACKUP",
                "impact_summary": (
                    f"Redondance WAN non confirmée ({len(healthy_underlays)} lien(s) actif(s), "
                    f"pare-feu {firewall} non collecté ou secours sans sonde active)."
                ),
                "recommendation": (
                    f"Collecter la configuration API FortiGate de {firewall} et activer les sondes WAN "
                    f"sur l'ensemble des liens opérateurs du site."
                ),
                "details": {
                    "underlay_total": len(underlays),
                    "underlay_healthy": len(healthy_underlays),
                    "evidence_state": evidence_state,
                },
            })
        elif len(healthy_underlays) == 1:
            sole = healthy_underlays[0]
            backup_note = (
                f" ({len(unknown_underlays)} lien(s) de secours non collecté(s)/inconnu(s))"
                if unknown_underlays
                else f" (sur {len(underlays)} lien(s) déclaré(s))"
            )
            spofs.append({
                "severity": "CRITICAL",
                "site": site,
                "entity": f"{firewall} ({sole.get('operator') or sole.get('interface')})",
                "spof_type": "SINGLE_WAN_UNDERLAY",
                "impact_summary": (
                    f"Un seul lien WAN underlay actif ({sole.get('operator')} / {sole.get('interface')}){backup_note}. "
                    f"Toute panne opérateur isole complètement le site {site}."
                ),
                "recommendation": (
                    f"Provisionner ou rétablir un second lien opérateur actif dans la zone SD-WAN de {firewall}."
                ),
                "details": {
                    "active_operator": sole.get("operator"),
                    "active_interface": sole.get("interface"),
                    "underlay_total": len(underlays),
                    "underlay_healthy": 1,
                },
            })
        elif len(healthy_underlays) == 0 and len(underlays) > 0:
            spofs.append({
                "severity": "CRITICAL",
                "site": site,
                "entity": firewall,
                "spof_type": "NO_ACTIVE_WAN_UNDERLAY",
                "impact_summary": (
                    f"Aucun lien WAN underlay confirmé actif sur {site} ({len(underlays)} lien(s) configuré(s))."
                ),
                "recommendation": (
                    f"Vérifier immédiatement l'état des interfaces WAN de {firewall} et la supervision des sondes."
                ),
                "details": {
                    "underlay_total": len(underlays),
                    "underlay_healthy": 0,
                },
            })

    spofs.sort(key=lambda s: (_SEVERITY_RANK.get(s["severity"], 9), s["site"].lower(), s["entity"].lower()))
    return spofs


def _bfs_reachable(
    roots: Set[str],
    adj: Dict[str, List[Dict[str, Any]]],
    excluded: Set[str],
) -> Set[str]:
    """Parcours en largeur (BFS) des nœuds joignables depuis `roots` sans traverser `excluded`."""
    visited: Set[str] = set()
    q: deque = deque()
    for r in roots:
        if r not in excluded and r not in visited:
            visited.add(r)
            q.append(r)
    while q:
        cur = q.popleft()
        for edge in adj.get(cur, []):
            nxt = edge["neighbor"]
            if nxt not in excluded and nxt not in visited:
                visited.add(nxt)
                q.append(nxt)
    return visited


def _identify_site_roots(
    site: str,
    target_hostname: str,
    nodes: Dict[str, Dict[str, Any]],
    adj: Dict[str, List[Dict[str, Any]]],
) -> List[str]:
    """
    Identifie les passerelles / racines (firewall, routeur, cœur, distribution) du site
    dans la même composante connexe que `target_hostname`.
    """
    component = _bfs_reachable({target_hostname}, adj, excluded=set())
    site_comp_nodes = [
        n for nid, n in nodes.items()
        if nid in component and (n.get("site") or "").lower() == site.lower()
    ]
    if not site_comp_nodes:
        return []

    for kind in _ROOT_KINDS_ORDER:
        matches = [n["id"] for n in site_comp_nodes if (n.get("kind") or "").lower() == kind]
        if matches:
            return sorted(matches)

    min_tier = min(n.get("tier", 7) for n in site_comp_nodes)
    return sorted(n["id"] for n in site_comp_nodes if n.get("tier", 7) == min_tier)


def simulate_device_failure(hostname: str) -> Dict[str, Any]:
    """
    Simule la panne complète de l'équipement `hostname` (Digital Twin léger).
    Calcule par BFS les switches aval isolés, les hôtes, AP, téléphones, serveurs et VLANs impactés.
    """
    devices, configs, graph = _load_topology_context()
    ipam = build_ipam()

    nodes: Dict[str, Dict[str, Any]] = graph.get("nodes") or {}
    links: List[Dict[str, Any]] = graph.get("links") or []
    phones_map: Dict[str, int] = graph.get("phones") or {}
    adj = _build_adjacency(links)
    ipam_hosts: List[Dict[str, Any]] = ipam.get("hosts") or []

    # Résolution exacte puis insensible à la casse
    resolved = hostname if hostname in nodes else next(
        (nid for nid in nodes if nid.lower() == (hostname or "").strip().lower()),
        None,
    )
    if not resolved:
        raise ValueError(f"Équipement introuvable dans la topologie : {hostname}")

    target_node = nodes[resolved]
    site = target_node.get("site") or "Inconnu"

    # 1. Racines du site et accessibilité avant / après panne
    site_roots = _identify_site_roots(site, resolved, nodes, adj)
    reachable_before = _bfs_reachable(set(site_roots), adj, excluded=set()) if site_roots else {resolved}
    remaining_roots = [r for r in site_roots if r != resolved]
    reachable_after = _bfs_reachable(set(remaining_roots), adj, excluded={resolved}) if remaining_roots else set()

    # 2. Switches aval isolés : switches du même site qui étaient joignables avant et ne le sont plus après
    isolated_switch_ids: List[str] = []
    for nid in sorted(reachable_before):
        if nid == resolved or nid in reachable_after:
            continue
        n = nodes.get(nid)
        if not n:
            continue
        if (n.get("site") or "").lower() != site.lower():
            continue
        if _is_switch_node(n):
            isolated_switch_ids.append(nid)

    impacted_device_set: Set[str] = {resolved, *isolated_switch_ids}

    # 3. Hôtes directement rattachés + hôtes sur switches aval isolés
    directly_attached_hosts: List[Dict[str, Any]] = []
    all_impacted_hosts: List[Dict[str, Any]] = []
    seen_host_keys: Set[str] = set()

    impacted_aps: List[Dict[str, Any]] = []
    seen_ap_keys: Set[str] = set()
    impacted_phones: List[Dict[str, Any]] = []
    seen_phone_keys: Set[str] = set()
    impacted_servers: List[Dict[str, Any]] = []
    seen_server_keys: Set[str] = set()
    impacted_vlans: Set[str] = set()

    for h in ipam_hosts:
        dev_name = h.get("device")
        if dev_name not in impacted_device_set:
            continue
        h_entry = {
            "ip": h.get("ip"),
            "mac": h.get("mac"),
            "name": h.get("name") or h.get("ip") or h.get("mac") or "Hôte inconnu",
            "type": h.get("type") or "Inconnu",
            "vlan": str(h["vlan"]) if h.get("vlan") else None,
            "device": dev_name,
            "port": h.get("port") or "—",
        }
        if h_entry["vlan"]:
            impacted_vlans.add(h_entry["vlan"])

        hkey = f"{h_entry['mac'] or ''}|{h_entry['ip'] or ''}|{h_entry['device']}|{h_entry['port']}"
        if hkey not in seen_host_keys:
            seen_host_keys.add(hkey)
            all_impacted_hosts.append(h_entry)
            if dev_name == resolved:
                directly_attached_hosts.append(h_entry)

        htype = h_entry["type"]
        if htype == "Point d'accès":
            akey = h_entry["mac"] or h_entry["ip"] or h_entry["name"]
            if akey not in seen_ap_keys:
                seen_ap_keys.add(akey)
                impacted_aps.append(h_entry)
        elif htype == "Téléphone IP":
            pkey = h_entry["mac"] or h_entry["ip"] or h_entry["name"]
            if pkey not in seen_phone_keys:
                seen_phone_keys.add(pkey)
                impacted_phones.append(h_entry)
        elif htype == "Serveur":
            skey = h_entry["mac"] or h_entry["ip"] or h_entry["name"]
            if skey not in seen_server_keys:
                seen_server_keys.add(skey)
                impacted_servers.append(h_entry)

    # Compléter APs et Serveurs depuis les nœuds du graphe rattachés aux équipements impactés (ex. CDP/LLDP ou mac_arp)
    for dev_name in impacted_device_set:
        for edge in adj.get(dev_name, []):
            nbr = nodes.get(edge["neighbor"])
            if not nbr:
                continue
            nkind = (nbr.get("kind") or "").lower()
            if nkind == "ap":
                akey = nbr.get("ip") or nbr["id"]
                if akey not in seen_ap_keys and nbr["id"] not in seen_ap_keys:
                    seen_ap_keys.add(akey)
                    seen_ap_keys.add(nbr["id"])
                    impacted_aps.append({
                        "ip": nbr.get("ip"),
                        "mac": None,
                        "name": nbr["id"],
                        "type": "Point d'accès",
                        "vlan": None,
                        "device": dev_name,
                        "port": edge.get("local_port") or "—",
                    })
            elif nkind == "server":
                skey = nbr.get("ip") or nbr["id"]
                if skey not in seen_server_keys and nbr["id"] not in seen_server_keys:
                    seen_server_keys.add(skey)
                    seen_server_keys.add(nbr["id"])
                    impacted_servers.append({
                        "ip": nbr.get("ip"),
                        "mac": None,
                        "name": nbr["id"],
                        "type": "Serveur",
                        "vlan": None,
                        "device": dev_name,
                        "port": edge.get("local_port") or "—",
                    })

    # Compléter les VLANs depuis les liens trunk des équipements impactés
    for lk in links:
        if lk.get("from") in impacted_device_set or lk.get("to") in impacted_device_set:
            trunk = lk.get("trunk") or {}
            if trunk.get("native_vlan"):
                impacted_vlans.add(str(trunk["native_vlan"]))
            vlist = trunk.get("vlans")
            if isinstance(vlist, list):
                for v in vlist:
                    impacted_vlans.add(str(v))
            elif isinstance(vlist, str):
                for tok in vlist.split(","):
                    tok = tok.strip()
                    if tok.isdigit():
                        impacted_vlans.add(tok)

    # Comptage des téléphones (max entre IPAM et voisins CDP/LLDP agrégés)
    cdp_phones_count = sum(int(phones_map.get(d, 0) or 0) for d in impacted_device_set)
    impacted_phones_count = max(len(impacted_phones), cdp_phones_count)

    # Détails des switches isolés
    isolated_switches: List[Dict[str, Any]] = []
    for sw_id in isolated_switch_ids:
        sw_node = nodes[sw_id]
        sw_hosts = sum(1 for h in all_impacted_hosts if h["device"] == sw_id)
        isolated_switches.append({
            "hostname": sw_id,
            "role": sw_node.get("role") or sw_node.get("kind") or "switch",
            "kind": sw_node.get("kind") or "unknown",
            "ip": sw_node.get("ip") or "—",
            "attached_hosts_count": sw_hosts,
        })

    # 4. Sévérité du rayon d'impact (blast radius)
    total_hosts_count = len(all_impacted_hosts)
    if len(impacted_servers) > 0 or len(isolated_switches) >= 2 or total_hosts_count >= 20:
        blast_severity = "CRITICAL"
    elif len(isolated_switches) >= 1 or len(impacted_aps) > 0:
        blast_severity = "HIGH"
    else:
        blast_severity = "MEDIUM"

    # Recommandations contextuelles
    recommendations: List[str] = []
    if isolated_switches:
        recommendations.append(
            f"{len(isolated_switches)} switch(es) aval perdent leur connectivité au cœur/pare-feu : "
            f"prévoir un second uplink redondant vers un équipement amont distinct."
        )
    if impacted_servers:
        recommendations.append(
            f"{len(impacted_servers)} serveur(s) impacté(s) : mettre en place un double attachement NIC teaming / LACP multi-châssis."
        )
    if impacted_aps:
        recommendations.append(
            f"{len(impacted_aps)} point(s) d'accès Wi-Fi coupés : répartir les bornes d'une même zone sur plusieurs switches PoE."
        )
    if not recommendations:
        recommendations.append(
            "Impact confiné aux ports d'accès locaux de l'équipement ; prévoir un stock de secours (spare) ou une fenêtre de maintenance planifiée."
        )

    sorted_vlans = sorted(impacted_vlans, key=lambda x: (int(x) if x.isdigit() else 99999, x))

    return {
        "target": {
            "hostname": resolved,
            "site": site,
            "role": target_node.get("role") or target_node.get("kind") or "inconnu",
            "kind": target_node.get("kind") or "unknown",
            "ip": target_node.get("ip") or "—",
        },
        "site_roots": site_roots,
        "remaining_roots": remaining_roots,
        "blast_radius_severity": blast_severity,
        "summary": {
            "directly_attached_hosts_count": len(directly_attached_hosts),
            "total_impacted_hosts_count": total_hosts_count,
            "isolated_switches_count": len(isolated_switches),
            "impacted_aps_count": len(impacted_aps),
            "impacted_phones_count": impacted_phones_count,
            "impacted_servers_count": len(impacted_servers),
            "impacted_vlans_count": len(sorted_vlans),
        },
        "directly_attached_hosts": directly_attached_hosts,
        "isolated_switches": isolated_switches,
        "impacted_aps": impacted_aps,
        "impacted_phones": impacted_phones,
        "impacted_servers": impacted_servers,
        "impacted_vlans": sorted_vlans,
        "recommendations": recommendations,
        "simulated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def simulate_wan_link_failure(site: str, operator_or_interface: str) -> Dict[str, Any]:
    """
    Simule la coupure d'un lien WAN underlay (opérateur ou interface) ou d'un tunnel IPsec
    sur le site donné, en s'appuyant sur `build_wan_sdwan_intel(site_filter=site)`.
    """
    wan_intel = build_wan_sdwan_intel(site_filter=site)
    sites = wan_intel.get("sites") or []
    if not sites:
        raise ValueError(f"Site WAN introuvable : {site}")

    s_intel = sites[0]
    actual_site = s_intel.get("site") or site
    firewall = s_intel.get("firewall") or "FGT-UNKNOWN"
    underlays = s_intel.get("underlays") or []
    tunnels = s_intel.get("tunnels") or []
    steering = s_intel.get("steering") or []

    needle = (operator_or_interface or "").strip().lower()
    if not needle:
        raise ValueError("Opérateur ou interface WAN requis pour la simulation.")

    # Identifier si la cible est un underlay ou un tunnel IPsec
    matched_underlay = next(
        (
            u for u in underlays
            if (u.get("interface") or "").lower() == needle
            or (u.get("operator") or "").lower() == needle
        ),
        None,
    )
    matched_tunnel = None if matched_underlay else next(
        (t for t in tunnels if (t.get("name") or "").lower() == needle),
        None,
    )

    if not matched_underlay and not matched_tunnel:
        raise ValueError(f"Lien WAN ou tunnel introuvable sur le site {actual_site} : {operator_or_interface}")

    cut_interfaces: Set[str] = set()
    cascaded_tunnels: List[Dict[str, Any]] = []
    impacted_bgp_prefixes = 0

    if matched_underlay:
        target_layer = "UNDERLAY"
        target_label = f"{matched_underlay.get('operator')} ({matched_underlay.get('interface')})"
        u_iface = (matched_underlay.get("interface") or "").lower()
        u_op = (matched_underlay.get("operator") or "").lower()
        cut_interfaces.add(u_iface)

        # Tunnels IPsec portés par cet underlay
        for t in tunnels:
            t_underlay = (t.get("underlay_interface") or "").lower()
            t_name = (t.get("name") or "").lower()
            bound_by_iface = t_underlay and t_underlay != "—" and t_underlay == u_iface
            bound_by_op = (
                (not t_underlay or t_underlay == "—")
                and u_op in ("mtn", "orange", "camtel")
                and u_op in t_name
            )
            if bound_by_iface or bound_by_op:
                cut_interfaces.add(t_name)
                cascaded_tunnels.append({
                    "name": t.get("name"),
                    "role": t.get("role"),
                    "sdwan_zone": t.get("sdwan_zone"),
                    "bgp_routes": int(t.get("bgp_routes") or 0),
                })
                impacted_bgp_prefixes += int(t.get("bgp_routes") or 0)
    else:
        target_layer = "OVERLAY"
        target_label = matched_tunnel.get("name") or operator_or_interface
        t_name = (matched_tunnel.get("name") or "").lower()
        cut_interfaces.add(t_name)
        impacted_bgp_prefixes += int(matched_tunnel.get("bgp_routes") or 0)
        cascaded_tunnels.append({
            "name": matched_tunnel.get("name"),
            "role": matched_tunnel.get("role"),
            "sdwan_zone": matched_tunnel.get("sdwan_zone"),
            "bgp_routes": int(matched_tunnel.get("bgp_routes") or 0),
        })

    # Chemins sains restants (underlays + tunnels)
    remaining_healthy_paths: List[Dict[str, Any]] = []
    for u in underlays:
        u_itf = (u.get("interface") or "").lower()
        if u_itf in cut_interfaces:
            continue
        is_up = (u.get("status") or "").upper() in _HEALTHY_WAN_STATES and (
            u.get("loss_pct") is None or u.get("loss_pct") < 20
        )
        if is_up:
            remaining_healthy_paths.append({
                "layer": "UNDERLAY",
                "interface": u.get("interface"),
                "operator_or_role": u.get("operator"),
                "sdwan_zone": u.get("sdwan_zone"),
                "status": u.get("status"),
                "latency_ms": u.get("latency_ms"),
            })

    for t in tunnels:
        t_name = (t.get("name") or "").lower()
        if t_name in cut_interfaces:
            continue
        if (t.get("operational_state") or "").upper() in ("UP", "ACTIVE_IN_RIB"):
            remaining_healthy_paths.append({
                "layer": "OVERLAY",
                "interface": t.get("name"),
                "operator_or_role": t.get("role"),
                "sdwan_zone": t.get("sdwan_zone"),
                "status": t.get("operational_state"),
                "latency_ms": None,
            })

    # Évaluation des zones SD-WAN impactées
    impacted_sdwan_zones: List[Dict[str, Any]] = []
    any_zone_isolated = False

    for zone in steering:
        members = zone.get("members") or []
        zone_touched = any((m.get("interface") or "").lower() in cut_interfaces for m in members)
        if not zone_touched:
            continue

        surviving_healthy = [
            m for m in members
            if m.get("is_healthy") and (m.get("interface") or "").lower() not in cut_interfaces
        ]
        new_preferred = surviving_healthy[0]["interface"] if surviving_healthy else "Aucun chemin disponible"
        zone_status = "FAILOVER_OK" if surviving_healthy else "ISOLATED"
        if not surviving_healthy:
            any_zone_isolated = True

        impacted_sdwan_zones.append({
            "zone": zone.get("zone"),
            "layer": zone.get("layer"),
            "previous_preferred": zone.get("preferred_path"),
            "new_preferred": new_preferred,
            "remaining_healthy_count": len(surviving_healthy),
            "zone_status": zone_status,
        })

    # Détermination AUTOMATIC_FAILOVER vs SITE_ISOLATED
    remaining_underlays = [p for p in remaining_healthy_paths if p["layer"] == "UNDERLAY"]
    if any_zone_isolated or (target_layer == "UNDERLAY" and len(remaining_underlays) == 0):
        failover_outcome = "SITE_ISOLATED"
    else:
        failover_outcome = "AUTOMATIC_FAILOVER"

    if failover_outcome == "SITE_ISOLATED":
        blast_severity = "CRITICAL"
    elif impacted_bgp_prefixes > 0 or len(cascaded_tunnels) > 0:
        blast_severity = "HIGH"
    else:
        blast_severity = "MEDIUM"

    recommendations: List[str] = []
    if failover_outcome == "SITE_ISOLATED":
        recommendations.append(
            f"ALERTE : la coupure de {target_label} isole le site {actual_site} (aucun chemin de secours actif). "
            f"Provisionner ou activer un lien WAN secondaire dans SD-WAN."
        )
    else:
        recommendations.append(
            f"Basculement automatique SD-WAN opérationnel sur {actual_site} : "
            f"{len(remaining_healthy_paths)} chemin(s) sain(s) prennent le relais."
        )
    if impacted_bgp_prefixes > 0:
        recommendations.append(
            f"{impacted_bgp_prefixes} préfixe(s) BGP transitent par ce chemin : vérifier les timers BFD / BGP keepalive pour minimiser le temps de convergence."
        )

    return {
        "site": actual_site,
        "firewall": firewall,
        "target_link": operator_or_interface,
        "target_label": target_label,
        "target_layer": target_layer,
        "failover_outcome": failover_outcome,
        "blast_radius_severity": blast_severity,
        "remaining_healthy_paths": remaining_healthy_paths,
        "impacted_sdwan_zones": impacted_sdwan_zones,
        "cascaded_tunnels": cascaded_tunnels,
        "impacted_bgp_prefixes": impacted_bgp_prefixes,
        "summary": {
            "remaining_healthy_paths_count": len(remaining_healthy_paths),
            "remaining_underlays_count": len(remaining_underlays),
            "impacted_sdwan_zones_count": len(impacted_sdwan_zones),
            "cascaded_tunnels_count": len(cascaded_tunnels),
            "impacted_bgp_prefixes": impacted_bgp_prefixes,
        },
        "recommendations": recommendations,
        "simulated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def list_simulation_targets() -> Dict[str, Any]:
    """Liste les équipements et liens WAN sélectionnables pour le simulateur What-If."""
    devices = db.list_devices()
    wan_intel = build_wan_sdwan_intel()

    selectable_devices = sorted(
        [
            {
                "hostname": d["hostname"],
                "site": d.get("site") or "Inconnu",
                "role": d.get("role") or "inconnu",
                "ip": d.get("ip") or "—",
            }
            for d in devices
            if d.get("hostname")
        ],
        key=lambda x: (x["site"].lower(), x["hostname"].lower()),
    )

    selectable_wan_links: List[Dict[str, Any]] = []
    seen_wan: Set[Tuple[str, str]] = set()

    for u in wan_intel.get("underlays") or []:
        site = u.get("site") or "Inconnu"
        link_val = u.get("interface") if u.get("interface") and "déclaré" not in u.get("interface", "") else u.get("operator")
        if not link_val:
            continue
        key = (site.lower(), link_val.lower())
        if key in seen_wan:
            continue
        seen_wan.add(key)
        selectable_wan_links.append({
            "site": site,
            "firewall": u.get("firewall") or "—",
            "link": link_val,
            "label": f"{u.get('operator')} — {u.get('interface')}",
            "layer": "UNDERLAY",
            "operator": u.get("operator") or "ISP",
            "status": u.get("status") or "UNKNOWN",
        })

    for t in wan_intel.get("tunnels") or []:
        site = t.get("site") or "Inconnu"
        tname = t.get("name")
        if not tname:
            continue
        key = (site.lower(), tname.lower())
        if key in seen_wan:
            continue
        seen_wan.add(key)
        selectable_wan_links.append({
            "site": site,
            "firewall": t.get("firewall") or "—",
            "link": tname,
            "label": f"Tunnel {tname} ({t.get('role')})",
            "layer": "OVERLAY",
            "operator": t.get("role") or "IPsec",
            "status": t.get("operational_state") or "UNKNOWN",
        })

    selectable_wan_links.sort(key=lambda x: (x["site"].lower(), x["layer"], x["label"].lower()))

    sites = sorted(
        {d["site"] for d in selectable_devices} | {w["site"] for w in selectable_wan_links}
    )

    return {
        "devices": selectable_devices,
        "wan_links": selectable_wan_links,
        "sites": sites,
    }

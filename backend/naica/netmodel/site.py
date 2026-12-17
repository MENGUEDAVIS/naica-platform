"""
Assembleur de site — relie les faits (Cisco, FortiGate, WAN) en une vue unique et cohérente.

`assemble_site(inputs)` est une fonction PURE : aucune lecture base, aucun effet de bord (en particulier,
aucune alerte n'est créée — ce qui manque est un `knowledge_gap`, jamais une alerte opérationnelle).
Le chargement des entrées (SQL groupé, par site) est dans naica.site_intel.
"""

import ipaddress
import json
from collections import Counter, OrderedDict
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from naica.netmodel.coverage import compute_coverage, FRESH_HOURS
from naica.netmodel.evidence import evidence, UNKNOWN_EVIDENCE, age_hours, get_now
from naica.netmodel.firewall_links import build_l3_adjacencies, build_fw_l2_links
from naica.netmodel.fhrp import build_fhrp, ip_owners
from naica.netmodel.l2 import collect_channels, attach_port_channels, annotate_trunks
from naica.netmodel.routing import cisco_routes, default_next_hops, egress_chains
from naica.netmodel.types import KnowledgeGap
from naica.assurance.dhcp import FortiGateDhcpProvider, ManualIpamDhcpProvider, gateway_corroboration
from naica.assurance.fusion import fuse_firewall_switch
from naica.netmodel.operational import build_routing_contexts, build_dynamic_routing, annotate_port_channels_operational
from naica.netmodel.vlans import build_vlans
from naica.netmodel.wan import build_wan
from naica.parsers import parse_l3_interfaces, parse_channel_groups, parse_routing_config
from naica.topology import (
    cached_graph, decorate_nodes, parsed_config, observed_at as cfg_observed_at, role_kind, build_layer2_indexes, KIND_TIER,
)

L3_KINDS = ("core", "distribution", "router")

# ---------------------------------------------------------------------------
# Parsing mémoïsé des running-config (immuables par config_id)
# ---------------------------------------------------------------------------

_RUNNING_CACHE: "OrderedDict[Any, Dict[str, Any]]" = OrderedDict()
_RUNNING_CACHE_MAX = 512


def parsed_running(row: Dict[str, Any]) -> Dict[str, Any]:
    """{l3, channels, routing} d'un running-config. Une config_id est immuable : un seul parsing."""
    key = row.get("config_id")
    if key is not None and key in _RUNNING_CACHE:
        _RUNNING_CACHE.move_to_end(key)
        return _RUNNING_CACHE[key]
    rc = row.get("running_config") or ""
    out = {"l3": parse_l3_interfaces(rc), "channels": parse_channel_groups(rc), "routing": parse_routing_config(rc)}
    if key is not None:
        _RUNNING_CACHE[key] = out
        while len(_RUNNING_CACHE) > _RUNNING_CACHE_MAX:
            _RUNNING_CACHE.popitem(last=False)
    return out


def _gap(gaps: List[Dict[str, Any]], scope: str, kind: str, subject: str, message: str, impact: str = "info") -> None:
    gaps.append(KnowledgeGap(id=f"{scope}:{kind}:{subject}", scope=scope, kind=kind, subject=subject,
                             message=message, impact=impact).to_dict())


def _is_collectable(d: Dict[str, Any]) -> bool:
    return (role_kind(d.get("role")) not in ("firewall", "server")
            and (d.get("protocol") or "telnet").lower() not in ("none", ""))


def assemble_site(inp: Dict[str, Any]) -> Dict[str, Any]:
    now: datetime = inp.get("now") or get_now()
    site: str = inp["site"]
    devices: List[Dict] = inp["devices"]
    all_devices: List[Dict] = inp["all_devices"]
    configs: List[Dict] = inp["configs"]
    gaps: List[Dict[str, Any]] = []

    dev_by_host = {d["hostname"]: d for d in devices}
    cfg_by_host = {c["hostname"]: c for c in configs if c["hostname"] in dev_by_host}
    parsed = {h: parsed_config(c) for h, c in cfg_by_host.items()}
    obs = {h: cfg_observed_at(c) for h, c in cfg_by_host.items()}
    kind_of = {h: role_kind(d.get("role")) for h, d in dev_by_host.items()}

    # ------------------------------------------------------------------ graphe L2 (observé)
    graph = cached_graph(all_devices, list(cfg_by_host.values()))
    site_graph_nodes = {k: v for k, v in graph["nodes"].items() if v["site"] == site}
    nodes = decorate_nodes({"nodes": site_graph_nodes, "phones": graph["phones"]}, devices, inp["scores"])
    node_ids = {n["id"] for n in nodes}
    site_links = [l for l in graph["links"] if l["from"] in node_ids and l["to"] in node_ids]
    external = [l for l in graph["links"] if (l["from"] in node_ids) != (l["to"] in node_ids)]

    # ------------------------------------------------------------------ L3 : running-config des équipements L3
    l3_ids = {d["id"]: d["hostname"] for d in devices if kind_of[d["hostname"]] in L3_KINDS}
    for h, p in parsed.items():            # équipement de rôle inconnu mais dont la table de routage prouve qu'il route
        r = p.get("route")
        if h not in l3_ids.values() and kind_of[h] == "unknown" and r and any(x["iface"] and x["iface"].lower().startswith("vl") and x["proto"] == "connected" for x in r["routes"]):
            l3_ids[dev_by_host[h]["id"]] = h
    running = inp["load_running"](list(l3_ids)) if l3_ids else {}
    prun = {l3_ids[did]: parsed_running(row) for did, row in running.items() if did in l3_ids and row.get("running_config")}
    l3_all = {h: r["l3"] for h, r in prun.items()}
    # Contextes de routage : seules les interfaces de la table GLOBALE alimentent la vue VLAN/sous-réseau (clé = cidr).
    # Les interfaces en VRF sont modélisées à part, clé (contexte, cidr) : deux CIDR identiques dans deux VRF ne fusionnent jamais.
    l3_by_host = {h: [i for i in ifs if not i.get("vrf")] for h, ifs in l3_all.items()}
    vrf_ifaces = {h: [i for i in ifs if i.get("vrf")] for h, ifs in l3_all.items()}
    l3_obs = {l3_ids[did]: row.get("observed_at") or row.get("collected_at") for did, row in running.items() if did in l3_ids}

    # ------------------------------------------------------------------ port-channels + trunks
    host_data = {h: {"parsed": parsed[h], "observed_at": obs[h]} for h in parsed}
    channels = collect_channels(host_data, {h: r["channels"] for h, r in prun.items()})
    links, port_channels, member_idx = attach_port_channels(site_links, channels)
    annotate_trunks(links, {h: parsed[h]["trunks"] for h in parsed}, member_idx)

    # ------------------------------------------------------------------ pare-feu : instantanés API
    fw_snaps = [s for s in inp["fw_snapshots"] if s.get("data")]
    arp_ip2mac, _m2i, mac_attach = build_layer2_indexes(list(cfg_by_host.values()))
    already = {frozenset([l["from"], l["to"]]) for l in links}
    fw_links = build_fw_l2_links(fw_snaps, arp_ip2mac, mac_attach, node_ids, already)
    links = links + fw_links

    fw_fusion = fuse_firewall_switch(fw_snaps, parsed, {h: [i for i in ifs if not i.get("vrf")] for h, ifs in {h: r["l3"] for h, r in prun.items()}.items()},
                                     obs, inp.get("declared_links"))
    for fz in fw_fusion:      # une adjacence prouvée (LLDP) renforce le lien existant ; sans LLDP rien n'est promu
        if not fz["direct_adjacency_proven"]:
            continue
        for l in links:
            if {l["from"], l["to"]} == {fz["firewall"], fz["switch"]} and l["evidence"]["state"] != "confirmed":
                l["evidence"] = fz["evidence"]
                l["fusion"] = {"signals": [s["signal"] for s in fz["signals"]]}

    # liens déclarés par un humain (settings.yaml › declared_links) : jamais « confirmed »
    confirmed_pairs = {frozenset([l["from"], l["to"]]) for l in links if l["evidence"]["state"] == "confirmed"}
    for dl in inp.get("declared_links") or []:
        a, b = dl.get("a"), dl.get("b")
        if a in node_ids and b in node_ids and frozenset([a, b]) not in confirmed_pairs:
            links.append({"id": f"{a}:{dl.get('a_port', '')}|{b}:{dl.get('b_port', '')}", "from": a, "to": b,
                          "from_port": dl.get("a_port", "") or "", "to_port": dl.get("b_port", "") or "", "kind": "l2",
                          "trunk": None, "evidence": evidence("declared", "manual", None, 1.0,
                                                              dl.get("note") or "lien déclaré dans la configuration NAICA")})

    linked = {l["from"] for l in links} | {l["to"] for l in links}
    for n in nodes:
        n["linked"] = n["id"] in linked
        n["degree"] = sum(1 for l in links if n["id"] in (l["from"], l["to"]))

    # ------------------------------------------------------------------ FHRP
    owners = ip_owners(l3_by_host, {h: d.get("ip") for h, d in dev_by_host.items()})
    fhrp = build_fhrp(l3_by_host, parsed, obs, owners, now)

    # ------------------------------------------------------------------ VLAN / sous-réseaux / passerelles
    facts = {
        "vlan_rows": {h: p["vlans"] for h, p in parsed.items()}, "trunks": {h: p["trunks"] for h, p in parsed.items()},
        "macs": {h: p["mac"] for h, p in parsed.items()}, "arp": {h: p["arp"] for h, p in parsed.items()},
        "observed_at": obs, "l3": l3_by_host, "l3_obs": l3_obs, "fhrp": fhrp, "fw_snapshots": fw_snaps,
    }
    vlan_rows, vlan_detail, subnets = build_vlans(facts)
    l3_adj = build_l3_adjacencies(l3_by_host, fw_snaps, facts["arp"])

    # ------------------------------------------------------------------ routage
    routes_by_host: Dict[str, List[Dict]] = {}
    defaults: Dict[str, List[Dict]] = {}
    default_routes: List[Dict[str, Any]] = []
    routing_devices = []
    for h in sorted(l3_by_host):
        r = parsed[h].get("route") if h in parsed else None
        rts = cisco_routes(h, r, obs.get(h))
        routes_by_host[h] = rts
        hops = default_next_hops(rts, (r or {}).get("gateway_of_last_resort"))
        src_ev = evidence("confirmed", "show_ip_route", obs.get(h), 0.9, "show ip route")
        if not hops:        # repli : route statique par défaut de la configuration (déclarée, non observée)
            st = [x for x in (prun[h]["routing"]["static_routes"] if h in prun else []) if x["default"]]
            hops = [{"ip": x["next_hop"] if x["next_hop"][0].isdigit() else None,
                     "interface": None if x["next_hop"][0].isdigit() else x["next_hop"]} for x in st]
            src_ev = evidence("declared", "running-config", l3_obs.get(h), 0.5, "ip route 0.0.0.0 0.0.0.0 (configuration, table de routage non collectée)")
        defaults[h] = hops
        for hop in hops:
            nh_owner = None
            default_routes.append({"device": h, "next_hop": hop["ip"], "interface": hop.get("interface"),
                                   "observed_at": obs.get(h), "evidence": src_ev})
        counts = Counter(x["kind"] for x in rts)
        routing_devices.append({"device": h, "has_route_table": r is not None, "route_count": len(rts),
                                "counts": dict(counts), "defaults": hops, "default_evidence": src_ev if hops else UNKNOWN_EVIDENCE,
                                "static_in_config": len((prun[h]["routing"]["static_routes"] if h in prun else [])),
                                "dynamic_protocols_in_config": [k for k in ("ospf", "bgp", "eigrp") if h in prun and prun[h]["routing"].get(k)]})

    fw_ifaces = {s["hostname"]: s["data"]["interfaces"] for s in fw_snaps}
    fw_exits: Dict[str, List[Dict]] = {}
    for s in fw_snaps:
        d = s["data"]
        members = d.get("sdwan", {}).get("members") or []
        ex = []
        for r in d.get("routes") or []:
            if r["kind"] != "default":
                continue
            nh = r["next_hops"][0]
            if r.get("via_sdwan") and members:
                ex.extend({"interface": m["interface"], "gateway": m.get("gateway"), "via": "sd-wan"} for m in members)
            else:
                ex.append({"interface": nh.get("interface"), "gateway": nh.get("ip"), "via": "route"})
        seen, uniq = set(), []
        for e in ex:
            k = (e["interface"], e["gateway"])
            if k not in seen:
                seen.add(k)
                uniq.append(e)
        fw_exits[s["hostname"]] = uniq
    sub_owners = {s["cidr"]: [o for o in s["owners"] if not o["shutdown"]] for s in subnets if s["owners"]}
    chains = egress_chains(sub_owners, defaults, l3_by_host, fw_ifaces, fw_exits,
                           {**obs, **{x["hostname"]: x.get("collected_at") for x in fw_snaps}})
    grouped: "OrderedDict[str, Dict]" = OrderedDict()
    for c in chains:
        sig = json.dumps([c["from"], [(st["device"], st["next_hop"]) for st in c["steps"]], c["exit"].get("type"), c["exit"].get("device")])
        g = grouped.setdefault(sig, {"from": c["from"], "subnets": [], "steps": c["steps"], "exit": c["exit"], "method": c["method"]})
        g["subnets"].append(c["subnet"])
    egress = list(grouped.values())

    # ------------------------------------------------------------------ WAN
    wan_state = inp.get("wan_state") or {"state": "unknown", "links": [], "observed_at": None}
    wan_model = build_wan(site, inp["wan_facts"].get("declared", []), inp["wan_facts"].get("observed", []), fw_snaps, now)
    has_decl = any(l["declared"] for l in wan_model["links"])
    has_obs = any(l["observed"] for l in wan_model["links"])
    wan = {
        "state": wan_state["state"], "observed_at": wan_state["observed_at"], "technology": None,
        "links": wan_model["links"],
        "evidence": (evidence("declared", "manual", wan_state["observed_at"], 0.8, "opérateurs déclarés (wan_links) ; statut mesuré par FortiGate")
                     if has_decl else evidence("inferred", "probe_guess", wan_state["observed_at"], 0.5,
                                               "mesures FortiGate sans lien déclaré ; opérateur déduit d'alias / préfixes IP")
                     if has_obs else UNKNOWN_EVIDENCE),
    }

    # ------------------------------------------------------------------ pare-feu (bloc de présentation)
    firewalls = []
    snap_by_host = {s["hostname"]: s for s in inp["fw_snapshots"]}
    fw_hosts = sorted(h for h, k in kind_of.items() if k == "firewall")
    for h in fw_hosts:
        s = snap_by_host.get(h)
        d = (s or {}).get("data")
        age = age_hours((s or {}).get("collected_at"), now)
        state = ("no_snapshot" if not s else "failed" if (not s["ok"] and not d) else
                 "stale" if (age is not None and age > FRESH_HOURS) or not s["ok"] else "ok")
        fl = [l["id"] for l in links if h in (l["from"], l["to"])]
        firewalls.append({
            "device": h, "ip": dev_by_host[h].get("ip"), "state": state, "collected_at": (s or {}).get("collected_at"),
            "errors": (s or {}).get("errors") or [],
            "model": (d or {}).get("model"), "version": (d or {}).get("version"), "ha": (d or {}).get("ha"),
            "sdwan": ({k: v for k, v in d["sdwan"].items()} if d else None),
            "interfaces": [{k: i.get(k) for k in ("name", "type", "alias", "role", "vlan_id", "parent", "members", "ip", "cidr",
                                                 "link", "admin_status", "evidence")} for i in (d or {}).get("interfaces", [])[:120]],
            "default_exits": fw_exits.get(h, []), "route_count": len((d or {}).get("routes") or []),
            "link_ids": fl, "adjacencies": [a["id"] for a in l3_adj if h in (a["a_device"], a["b_device"])],
            "available": (d or {}).get("available"),
        })

    # ------------------------------------------------------------------ contextes de routage (VRF) + protocoles dynamiques
    routing_contexts, networks_by_context = build_routing_contexts(vrf_ifaces, parsed, prun, obs, l3_obs)
    dynamic = build_dynamic_routing(parsed, prun, obs)
    operational = annotate_port_channels_operational(port_channels, links, parsed, obs)

    # ------------------------------------------------------------------ couverture + lacunes
    collectable = [d for d in devices if _is_collectable(d)]
    fresh = [d for d in collectable if d["hostname"] in obs and (age_hours(obs[d["hostname"]], now) or 0) <= FRESH_HOURS]
    with_nbr = [d for d in collectable if d["hostname"] in parsed and (parsed[d["hostname"]]["cdp"] or parsed[d["hostname"]]["lldp"])]
    with_if = [d for d in collectable if d["hostname"] in parsed and (parsed[d["hostname"]]["int_status"] or parsed[d["hostname"]]["desc"])]
    fw_known = [f for f in firewalls if f["state"] == "ok" and f["interfaces"]]
    vlans_scope = [v for v in vlan_rows if v["defined_on"] or v["hosts_observed"] or v["firewall"]]
    vlans_sub = [v for v in vlans_scope if v["subnets"]]
    subs_scope = [s for s in subnets if s["vlan_ids"]]        # sous-réseaux d'hôtes (hors transit / WAN)
    subs_gw = [s for s in subs_scope if s["gateway"]]
    cov = compute_coverage({
        "collectable": len(collectable), "fresh": len(fresh), "with_neighbors": len(with_nbr),
        "devices_total": len(devices), "with_role": sum(1 for d in devices if kind_of[d["hostname"]] != "unknown"),
        "with_ifaces": len(with_if), "firewalls_declared": len(fw_hosts), "firewalls_known": len(fw_known),
        "vlans_total": len(vlans_scope), "vlans_with_subnet": len(vlans_sub),
        "subnets_total": len(subs_scope), "subnets_with_gateway": len(subs_gw),
        "fhrp_total": len(fhrp), "fhrp_observed": sum(1 for g in fhrp if g["state"] != "configured_only"),
    })

    for d in collectable:
        h = d["hostname"]
        if h not in cfg_by_host:
            _gap(gaps, "device", "no_config", h, f"{h} : aucune configuration collectée.", "limits_analysis")
        elif (age_hours(obs[h], now) or 0) > FRESH_HOURS:
            _gap(gaps, "device", "stale_config", h, f"{h} : dernière observation il y a {int(age_hours(obs[h], now) or 0)} h (> {int(FRESH_HOURS)} h).")
        elif not (parsed[h]["cdp"] or parsed[h]["lldp"]):
            _gap(gaps, "device", "no_neighbors", h, f"{h} : aucun voisin CDP/LLDP lu (non rattaché plutôt que deviné).")
    for d in devices:
        if kind_of[d["hostname"]] == "unknown":
            _gap(gaps, "device", "no_role", d["hostname"], f"{d['hostname']} : rôle d'inventaire absent.")
    for n in nodes:
        if n["known"] and not n["linked"] and kind_of.get(n["id"]) != "server":
            _gap(gaps, "device", "unlinked", n["id"], f"{n['id']} : aucun lien (CDP/LLDP, MAC/ARP ou déclaré) — non rattaché plutôt que deviné.")
    for f in firewalls:
        if f["state"] == "no_snapshot":
            _gap(gaps, "firewall", "no_snapshot", f["device"], f"{f['device']} : aucun instantané API FortiGate (interfaces, routes, SD-WAN inconnus).", "limits_analysis")
        elif f["state"] in ("failed", "stale"):
            _gap(gaps, "firewall", "snapshot_" + f["state"], f["device"], f"{f['device']} : instantané API {'en échec' if f['state'] == 'failed' else 'obsolète'}.", "limits_analysis")
        missing = [k for k, ok in (f["available"] or {}).items() if not ok]
        if f["state"] in ("ok", "stale") and missing:
            _gap(gaps, "firewall", "partial_snapshot", f["device"], f"{f['device']} : endpoints non rapportés : {', '.join(missing)}.")
        if f["state"] in ("ok", "stale") and not f["link_ids"] and not f["adjacencies"]:
            _gap(gaps, "firewall", "no_relation", f["device"], f"{f['device']} : aucune relation établie avec le reste du site (ni câblage, ni sous-réseau commun).")
    for v in vlan_rows:
        if v["status"] == "unresolved" or (not v["subnets"] and (v["defined_on"] or v["hosts_observed"])):
            _gap(gaps, "vlan", "no_subnet", v["id"], f"VLAN {v['id']} : sous-réseau inconnu (vu sur {', '.join(v['observed_on'][:4]) or 'aucun équipement'}).", "limits_analysis")
        elif v["subnets"] and not v["gateways"]:
            _gap(gaps, "vlan", "no_gateway", v["id"], f"VLAN {v['id']} : sous-réseau connu, passerelle inconnue.", "limits_analysis")
        if v["subnet_conflict"]:
            _gap(gaps, "vlan", "subnet_conflict", v["id"], f"VLAN {v['id']} : plusieurs sous-réseaux actifs ({', '.join(v['subnets'])}).", "limits_analysis")
        if v["name_consistency"] == "conflict":
            _gap(gaps, "vlan", "name_conflict", v["id"], f"VLAN {v['id']} : noms différents selon les équipements ({', '.join(v['names'])}).")
        if any(g.get("also_on_cisco") for g in v["gateways"]):
            _gap(gaps, "vlan", "dual_gateway", v["id"], f"VLAN {v['id']} : passerelle possible sur Cisco ET sur FortiGate (migration ou doublon).")
    for g in fhrp:
        if g["state"] == "configured_only":
            _gap(gaps, "fhrp", "state_unknown", f"{g['interface']}/{g['group']}", f"{g['protocol'].upper()} {g['interface']} groupe {g['group']} : configuré, état actif/standby non collecté.", "limits_analysis")
        elif g["state"] == "conflict":
            _gap(gaps, "fhrp", "conflict", f"{g['interface']}/{g['group']}", f"{g['protocol'].upper()} {g['interface']} groupe {g['group']} : observations contradictoires.", "limits_analysis")
        if g.get("vip_conflict"):
            _gap(gaps, "fhrp", "vip_conflict", f"{g['interface']}/{g['group']}", f"{g['protocol'].upper()} groupe {g['group']} : adresses virtuelles différentes selon les membres.")
    for pc in port_channels:
        if pc["protocol"] is None and pc["evidence"]["state"] == "confirmed":
            _gap(gaps, "port_channel", "protocol_unknown", f"{pc['device']}:{pc['name']}", f"{pc['device']} {pc['name']} : protocole (LACP/PAgP/statique) non indiqué par la sortie.")
        bad = [m["port"] for m in pc["members"] if m["state"] not in ("bundled", "unknown")]
        if bad:
            _gap(gaps, "port_channel", "member_not_bundled", f"{pc['device']}:{pc['name']}", f"{pc['device']} {pc['name']} : membre(s) non agrégé(s) {', '.join(bad)}.")
    seen_conflict = set()
    for l in links:
        b = l.get("bundle")
        if b and b["protocol"] == "conflict" and b["id"] not in seen_conflict:
            seen_conflict.add(b["id"])
            _gap(gaps, "port_channel", "protocol_conflict", b["id"], f"Port-channel {b['id']} : protocoles différents aux deux extrémités.", "limits_analysis")
    for rd in routing_devices:
        if not rd["has_route_table"]:
            _gap(gaps, "routing", "no_route_table", rd["device"], f"{rd['device']} : table de routage non collectée.")
        elif not rd["defaults"]:
            _gap(gaps, "routing", "no_default_route", rd["device"], f"{rd['device']} : aucune route par défaut collectée.")
    if not l3_ids:
        _gap(gaps, "site", "no_l3_device", site, "Aucun équipement L3 (cœur/distribution/routeur) déclaré : sous-réseaux et passerelles Cisco inconnus.", "limits_analysis")
    elif l3_ids and not l3_by_host:
        _gap(gaps, "site", "no_l3_config", site, "Aucune interface L3 lisible dans les configs collectées : sous-réseaux inconnus.", "limits_analysis")
    _gap(gaps, "wan", "technology_unknown", site, "Technologie du lien WAN (MPLS, fibre, FH, 4G…) : non collectée.")
    for l in wan["links"]:
        if l["observed"] and not l["declared"]:
            _gap(gaps, "wan", "operator_not_declared", l["local_interface"] or "?", f"WAN {l['local_interface']} : opérateur « {l['operator']} » déduit, aucun lien déclaré.")
        if l["declared"] and not l["observed"]:
            _gap(gaps, "wan", "not_measured", l["operator"] or "?", f"WAN {l['operator']} : déclaré, aucune mesure FortiGate.")
    if not wan["links"]:
        _gap(gaps, "wan", "no_link", site, "Aucun lien WAN déclaré ni mesuré pour ce site.")
    _gap(gaps, "routing", "dynamic_routing_not_simulated", site,
         "Routage dynamique (OSPF/BGP) non simulé : la sortie d'un sous-réseau suit les routes par défaut collectées, sans vérification formelle.")

    scopes = FortiGateDhcpProvider(fw_snaps).scopes() + ManualIpamDhcpProvider(inp.get("dhcp_manual")).scopes()
    dhcp_gw = gateway_corroboration(subnets, scopes)
    for x in dhcp_gw:
        if x["status"] == "mismatch":
            _gap(gaps, "vlan", "dhcp_mismatch", x["subnet"], f"{x['subnet']} : DHCP distribue {x['default_router']}, passerelle identifiée {x['identified_gateway']}.")

    evidence_gaps = [g["message"] for g in gaps]
    node_kinds = Counter(n["kind"] for n in nodes)
    unlinked = sorted(n["id"] for n in nodes if not n["linked"] and n["known"])

    return {
        "site": site, "generated_at": now.strftime("%Y-%m-%d %H:%M"),
        "role": inp["role"], "posture": inp.get("posture"),
        "summary": {
            "devices": len(devices), "by_kind": dict(node_kinds),
            "links": dict(Counter(l["evidence"]["state"] for l in links)),
            "unlinked_devices": unlinked,
            "devices_with_cdp": sum(1 for h, p in parsed.items() if p["cdp"]),
            "devices_with_config": len(cfg_by_host), "external_links": len(external),
            "port_channels": len(port_channels), "vlans": len(vlan_rows), "subnets": len(subnets), "fhrp_groups": len(fhrp),
            "knowledge_gaps": len(gaps), "coverage": cov["score"],
        },
        "coverage": cov,
        "nodes": nodes, "links": links, "external_links": external,
        "port_channels": port_channels, "l3_adjacencies": l3_adj,
        "firewalls": firewalls, "wan": wan,
        "vlans": vlan_rows, "subnets": subnets, "fhrp": fhrp,
        "trunks": [{"device": h, "port": t["port"], "mode": t.get("mode"), "status": t.get("status"), "native_vlan": t.get("native_vlan"),
                    "vlans": t.get("active_vlans") or None, "allowed": t.get("allowed_vlans") or None,
                    "bundle_member_of": None} for h in sorted(parsed) for t in parsed[h]["trunks"]],
        "routing": {"devices": routing_devices, "egress": egress, "contexts": routing_contexts, "context_networks": networks_by_context,
                    "dynamic": dynamic},
        "lacp_operational": operational,
        "firewall_switch_evidence": fw_fusion,
        "dhcp": {"scopes": [x.to_dict() for x in scopes], "gateway_corroboration": dhcp_gw},
        "default_routes": default_routes,
        "knowledge_gaps": gaps, "evidence_gaps": evidence_gaps,
        "tiers": dict(KIND_TIER),
        "_vlan_detail": vlan_detail,
        "_ctx": {"parsed": parsed, "mac_attach": mac_attach},
    }


def _ev_min(ev: Dict[str, Any]) -> Dict[str, Any]:
    return {k: ev.get(k) for k in ("state", "source", "observed_at", "confidence")}


def compact_for_listing(out: Dict[str, Any]) -> Dict[str, Any]:
    """Version publiée de la vue site : le détail volumineux (observations FHRP, sources de sous-réseau,
    ports d'accès, passerelles secondaires) reste dans /sites/{site}/vlans/{vlan}. Ne modifie pas `out`."""
    res = {k: v for k, v in out.items() if not k.startswith("_")}
    res["vlans"] = []
    for v in out["vlans"]:
        c = {k: x for k, x in v.items() if k not in ("gateways", "carried_on", "subnet_sources", "access_ports")}
        c["observed_on"] = [h for h in v["observed_on"] if h not in v["defined_on"]]      # définis : voir defined_on
        c["gateways_other"] = [g for g in v["gateways"] if g is not v["gateway"]]
        c["gateway_count"] = len(v["gateways"])
        c["carried_count"] = len(v["carried_on"])
        res["vlans"].append(c)
    res["fhrp"] = []
    for g in out["fhrp"]:
        c = {k: x for k, x in g.items() if k != "observations"}
        c["configured_on"] = [{"device": x["device"], "priority": x["priority"], "preempt": x["preempt"]} for x in g["configured_on"]]
        c["evidence"] = _ev_min(g["evidence"])
        for role in ("active", "standby"):
            if c.get(role):
                c[role] = dict(c[role], evidence=_ev_min(c[role]["evidence"]))
        c["observers"] = [{"device": o["device"], "local_state": o["local_state"], "priority": o["priority"],
                           "observed_at": o["observed_at"], "state": o["evidence"]["state"]} for o in g["observations"]]
        res["fhrp"].append(c)
    res["subnets"] = [{"cidr": s["cidr"], "vlan_ids": s["vlan_ids"], "multi_vlan": s["multi_vlan"], "evidence": s["evidence"],
                       "owners": s["owners"],
                       "gateway": ({"ip": s["gateway"]["ip"], "type": s["gateway"]["type"], "owners": s["gateway"]["owners"]}
                                   if s["gateway"] else None)} for s in out["subnets"]]
    def _link(l: Dict[str, Any]) -> Dict[str, Any]:
        c = dict(l, trunk=({k: x for k, x in l["trunk"].items() if k != "evidence"} if l.get("trunk") else None))
        if l.get("bundle"):      # détail complet du port-channel : voir `port_channels`
            b = l["bundle"]
            c["bundle"] = {"id": b["id"], "protocol": b["protocol"], "evidence": b["evidence"],
                           "ends": [{"device": e["device"], "name": e["name"], "port": e["port"], "member_state": e["member_state"],
                                     "state": e["state"], "members": e["members"], "bundled": e["bundled"]} for e in b["ends"]]}
        return c
    res["links"] = [_link(l) for l in out["links"]]
    return res

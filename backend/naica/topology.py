"""
NAICA — Découverte réseau / cartographie (contrat de topologie canonique).

Reconstitue le graphe du réseau UNIQUEMENT à partir de preuves collectées :
  - voisinages CDP / LLDP (stockés dans configs.extra_shows) croisés avec l'inventaire ;
  - rattachement L2 des serveurs par ARP + table MAC (heuristique → marqué « inferred »).

Aucune relation n'est déduite des seuls rôles (« un access se branche sur une distribution »
n'est PAS une preuve). Chaque lien porte son évidence :

    evidence = {state, source, observed_at, confidence, detail}

    state       confirmed | inferred | declared | unknown
    source      cdp | lldp | cdp+lldp | mac_arp | manual | fortigate | none
    observed_at horodatage de la collecte qui a produit l'observation (ou null)
    confidence  0..1 (null si non applicable)

Contrat de nœud : {id, label, site, role, kind, tier, ip, is_online, is_reachable, score,
known, platform, ...}. Contrat de lien (L2Link) : {id, from, to, from_port, to_port, kind,
evidence, trunk}. Voir docs/audits/site-intelligence-2026-10-13.md.
"""

import json
import re
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple

from naica.database import db
from naica.status import reachability_payload
from naica.parsers import (
    parse_cdp, parse_lldp, parse_arp, parse_mac_table, parse_trunks, parse_vlans, parse_int_desc,
    parse_etherchannel_summary, parse_standby, parse_vrrp, parse_ip_route, parse_int_status,
    normalize_ifname, device_id_short,
)

# ---------------------------------------------------------------------------
# Évidence
# ---------------------------------------------------------------------------

from naica.parsers_ext import (  # noqa: E402
    parse_lacp_neighbor, parse_vrf_list, parse_ospf_neighbors, parse_ospf_interfaces, parse_bgp_summary,
)
from naica.netmodel.evidence import STATES, evidence, UNKNOWN_EVIDENCE  # noqa: E402,F401  (ré-export : API historique)

# ---------------------------------------------------------------------------
# Classification des équipements (affichage uniquement, jamais utilisée pour créer un lien)
# ---------------------------------------------------------------------------

KIND_TIER = {"firewall": 0, "router": 1, "core": 2, "distribution": 3, "access": 4,
             "ap": 5, "server": 5, "phone": 6, "unknown": 7}

_PLATFORM_KIND = [
    (re.compile(r"AIR-|access point|aironet", re.IGNORECASE), "ap"),
    (re.compile(r"phone|SEP", re.IGNORECASE), "phone"),
    (re.compile(r"fortigate|FGT|fortinet", re.IGNORECASE), "firewall"),
    (re.compile(r"router|ISR|ASR|C8\d{2}", re.IGNORECASE), "router"),
    (re.compile(r"catalyst|switch|WS-|C9\d{3}|C2\d{3}|C3\d{3}", re.IGNORECASE), "switch"),
]


def _platform_kind(platform: str) -> str:
    for rx, kind in _PLATFORM_KIND:
        if rx.search(platform or ""):
            return kind
    return "unknown"


def role_kind(role: Optional[str]) -> str:
    """Rôle d'inventaire -> type d'icône. Rôle absent => « unknown » (pas de repli
    arbitraire sur « access »)."""
    r = (role or "").strip().lower()
    if not r:
        return "unknown"
    if r == "ap" or "access point" in r or "wifi" in r or "wlan" in r:
        return "ap"
    if "fire" in r or "forti" in r or r in ("fw", "ngfw"):
        return "firewall"
    if "router" in r or r in ("rtr", "wan", "edge"):
        return "router"
    if "core" in r or "cœur" in r or "coeur" in r:
        return "core"
    if "dist" in r:
        return "distribution"
    if "serv" in r:
        return "server"
    if "access" in r or "poe" in r or "acces" in r or "accès" in r:
        return "access"
    return "unknown"


# ---------------------------------------------------------------------------
# Parsing mémoïsé — une config est immuable (clé = config_id), on ne re-parse donc pas
# toute la flotte à chaque requête.
# ---------------------------------------------------------------------------

_PARSE_CACHE: "OrderedDict[Any, Dict[str, Any]]" = OrderedDict()
_PARSE_CACHE_MAX = 4096


def _extra(cfg: Dict) -> Dict:
    try:
        return json.loads(cfg.get("extra_shows") or "{}")
    except Exception:
        return {}


def observed_at(cfg: Dict) -> Optional[str]:
    """Date de la dernière OBSERVATION des sorties show (≠ date du dernier changement de config)."""
    return cfg.get("observed_at") or cfg.get("collected_at")


def parsed_config(cfg: Dict) -> Dict[str, Any]:
    """Sorties show parsées d'une config (cdp, lldp, arp, mac, trunks, vlans, desc, etherchannel,
    standby, vrrp, route, int_status). Clé de cache = (config_id, observed_at) : les sorties show
    d'une même config sont rafraîchies à chaque collecte. Les listes retournées sont partagées :
    à ne pas modifier."""
    cid = cfg.get("config_id")
    key = (cid, observed_at(cfg)) if cid is not None else None
    if key is not None and key in _PARSE_CACHE:
        _PARSE_CACHE.move_to_end(key)
        return _PARSE_CACHE[key]
    extra = _extra(cfg)
    out = {
        "cdp": parse_cdp(extra.get("show_cdp_neighbors", "")),
        "lldp": parse_lldp(extra.get("show_lldp_neighbors", "")),
        "arp": parse_arp(extra.get("show_ip_arp", "")),
        "mac": parse_mac_table(extra.get("show_mac_table", "")),
        "trunks": parse_trunks(cfg.get("show_trunk") or ""),
        "vlans": parse_vlans(cfg.get("show_vlan") or ""),
        "desc": parse_int_desc(extra.get("show_int_desc", "")),
        "etherchannel": parse_etherchannel_summary(extra.get("show_etherchannel", "")),
        "standby": parse_standby(extra.get("show_standby", "")),
        "vrrp": parse_vrrp(extra.get("show_vrrp", "")),
        "route": parse_ip_route(extra.get("show_ip_route", "")) if extra.get("show_ip_route") else None,
        "int_status": parse_int_status(extra.get("show_int_status", "")),
        # Infrastructure Assurance v4 (None = commande non collectée ; {"supported": False} = non prise en charge)
        "lacp": parse_lacp_neighbor(extra["show_lacp_neighbor"]) if "show_lacp_neighbor" in extra else None,
        "vrf": parse_vrf_list(extra["show_vrf"]) if "show_vrf" in extra else None,
        "ospf": ({"neighbors": parse_ospf_neighbors(extra.get("show_ospf_neighbor")), "interfaces": parse_ospf_interfaces(extra.get("show_ospf_interface"))}
                 if "show_ospf_neighbor" in extra else None),
        "bgp": parse_bgp_summary(extra["show_bgp_summary"]) if "show_bgp_summary" in extra else None,
        "has_extra": bool(extra),
    }
    if key is not None:
        _PARSE_CACHE[key] = out
        while len(_PARSE_CACHE) > _PARSE_CACHE_MAX:
            _PARSE_CACHE.popitem(last=False)
    return out


def build_layer2_indexes(configs: List[Dict]):
    """À partir des dernières configs de la flotte, construit :
      - arp_mac2ip / arp_ip2mac : IP↔MAC (issus des show ip arp, surtout les cœurs)
      - mac_attach : MAC -> (hostname, port) du point d'attache réel (port d'accès,
        c.-à-d. port non-trunk portant le moins de MAC — heuristique standard).
    """
    arp_ip2mac: Dict[str, str] = {}
    arp_mac2ip: Dict[str, str] = {}
    candidates: Dict[str, list] = {}  # mac -> [(host, port, is_trunk, port_mac_count)]

    for cfg in configs:
        p = parsed_config(cfg)
        for a in p["arp"]:
            arp_ip2mac.setdefault(a["ip"], a["mac"])
            arp_mac2ip.setdefault(a["mac"], a["ip"])

        trunks = {normalize_ifname(t["port"]) for t in p["trunks"]}
        macs = [m for m in p["mac"] if m["type"] == "DYNAMIC"]
        per_port: Dict[str, int] = {}
        for m in macs:
            per_port[m["port"]] = per_port.get(m["port"], 0) + 1
        for m in macs:
            candidates.setdefault(m["mac"], []).append(
                (cfg["hostname"], m["port"], m["port"] in trunks, per_port.get(m["port"], 1))
            )

    mac_attach: Dict[str, tuple] = {}
    for mac, lst in candidates.items():
        # privilégier un port d'accès (non-trunk), puis celui avec le moins de MAC
        lst.sort(key=lambda x: (x[2], x[3]))
        host, port, _is_trunk, cnt = lst[0]
        mac_attach[mac] = (host, port, cnt)

    return arp_ip2mac, arp_mac2ip, mac_attach


# ---------------------------------------------------------------------------
# Graphe L2 : nœuds + liens avec évidence
# ---------------------------------------------------------------------------

def _get_device_sessions() -> Dict[str, str]:
    """Map chaque équipement à son dernier ID de session de découverte connu."""
    out: Dict[str, str] = {}
    try:
        with db.get_conn() as conn:
            rows = conn.execute(
                "SELECT hostname, session_id FROM discovery_commands GROUP BY hostname, session_id ORDER BY started_at ASC"
            ).fetchall()
            for r in rows:
                out[r["hostname"]] = r["session_id"]
            # Les instantanés FortiGate viennent de l'API REST, pas d'une session de découverte
            # SSH : ils n'ont PAS de session_id. Ne jamais en inventer un (GAP-002).
    except Exception:
        pass
    return out


def _is_real_port(p: Optional[str]) -> bool:
    return bool(p) and p not in ("—", "-")


def derive_graph(devices: List[Dict], configs: List[Dict], aliases: Optional[Dict[int, str]] = None) -> Dict[str, Any]:
    """Graphe issu des voisinages CDP/LLDP et du rattachement L2 des serveurs.

    Retourne {nodes (hors état dynamique), links, phones} :
      - nodes : équipements d'inventaire + voisins hors inventaire (known=False)
      - links : un lien par paire de ports physiques, CDP/LLDP vus des deux côtés fusionnés
      - phones : {hostname: nb de téléphones IP voisins} (agrégés, jamais dessinés)
    """
    if aliases is None:
        try:
            aliases = db.get_device_aliases()
        except Exception:
            aliases = {}

    cfg_by_dev = {c["device_id"]: c for c in configs}
    by_short: Dict[str, Dict] = {}
    by_ip: Dict[str, Dict] = {}
    nodes: Dict[str, Dict[str, Any]] = {}

    for d in devices:
        inv_name = d["hostname"]
        cfg = cfg_by_dev.get(d["id"])

        obs_name = None
        if cfg and cfg.get("running_config"):
            m = re.search(r"^\s*hostname\s+(\S+)", cfg["running_config"], re.MULTILINE)
            if m:
                obs_name = m.group(1).strip()
        if not obs_name:
            obs_name = (aliases or {}).get(d["id"]) or (cfg.get("observed_hostname") if cfg else None) or inv_name

        by_short[device_id_short(inv_name).lower()] = d
        if obs_name and device_id_short(obs_name).lower() != device_id_short(inv_name).lower():
            by_short[device_id_short(obs_name).lower()] = d

        if d.get("ip"):
            by_ip[d["ip"]] = d

        if cfg:
            extra = _extra(cfg)
            int_ips = re.findall(r"^\S+\s+(\d{1,3}(?:\.\d{1,3}){3})\s+", extra.get("show_ip_int_brief", ""), re.MULTILINE)
            for ip in int_ips:
                by_ip[ip] = d
            p_arp = parsed_config(cfg).get("arp") or []
            for a in p_arp:
                if a.get("local") and a.get("ip"):
                    by_ip[a["ip"]] = d

        kind = role_kind(d.get("role"))
        nodes[inv_name] = {
            "id": inv_name, "label": inv_name, "site": d.get("site") or "Inconnu",
            "role": d.get("role") or None, "kind": kind, "tier": KIND_TIER[kind],
            "ip": d.get("ip"), "known": True, "platform": None,
            "inventory_name": inv_name,
            "observed_hostname": obs_name,
            "canonical_device_id": d["id"],
        }

    links: Dict[Tuple, Dict[str, Any]] = {}
    phones: Dict[str, int] = {}

    def _resolve(name: str, ip: Optional[str]) -> Optional[Dict]:
        return by_short.get(device_id_short(name).lower()) or (by_ip.get(ip) if ip and ip != "—" else None)

    def _add(host: str, lport: str, other: str, rport: str, source: str, observed_at: Optional[str]):
        a, b = (host, lport), (other, rport)
        key = tuple(sorted([a, b]))
        lk = links.get(key)
        if lk is None:
            links[key] = {
                "ends": [a, b], "sources": {source}, "sides": {host},
                "observed": [observed_at], "observations": [(host, observed_at)],
            }
        else:
            lk["sources"].add(source)
            lk["sides"].add(host)
            lk["observed"].append(observed_at)
            lk["observations"].append((host, observed_at))

    for d in devices:
        cfg = cfg_by_dev.get(d["id"])
        if not cfg:
            continue
        p = parsed_config(cfg)
        obs = observed_at(cfg)
        for n in p["cdp"]:
            nbr = _resolve(n["device"], n.get("ip"))
            lport = normalize_ifname(n.get("local_port", "")) if _is_real_port(n.get("local_port")) else ""
            rport = normalize_ifname(n.get("remote_port", "")) if _is_real_port(n.get("remote_port")) else ""
            if nbr is None:
                kind = _platform_kind(n.get("platform", ""))
                if kind == "phone":  # les téléphones noieraient la carte : comptés, pas dessinés
                    phones[d["hostname"]] = phones.get(d["hostname"], 0) + 1
                    continue
                nid = device_id_short(n["device"])
                nodes.setdefault(nid, {
                    "id": nid, "label": nid, "site": d.get("site") or "Inconnu",  # site du voisin observé
                    "role": None, "kind": kind if kind != "switch" else "unknown",
                    "tier": KIND_TIER.get(kind if kind != "switch" else "unknown", 7),
                    "ip": n.get("ip") if n.get("ip") not in (None, "—") else None,
                    "known": False, "platform": n.get("platform"),
                })
                _add(d["hostname"], lport, nid, rport, "cdp", obs)
            elif nbr["hostname"] != d["hostname"]:
                _add(d["hostname"], lport, nbr["hostname"], rport, "cdp", obs)
        for n in p["lldp"]:
            name = n.get("system_name") or ""
            nbr = _resolve(name, n.get("mgmt_ip")) if name or n.get("mgmt_ip") else None
            lport = normalize_ifname(n.get("local_port", ""))
            caps = n.get("capabilities") or []
            if nbr is None:
                if "Téléphone" in caps:
                    phones[d["hostname"]] = phones.get(d["hostname"], 0) + 1
                elif "Point d'accès" in caps and name:
                    nid = device_id_short(name)
                    nodes.setdefault(nid, {
                        "id": nid, "label": nid, "site": d.get("site") or "Inconnu", "role": None,
                        "kind": "ap", "tier": KIND_TIER["ap"], "ip": n.get("mgmt_ip") or None,
                        "known": False, "platform": n.get("system_desc") or None,
                    })
                    _add(d["hostname"], lport, nid, "", "lldp", obs)
                continue  # voisin LLDP inconnu non-AP : ignoré (pas assez d'information)
            if nbr["hostname"] != d["hostname"]:
                pid = n.get("port_id") or ""
                rport = normalize_ifname(pid) if re.match(r"^[A-Za-z]{2,}[\d/.]+$", pid) else ""
                _add(d["hostname"], lport, nbr["hostname"], rport, "lldp", obs)

    session_map = _get_device_sessions()
    out_links: List[Dict[str, Any]] = []
    for key, lk in links.items():
        (h1, p1), (h2, p2) = lk["ends"]
        both = len({h for h in lk["sides"] if h in nodes and nodes[h]["known"]}) >= 2
        srcs = lk["sources"]
        source = "cdp+lldp" if len(srcs) > 1 else next(iter(srcs))
        observed = [o for o in lk["observed"] if o]
        max_obs = max(observed) if observed else None
        ev = evidence(
            "confirmed", source, max_obs,
            0.95 if both else 0.8,
            "vu depuis les deux extrémités" if both else "vu depuis une seule extrémité")
        h1_node = nodes.get(h1, {})
        h2_node = nodes.get(h2, {})

        prov = []
        for h_obs, obs_time in lk.get("observations", []):
            prov.append({
                "device": h_obs,
                "session_id": session_map.get(h_obs),
                "observed_at": obs_time,
            })
        latest_sess = None
        for p_item in prov:
            if p_item.get("observed_at") == max_obs and p_item.get("session_id"):
                latest_sess = p_item["session_id"]
                break
        if not latest_sess and prov:
            latest_sess = prov[0].get("session_id")

        lk_obj = {
            "id": f"{h1}:{p1}|{h2}:{p2}", "from": h1, "to": h2, "from_port": p1, "to_port": p2,
            "kind": "l2", "evidence": ev, "trunk": None,
            "source_session_id": latest_sess,
            "source_device": list(lk["sides"]),
            "source_observation_at": max_obs,
            "state": ev.get("state"),
            "stale": bool(ev.get("stale")),
            "provenance": prov,
        }
        meta = {}
        if h1_node.get("inventory_name") and h1_node.get("inventory_name") != h1_node.get("observed_hostname"):
            meta["inventory_name"] = h1_node.get("inventory_name")
            meta["observed_hostname"] = h1_node.get("observed_hostname")
            meta["canonical_device_id"] = h1_node.get("canonical_device_id")
        if h2_node.get("inventory_name") and h2_node.get("inventory_name") != h2_node.get("observed_hostname"):
            meta["remote_inventory_name"] = h2_node.get("inventory_name")
            meta["remote_observed_hostname"] = h2_node.get("observed_hostname")
            meta["remote_canonical_device_id"] = h2_node.get("canonical_device_id")
        if meta:
            lk_obj["metadata"] = meta
        if ev.get("stale"):
            lk_obj["stale"] = True
        out_links.append(lk_obj)

    # --- Rattachement L2 des serveurs (ARP IP→MAC + table MAC MAC→port) : INFÉRÉ ---
    arp_ip2mac, _mac2ip, mac_attach = build_layer2_indexes(configs)
    cfg_obs = {c["hostname"]: observed_at(c) for c in configs}
    linked_pairs = {frozenset([l["from"], l["to"]]) for l in out_links}
    for n in list(nodes.values()):
        if n["kind"] != "server" or not n.get("ip"):
            continue
        mac = arp_ip2mac.get(n["ip"])
        att = mac_attach.get(mac) if mac else None
        if not att:
            continue
        sw_host, sw_port, cnt = att
        if sw_host == n["id"] or sw_host not in nodes:
            continue
        pair = frozenset([n["id"], sw_host])
        if pair in linked_pairs:
            continue
        linked_pairs.add(pair)
        ev_srv = evidence(
            "inferred", "mac_arp", cfg_obs.get(sw_host), 0.6 if cnt == 1 else 0.4,
            f"MAC {mac} apprise sur {sw_host} {sw_port} ({cnt} MAC sur ce port)")
        srv_node = nodes.get(n["id"], {})
        sw_node = nodes.get(sw_host, {})
        sw_sess = session_map.get(sw_host)
        srv_lk = {
            "id": f"{n['id']}:|{sw_host}:{sw_port}", "from": n["id"], "to": sw_host,
            "from_port": "", "to_port": sw_port, "kind": "l2",
            "evidence": ev_srv, "trunk": None,
            "source_session_id": sw_sess,
            "source_device": [sw_host],
            "source_observation_at": ev_srv.get("observed_at"),
            "state": ev_srv.get("state"),
            "stale": bool(ev_srv.get("stale")),
            "provenance": [
                {"device": sw_host, "session_id": sw_sess, "observed_at": ev_srv.get("observed_at")}
            ],
            "metadata": {
                "inventory_name": srv_node.get("inventory_name", n["id"]),
                "observed_hostname": srv_node.get("observed_hostname", n["id"]),
                "canonical_device_id": srv_node.get("canonical_device_id"),
                "remote_inventory_name": sw_node.get("inventory_name", sw_host),
                "remote_observed_hostname": sw_node.get("observed_hostname", sw_host),
                "remote_canonical_device_id": sw_node.get("canonical_device_id"),
            },
        }
        if ev_srv.get("stale"):
            srv_lk["stale"] = True
        out_links.append(srv_lk)

    # --- Trunks : annoter chaque lien du trunk observé sur ses ports (preuve show interfaces trunk) ---
    trunk_by_port: Dict[Tuple[str, str], Dict] = {}
    for d in devices:
        cfg = cfg_by_dev.get(d["id"])
        if not cfg:
            continue
        for t in parsed_config(cfg)["trunks"]:
            trunk_by_port[(d["hostname"], normalize_ifname(t["port"]))] = {
                "mode": t.get("mode"), "status": t.get("status"),
                "native_vlan": t.get("native_vlan"), "vlans": t.get("active_vlans") or None,
            }
    for l in out_links:
        l["trunk"] = trunk_by_port.get((l["from"], l["from_port"])) or trunk_by_port.get((l["to"], l["to_port"]))

    return {"nodes": nodes, "links": out_links, "phones": phones}


_GRAPH_CACHE: "OrderedDict[Any, Dict[str, Any]]" = OrderedDict()
_GRAPH_CACHE_MAX = 64


def cached_graph(devices: List[Dict], configs: List[Dict]) -> Dict[str, Any]:
    """derive_graph mémoïsé sur (inventaire statique, config_id, observed_at) : ne change qu'après
    une collecte ou une modification d'inventaire, pas à chaque ping. Petit LRU : le graphe global et
    les graphes par site (vue Site) coexistent."""
    sig = (
        tuple(sorted((d["id"], d["hostname"], d.get("ip"), d.get("site"), d.get("role")) for d in devices)),
        tuple(sorted((c["device_id"], c.get("config_id"), c.get("observed_at")) for c in configs)),
    )
    g = _GRAPH_CACHE.get(sig)
    if g is not None:
        _GRAPH_CACHE.move_to_end(sig)
        return g
    g = derive_graph(devices, configs)
    _GRAPH_CACHE[sig] = g
    while len(_GRAPH_CACHE) > _GRAPH_CACHE_MAX:
        _GRAPH_CACHE.popitem(last=False)
    return g


def _latest_scores() -> Dict[int, int]:
    """Dernier score par device_id en UNE requête (pas de N+1)."""
    return db.get_latest_scores_map()


def decorate_nodes(graph: Dict[str, Any], devices: List[Dict], scores: Dict[int, int]) -> List[Dict[str, Any]]:
    """Copie des nœuds + état dynamique (ping, joignabilité, score, téléphones voisins)."""
    by_host = {d["hostname"]: d for d in devices}
    out = []
    for n in graph["nodes"].values():
        n = dict(n)
        d = by_host.get(n["id"])
        if d:
            n.update({
                **reachability_payload(d),
                "ping_latency_ms": d.get("ping_latency_ms"), "score": scores.get(d["id"]),
                "phones": graph["phones"].get(n["id"], 0),
            })
        else:
            n.update({"is_online": None, "is_reachable": None, "reachable": None, "status": "unmanaged",
                      "ping_latency_ms": None, "score": None, "phones": 0})
        out.append(n)
    return out


def build_topology() -> Dict[str, Any]:
    """{nodes, edges, sites, site_links, generated_at} — graphe global (compat. ancien contrat :
    `edges` conserve from/to/from_port/to_port, enrichis de `evidence`)."""
    from datetime import datetime
    devices = db.list_devices()
    configs = db.list_latest_configs()
    graph = cached_graph(devices, configs)
    nodes = decorate_nodes(graph, devices, db.get_latest_scores_map())
    edges = [dict(l) for l in graph["links"]]

    site_of = {n["id"]: n["site"] for n in nodes}
    inter: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for e in edges:
        sa, sb = site_of.get(e["from"]), site_of.get(e["to"])
        if sa and sb and sa != sb:
            k = tuple(sorted([sa, sb]))
            slot = inter.setdefault(k, {"from": k[0], "to": k[1], "count": 0,
                                        # La technologie WAN (MPLS, fibre, 4G…) n'est PAS collectée.
                                        "technology": None, "evidence": e["evidence"]})
            slot["count"] += 1

    return {
        "nodes": nodes,
        "edges": edges,
        "sites": sorted({n["site"] for n in nodes}),
        "site_links": list(inter.values()),
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
    }


def resolve_port_destinations(device_id: int) -> Dict[str, Dict[str, Any]]:
    """Pour chaque port d'un équipement, déduit « vers quoi mène le trafic » :
    1. voisin CDP (infrastructure, nominatif)
    2. MACs apprises sur le port (nombre d'hôtes) + nom du VLAN
    3. description du port posée par l'admin
    Retourne {port_court: {destination, kind, detail, mac_count, description}}."""
    from naica.parsers import parse_mac_table, parse_int_desc, parse_vlans

    cfg = db.get_latest_config(device_id)
    if not cfg:
        return {}
    try:
        extra = json.loads(cfg.get("extra_shows") or "{}")
    except Exception:
        extra = {}

    vlan_names = {v["id"]: v["name"] for v in parse_vlans(cfg.get("show_vlan") or "")}
    descriptions = parse_int_desc(extra.get("show_int_desc", ""))

    # MAC -> hostname/IP connu (via l'ARP de la flotte + l'inventaire) pour nommer
    # les hôtes derrière un port (ex. « Gi0/21 → MSG2 »).
    _ip2mac, mac2ip, _att = build_layer2_indexes(db.list_latest_configs())
    ip2host = {d["ip"]: d["hostname"] for d in db.list_devices() if d.get("ip")}

    def _name_mac(mac: str) -> Optional[str]:
        ip = mac2ip.get(mac)
        if not ip:
            return None
        return ip2host.get(ip) or ip

    # MACs par port (on ignore les MACs CPU/static)
    macs_by_port: Dict[str, List[Dict]] = {}
    for row in parse_mac_table(extra.get("show_mac_table", "")):
        if row["type"] != "DYNAMIC":
            continue
        macs_by_port.setdefault(row["port"], []).append(row)

    cdp_by_port: Dict[str, Dict] = {}
    for n in parse_cdp(extra.get("show_cdp_neighbors", "")):
        cdp_by_port[normalize_ifname(n["local_port"])] = n

    result: Dict[str, Dict[str, Any]] = {}
    all_ports = set(macs_by_port) | set(cdp_by_port) | set(descriptions)
    for port in all_ports:
        info: Dict[str, Any] = {
            "description": descriptions.get(port, ""),
            "mac_count": len(macs_by_port.get(port, [])),
            "destination": "",
            "kind": "",
            "detail": "",
        }
        cdp = cdp_by_port.get(port)
        macs = macs_by_port.get(port, [])
        if cdp:
            kind = _platform_kind(cdp.get("platform", ""))
            info["kind"] = kind or "infra"
            info["destination"] = device_id_short(cdp["device"])
            info["detail"] = f"{cdp.get('platform', '')} — port distant {normalize_ifname(cdp.get('remote_port', ''))}"
        elif macs:
            vlans = sorted({m["vlan"] for m in macs})
            vlan_txt = ", ".join(f"{v} ({vlan_names[v]})" if v in vlan_names else v for v in vlans)
            # Tenter de nommer les hôtes via ARP/inventaire
            named = []
            for m in macs:
                nm = _name_mac(m["mac"])
                if nm and nm not in named:
                    named.append(nm)
            if named:
                shown = ", ".join(named[:4]) + ("…" if len(named) > 4 else "")
                info["kind"] = "named"
                info["destination"] = shown + f" — VLAN {vlan_txt}"
            elif len(macs) == 1:
                info["kind"] = "host"
                info["destination"] = f"1 hôte — VLAN {vlan_txt}"
            else:
                info["kind"] = "multi"
                info["destination"] = f"{len(macs)} hôtes — VLAN {vlan_txt}"
            info["detail"] = ", ".join(m["mac"] for m in macs[:5]) + ("…" if len(macs) > 5 else "")
        elif info["description"]:
            info["kind"] = "desc"
            info["destination"] = info["description"]
        result[port] = info

    return result

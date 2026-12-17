"""
Reconstruction VLAN -> nom -> commutateurs -> ports d'accès -> trunks -> sous-réseau(x) -> passerelle(s)
-> propriétaire -> état HSRP/VRRP -> relation pare-feu -> endpoints observés.

Règles (chacune est testée) :
  - l'ARP ne donne aucun masque : un sous-réseau vient d'une interface L3 (running-config Cisco ou API
    FortiGate), jamais d'un « /24 supposé » ; sans interface L3 le sous-réseau est « unknown » ;
  - un même n° de VLAN n'est pas unique par nature : le lien VLAN <-> interface FortiGate
    (sous-interface avec vlanid) est « inferred » tant qu'aucune MAC n'est vue des deux côtés
    (ARP du pare-feu ∩ table MAC du switch dans ce VLAN = « confirmed ») ;
  - la passerelle peut vivre sur le pare-feu : un VLAN sans SVI mais avec sous-interface FortiGate
    a pour passerelle le pare-feu ; avoir les deux est signalé comme conflit potentiel ;
  - HSRP/VRRP : l'adresse virtuelle est une preuve de CONFIGURATION ; qui est actif vient
    exclusivement de netmodel.fhrp (observations show standby/vrrp) ;
  - les désaccords sont représentés (noms de VLAN, sous-réseaux, VIP), pas arbitrés en silence.
"""

import re
from collections import Counter
from typing import Any, Dict, List, Optional, Set, Tuple

from naica.netmodel.evidence import evidence, UNKNOWN_EVIDENCE
from naica.parsers import expand_vlan_list

_SYSTEM_VLANS = {"1002", "1003", "1004", "1005"}


def _int_key(v: str):
    return int(v) if str(v).isdigit() else 10 ** 9


def _fhrp_summary(group: Dict[str, Any]) -> Dict[str, Any]:
    """Résumé opérationnel d'un groupe FHRP pour une ligne VLAN. `state`: unknown quand jamais observé."""
    if group["state"] == "configured_only":
        return {"state": "unknown", "active": None, "standby": None,
                "evidence": evidence("unknown", "none", None, None,
                                     "état actif/standby non collecté (configuration seule) — aucun actif supposé")}
    a, s = group.get("active"), group.get("standby")
    def who(x):
        if not x:
            return None
        if x.get("conflict"):
            return {"conflict": True, "claims": x["claims"]}
        return {"device": x.get("device"), "ip": x.get("ip"), "reported_by": x.get("reported_by")}
    return {"state": group["state"], "active": who(a), "standby": who(s),
            "evidence": (dict(group["evidence"], detail="; ".join(filter(None, [
                f"actif : {((a or {}).get('device') or (a or {}).get('ip') or '?')}" if a else None,
                f"standby : {((s or {}).get('device') or (s or {}).get('ip') or '?')}" if s else None]))) if group["state"] != "conflict"
                else (a or {}).get("evidence", UNKNOWN_EVIDENCE)),
            "observed_at": group["evidence"].get("observed_at")}


def build_vlans(f: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]], List[Dict[str, Any]]]:
    """f = faits du site (voir netmodel.site.SiteFacts). Retourne (lignes VLAN, détail par VLAN, sous-réseaux)."""
    vlan_rows: Dict[str, Dict[str, List[Dict]]] = f["vlan_rows"]          # host -> [rows show vlan]
    trunks: Dict[str, List[Dict]] = f["trunks"]
    macs: Dict[str, List[Dict]] = f["macs"]
    arp: Dict[str, List[Dict]] = f["arp"]
    l3: Dict[str, List[Dict]] = f["l3"]
    l3_obs: Dict[str, Optional[str]] = f["l3_obs"]
    fhrp: List[Dict[str, Any]] = f["fhrp"]
    fw_snaps: List[Dict[str, Any]] = f["fw_snapshots"]

    # ---- index ----
    names: Dict[str, Counter] = {}
    defined: Dict[str, List[str]] = {}
    access_ports: Dict[str, Dict[str, List[str]]] = {}
    obs_at: Dict[str, Optional[str]] = {}
    for host, rows in vlan_rows.items():
        for v in rows:
            vid = v["id"]
            if vid in _SYSTEM_VLANS:
                continue
            names.setdefault(vid, Counter())[v["name"]] += 1
            defined.setdefault(vid, []).append(host)
            if v.get("port_list"):
                access_ports.setdefault(vid, {})[host] = v["port_list"]
            obs_at[vid] = max(filter(None, [obs_at.get(vid), f["observed_at"].get(host)]), default=None)

    svis: Dict[str, List[Dict]] = {}
    for host, ifs in l3.items():
        for i in ifs:
            if i["kind"] == "svi":
                svis.setdefault(i["vlan"], []).append({**i, "device": host, "observed_at": l3_obs.get(host)})

    macs_by_vlan: Dict[str, Set[str]] = {}
    mac_hosts: Dict[str, Set[str]] = {}
    for host, rows in macs.items():
        for m in rows:
            if m["type"] == "DYNAMIC" and str(m["vlan"]).isdigit():
                macs_by_vlan.setdefault(m["vlan"], set()).add(m["mac"])
                mac_hosts.setdefault(m["vlan"], set()).add(host)

    ips_by_vlan: Dict[str, Set[str]] = {}
    for host, rows in arp.items():
        for a in rows:
            mv = re.match(r"^Vl(?:an)?(\d+)$", a.get("interface") or "", re.I)
            if mv and not a.get("local"):
                ips_by_vlan.setdefault(mv.group(1), set()).add(a["ip"])

    fw_vlan_ifaces: Dict[str, List[Dict]] = {}
    fw_all_ifaces: List[Dict] = []
    fw_arp_macs: Dict[Tuple[str, str], Set[str]] = {}
    for snap in fw_snaps:
        d = snap.get("data") or {}
        for i in d.get("interfaces") or []:
            fw_all_ifaces.append({**i, "_snap": snap})
            if i.get("vlan_id"):
                fw_vlan_ifaces.setdefault(str(i["vlan_id"]), []).append({**i, "_snap": snap})
        for a in d.get("arp") or []:
            fw_arp_macs.setdefault((snap["hostname"], a.get("interface")), set()).add(a["mac"])

    fhrp_by_vlan: Dict[str, List[Dict]] = {}
    for g in fhrp:
        if g.get("vlan"):
            fhrp_by_vlan.setdefault(g["vlan"], []).append(g)

    all_known = set(defined) | set(svis) | set(macs_by_vlan)
    trunk_ports: Dict[str, List[Dict[str, str]]] = {}
    for host, rows in trunks.items():
        for t in rows:
            spec = (t.get("active_vlans") or "").strip().lower()
            if not spec or spec == "none":
                continue
            carried = all_known if spec == "all" else {str(v) for v in expand_vlan_list(spec)} & all_known   # une seule expansion par trunk
            for vid in carried:
                trunk_ports.setdefault(vid, []).append({"device": host, "port": t["port"]})

    all_vids = (set(defined) | set(svis) | set(macs_by_vlan) | {v for v in fw_vlan_ifaces}) - _SYSTEM_VLANS
    rows_out: List[Dict[str, Any]] = []
    detail: Dict[str, Dict[str, Any]] = {}

    for vid in sorted(all_vids, key=_int_key):
        nm = names.get(vid, Counter())
        sv = svis.get(vid, [])
        fwv = fw_vlan_ifaces.get(vid, [])
        groups = fhrp_by_vlan.get(vid, [])

        # ----- nom -----
        name = nm.most_common(1)[0][0] if nm else None
        name_src = "show_vlan" if name else None
        if not name:
            name = next((s["description"] for s in sv if s.get("description")), None)
            name_src = "svi-description" if name else None
        if not name:
            name = next((i.get("alias") for i in fwv if i.get("alias")), None)
            name_src = "fortigate-alias" if name else None
        consistency = "unknown" if not nm else "consistent" if len(nm) == 1 else "conflict"

        # ----- sous-réseaux -----
        sub_src: List[Dict[str, Any]] = []
        for s in sv:
            live = not s["shutdown"]
            sub_src.append({"cidr": s["cidr"], "via": "svi", "device": s["device"], "interface": s["name"],
                            "ip": s["ip"], "shutdown": s["shutdown"], "secondary": False,
                            "evidence": evidence("confirmed" if live else "declared", "running-config", s["observed_at"],
                                                 0.9 if live else 0.4,
                                                 "masque réel de l'interface VLAN" if live else "interface VLAN en shutdown")})
            for sec in s.get("secondary") or []:
                sub_src.append({"cidr": sec["cidr"], "via": "svi", "device": s["device"], "interface": s["name"],
                                "ip": sec["ip"], "shutdown": s["shutdown"], "secondary": True,
                                "evidence": evidence("confirmed", "running-config", s["observed_at"], 0.9, "adresse secondaire")})
        fw_corroboration: Dict[str, Any] = {}
        for i in fwv:
            if not i.get("cidr"):
                continue
            host = i["_snap"]["hostname"]
            common = fw_arp_macs.get((host, i["name"]), set()) & macs_by_vlan.get(vid, set())
            if common:
                ev = evidence("confirmed", "fortigate_api", i["_snap"].get("collected_at"), 0.9,
                              f"ARP {host} {i['name']} et table MAC du VLAN {vid} partagent {len(common)} adresse(s) MAC")
            else:
                ev = evidence("inferred", "vlan_id_match", i["_snap"].get("collected_at"), 0.6,
                              f"sous-interface {host} {i['name']} (vlanid {vid}) — n° de VLAN identique, aucune MAC commune vue")
            fw_corroboration[i["name"]] = bool(common)
            sub_src.append({"cidr": i["cidr"], "via": "firewall", "device": host, "interface": i["name"], "ip": i["ip"],
                            "shutdown": i.get("admin_status") == "down", "secondary": False, "evidence": ev})
        cidrs = sorted({s["cidr"] for s in sub_src if not s["secondary"]})
        all_cidrs = sorted({s["cidr"] for s in sub_src})
        live_primary = {s["cidr"] for s in sub_src if not s["secondary"] and not s["shutdown"]}
        subnet_conflict = len(live_primary) > 1

        # ----- passerelles -----
        gateways: List[Dict[str, Any]] = []
        covered_ips: Set[str] = set()
        seen_groups: Set[Tuple[str, str]] = set()
        for s in sv:
            for proto in ("hsrp", "vrrp"):
                for g in s[proto]:
                    if not g.get("vip") or (proto, g["group"], g["vip"]) in seen_groups:
                        continue
                    seen_groups.add((proto, g["group"], g["vip"]))
                    owners = sorted({x["device"] for x in sv for gg in x[proto] if gg["group"] == g["group"] and gg["vip"] == g["vip"]})
                    fg = next((x for x in groups if x["protocol"] == proto and x["group"] == g["group"]), None)
                    gateways.append({
                        "ip": g["vip"], "type": proto, "owners": owners, "vlan": vid, "subnet": s["cidr"], "group": g["group"],
                        "operational": _fhrp_summary(fg) if fg else {"state": "unknown", "active": None, "standby": None,
                                                                    "evidence": UNKNOWN_EVIDENCE},
                        "evidence": evidence("confirmed" if not s["shutdown"] else "declared", "running-config", s["observed_at"],
                                             0.9 if not s["shutdown"] else 0.4,
                                             "adresse virtuelle configurée (configuration, pas état opérationnel)"),
                    })
                    covered_ips.add(g["vip"])
                    covered_ips.update(x["ip"] for x in sv if any(gg["group"] == g["group"] for gg in x[proto]))
        for s in sv:
            if s["ip"] in covered_ips or s["shutdown"]:
                continue
            gateways.append({"ip": s["ip"], "type": "svi", "owners": [s["device"]], "vlan": vid, "subnet": s["cidr"],
                             "group": None, "operational": None,
                             "evidence": evidence("inferred", "running-config", s["observed_at"], 0.6,
                                                  "IP de l'interface VLAN ; aucune adresse virtuelle HSRP/VRRP vue — la passerelle réellement "
                                                  "utilisée par les hôtes n'est pas observable")})
        live_cisco_gw = bool(gateways)
        for i in fwv:
            if not i.get("ip"):
                continue
            host = i["_snap"]["hostname"]
            src = next((s for s in sub_src if s["via"] == "firewall" and s["interface"] == i["name"]), None)
            ev = dict(src["evidence"]) if src else evidence("inferred", "vlan_id_match", None, 0.6)
            gateways.append({"ip": i["ip"], "type": "firewall", "owners": [host], "vlan": vid, "subnet": i.get("cidr"),
                             "group": None, "interface": i["name"], "operational": None, "evidence": ev,
                             "also_on_cisco": live_cisco_gw})
        # sous-réseaux de SVI retrouvés tels quels sur une interface FortiGate (hors sous-interface VLAN)
        fw_same_subnet = []
        for i in fw_all_ifaces:
            if i.get("vlan_id") and str(i["vlan_id"]) == vid:
                continue
            if i.get("cidr") and i["cidr"] in live_primary:
                fw_same_subnet.append({"device": i["_snap"]["hostname"], "interface": i["name"], "ip": i.get("ip"), "cidr": i["cidr"]})

        firewall = None
        if fwv:
            i = fwv[0]
            firewall = {"device": i["_snap"]["hostname"], "interface": i["name"], "ip": i.get("ip"), "cidr": i.get("cidr"),
                        "relation": "gateway", "corroborated_by_mac": fw_corroboration.get(i["name"], False),
                        "evidence": next((s["evidence"] for s in sub_src if s["via"] == "firewall"), UNKNOWN_EVIDENCE)}
        elif fw_same_subnet:
            x = fw_same_subnet[0]
            firewall = {**x, "relation": "same_subnet",
                        "evidence": evidence("inferred", "subnet_match", None, 0.6,
                                             f"{x['device']} {x['interface']} porte le même sous-réseau {x['cidr']} — "
                                             "relation L3 probable, câblage non établi")}

        # ----- statut / preuve -----
        gw_main = (next((g for g in gateways if g["type"] in ("hsrp", "vrrp")), None)
                   or next((g for g in gateways if g["type"] == "svi"), None)
                   or next((g for g in gateways if g["type"] == "firewall"), None))
        status = ("resolved" if (all_cidrs and gateways and not subnet_conflict)
                  else "partial" if (all_cidrs or gateways) else "unresolved")
        row_ev = (evidence("confirmed", "show_vlan", obs_at.get(vid), 0.9) if vid in defined
                  else evidence("confirmed", "running-config", sv[0]["observed_at"], 0.9) if sv
                  else evidence("inferred", "vlan_id_match", None, 0.5, "vu uniquement sur le pare-feu / dans la table MAC"))
        sub_ev = (min((s["evidence"] for s in sub_src), key=lambda e: {"confirmed": 3, "inferred": 2, "declared": 1, "unknown": 0}[e["state"]])
                  if sub_src else evidence("unknown", "none", None, None, "aucune interface L3 (SVI / FortiGate) vue pour ce VLAN"))

        observed_on = sorted(set(defined.get(vid, [])) | mac_hosts.get(vid, set()))
        carried = sorted({tp["device"] for tp in trunk_ports.get(vid, [])} | set(defined.get(vid, [])))
        gw_owner = sorted({o for g in gateways for o in g["owners"]})
        row = {
            "id": vid, "name": name, "name_source": name_src,
            "name_consistent": consistency != "conflict", "name_consistency": consistency,
            "names": dict(nm) if len(nm) > 1 else None,
            "defined_on": sorted(defined.get(vid, [])), "carried_on": carried, "observed_on": observed_on,
            "access_ports": {h: len(p) for h, p in sorted(access_ports.get(vid, {}).items())},
            "access_port_total": sum(len(p) for p in access_ports.get(vid, {}).values()),
            "trunk_count": len(trunk_ports.get(vid, [])),
            "subnets": cidrs, "secondary_subnets": [c for c in all_cidrs if c not in cidrs],
            "subnet_conflict": subnet_conflict,
            "subnet_sources": [{k: v for k, v in s.items()} for s in sub_src],
            "gateways": gateways, "gateway": gw_main, "gateway_owner": gw_owner,
            "firewall": firewall,
            "hosts_observed": len(macs_by_vlan.get(vid, ())), "ips_observed": len(ips_by_vlan.get(vid, ())),
            "status": status, "evidence": row_ev, "subnet_evidence": sub_ev,
        }
        rows_out.append(row)
        detail[vid] = {
            "gateways": gateways, "subnet_sources": sub_src, "carried_on": carried,
            "access_ports": {h: p for h, p in sorted(access_ports.get(vid, {}).items())},
            "trunk_ports": trunk_ports.get(vid, []),
            "svis": [{"device": s["device"], "interface": s["name"], "ip": s["ip"], "cidr": s["cidr"], "shutdown": s["shutdown"]} for s in sv],
            "firewall_interfaces": [{"device": i["_snap"]["hostname"], "interface": i["name"], "ip": i.get("ip"), "cidr": i.get("cidr"),
                                     "parent": i.get("parent")} for i in fwv],
            "fhrp": groups,
        }

    # ----- sous-réseaux du site (toutes interfaces L3 : SVI, ports routés, pare-feu) -----
    subs: Dict[str, Dict[str, Any]] = {}
    def sub(cidr: str) -> Dict[str, Any]:
        return subs.setdefault(cidr, {"cidr": cidr, "vlan_ids": [], "owners": [], "evidence": None})
    for host, ifs in l3.items():
        for i in ifs:
            if i["kind"] in ("loopback", "tunnel") or not i.get("cidr") or (i.get("prefixlen") or 0) >= 32:
                continue
            s = sub(i["cidr"])
            s["owners"].append({"device": host, "interface": i["name"], "ip": i["ip"], "role": i["kind"], "shutdown": i["shutdown"]})
            if i["kind"] == "svi" and i["vlan"] not in s["vlan_ids"]:
                s["vlan_ids"].append(i["vlan"])
            ev = evidence("confirmed" if not i["shutdown"] else "declared", "running-config", l3_obs.get(host), 0.9, "masque issu de l'interface L3")
            s["evidence"] = s["evidence"] if (s["evidence"] and s["evidence"]["state"] == "confirmed") else ev
    for i in fw_all_ifaces:
        if i.get("type") in ("tunnel", "loopback") or not i.get("cidr") or (i.get("prefixlen") or 0) >= 32:
            continue
        s = sub(i["cidr"])
        s["owners"].append({"device": i["_snap"]["hostname"], "interface": i["name"], "ip": i["ip"], "role": "firewall", "shutdown": i.get("admin_status") == "down"})
        if i.get("vlan_id") and str(i["vlan_id"]) not in s["vlan_ids"]:
            s["vlan_ids"].append(str(i["vlan_id"]))
        if s["evidence"] is None:
            s["evidence"] = evidence("confirmed", "fortigate_api", i["_snap"].get("collected_at"), 0.95, "interface FortiGate")
    gw_by_cidr: Dict[str, Dict[str, Any]] = {}
    for r in rows_out:
        for g in r["gateways"]:
            if g.get("subnet"):
                gw_by_cidr.setdefault(g["subnet"], g)
    out_subs = []
    for cidr, s in sorted(subs.items()):
        s["vlan_ids"] = sorted(s["vlan_ids"], key=_int_key)
        s["gateway"] = gw_by_cidr.get(cidr)
        s["multi_vlan"] = len(s["vlan_ids"]) > 1
        out_subs.append(s)
    return rows_out, detail, out_subs

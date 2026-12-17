"""
Couche 2 : port-channels et trunks, rattachés aux liens physiques observés.

Entrées = faits déjà parsés (voir parsers.py) et liens CDP/LLDP déjà établis (topology.derive_graph).
Principes :
  - un lien physique reste UN lien par paire de ports : un bundle de N membres donne N liens
    parallèles, jamais un lien « épais » unique ;
  - le port-channel est une annotation de ces liens, avec sa propre évidence (show etherchannel
    summary = confirmed ; running-config seul = declared) ;
  - le protocole (LACP/PAgP/static) vient exclusivement de la colonne « Protocol » ou de la
    commande `channel-group … mode` ; jamais déduit de la présence d'un bundle ;
  - un trunk observé sur Po1 (show interfaces trunk) s'applique à ses liens membres.
"""

from typing import Any, Dict, List, Optional, Tuple

from naica.netmodel.evidence import evidence, parse_ts
from naica.netmodel.types import PortChannel, PortChannelMember
from naica.parsers import normalize_ifname, expand_vlan_list


def _bundle_id(host: str, name: str) -> str:
    return f"{host}:{name}"


def collect_channels(host_data: Dict[str, Dict[str, Any]],
                     channel_groups: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, List[PortChannel]]:
    """{hostname: [PortChannel]} d'après `show etherchannel summary` (confirmed) puis, pour les
    groupes absents de la sortie, `channel-group` du running-config (declared).
    `channel_groups` = {hostname: parse_channel_groups(running_config)} (déjà parsé et mis en cache)."""
    out: Dict[str, List[PortChannel]] = {}
    for host, hd in host_data.items():
        obs = hd.get("observed_at")
        chans: List[PortChannel] = []
        seen_groups = set()
        for c in hd["parsed"].get("etherchannel") or []:
            seen_groups.add(c["group"])
            chans.append(PortChannel(
                device=host, name=c["name"], group=c["group"], protocol=c["protocol"], layer=c["layer"],
                state=c["state"],
                members=[PortChannelMember(port=m["port"], state=m["state"], flags=m["flags"]) for m in c["members"]],
                evidence=evidence("confirmed", "show_etherchannel", obs, 0.9,
                                  "show etherchannel summary" + ("" if c["protocol"] else " (protocole non indiqué)")),
            ))
        cg = (channel_groups or {}).get(host)
        if cg:
            by_group: Dict[str, List[Tuple[str, Dict]]] = {}
            for port, info in cg["members"].items():
                if info["group"] not in seen_groups:
                    by_group.setdefault(info["group"], []).append((port, info))
            for group, members in by_group.items():
                protos = {i["protocol"] for _p, i in members}
                chans.append(PortChannel(
                    device=host, name=f"Po{group}", group=group,
                    protocol=protos.pop() if len(protos) == 1 else None, layer=None, state="unknown",
                    members=[PortChannelMember(port=p, state="unknown") for p, _i in members],
                    evidence=evidence("declared", "running-config", obs, 0.5,
                                      "channel-group configuré ; état opérationnel non collecté"),
                ))
        if chans:
            out[host] = chans
    return out


def attach_port_channels(links: List[Dict[str, Any]], channels: Dict[str, List[PortChannel]]
                         ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[Tuple[str, str], str]]:
    """Retourne (liens annotés — copies, port_channels sérialisés, index (hôte, port membre) -> nom du Po).

    Chaque lien dont une extrémité est un port membre reçoit
        link["bundle"] = {id, ends: [{device, name, protocol, state, member_state, members, bundled}],
                          protocol, evidence}
    `protocol` vaut « conflict » quand les deux extrémités annoncent des protocoles différents."""
    member_idx: Dict[Tuple[str, str], Tuple[PortChannel, PortChannelMember]] = {}
    for host, chans in channels.items():
        for pc in chans:
            for m in pc.members:
                member_idx[(host, m.port)] = (pc, m)

    out_links = [dict(l) for l in links]
    for l in out_links:
        ends = []
        for host, port in ((l["from"], l["from_port"]), (l["to"], l["to_port"])):
            hit = member_idx.get((host, normalize_ifname(port))) if port else None
            if hit:
                pc, m = hit
                pc.link_ids.append(l["id"])
                ends.append({"device": host, "name": pc.name, "group": pc.group, "protocol": pc.protocol,
                             "layer": pc.layer, "state": pc.state, "port": normalize_ifname(port),
                             "member_state": m.state,
                             "members": len(pc.members),
                             "bundled": sum(1 for x in pc.members if x.state == "bundled"),
                             "evidence_state": pc.evidence["state"], "observed_at": pc.evidence["observed_at"]})
                other = (l["to"], l["to_port"]) if host == l["from"] else (l["from"], l["from_port"])
                if other[0] not in pc.remote_devices:
                    pc.remote_devices.append(other[0])
                if other[1] and other[1] not in pc.remote_ports:
                    pc.remote_ports.append(other[1])
        if not ends:
            continue
        protos = {e["protocol"] for e in ends if e["protocol"]}
        proto = None if not protos else protos.pop() if len(protos) == 1 else "conflict"
        both = len(ends) == 2
        states = {e["evidence_state"] for e in ends}
        state = "confirmed" if states == {"confirmed"} else "declared" if "declared" in states and "confirmed" not in states else "inferred"
        obs = max((e["observed_at"] for e in ends if e["observed_at"]), default=None)
        src = "show_etherchannel" if state == "confirmed" else "running-config"
        l["kind"] = "port-channel-member"
        l["bundle"] = {
            "id": "|".join(sorted(_bundle_id(e["device"], e["name"]) for e in ends)),
            "ends": ends, "protocol": proto,
            "evidence": evidence(state, src, obs, 0.9 if both else 0.8,
                                 "membre de port-channel vu des deux extrémités" if both
                                 else "membre de port-channel vu d'une seule extrémité"),
        }

    # Po vu de l'autre côté : le canal distant est celui qui contient les ports distants observés
    for host, chans in channels.items():
        for pc in chans:
            pc.multi_chassis = len(pc.remote_devices) > 1
            remotes = set()
            for l in out_links:
                b = l.get("bundle")
                if not b or pc.name not in [e["name"] for e in b["ends"] if e["device"] == host]:
                    continue
                remotes.update(e["name"] for e in b["ends"] if e["device"] != host)
            if len(remotes) == 1:
                pc.remote_channel = next(iter(remotes))

    pcs = [pc.to_dict() for chans in channels.values() for pc in chans]
    idx = {k: v[0].name for k, v in member_idx.items()}
    return out_links, pcs, idx


def vlan_in_spec(vid: str, spec: Optional[str]) -> bool:
    """Le VLAN `vid` est-il couvert par une liste de VLAN de trunk (« all », « 1,9-12,30 »…) ?"""
    sp = (spec or "").strip().lower()
    if not sp or sp == "none":
        return False
    if sp == "all":
        return True
    try:
        return int(vid) in expand_vlan_list(sp)
    except ValueError:
        return False


def annotate_trunks(links: List[Dict[str, Any]], trunks_by_host: Dict[str, List[Dict[str, Any]]],
                    member_index: Dict[Tuple[str, str], str]) -> None:
    """Pose `trunk` sur chaque lien d'après `show interfaces trunk` des deux extrémités.
    Un port membre d'un bundle hérite du trunk de son port-channel (Po1), la sortie ne listant
    que l'interface logique. `source` indique si la preuve vient du port ou du Po."""
    idx: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for host, rows in trunks_by_host.items():
        for t in rows:
            idx[(host, normalize_ifname(t["port"]))] = t

    def find(host: str, port: str) -> Optional[Dict[str, Any]]:
        port = normalize_ifname(port) if port else ""
        if not port:
            return None
        t = idx.get((host, port))
        if t:
            return {"row": t, "via": port}
        po = member_index.get((host, port))
        if po and (host, po) in idx:
            return {"row": idx[(host, po)], "via": po}
        return None

    for l in links:
        hit = find(l["from"], l["from_port"]) or find(l["to"], l["to_port"])
        if not hit:
            l["trunk"] = None
            continue
        t = hit["row"]
        l["trunk"] = {"mode": t.get("mode"), "status": t.get("status"), "native_vlan": t.get("native_vlan"),
                      "vlans": t.get("active_vlans") or None, "allowed": t.get("allowed_vlans") or None,
                      "via": hit["via"],
                      "evidence": evidence("confirmed", "show_trunk", None, 0.9, f"show interfaces trunk ({hit['via']})")}

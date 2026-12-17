"""
Relations pare-feu <-> reste du site, établies UNIQUEMENT à partir d'indices et jamais d'un rôle :

  - adjacence L3 : une interface FortiGate et une interface Cisco portent le même sous-réseau ;
      base                       -> inferred  (subnet_match, 0.6)
      ARP d'un côté, MAC inconnue -> inferred  (0.75)
      ARP + MAC de l'autre côté identique (API <-> ARP Cisco, ou ARP FortiGate <-> MAC propre de
      l'interface Cisco) -> confirmed (0.95)
  - lien L2 (câblage) : MAC de l'interface FortiGate apprise sur un port de switch -> TOUJOURS inferred
    (une MAC apprise n'est pas un câble : il peut y avoir un switch non géré entre les deux) ;
  - CDP/LLDP (si le FortiGate en émet) reste le seul moyen d'un lien L2 « confirmed » : il est traité
    par topology.derive_graph, ce module ne le remplace jamais.
"""

from typing import Any, Dict, List, Optional, Set, Tuple

from naica.netmodel.evidence import evidence

_SKIP_FW_TYPES = ("tunnel", "loopback")


def _usable(i: Dict[str, Any]) -> bool:
    return bool(i.get("cidr")) and (i.get("prefixlen") or 0) < 32 and i.get("type") not in _SKIP_FW_TYPES


def build_l3_adjacencies(l3: Dict[str, List[Dict[str, Any]]], fw_snaps: List[Dict[str, Any]],
                         arp: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Adjacences L3 impliquant un pare-feu, ou deux ports routés Cisco (liaisons de transit)."""
    out: List[Dict[str, Any]] = []
    own_mac: Dict[Tuple[str, str], str] = {}           # (hôte, ip) -> MAC de sa propre interface (ARP « - »)
    for host, rows in arp.items():
        for a in rows:
            if a.get("local"):
                own_mac[(host, a["ip"])] = a["mac"]

    def cisco_arp_mac(host: str, ip: str) -> Optional[str]:
        return next((a["mac"] for a in arp.get(host, []) if a["ip"] == ip and not a.get("local")), None)

    for snap in fw_snaps:
        d = snap.get("data") or {}
        fw = snap["hostname"]
        fw_arp = {a["ip"]: a["mac"] for a in d.get("arp") or []}
        for fi in d.get("interfaces") or []:
            if not _usable(fi):
                continue
            for host, ifs in l3.items():
                for ci in ifs:
                    if ci["kind"] in ("loopback", "tunnel") or ci.get("cidr") != fi["cidr"] or ci.get("shutdown"):
                        continue
                    ev = evidence("inferred", "subnet_match", snap.get("collected_at"), 0.6,
                                  f"même sous-réseau {fi['cidr']} ({fw} {fi['name']} / {host} {ci['name']})")
                    m_cisco_sees_fw = cisco_arp_mac(host, fi["ip"])
                    m_fw_sees_cisco = fw_arp.get(ci["ip"])
                    strong = []
                    if m_cisco_sees_fw and fi.get("mac") and m_cisco_sees_fw == fi["mac"]:
                        strong.append(f"ARP {host} {fi['ip']} → {m_cisco_sees_fw} = MAC de {fw} {fi['name']}")
                    if m_fw_sees_cisco and own_mac.get((host, ci["ip"])) == m_fw_sees_cisco:
                        strong.append(f"ARP {fw} {ci['ip']} → {m_fw_sees_cisco} = MAC de {host} {ci['name']}")
                    if strong:
                        ev = evidence("confirmed", "arp", snap.get("collected_at"), 0.97 if len(strong) == 2 else 0.95, " ; ".join(strong))
                    elif m_cisco_sees_fw or m_fw_sees_cisco:
                        seen = []
                        if m_cisco_sees_fw:
                            seen.append(f"{host} a une entrée ARP pour {fi['ip']}")
                        if m_fw_sees_cisco:
                            seen.append(f"{fw} a une entrée ARP pour {ci['ip']}")
                        ev = evidence("inferred", "mac_arp", snap.get("collected_at"), 0.75,
                                      " ; ".join(seen) + " (identité non recoupée par la MAC)")
                    out.append({"id": f"{fw}:{fi['name']}|{host}:{ci['name']}", "a_device": fw, "a_interface": fi["name"],
                                "a_ip": fi["ip"], "b_device": host, "b_interface": ci["name"], "b_ip": ci["ip"],
                                "subnet": fi["cidr"], "kind": "firewall", "evidence": ev})
    # liaisons de transit entre ports routés Cisco (hors SVI : l'appartenance à un VLAN est déjà dans la vue VLAN)
    hosts = sorted(l3)
    for ai, a in enumerate(hosts):
        for b in hosts[ai + 1:]:
            for x in l3[a]:
                if x["kind"] in ("svi", "loopback", "tunnel") or not x.get("cidr") or (x.get("prefixlen") or 0) >= 32:
                    continue
                for y in l3[b]:
                    if y["kind"] in ("svi", "loopback", "tunnel") or y.get("cidr") != x["cidr"]:
                        continue
                    out.append({"id": f"{a}:{x['name']}|{b}:{y['name']}", "a_device": a, "a_interface": x["name"], "a_ip": x["ip"],
                                "b_device": b, "b_interface": y["name"], "b_ip": y["ip"], "subnet": x["cidr"], "kind": "routed",
                                "evidence": evidence("inferred", "subnet_match", None, 0.6,
                                                     f"même sous-réseau {x['cidr']} sur deux ports routés")})
    return out


def build_fw_l2_links(fw_snaps: List[Dict[str, Any]], arp_ip2mac: Dict[str, str],
                      mac_attach: Dict[str, Tuple[str, str, int]], node_ids: Set[str],
                      already_linked: Set[frozenset]) -> List[Dict[str, Any]]:
    """Liens L2 INFÉRÉS pare-feu -> switch : MAC d'une interface FortiGate apprise sur un port.
    Un lien CDP/LLDP déjà observé entre les deux équipements prime (aucun doublon)."""
    out: List[Dict[str, Any]] = []
    if not fw_snaps:
        return out
    seen_mac: Set[str] = set()
    session_map = {}
    try:
        from naica.database import db
        with db.get_conn() as conn:
            rows = conn.execute("SELECT hostname, session_id FROM discovery_commands GROUP BY hostname, session_id ORDER BY started_at ASC").fetchall()
            for r in rows:
                session_map[r["hostname"]] = r["session_id"]
    except Exception:
        pass

    for snap in fw_snaps:
        fw = snap["hostname"]
        if fw not in node_ids:
            continue
        ifs = (snap.get("data") or {}).get("interfaces") or []
        for i in sorted(ifs, key=lambda x: (x.get("type") != "physical", x["name"])):    # physique avant VLAN/agrégat
            if i.get("type") in _SKIP_FW_TYPES or i.get("link") is False:
                continue
            cands = [(i.get("mac"), "MAC de l'interface (API FortiGate)")]
            if i.get("ip") and arp_ip2mac.get(i["ip"]):
                cands.append((arp_ip2mac[i["ip"]], f"ARP Cisco de {i['ip']}"))
            for mac, why in cands:
                if not mac or mac in seen_mac or mac not in mac_attach:
                    continue
                sw, port, cnt = mac_attach[mac]
                if sw == fw or sw not in node_ids or frozenset([fw, sw]) in already_linked:
                    continue
                seen_mac.add(mac)
                ev = evidence("inferred", "mac_arp", snap.get("collected_at"), 0.6 if cnt == 1 else 0.4,
                              f"{why} {mac} apprise sur {sw} {port} ({cnt} MAC sur ce port)"
                              + ("" if cnt == 1 else " — probablement un chemin vers le pare-feu, pas un câble direct"))
                # Instantané issu de l'API FortiGate : pas de session de découverte → None (jamais inventé).
                fw_session = None
                sw_session = session_map.get(sw)
                prov = [
                    {"device": fw, "session_id": fw_session, "observed_at": snap.get("collected_at"),
                     "source": "fortigate_api"},
                ]
                if sw:
                    prov.append({"device": sw, "session_id": sw_session, "observed_at": None})
                fw_lk = {
                    "id": f"{fw}:{i['name']}|{sw}:{port}", "from": fw, "to": sw, "from_port": i["name"], "to_port": port,
                    "kind": "l2", "trunk": None,
                    "evidence": ev,
                    "source_session_id": fw_session,
                    "source_device": [fw, sw],
                    "source_observation_at": snap.get("collected_at"),
                    "state": ev.get("state"),
                    "stale": bool(ev.get("stale")),
                    "provenance": prov,
                }
                if ev.get("stale"):
                    fw_lk["stale"] = True
                out.append(fw_lk)
                already_linked.add(frozenset([fw, sw]))
                break
    return out

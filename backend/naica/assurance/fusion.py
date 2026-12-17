"""
Fusion de preuves pare-feu ↔ commutateur (lecture seule, fonction pure).

Signaux (chacun avec sa source) :
  lldp        voisin LLDP rapporté par le FortiGate (API) et/ou par le commutateur : seule preuve d'ADJACENCE directe
  mac_on_port MAC de l'interface FortiGate apprise sur un port du commutateur (table MAC)
  subnet      sous-réseau connecté commun (interface FortiGate / SVI ou port routé du commutateur)
  arp         ARP FortiGate contenant l'IP/MAC du commutateur (adjacence L3, pas de câblage)
  declared    lien déclaré dans l'inventaire

Règles de décision (testées) :
  - LLDP direct cohérent (+ MAC ou sous-réseau)  -> confirmed (adjacence), source fortigate_lldp / lldp
  - LLDP cohérent des deux côtés                 -> confirmed
  - toute combinaison SANS LLDP                  -> inferred, même à forte confiance (jamais « câblage confirmé »)
  - déclaré seul                                 -> declared
  - MAC apprise sur un port dont le voisin CDP/LLDP n'est pas le pare-feu -> inferred 0.5 : le pare-feu est probablement DERRIÈRE ce voisin
La confiance (0..1) n'est jamais un seuil de promotion : l'état suit la NATURE des preuves.
"""

from typing import Any, Dict, List, Optional

from naica.netmodel.evidence import evidence
from naica.netmodel.firewall import mac_dotted
from naica.parsers import normalize_ifname


def _nm(n: Dict[str, Any]) -> str:
    return _host_of(n.get("device") or n.get("device_id") or n.get("system_name"))


def _np(n: Dict[str, Any]) -> str:
    return normalize_ifname(n.get("local_port") or n.get("local_if") or "")


def _host_of(name: Optional[str]) -> str:
    return (name or "").split(".")[0].split("(")[0].strip().lower()


def fuse_firewall_switch(fw_snaps: List[Dict[str, Any]], parsed: Dict[str, Dict[str, Any]], l3_by_host: Dict[str, List[Dict[str, Any]]],
                         observed_at: Dict[str, Optional[str]], declared_links: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for snap in fw_snaps:
        d = snap.get("data") or {}
        fw = snap["hostname"]
        fw_at = snap.get("collected_at")
        lldp_by_if: Dict[str, List[Dict[str, Any]]] = {}
        for n in d.get("lldp") or []:
            lldp_by_if.setdefault(n.get("interface"), []).append(n)
        arp_macs = {a.get("mac") for a in (d.get("arp") or []) if a.get("mac")}
        for itf in d.get("interfaces") or []:
            if itf.get("type") in ("tunnel", "loopback") or not (itf.get("mac") or itf.get("cidr")):
                continue
            fmac = mac_dotted(itf.get("mac"))
            cands: Dict[str, Dict[str, Any]] = {}

            def cand(host: str) -> Dict[str, Any]:
                return cands.setdefault(host, {"switch": host, "switch_port": None, "signals": [], "notes": []})

            for host, p in parsed.items():
                at = observed_at.get(host)
                if fmac:
                    for m in p.get("mac") or []:
                        if m.get("mac") == fmac and m.get("type") == "DYNAMIC":
                            c = cand(host)
                            nbr = next((n for n in (p.get("cdp") or []) + (p.get("lldp") or []) if _np(n) == normalize_ifname(m.get("port") or "")), None)
                            c["switch_port"] = m["port"]
                            sig = {"signal": "mac_on_port", "source": "mac", "observed_at": at, "detail": f"MAC {fmac} apprise sur {host} {m['port']} (VLAN {m.get('vlan')})"}
                            if nbr and _nm(nbr) not in (fw.lower(), ""):
                                sig["via_other_neighbor"] = _nm(nbr)
                                c["notes"].append(f"le port {m['port']} a pour voisin {sig['via_other_neighbor']} : le pare-feu est probablement derrière lui")
                            c["signals"].append(sig)
                for li in l3_by_host.get(host, []):
                    if itf.get("cidr") and li.get("cidr") == itf["cidr"] and not li.get("shutdown") and li["kind"] != "loopback":
                        cand(host)["signals"].append({"signal": "subnet", "source": "running-config", "observed_at": observed_at.get(host),
                                                      "detail": f"sous-réseau commun {itf['cidr']} ({li['name']} sur {host})"})
                for n in (p.get("lldp") or []) + (p.get("cdp") or []):
                    nid = _nm(n)
                    if nid == fw.lower():
                        cand(host)["signals"].append({"signal": "lldp", "source": "lldp", "observed_at": observed_at.get(host), "side": "switch",
                                                      "detail": f"{host} voit {fw} en voisin sur {n.get('local_port')}"})
                        cand(host)["switch_port"] = cand(host)["switch_port"] or n.get("local_port")
            for n in lldp_by_if.get(itf.get("name"), []):
                nid = _host_of(n.get("system_name"))
                for host in parsed:
                    if nid and nid == host.lower():
                        c = cand(host)
                        c["signals"].append({"signal": "lldp", "source": "fortigate_lldp", "observed_at": fw_at, "side": "firewall",
                                             "detail": f"{fw} {itf['name']} voit {host} (port {n.get('port_id')}) en voisin LLDP"})
                        c["switch_port"] = c["switch_port"] or n.get("port_id")
            for dl in declared_links or []:
                if fw in (dl.get("a"), dl.get("b")):
                    host = dl["b"] if dl.get("a") == fw else dl["a"]
                    if host in parsed:
                        cand(host)["signals"].append({"signal": "declared", "source": "manual", "observed_at": None, "detail": dl.get("note") or "lien déclaré"})
            for host, c in cands.items():
                kinds = {s["signal"] for s in c["signals"]}
                sides = {s.get("side") for s in c["signals"] if s["signal"] == "lldp"}
                if "lldp" in kinds and (kinds & {"mac_on_port", "subnet"} or {"firewall", "switch"} <= sides):
                    ev = evidence("confirmed", "fortigate_lldp" if "firewall" in sides else "lldp", fw_at, 0.95,
                                  "adjacence directe : voisin LLDP + " + ("MAC/sous-réseau concordants" if kinds & {"mac_on_port", "subnet"} else "observation des deux côtés"))
                elif "lldp" in kinds:
                    ev = evidence("inferred", "mac_subnet_fusion", fw_at, 0.7, "voisin LLDP vu d'un seul côté, sans corroboration MAC/sous-réseau")
                elif kinds & {"mac_on_port", "subnet"}:
                    conf = 0.85 if {"mac_on_port", "subnet"} <= kinds else 0.7 if "mac_on_port" in kinds else 0.6
                    if c["notes"]:
                        conf = 0.5
                    ev = evidence("inferred", "mac_subnet_fusion", fw_at, conf,
                                  "corrélation " + "+".join(sorted(kinds)) + " sans preuve d'adjacence (LLDP) : câblage direct NON établi")
                elif kinds == {"declared"}:
                    ev = evidence("declared", "manual", None, 0.8, "lien déclaré dans l'inventaire")
                else:
                    continue
                out.append({"firewall": fw, "firewall_interface": itf.get("name"), "firewall_mac": fmac, "switch": host,
                            "switch_port": c["switch_port"], "signals": c["signals"], "notes": c["notes"], "evidence": ev,
                            "direct_adjacency_proven": ev["state"] == "confirmed"})
    return out

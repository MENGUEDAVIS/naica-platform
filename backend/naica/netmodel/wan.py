"""
WAN : donnée DÉCLARÉE (table wan_links : opérateur + cible de sonde) et donnée OBSERVÉE (mesures
FortiGate SD-WAN) modélisées séparément, puis rapprochées par interface / opérateur.

  - technology vaut toujours None : aucune source explicite ne la fournit ;
  - l'opérateur d'une mesure FortiGate est une HEURISTIQUE (alias « ISP1/ISP2 », préfixe IP) tant
    qu'aucun lien déclaré ne porte le même nom : état « inferred », source « probe_guess ».
"""

from typing import Any, Dict, List, Optional

from naica.netmodel.evidence import evidence, UNKNOWN_EVIDENCE, age_hours
from naica.netmodel.types import WANLink

WAN_STALE_HOURS = 1.0     # la sonde tourne chaque minute par défaut


def build_wan(site: str, declared: List[Dict[str, Any]], observed: List[Dict[str, Any]],
              fw_snapshots: List[Dict[str, Any]], now=None) -> Dict[str, Any]:
    members: List[Dict[str, Any]] = []        # (firewall, membre SD-WAN, interface)
    ifaces: Dict[str, Dict[str, Any]] = {}
    health_servers: List[str] = []
    for snap in fw_snapshots:
        d = snap.get("data") or {}
        for i in d.get("interfaces") or []:
            ifaces[i["name"]] = i
        for m in (d.get("sdwan") or {}).get("members") or []:
            members.append({**m, "firewall": snap["hostname"]})
        health_servers += [h["server"] for h in (d.get("sdwan") or {}).get("health_checks") or [] if h.get("server")]

    obs_by_iface = {o["iface"]: o for o in observed if o.get("iface")}
    decl_by_op = {d["operator"]: d for d in declared}

    links: List[WANLink] = []
    used_obs: set = set()
    used_decl: set = set()

    def declared_block(d: Dict[str, Any]) -> Dict[str, Any]:
        return {"operator": d["operator"], "target": d.get("target"), "source_ip": d.get("source_ip"),
                "evidence": evidence("declared", "manual", d.get("updated_at"), 1.0, "table wan_links")}

    def make(local_if: Optional[str], gateway: Optional[str], o: Optional[Dict[str, Any]],
             member: Optional[Dict[str, Any]], d_only: Optional[Dict[str, Any]] = None) -> None:
        op_obs = (o or {}).get("operator")
        d = d_only or (decl_by_op.get(op_obs) if op_obs else None)
        if o is not None:
            used_obs.add(id(o))
        if d is not None:
            used_decl.add(d["operator"])
        fi = ifaces.get(local_if or "")
        if d:
            operator, op_ev = d["operator"], evidence("declared", "manual", None, 1.0, "lien déclaré (wan_links)")
        elif op_obs:
            operator = op_obs
            op_ev = evidence("inferred", "probe_guess", (o or {}).get("probed_at"), 0.5,
                             "opérateur déduit de l'alias / de la convention ISP / du préfixe IP — non déclaré")
        else:
            operator, op_ev = None, UNKNOWN_EVIDENCE
        observed_blk = None
        status = lat = jit = loss = None
        ev = UNKNOWN_EVIDENCE
        if o is not None:
            age = age_hours(o.get("probed_at"), now)
            stale = age is not None and age > WAN_STALE_HOURS
            status, lat, jit, loss = o.get("status"), o.get("latency_ms"), o.get("jitter_ms"), o.get("loss_pct")
            ev = (evidence("inferred", "fortigate_api", o.get("probed_at"), 0.5, f"dernière mesure il y a {int(age)} h (obsolète)")
                  if stale else evidence("confirmed", "fortigate_api", o.get("probed_at"), 0.9, "health-check SD-WAN FortiGate"))
            observed_blk = {"interface": o.get("iface"), "target": o.get("target"), "status": status, "latency_ms": lat,
                            "jitter_ms": jit, "loss_pct": loss, "observed_at": o.get("probed_at"), "evidence": ev}
        probe = (d or {}).get("target") or (o or {}).get("target") or (health_servers[0] if health_servers and member else None)
        links.append(WANLink(
            site=site, local_interface=local_if, operator=operator, operator_evidence=op_ev, technology=None,
            gateway=gateway, probe_target=probe, status=status, latency_ms=lat, jitter_ms=jit, loss_pct=loss,
            declared=declared_block(d) if d else None, observed=observed_blk, evidence=ev,
            interface_info=({"alias": fi.get("alias"), "ip": fi.get("ip"), "cidr": fi.get("cidr"), "link": fi.get("link"),
                             "firewall": (member or {}).get("firewall")} if fi else None)))

    for m in members:                                   # 1) membres SD-WAN configurés (pare-feu)
        make(m["interface"], m.get("gateway"), obs_by_iface.get(m["interface"]), m)
    for o in observed:                                  # 2) mesures sans membre SD-WAN connu
        if id(o) not in used_obs:
            make(o.get("iface"), None, o, None)
    for d in declared:                                  # 3) liens déclarés jamais mesurés
        if d["operator"] not in used_decl:
            make(None, None, None, None, d_only=d)

    out = []
    for l in links:
        x = l.to_dict()
        # compat avec l'ancienne forme consommée par l'UI existante
        x.update({"target": x["probe_target"], "iface": x["local_interface"],
                  "observed_at": (x["observed"] or {}).get("observed_at")})
        out.append(x)
    return {"links": out, "technology": None}

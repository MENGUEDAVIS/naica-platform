"""
NAICA — Analyse de flux (bande passante) : « qui consomme, quoi, et où ».

Croise les conversations NetFlow agrégées (table flows) avec l'IPAM/inventaire pour
répondre concrètement à un pic de bande passante :
  - quels SITES consomment le plus (par équipement exportateur) ;
  - quelles APPLICATIONS (port/protocole) portent le trafic ;
  - quels ÉMETTEURS (top talkers) — nommés via l'IPAM (nom, type, switch · port) →
    « la route » jusqu'au point d'attache, et le responsable présumé de l'endpoint ;
  - quelles CONVERSATIONS (source → destination : application) pèsent le plus.

Sans collecteur NetFlow actif, renvoie un état vide + les consignes d'activation.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from naica.database import db


def _identity_index() -> Dict[str, Dict[str, Any]]:
    """IP -> identité (nom, type, switch d'accès, port), via la découverte IPAM."""
    try:
        from naica.analyze.ipam import build_ipam
        ipam = build_ipam()
    except Exception:
        return {}
    by_ip: Dict[str, Dict[str, Any]] = {}
    for h in ipam.get("hosts", []):
        ip = h.get("ip")
        if ip and ip not in by_ip:
            by_ip[ip] = h
    return by_ip


def _resolve(ip: str, by_ip: Dict[str, Dict[str, Any]],
             ip_dev: Dict[str, Dict[str, Any]], dev_site: Dict[str, str]) -> Dict[str, Any]:
    """Nomme une IP : équipement d'inventaire, sinon endpoint IPAM, sinon inconnue."""
    d = ip_dev.get(ip)
    if d:  # l'IP est un équipement géré (routeur/switch/pare-feu/serveur)
        return {"ip": ip, "name": d["hostname"], "type": (d.get("role") or "réseau").capitalize(),
                "site": d.get("site"), "device": None, "port": None, "known": True}
    h = by_ip.get(ip)
    if h:
        return {"ip": ip, "name": h.get("name") or h.get("device") or ip, "type": h.get("type"),
                "site": dev_site.get(h.get("device")), "device": h.get("device"),
                "port": h.get("port"), "known": True}
    return {"ip": ip, "name": ip, "type": "Inconnu", "site": None,
            "device": None, "port": None, "known": False}


def _collector_status() -> Dict[str, Any]:
    from config.loader import load_settings
    cfg = load_settings().raw().get("flows", {})
    enabled = bool(cfg.get("enabled", False))
    running = False
    stats = None
    try:
        from naica.collect.flow_collector import get_collector
        c = get_collector()
        if c:
            running = bool(getattr(c, "_running", False))
            stats = dict(c.stats)
    except Exception:
        pass
    return {"enabled": enabled, "running": running,
            "listen_port": int(cfg.get("listen_port", 2055)), "stats": stats}


def build_flux(hours: int = 1) -> Dict[str, Any]:
    stats = db.get_flow_stats(hours) or {}
    collector = _collector_status()

    devices = db.list_devices()
    dev_site = {d["hostname"]: d.get("site") for d in devices}
    ip_dev = {d["ip"]: d for d in devices if d.get("ip")}

    # Volume par site = via l'équipement exportateur NetFlow (son site)
    by_site: Dict[str, Dict[str, Any]] = {}
    for e in db.get_flow_by_exporter(hours):
        dev = ip_dev.get(e["exporter_ip"])
        site = (dev or {}).get("site") or "Inconnu"
        agg = by_site.setdefault(site, {"site": site, "bytes": 0, "packets": 0,
                                        "flows": 0, "exporters": set()})
        agg["bytes"] += e["bytes"] or 0
        agg["packets"] += e["packets"] or 0
        agg["flows"] += e["flows"] or 0
        agg["exporters"].add(e["exporter_ip"])
    sites = sorted(
        ({**v, "exporters": len(v["exporters"])} for v in by_site.values()),
        key=lambda x: -x["bytes"],
    )

    top_apps = db.get_flow_top_apps(hours)

    # Enrichissement identité (une seule construction IPAM)
    has_data = (stats.get("records") or 0) > 0
    by_ip = _identity_index() if has_data else {}

    top_talkers = []
    for t in db.get_flow_top_talkers(hours):
        ident = _resolve(t["src_ip"], by_ip, ip_dev, dev_site)
        top_talkers.append({**ident, "bytes": t["bytes"], "packets": t["packets"], "flows": t["flows"]})

    conversations = []
    for c in db.get_flow_top_conversations(hours):
        s = _resolve(c["src_ip"], by_ip, ip_dev, dev_site)
        d = _resolve(c["dst_ip"], by_ip, ip_dev, dev_site)
        conversations.append({
            "src": s, "dst": d, "app": c["app"], "dst_port": c.get("dst_port"),
            "bytes": c["bytes"], "packets": c["packets"],
        })

    return {
        "hours": hours,
        "collector": collector,
        "summary": {
            "bytes": stats.get("bytes", 0), "records": stats.get("records", 0),
            "talkers": stats.get("talkers", 0), "exporters": stats.get("exporters", 0),
            "last_seen": stats.get("last_seen"),
        },
        "sites": sites,
        "top_apps": top_apps,
        "top_talkers": top_talkers,
        "conversations": conversations,
    }

"""Dérive d'inventaire (R4) : détecter, corriger seulement ce qui est sûr, proposer le reste, notifier.

Répartition validée :
  AUTOMATIQUE (additif, non destructif, tracé avant/après, coupe-circuit `inventory_drift.auto_apply: false`) :
    - FIELD_BACKFILL    : modèle/version/série d'un FortiGate déclarés par SON PROPRE instantané ;
    - UNREGISTERED_DEVICE : équipement vu en CDP/LLDP et absent de l'inventaire -> ajouté en SUPERVISION PING SEULE
      (protocol='none' : la collecte le saute, aucune connexion, aucun identifiant utilisé) ;
  PROPOSÉ, jamais appliqué seul : renommage (HOSTNAME_MISMATCH), conflit d'IP, équipement fantôme probable
    (SUSPECTED_PHANTOM). Aucune suppression ni fusion automatique, jamais.
  INFORMATIF : bornes FortiAP non inventoriées (groupées par site, pas d'inflation de l'inventaire).

`detect()` est PURE (aucune base, aucun réseau). `scan()` ne lit que des faits déjà stockés : aucune connexion à un équipement.
"""
import hashlib
import json
from typing import Any, Dict, List, Optional, Set

from naica.persistence.repositories.inventory_drift import (
    APPLIED, AUTO_APPLIED, DISMISSED, OPEN, InventoryDriftRepository)

_FG_FIELDS = (("model", "model"), ("ios_version", "version"), ("serial", "serial"))
ALERT_TYPE = "inventory_drift"


def _fp(kind: str, site: Optional[str], subject: str, signature: Any) -> str:
    sig = hashlib.sha1(json.dumps(signature, sort_keys=True, default=str).encode()).hexdigest()[:10]
    return "%s|%s|%s|%s" % (kind, site or "-", subject.lower(), sig)


def _finding(kind, site, subject, severity, title, details, action=None, auto=False, signature=None):
    return {"fingerprint": _fp(kind, site, subject, signature if signature is not None else action or {}),
            "kind": kind, "site": site, "subject": subject, "severity": severity, "title": title,
            "details": details, "action": action, "auto": auto}


def _clean_model(platform: Optional[str]) -> Optional[str]:
    if not platform:
        return None
    p = platform.strip()
    return p[6:].strip() if p.lower().startswith("cisco ") else p


def _net24(ip: Optional[str]) -> Optional[str]:
    parts = (ip or "").split(".")
    return ".".join(parts[:3]) if len(parts) == 4 and all(p.isdigit() for p in parts) else None


def detect(topologies: Dict[str, Dict[str, Any]], devices: List[Dict[str, Any]], fg_snapshots: Dict[str, Dict[str, Any]],
           config_device_ids: Set[int], yaml_hostnames: Optional[Set[str]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    by_host = {d["hostname"].lower(): d for d in devices}
    by_ip = {d["ip"]: d for d in devices if d.get("ip")}
    site_nets: Dict[str, Set[str]] = {}
    for d in devices:
        if _net24(d.get("ip")):
            site_nets.setdefault(d.get("site"), set()).add(_net24(d["ip"]))

    # 1) FIELD_BACKFILL — le FortiGate se décrit lui-même
    for d in devices:
        snap = fg_snapshots.get(d["hostname"])
        if not snap:
            continue
        changes = {}
        for col, key in _FG_FIELDS:
            val = (snap.get(key) or "").strip() if isinstance(snap.get(key), str) else None
            if val and val != (d.get(col) or ""):
                changes[col] = {"before": d.get(col), "after": val}
        if changes:
            out.append(_finding("FIELD_BACKFILL", d.get("site"), d["hostname"], "info",
                                "Identité de %s complétée depuis son instantané FortiGate" % d["hostname"],
                                {"device_id": d["id"], "changes": changes, "source": "fortigate_snapshot"},
                                {"type": "update_fields", "device_id": d["id"], "fields": {k: v["after"] for k, v in changes.items()}},
                                auto=True, signature={k: v["after"] for k, v in changes.items()}))

    for site, topo in topologies.items():
        nodes = topo.get("nodes", [])
        # 2) UNREGISTERED_DEVICE / IP_CONFLICT / bornes
        aps = [n for n in nodes if not n.get("known") and n.get("kind") == "ap"]
        for n in nodes:
            if n.get("known") or n.get("kind") == "ap":
                continue
            name, ip = n["id"], n.get("ip")
            if not ip:
                continue                                  # sans IP de gestion, rien d'actionnable
            if name.lower() in by_host:
                continue
            if ip in by_ip:
                out.append(_finding("IP_CONFLICT", site, name, "warning",
                                    "%s vu en %s : IP déjà inventoriée sous %s" % (name, ip, by_ip[ip]["hostname"]),
                                    {"observed_name": name, "ip": ip, "inventoried_as": by_ip[ip]["hostname"],
                                     "platform": n.get("platform")}, {"type": "review_identity"}))
                continue
            model = _clean_model(n.get("platform"))
            # Ajout automatique seulement si l'IP est dans un /24 déjà connu du site ; sinon (IP par défaut, plage
            # inconnue) c'est un équipement à examiner, pas un ajout sûr.
            in_range = _net24(ip) in site_nets.get(site, set())
            out.append(_finding("UNREGISTERED_DEVICE", site, name, "warning",
                                "Équipement vu sur le réseau mais absent de l'inventaire : %s (%s)%s" % (
                                    name, ip, "" if in_range else " — IP hors des plages connues du site"),
                                {"observed_name": name, "ip": ip, "platform": n.get("platform"), "evidence": "cdp/lldp",
                                 "ip_in_known_site_range": in_range},
                                {"type": "add_device", "hostname": name, "ip": ip, "site": site, "role": n.get("kind") or "unknown",
                                 "model": model, "protocol": "none"}, auto=in_range))
        if aps:
            out.append(_finding("UNREGISTERED_AP_GROUP", site, site, "info",
                                "%d borne(s) FortiAP vue(s) sur %s et non inventoriée(s)" % (len(aps), site),
                                {"count": len(aps), "sample": sorted(a["id"] for a in aps)[:10],
                                 "note": "Gérées par le FortiGate ; non ajoutées automatiquement pour ne pas gonfler l'inventaire."},
                                signature="group"))
        # 3) HOSTNAME_MISMATCH
        for n in nodes:
            inv, obs = n.get("inventory_name"), n.get("observed_hostname")
            if n.get("known") and inv and obs and inv.lower() != obs.lower():
                in_yaml = None if yaml_hostnames is None else inv.lower() in yaml_hostnames
                out.append(_finding("HOSTNAME_MISMATCH", site, inv, "warning",
                                    "Nom inventorié « %s » ≠ nom déclaré par l'équipement « %s »" % (inv, obs),
                                    {"inventory_name": inv, "observed_hostname": obs, "ip": n.get("ip"),
                                     "declared_in_inventory_yaml": in_yaml, "target_name_already_inventoried": obs.lower() in by_host},
                                    {"type": "rename_device", "old": inv, "new": obs}))
    # 4) SUSPECTED_PHANTOM
    linked = {n["id"].lower() for t in topologies.values() for n in t.get("nodes", []) if n.get("known") and n.get("degree")}
    for d in devices:
        if (d.get("protocol") or "").lower() in ("none", "") or d.get("role") == "server":
            continue
        # `last_seen` is NOT evidence of life (the collector writes it before connecting and after a failure): proofs are a stored
        # configuration, a current ping answer, or an observed neighbor link.
        if d["id"] in config_device_ids or d.get("is_online") or d["hostname"].lower() in linked:
            continue
        out.append(_finding("SUSPECTED_PHANTOM", d.get("site"), d["hostname"], "warning",
                            "%s (%s) : jamais joint, aucune configuration, aucun voisin observé" % (d["hostname"], d.get("ip")),
                            {"device_id": d["id"], "ip": d.get("ip"), "evidence": ["jamais en ligne", "0 configuration", "aucun lien CDP/LLDP"],
                             "note": "Jamais supprimé automatiquement : à vérifier sur le terrain."}, {"type": "manual_review"}))
    return out


def detect_servers(server_items: List[Dict[str, Any]], unregistered: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Serveurs : disparus probables (hors ligne continu) et serveurs vus sur le réseau mais non inventoriés. Propositions seulement."""
    out: List[Dict[str, Any]] = []
    for s in server_items:
        if s["suspected_gone"]:
            a = s["availability"]
            out.append(_finding("SERVER_ABSENT", s.get("site"), s["hostname"], "warning",
                                "Serveur %s (%s) hors ligne depuis le %s : peut-être retiré" % (s["hostname"], s.get("ip"), a.get("offline_since") or a.get("journal_since")),
                                {"device_id": s["id"], "ip": s.get("ip"), "last_alive": a.get("last_alive"), "offline_since": a.get("offline_since"),
                                 "journal_window_days": a.get("journal_window_days"), "network_trace": bool(s.get("network")),
                                 "note": "Jamais retiré automatiquement : un administrateur le déclare retiré (avec motif) depuis la page Serveurs."},
                                {"type": "manual_review"}, signature="absent"))
    for h in unregistered:
        out.append(_finding("UNREGISTERED_SERVER", None, h.get("name") or h["ip"], "warning",
                            "Serveur vu sur le réseau mais absent de l'inventaire : %s (%s)" % (h.get("name") or "?", h["ip"]),
                            {"ip": h["ip"], "mac": h.get("mac"), "switch": h.get("device"), "port": h.get("port"),
                             "type_basis": h.get("type_basis"), "note": "Classé serveur par une source déclarative (LLDP/CDP/description), jamais par l'OUI seul."},
                            {"type": "manual_review"}, signature=h["ip"]))
    return out


# ------------------------------------------------------------------ service
def _yaml_hostnames() -> Optional[Set[str]]:
    """Noms déclarés dans inventory.yaml (sans résoudre le coffre). None = illisible : on ne présume rien."""
    try:
        import yaml
        from config import loader
        data = yaml.safe_load(loader._inventory_file().read_text(encoding="utf-8")) or {}
        return {d["hostname"].lower() for s in data.get("sites", []) for d in s.get("devices", []) if d.get("hostname")}
    except Exception:
        return None


def _auto_apply_enabled() -> bool:
    try:
        from config.loader import load_settings
        cfg = (load_settings().raw() or {}).get("inventory_drift") or {}
        return bool(cfg.get("auto_apply", True))
    except Exception:
        return True


def _server_absent_days() -> int:
    try:
        from config.loader import load_settings
        return int(((load_settings().raw() or {}).get("inventory_drift") or {}).get("server_absent_days", 7))
    except Exception:
        return 7


def _gather() -> Dict[str, Any]:
    from naica.database import db
    from naica.site_intel import build_site_topology
    devices = db.list_devices()
    sites = sorted({d.get("site") for d in devices if d.get("site")})
    topologies = {s: t for s in sites if (t := build_site_topology(s, fresh=True))}
    fg = {}
    for snap in db.list_fortigate_snapshots():
        data = snap.get("data")
        if snap.get("ok") and isinstance(data, dict):
            fg[snap["hostname"]] = {k: data.get(k) for k in ("model", "version", "serial")}
    from naica import servers_map
    from naica.analyze.ipam import build_ipam
    with db.get_conn() as conn:
        srv_ids = [d["id"] for d in devices if d.get("role") == "server"]
        servers = servers_map.build_server_map(devices, hosts := build_ipam()["hosts"], servers_map.journal_evidence(conn, srv_ids),
                                               servers_map.load_profiles(conn), absent_days=_server_absent_days())
    return {"topologies": topologies, "devices": devices, "fg": fg,
            "configs": {c["device_id"] for c in db.list_latest_configs()},
            "servers": servers, "unregistered_servers": servers_map.unregistered_servers(devices, hosts)}


def _apply_action(f: Dict[str, Any]) -> Dict[str, Any]:
    from naica.database import db
    a = f["action"]
    if a["type"] == "update_fields":
        d = db.get_device(a["device_id"])
        if not d:
            raise ValueError("device_missing")
        # protocol EXPLICITE : upsert_device retombe sur 'telnet' si on l'omet, ce qui ferait collecter un FortiGate en Telnet.
        db.upsert_device({"hostname": d["hostname"], "ip": d["ip"], "site": d["site"], "protocol": d.get("protocol"), **a["fields"]})
        return {"applied": a["fields"]}
    if a["type"] == "add_device":
        if db.get_device_by_hostname(a["hostname"]):
            raise ValueError("already_inventoried")
        db.upsert_device({"hostname": a["hostname"], "ip": a["ip"], "site": a["site"], "role": a["role"],
                          "model": a.get("model"), "protocol": "none",
                          "note": "Ajouté automatiquement (CDP/LLDP) — supervision ping seule, collecte désactivée; à qualifier"})
        return {"added": a["hostname"]}
    raise ValueError("not_auto_applicable")


def scan(notify: bool = True, auto_apply: Optional[bool] = None) -> Dict[str, Any]:
    """Détecte, applique le sûr, enregistre, notifie. Aucune connexion réseau."""
    from naica.database import db
    g = _gather()
    found = detect(g["topologies"], g["devices"], g["fg"], g["configs"], _yaml_hostnames())
    found += detect_servers(g["servers"], g["unregistered_servers"])
    repo = InventoryDriftRepository()
    allow_auto = _auto_apply_enabled() if auto_apply is None else auto_apply
    summary = {"detected": len(found), "created": 0, "auto_applied": 0, "auto_failed": 0, "notified": 0, "resolved": 0}
    for f in found:
        fid, created = repo.upsert_finding(f)
        summary["created"] += created
        current = repo.get(fid)
        if f["auto"] and allow_auto and current["status"] == OPEN:
            try:
                result = _apply_action({**f, "action": f["action"]})
                repo.set_status(fid, AUTO_APPLIED, "auto", details_patch={"auto_result": result})
                summary["auto_applied"] += 1
            except Exception as exc:
                repo.set_status(fid, OPEN, "auto", details_patch={"auto_error": str(exc)[:200]})
                summary["auto_failed"] += 1
        if notify and created and (f["severity"] != "info" or f["auto"]):
            _notify(f, repo, fid, db)
            summary["notified"] += 1
    # Un constat n'est « résolu » que s'il n'est plus détecté (corrigé dans le YAML, équipement ajouté...).
    summary["resolved"] = repo.resolve_missing(f["fingerprint"] for f in found)
    return summary


def _notify(f: Dict[str, Any], repo: InventoryDriftRepository, fid: int, db) -> None:
    """Alerte interne (tampon `alerts`) : l'envoi externe reste gouverné par les politiques de notification."""
    try:
        verb = "corrigé automatiquement" if f["auto"] else "à traiter (proposition, rien n'a été modifié)"
        db.insert_alert(None, ALERT_TYPE, "MOYENNE" if f["severity"] != "high" else "HAUTE",
                        "Inventaire : " + f["title"][:140],
                        "%s [%s] — %s. Détail : /api/v1/inventory/drift/%d" % (f["kind"], f.get("site") or "-", verb, fid))
        repo.mark_notified(fid)
    except Exception as exc:
        print(f"[inventory_drift] notification non créée : {exc}")


def apply_proposal(finding_id: int, by: str) -> Dict[str, Any]:
    """Application EXPLICITE (admin) d'une proposition. Refuse ce qui serait défait ou dangereux."""
    from naica.database import db
    repo = InventoryDriftRepository()
    f = repo.get(finding_id)
    if not f:
        raise LookupError("not_found")
    if f["status"] != OPEN:
        raise ValueError("not_open")
    action = f["action"] or {}
    if action.get("type") in ("update_fields", "add_device"):      # corrections sûres laissées OPEN (coupe-circuit actif)
        result = _apply_action(f)
        repo.set_status(finding_id, APPLIED, by, details_patch={"result": result})
        return result
    if action.get("type") != "rename_device":
        raise ValueError("manual_only")          # fantôme, conflit d'IP, groupe de bornes : jamais d'application automatique
    d = f["details"]
    if d.get("target_name_already_inventoried"):
        raise ValueError("target_name_exists: deux entrées pour le même équipement, à fusionner à la main")
    if d.get("declared_in_inventory_yaml") is not False:
        raise ValueError("inventory_yaml_declares_old_name: modifier d'abord inventory.yaml, sinon l'ancien nom serait recréé")
    result = db.rename_device(action["old"], action["new"])
    repo.set_status(finding_id, APPLIED, by, details_patch={"result": result})
    return result


def dismiss(finding_id: int, by: str) -> bool:
    return InventoryDriftRepository().set_status(finding_id, DISMISSED, by)

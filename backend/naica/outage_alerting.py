"""Relie la localisation de panne aux alertes (R4).

Après chaque cycle de ping : analyse chaque site concerné (faits stockés, aucun réseau), puis
  - alerte seulement une panne CONFIRMÉE (N cycles consécutifs, défaut 2 ≈ 4 min) : un ping manqué n'alerte pas ;
  - une alerte par panne (domaine), titre STABLE (le dédoublonnage legacy s'appuie dessus), compteurs dans la description ;
  - escalade : si l'impact grandit, l'alerte est mise à jour (même alerte, pas de nouvelle) ;
  - clôture : après N cycles sans la condition (défaut 2) l'alerte est acquittée et un avis de rétablissement est créé ;
    si la mesure devient INCONNUE (pings périmés) on ne clôt PAS : on ne prouve pas un rétablissement par l'absence de mesure ;
  - intermittence (>= 4 changements d'état en 1 h) : alerte dédiée par équipement ;
  - une panne disparue avant confirmation ne génère aucune alerte (faux positif évité).
Les alertes internes passent ensuite par la projection canonique et les politiques de notification existantes.
"""
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from naica.analyze.outage_rca import analyze, detect_flapping
from naica.persistence.repositories.outage_tracker import OutageTrackerRepository
from naica.persistence.repositories.state_history import StateHistoryRepository

OUTAGE_TYPE, FLAP_TYPE, RECOVERY_TYPE, VANTAGE_TYPE = "site_outage", "device_flapping", "site_outage_recovered", "vantage_lost"
DEFAULTS = {"enabled": True, "confirm_cycles": 2, "clear_cycles": 2, "min_isolated": 2, "min_down_unlocalized": 3,
            "vantage_min_devices": 10, "vantage_down_ratio": 0.7, "vantage_min_sites": 3}
VANTAGE_SITE, VANTAGE_FP = "(NAICA)", "vantage|fleet"


def load_config() -> Dict[str, Any]:
    cfg = dict(DEFAULTS)
    try:
        from config.loader import load_settings
        raw = (load_settings().raw() or {}).get("outage_alert") or {}
        for k, default in DEFAULTS.items():
            if k in raw:
                cfg[k] = bool(raw[k]) if isinstance(default, bool) else (int(raw[k]) if int(raw[k]) >= 1 else default)
    except Exception:
        pass
    return cfg


_WHY = {"HIGH": "liens confirmés et récents vers un amont vivant", "MEDIUM": "liens anciens ou seulement inférés",
        "LOW": "aucun amont vivant observé"}


def _ever_seen_alive(db) -> set:
    """Hostnames with PROOF of having been alive: a collected configuration, a stored identity, or an UP event in the state journal.
    `devices.last_seen` is deliberately NOT used: the collector writes it before connecting and on failure, so it means "last attempt"."""
    seen: set = set()
    try:
        seen |= {c["hostname"] for c in db.list_latest_configs()}
    except Exception:
        pass
    try:
        from naica.assurance import store
        seen |= {r["hostname"] for r in store.list_identity_rows() if r.get("hostname")}
    except Exception:
        pass
    try:
        seen |= {e["hostname"] for e in StateHistoryRepository().timeline(None, hours=24 * 90, limit=100000) if e["state"] == "UP"}
    except Exception:
        pass
    return seen


def _ids(fingerprint: str) -> set:
    return set(fingerprint.split("|", 1)[1].split("+")) if "|" in fingerprint else set()


def _severity(site_state: str, domain: Dict[str, Any]) -> str:
    if site_state == "SITE_ISOLATED":
        return "CRITIQUE"
    core_like = any((c.get("tier") is not None and c["tier"] <= 3) for c in domain["root_candidates"])
    return "HAUTE" if core_like or domain.get("effective_isolated_count", domain["isolated_count"]) >= 10 else "MOYENNE"


def _domain_item(site: str, site_state: str, wan: Optional[str], domain: Dict[str, Any]) -> Dict[str, Any]:
    ids = sorted(c["id"] for c in domain["root_candidates"])
    kinds = ", ".join("%d %s" % (n, k) for k, n in domain["impact_by_kind"].items()) or "aucun autre équipement"
    cands = "; ".join("%s (%s, tier %s)" % (c["id"], c.get("ip") or "IP ?", c.get("tier")) for c in domain["root_candidates"])
    eff = domain.get("effective_isolated_count", domain["isolated_count"])
    lines = ["Cause(s) probable(s) : " + cands, "Confiance : %s (%s)" % (domain["confidence"], _WHY[domain["confidence"]]),
             "Impact : %d équipement(s) isolé(s) ou non vérifiables (%s)" % (eff, kinds)]
    if eff != domain["isolated_count"]:
        lines.append("La topologie en donne %d, mais %d répondent au ping : ils ont un autre chemin non observé et ne sont pas comptés."
                     % (domain["isolated_count"], domain["isolated_count"] - eff))
    if domain["isolated_down"]:
        lines.append("Injoignables au ping : " + ", ".join(domain["isolated_down"][:10]) + ("…" if len(domain["isolated_down"]) > 10 else ""))
    if domain["alive_despite_cut"]:
        lines.append("⚠ %d équipement(s) répondent alors que la topologie les dit coupés : lien alternatif non observé "
                     "(lacune de preuve, pas une certitude de panne)." % len(domain["alive_despite_cut"]))
    if domain["link_evidence"].get("stale"):
        lines.append("⚠ %d lien(s) vers l'amont sont anciens : vérifier le câblage réel." % domain["link_evidence"]["stale"])
    if site_state == "SITE_ISOLATED":
        lines.append("Équipement racine injoignable : site probablement isolé (WAN : %s)." % (wan or "inconnu"))
    lines.append("Détail : /api/v1/sites/%s/outage-analysis" % site)
    return {"fingerprint": "outage|" + "+".join(ids), "kind": "OUTAGE", "severity": _severity(site_state, domain),
            "title": "Panne localisée sur %s : %s" % (site, ", ".join(ids)), "description": "\n".join(lines),
            "impact": eff + len(ids), "device_hostname": ids[0], "confirm_factor": 1}


def _items_for_site(site: str, res: Dict[str, Any], cfg: Dict[str, Any], ever_seen: Optional[set] = None) -> List[Dict[str, Any]]:
    """`ever_seen` : hostnames observed alive at least once (a collected configuration or a last_seen). A core/distribution-level
    device that was NEVER seen alive (a phantom or an unfinished install) does not raise an alert by its tier alone."""
    items = []
    if res["state"] in ("OUTAGE", "SITE_ISOLATED"):
        for d in res["domains"]:
            core_like = any((c.get("tier") is not None and c["tier"] <= 3) and (ever_seen is None or c["id"] in ever_seen)
                            for c in d["root_candidates"])
            eff = d.get("effective_isolated_count", d["isolated_count"])
            if res["state"] == "SITE_ISOLATED" or core_like or eff >= cfg["min_isolated"]:
                items.append(_domain_item(site, res["state"], res.get("wan"), d))
    elif res["state"] == "UNLOCALIZED" and len(res.get("down", [])) >= cfg["min_down_unlocalized"]:
        items.append({"fingerprint": "outage|unlocalized", "kind": "OUTAGE", "severity": "MOYENNE",
                      "title": "Pannes non localisables sur %s" % site, "impact": len(res["down"]), "device_hostname": None,
                      "description": "%d équipement(s) injoignables sans lien observé vers le site : cause non localisable "
                                     "(lacune de topologie).\nInjoignables : %s\nDétail : /api/v1/sites/%s/outage-analysis"
                                     % (len(res["down"]), ", ".join(res["down"][:10]), site)})
    return items


def _flapping_items(events: List[Dict[str, Any]], now: datetime) -> Dict[str, List[Dict[str, Any]]]:
    by_site: Dict[str, List[Dict[str, Any]]] = {}
    for f in detect_flapping(events, now):
        by_site.setdefault(f["site"], []).append({
            "fingerprint": "flap|" + f["hostname"], "kind": "FLAPPING", "severity": "MOYENNE",
            "title": "Équipement instable sur %s : %s" % (f["site"], f["hostname"]), "impact": f["transitions"],
            "device_hostname": f["hostname"],
            "description": "%s a changé d'état %d fois en %d min (dernier état : %s, de %s à %s). Typique d'un lien, d'un port ou "
                           "d'une alimentation défaillants.\nChronologie : /api/v1/sites/%s/state-history"
                           % (f["hostname"], f["transitions"], f["window_minutes"], f["last_state"], f["first"], f["last"], f["site"])})
    return by_site


def _vantage_suspect(devices: List[Dict[str, Any]], now: datetime, cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The ping vantage is the NAICA host. If most of the fleet with a FRESH measurement is down across several sites at once, the
    likelier cause is the vantage itself (its uplink, DNS-free ICMP path), not dozens of simultaneous site outages: say that once."""
    from naica.analyze.outage_rca import _parse
    from naica.status import stale_after_seconds
    known = down = 0
    sites_down = set()
    for d in devices:
        if d.get("is_online") is None:
            continue
        stamp = _parse(d.get("last_ping"))
        if stamp is None or (now - stamp).total_seconds() > stale_after_seconds():
            continue
        known += 1
        if not d["is_online"]:
            down += 1
            sites_down.add(d.get("site"))
    if known >= cfg["vantage_min_devices"] and down / known >= cfg["vantage_down_ratio"] and len(sites_down) >= cfg["vantage_min_sites"]:
        return {"known": known, "down": down, "sites": len(sites_down)}
    return None


def _vantage_item(v: Dict[str, Any]) -> Dict[str, Any]:
    return {"fingerprint": VANTAGE_FP, "kind": "VANTAGE", "severity": "HAUTE", "impact": v["down"], "device_hostname": None,
            "title": "Perte de visibilité depuis le serveur NAICA",
            "description": "%d équipement(s) sur %d mesurés sont injoignables, répartis sur %d sites. Une panne simultanée de cette ampleur est "
                           "plus probablement due à la connectivité du serveur NAICA lui-même qu'à des pannes de sites : vérifiez d'abord le "
                           "réseau du serveur. Les alertes de panne par site sont suspendues tant que cette condition dure.\n"
                           "Détail : /api/v1/outages/active" % (v["down"], v["known"], v["sites"])}


def _raise_alert(db, item: Dict[str, Any], site: str) -> int:
    dev = db.get_device_by_hostname(item["device_hostname"]) if item.get("device_hostname") else None
    if item["kind"] == "VANTAGE":
        return db.insert_alert(None, VANTAGE_TYPE, item["severity"], item["title"], item["description"],
                               remediation="Contrôler la connectivité du serveur NAICA avant d'enquêter sur les sites.")
    return db.insert_alert(dev["id"] if dev else None, FLAP_TYPE if item["kind"] == "FLAPPING" else OUTAGE_TYPE,
                           item["severity"], item["title"], item["description"],
                           remediation="Vérifier d'abord la cause probable (alimentation, lien amont, port) puis les équipements isolés.")


def evaluate(now: Optional[datetime] = None, cfg: Optional[Dict[str, Any]] = None,
             topology_fn: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None) -> Dict[str, Any]:
    from naica.database import db
    cfg = cfg or load_config()
    out = {"sites_analyzed": 0, "alerts_opened": 0, "alerts_updated": 0, "recovered": 0, "false_alarms_avoided": 0, "escalated": 0, "tracking": 0}
    if not cfg["enabled"]:
        return {**out, "enabled": False}
    now = now or datetime.now()
    if topology_fn is None:
        from naica.site_intel import build_site_topology
        topology_fn = lambda s: build_site_topology(s, fresh=True)
    tracker, devices = OutageTrackerRepository(), db.list_devices()
    tracked = tracker.list_all()
    try:
        flaps = _flapping_items(StateHistoryRepository().timeline(None, 1, now=now), now)
    except Exception:
        flaps = {}
    sites = sorted({d["site"] for d in devices if d.get("site")})
    ever_seen = _ever_seen_alive(db)
    suspect = _vantage_suspect(devices, now, cfg)
    vrow = next((r for r in tracked if r["site"] == VANTAGE_SITE), None)
    if suspect:
        row = tracker.observe(VANTAGE_SITE, VANTAGE_FP, "VANTAGE", "HAUTE", "Perte de visibilité depuis le serveur NAICA", suspect["down"],
                              now=now.strftime("%Y-%m-%d %H:%M:%S"))
        if row["alert_id"] is None and row["consecutive"] >= cfg["confirm_cycles"]:
            tracker.set_alert(row["id"], _raise_alert(db, _vantage_item(suspect), VANTAGE_SITE), suspect["down"])
            out["alerts_opened"] += 1
        out["vantage_suspect"] = True
        out["tracking"] = len(tracker.list_all())
        return out                                         # per-site analysis is meaningless while the vantage is suspect
    if vrow is not None and tracker.clear_cycle(vrow["id"]) >= cfg["clear_cycles"]:
        if vrow["alert_id"] is not None:
            db.ack_alert(vrow["alert_id"])
            db.insert_alert(None, RECOVERY_TYPE, "BASSE", "Visibilité rétablie depuis le serveur NAICA",
                            "La part du parc injoignable est redescendue sous le seuil de perte de visibilité.")
            out["recovered"] += 1
        tracker.delete(vrow["id"])
    for site in sites:
        mine = [r for r in tracked if r["site"] == site and r["site"] != VANTAGE_SITE]
        has_down = any(d.get("site") == site and d.get("is_online") == 0 for d in devices)
        if not has_down and not mine and site not in flaps:
            continue                                           # rien à analyser : aucun coût, aucune alerte
        items, unknown = [], False
        if has_down or mine:
            topo = topology_fn(site)
            if topo is not None:
                res = analyze(topo, now)
                out["sites_analyzed"] += 1
                unknown = res["state"] in ("UNKNOWN", "NO_DATA")
                items = _items_for_site(site, res, cfg, ever_seen)
        items += flaps.get(site, [])
        current = {i["fingerprint"]: i for i in items}
        superseded: set = set()
        for fp, item in current.items():
            row = tracker.observe(site, fp, item["kind"], item["severity"], item["title"], item["impact"], now=now.strftime("%Y-%m-%d %H:%M:%S"))
            need = 1 if item["kind"] == "FLAPPING" else cfg["confirm_cycles"]
            # Escalade/scission d'une panne DÉJÀ alertée (NET2 puis NET2+NET3, ou l'inverse) : même incident, on n'attend
            # pas une nouvelle confirmation et l'ancienne alerte est remplacée sans faux « rétabli ».
            older = [r for r in mine if item["kind"] == "OUTAGE" and r["kind"] == "OUTAGE" and r["alert_id"] is not None
                     and r["fingerprint"] != fp and r["id"] not in superseded and _ids(r["fingerprint"]) & _ids(fp)]
            if row["alert_id"] is None and older:
                new_alert = _raise_alert(db, item, site)
                tracker.set_alert(row["id"], new_alert, item["impact"])
                for r in older:
                    # Le dédoublonnage legacy fusionne par (équipement, type) : si la nouvelle alerte a été fusionnée DANS
                    # l'ancienne (même identifiant, titre/description mis à jour), il ne faut surtout pas l'acquitter.
                    if r["alert_id"] != new_alert:
                        db.ack_alert(r["alert_id"])
                    tracker.delete(r["id"])
                    superseded.add(r["id"])
                out["alerts_opened"] += 1
                out["escalated"] += 1
                continue
            if row["alert_id"] is None and row["consecutive"] >= need:
                tracker.set_alert(row["id"], _raise_alert(db, item, site), item["impact"])
                out["alerts_opened"] += 1
            elif row["alert_id"] is not None and item["impact"] > (row["impact_count"] or 0) and item["kind"] == "OUTAGE":
                _raise_alert(db, item, site)                   # même titre -> dédoublonnage : même alerte, contenu mis à jour
                tracker.set_alert(row["id"], row["alert_id"], item["impact"])
                out["alerts_updated"] += 1
        for row in mine:
            if row["id"] in superseded or row["fingerprint"] in current or unknown:
                continue                                       # présente, ou mesure inconnue : on ne prouve pas un rétablissement
            if tracker.clear_cycle(row["id"]) < cfg["clear_cycles"]:
                continue
            if row["alert_id"] is not None:
                db.ack_alert(row["alert_id"])
                db.insert_alert(None, RECOVERY_TYPE, "BASSE", "Rétabli sur %s : %s" % (site, row["headline"].split(" : ", 1)[-1]),
                                "La condition « %s » n'est plus observée depuis %d cycle(s) de ping. Alerte acquittée automatiquement."
                                % (row["headline"], cfg["clear_cycles"]))
                out["recovered"] += 1
            else:
                out["false_alarms_avoided"] += 1
            tracker.delete(row["id"])
    out["tracking"] = len(tracker.list_all())
    return out

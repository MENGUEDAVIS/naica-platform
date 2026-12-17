"""Situations, file « À traiter » et tableau de bord Responsable IT — LECTURE SEULE.

Une Situation regroupe, pour un site, ce qui se passe maintenant : incidents ouverts, pannes localisées suivies et
alertes actives. Structure du module 12 : Observations · Contexte · Veille · Évaluation · Action proposée.
Principes de vérité : rien n'est inventé ; une cause non confirmée reste « candidate » ; la veille opérateurs n'existe
pas encore, elle est déclarée « non évaluée » et jamais vide en silence ; aucune écriture, aucun envoi.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from naica.database import db

_SEV_RANK = {"CRITIQUE": 3, "CRITICAL": 3, "HAUTE": 2, "HIGH": 2, "MOYENNE": 1, "MEDIUM": 1}


def _rank(sev: Optional[str]) -> int:
    return _SEV_RANK.get((sev or "").upper(), 0)


def _safe(fn, default):
    try:
        return fn()
    except Exception:  # noqa: BLE001 - une source en panne n'efface pas les autres ; elle est signalée par `sources_failed`
        return default


def _outages() -> List[Dict[str, Any]]:
    from naica.persistence.repositories.outage_tracker import OutageTrackerRepository
    return OutageTrackerRepository().list_all(None)


def _veille(site: str) -> Dict[str, Any]:
    """Maintenances opérateurs SAISIES qui recoupent la période : un contexte déclaré, jamais une cause."""
    from naica.commissioning import relevant_maintenances
    found = _safe(lambda: relevant_maintenances(site), None)
    if not found:
        return {"state": "NOT_EVALUATED", "maintenances": [],
                "message": ("Maintenances opérateurs illisibles." if found is None else
                            "Aucune maintenance saisie sur la période ; la saisie est manuelle, cela ne prouve pas qu'il n'y en a pas.")}
    text = " ; ".join(f"{m['operator']} du {m['starts_at']} au {m['ends_at']} : {m['description']}" for m in found[:3])
    return {"state": "DECLARED", "maintenances": found,
            "message": f"Maintenance annoncée (déclarée, à rapprocher, ne prouve pas la cause) : {text}"}


def build_situations(site: Optional[str] = None) -> Dict[str, Any]:
    from naica.operational import queries
    failed: List[str] = []

    def load(name, fn):
        try:
            return fn()
        except Exception:  # noqa: BLE001
            failed.append(name)
            return []

    incidents = load("incidents", lambda: queries.list_incidents(("OPEN",), site=site))
    alerts = load("alertes", lambda: queries.list_alerts(queries.ACTIVE_STATUSES, site=site))
    outages = load("pannes", lambda: [o for o in _outages() if not site or o.get("site") == site])
    devices = _safe(db.list_devices, [])
    by_site_devices: Dict[str, int] = {}
    for d in devices:
        by_site_devices[d.get("site") or "?"] = by_site_devices.get(d.get("site") or "?", 0) + 1

    sites: Dict[str, Dict[str, Any]] = {}

    def slot(name: str) -> Dict[str, Any]:
        return sites.setdefault(name, {"incidents": [], "alerts": [], "outages": []})

    for i in incidents:
        slot(i["site"])["incidents"].append(i)
    for a in alerts:
        slot(a["site"])["alerts"].append(a)
    for o in outages:
        slot(o["site"])["outages"].append(o)

    items = []
    for name, g in sites.items():
        sev = max([_rank(i.get("severity")) for i in g["incidents"]] + [_rank(a.get("severity")) for a in g["alerts"]]
                  + [_rank(o.get("severity")) for o in g["outages"]] + [0])
        confirmed = [i for i in g["incidents"] if i.get("root_cause_state") == "confirmed"]
        candidates = [i for i in g["incidents"] if i.get("root_cause_candidate")]
        unacked = [a for a in g["alerts"] if a.get("status") in queries.OPEN_STATUSES]
        first = min([x for x in ([i.get("created_at") for i in g["incidents"]] + [o.get("first_seen_at") for o in g["outages"]]
                                 + [a.get("created_at") for a in g["alerts"]]) if x] or [None], default=None)
        observations = (
            [{"kind": "incident", "ref": i["id"], "text": i.get("title"), "since": i.get("created_at"),
              "evidence": i.get("correlation_state")} for i in g["incidents"]]
            + [{"kind": "panne", "ref": o.get("id"), "text": o.get("headline"), "since": o.get("first_seen_at"),
                "evidence": "confirmée" if o.get("alert_id") else "en cours de confirmation"} for o in g["outages"]]
            + [{"kind": "alerte", "ref": a["id"], "text": a.get("title"), "since": a.get("created_at"),
                "evidence": a.get("evidence_state")} for a in g["alerts"][:10]]
        )
        if confirmed:
            action = "Traiter la cause confirmée : " + str(confirmed[0].get("root_cause"))
        elif candidates:
            action = "Vérifier la cause candidate avant d'agir : " + str(candidates[0].get("root_cause_candidate"))
        elif g["outages"]:
            action = "Ouvrir l'analyse de panne du site pour localiser la cause"
        else:
            action = "Qualifier les alertes actives (acquitter ou escalader)"
        items.append({
            "id": f"SIT-{name}", "site": name, "impact": sev,
            "impact_label": {3: "Critique", 2: "Élevé", 1: "Modéré", 0: "À qualifier"}[sev],
            "since": first,
            "observations": observations,
            "contexte": {"equipements_du_site": by_site_devices.get(name, 0), "incidents": len(g["incidents"]),
                         "pannes_suivies": len(g["outages"]), "alertes_actives": len(g["alerts"]),
                         "alertes_non_acquittees": len(unacked)},
            "veille": _veille(name),
            "evaluation": {"cause_confirmee": confirmed[0].get("root_cause") if confirmed else None,
                           "cause_candidate": candidates[0].get("root_cause_candidate") if candidates else None,
                           "etat": "confirmée" if confirmed else ("candidate" if candidates else "non établie")},
            "action_proposee": action,
        })
    items.sort(key=lambda s: (-s["impact"], s["since"] or "9999"))
    return {"count": len(items), "situations": items, "sources_failed": failed}


def build_work_queue() -> Dict[str, Any]:
    from naica.edit import change_manager
    from naica.operational import queries
    sit = build_situations()
    alerts = _safe(lambda: queries.list_alerts(queries.OPEN_STATUSES), [])
    by_site: Dict[str, Dict[str, int]] = {}
    for a in alerts:
        s = by_site.setdefault(a["site"], {"total": 0, "critique": 0})
        s["total"] += 1
        s["critique"] += 1 if _rank(a.get("severity")) >= 3 else 0
    devices = _safe(db.list_devices, [])
    never = [{"hostname": d["hostname"], "site": d.get("site"), "ip": d.get("ip")}
             for d in devices if _safe(lambda d=d: db.get_last_config(d["id"]), None) is None]
    changes = _safe(change_manager.list_change_requests, [])
    to_do = [{"id": c.get("id"), "title": c.get("title") or c.get("description"), "status": c.get("status"),
              "created_by": c.get("created_by"),
              "next": "Simuler (dry-run)" if c.get("status") == "DRAFT" else "Approuver (double validation)"}
             for c in changes if c.get("status") in ("DRAFT", "DRY_RUN_OK")]
    field = [{"action": f"Collecter {d['hostname']} ({d['site'] or 'site inconnu'}) : aucune configuration jamais collectée",
              "hostname": d["hostname"]} for d in never[:25]]
    return {
        "situations": sit["situations"], "sources_failed": sit["sources_failed"],
        "alertes_par_site": [{"site": k, **v} for k, v in sorted(by_site.items(), key=lambda kv: -kv[1]["total"])],
        "equipements_jamais_collectes": never, "demandes_de_changement": to_do, "actions_terrain": field,
        "counts": {"situations": sit["count"], "alertes_non_acquittees": len(alerts),
                   "jamais_collectes": len(never), "changements": len(to_do)},
    }


def build_pilotage_it() -> Dict[str, Any]:
    """Responsable IT : chaque indicateur descend jusqu'à la liste d'équipements concernés."""
    from naica.edit import change_manager
    devices = _safe(db.list_devices, [])
    by_id = {d["id"]: d for d in devices}
    scores = {}
    for d in devices:
        sc = _safe(lambda d=d: db.get_latest_score(d["id"]), None)
        if sc:
            scores[d["id"]] = sc["score"]
    low = sorted(({"hostname": by_id[i]["hostname"], "site": by_id[i].get("site"), "score": s}
                  for i, s in scores.items() if s < 70), key=lambda x: x["score"])
    unmeasured = [{"hostname": d["hostname"], "site": d.get("site")} for d in devices if d["id"] not in scores]
    cves = _safe(lambda: db.list_active_cves(min_cvss=9), [])
    crit_cve: Dict[str, List[str]] = {}
    for c in cves:
        host = (by_id.get(c.get("device_id")) or {}).get("hostname")
        if host:
            crit_cve.setdefault(host, []).append(c.get("cve_id"))
    sit = build_situations()
    waiting = [c for c in _safe(change_manager.list_change_requests, []) if c.get("status") == "DRY_RUN_OK"]
    return {
        "indicateurs": [
            {"id": "situations", "label": "Situations ouvertes", "value": sit["count"],
             "detail": [{"site": s["site"], "impact": s["impact_label"], "action": s["action_proposee"]} for s in sit["situations"]]},
            {"id": "conformite", "label": "Équipements sous 70 % de conformité mesurée", "value": len(low), "detail": low[:50]},
            {"id": "non_mesures", "label": "Équipements sans score (non évalués)", "value": len(unmeasured), "detail": unmeasured[:50]},
            {"id": "cve_critiques", "label": "Équipements avec CVE critique (CVSS ≥ 9)", "value": len(crit_cve),
             "detail": [{"hostname": h, "cves": v[:5]} for h, v in sorted(crit_cve.items())][:50]},
            {"id": "validations_cab", "label": "Changements en attente d'approbation", "value": len(waiting),
             "detail": [{"id": c.get("id"), "title": c.get("title") or c.get("description"), "created_by": c.get("created_by")} for c in waiting]},
        ],
        "sources_failed": sit["sources_failed"],
        "note": "Chaque valeur est mesurée ; « non évalué » n'est jamais compté comme conforme.",
    }

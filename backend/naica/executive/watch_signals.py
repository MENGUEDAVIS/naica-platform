"""ExecutiveWatchSignal (R4): what the DSI may see of the external watch. Never raw watch items.

One signal = one advisory (or lifecycle fact), aggregated over the assets it concerns, classified:
  DECIDE   a person must decide (confirmed applicability + high executive priority, or lifecycle end for a critical role)
  MONITOR  possible/unverified applicability: an operator must verify before the DSI is asked; shown with its limits
  INFORM   a critical bulletin that does NOT concern the observed fleet — kept as information, never an operational alert
Business impact is never invented: it is the declared business criticality or UNKNOWN. Pure projection over stored rows.
"""
import json
from typing import Any, Dict, List, Optional

LEVEL = {"NONE": 0, "UNASSESSED": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
ACTIONS = {
    "MAINTENANCE_WINDOW": "Planifier une fenêtre de maintenance pour appliquer le correctif constructeur sur les équipements concernés.",
    "MITIGATE_OR_ACCEPT": "Aucun correctif exploitable identifié : appliquer la mesure d'atténuation ou formaliser l'acceptation du risque.",
    "RENEWAL_PLANNING": "Inscrire le renouvellement du matériel arrivé en fin de support au plan d'investissement.",
}
MONITOR_ACTION = "Vérification technique en cours : confirmer la version à jour et la configuration exposée avant toute décision."
INFORM_ACTION = "Aucune action : aucun équipement observé n'est concerné."


def gather(conn) -> Dict[str, Any]:
    from naica.database import db
    names = db.list_tables(conn)
    if "watch_assessments" not in names or "watch_item_outcomes" not in names:
        return {"available": False}
    items = {}
    for row in conn.execute("SELECT id, source_id, kind, vendor, advisory_id, title, url, severity, cve_ids, published_at, updated_at, payload FROM watch_items"):
        p = json.loads(row[11])
        items[row[0]] = {"id": row[0], "source": row[1], "kind": row[2], "vendor": row[3], "advisory_id": row[4], "title": row[5], "url": row[6],
                         "severity": row[7], "cve_ids": json.loads(row[8]) if row[8] else [], "published_at": row[9], "updated_at": row[10],
                         "cvss": (p.get("factors") or {}).get("cvss")}
    assessments = []
    for r in conn.execute("SELECT a.item_id, d.hostname, d.site, a.applicability, a.confidence, a.technical_priority, a.executive_priority, "
                          "a.business_impact, a.decision_class, a.decision_type, a.priority_factors FROM watch_assessments a LEFT JOIN devices d ON d.id=a.device_id"):
        assessments.append(dict(zip(("item_id", "hostname", "site", "applicability", "confidence", "technical_priority", "executive_priority",
                                     "business_impact", "decision_class", "decision_type", "priority_factors"), r)))
    outcomes = [dict(zip(("item_id", "outcome", "summary"), r)) for r in conn.execute("SELECT item_id, outcome, summary FROM watch_item_outcomes")]
    last_ok = [r[0] for r in conn.execute("SELECT MAX(last_success) FROM watch_sources")]
    return {"available": True, "items": items, "assessments": assessments, "outcomes": outcomes, "last_success": last_ok[0] if last_ok else None}


def _confidence(values: List[Optional[float]]) -> Dict[str, Any]:
    vals = [v for v in values if isinstance(v, (int, float))]
    return {"min": min(vals) if vals else None, "max": max(vals) if vals else None,
            "label": "UNKNOWN" if not vals else "HIGH" if min(vals) >= 0.85 else "MEDIUM" if min(vals) >= 0.55 else "LOW"}


def _critical_bulletin(item: Dict[str, Any]) -> bool:
    return (isinstance(item.get("cvss"), (int, float)) and item["cvss"] >= 9) or str(item.get("severity") or "").lower() == "critical"


def project(data: Optional[Dict[str, Any]], limit: int = 5) -> Dict[str, Any]:
    if not data or not data.get("available"):
        return {"state": "NO_DATA", "reason": "WATCH_NOT_INITIALISED", "signals": [], "counts": {"DECIDE": 0, "MONITOR": 0, "INFORM": 0}, "total": 0, "shown": 0}
    items, by_item = data["items"], {}
    for a in data["assessments"]:
        # The Direction sees only CONFIRMED/POSSIBLE applicability. UNKNOWN/NOT_EVALUATED rows are operator verification work
        # (see the watch view): showing them to the DSI would turn missing assessment into noise.
        if a["applicability"] in ("CONFIRMED", "POSSIBLE"):
            by_item.setdefault(a["item_id"], []).append(a)
    signals: List[Dict[str, Any]] = []
    for item_id, rows in by_item.items():
        item = items.get(item_id)
        if not item:
            continue
        cls = "DECIDE" if any(r["decision_class"] == "DECIDE" for r in rows) else "MONITOR" if any(r["decision_class"] == "MONITOR" for r in rows) else None
        if cls is None:
            continue
        confirmed = [r for r in rows if r["applicability"] == "CONFIRMED"]
        possible = [r for r in rows if r["applicability"] == "POSSIBLE"]
        top_exec = max((r["executive_priority"] for r in rows), key=lambda x: LEVEL.get(x, 0))
        top_tech = max((r["technical_priority"] for r in rows), key=lambda x: LEVEL.get(x, 0))
        dtype = next((r["decision_type"] for r in rows if r["decision_class"] == "DECIDE" and r["decision_type"]), None)
        enrich = {}
        for r in rows:
            try:
                enrich = json.loads(r["priority_factors"]).get("enrichment", {}) or enrich
            except (ValueError, TypeError):
                pass
        sites = sorted({r["site"] for r in rows if r["site"]})
        biz = sorted({r["business_impact"] for r in rows})
        category = "LIFECYCLE" if item["kind"] == "LIFECYCLE" else "VULNERABILITY"
        signals.append({
            "id": item_id, "title": item["title"], "category": category, "classification": cls,
            "executive_summary": "%s : %d équipement(s) %s sur %s." % (item["advisory_id"] or item["title"], len(confirmed) or len(possible),
                                                                     "concerné(s)" if confirmed else "possiblement concerné(s)", ", ".join(sites) or "—"),
            "affected_assets": len(confirmed) + len(possible), "confirmed_assets": len(confirmed), "possible_assets": len(possible),
            "highest_technical_priority": top_tech, "executive_priority": top_exec, "business_impact": biz[0] if len(biz) == 1 else "MIXED",
            "decision_required": cls == "DECIDE", "decision_type": dtype,
            "recommended_action": ACTIONS.get(dtype, MONITOR_ACTION) if cls == "DECIDE" else MONITOR_ACTION,
            "deadline": ({"date": enrich["cisa_due_date"], "scope": "Référence CISA (périmètre fédéral US) : pas une échéance interne"}
                         if enrich.get("cisa_due_date") else None),
            "confidence": _confidence([r["confidence"] for r in rows]),
            "freshness": {"published_at": item["published_at"], "updated_at": item["updated_at"], "watch_last_success": data.get("last_success")},
            "source_refs": [x for x in ([item["url"]] + item["cve_ids"][:5]) if x], "cve_ids": item["cve_ids"][:10],
            "kev": bool(enrich.get("cisa_kev")),
        })
    for o in data["outcomes"]:
        item = items.get(o["item_id"])
        if not item or o["outcome"] not in ("NO_IMPACT", "NO_IMPACT_OBSERVED") or not _critical_bulletin(item):
            continue
        signals.append({
            "id": o["item_id"], "title": item["title"], "category": "NON_IMPACT", "classification": "INFORM",
            "executive_summary": "Bulletin critique publié (%s) : %s" % (item["advisory_id"] or item["title"], o["summary"]),
            "affected_assets": 0, "confirmed_assets": 0, "possible_assets": 0, "highest_technical_priority": "NONE",
            "executive_priority": "NONE", "business_impact": "UNKNOWN", "decision_required": False, "decision_type": None,
            "recommended_action": INFORM_ACTION, "deadline": None,
            "confidence": {"min": None, "max": None, "label": "MEDIUM" if o["outcome"] == "NO_IMPACT" else "LOW"},
            "freshness": {"published_at": item["published_at"], "updated_at": item["updated_at"], "watch_last_success": data.get("last_success")},
            "source_refs": [x for x in [item["url"]] if x], "cve_ids": item["cve_ids"][:10], "kev": False})
    order = {"DECIDE": 0, "MONITOR": 1, "INFORM": 2}
    signals.sort(key=lambda s: (order[s["classification"]], -LEVEL.get(s["executive_priority"], 0), -(s["affected_assets"]), s["title"]))
    counts = {k: sum(1 for s in signals if s["classification"] == k) for k in ("DECIDE", "MONITOR", "INFORM")}
    return {"state": "OK" if signals else "NO_DATA", "signals": signals[:limit], "counts": counts, "total": len(signals), "shown": min(limit, len(signals))}

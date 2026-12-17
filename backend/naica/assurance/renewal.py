"""
Plan de renouvellement v1 — modèle transparent, composantes visibles, aucune boîte noire.

score = Σ points des composantes CONNUES (0..100). Une composante inconnue ajoute 0 point (jamais un risque arbitraire) :
elle est listée dans `unknown_components`, borne haute `score_range[1] = score + poids inconnus`, et lève
`priority_may_be_underestimated` quand une composante MATÉRIELLE (cycle de vie, vulnérabilités, rôle) manque.

Horizon = le plus urgent de : (a) horizon issu des JALONS de cycle de vie confirmés/déclarés ; (b) horizon issu du score.
Les heuristiques de famille n'entrent jamais dans le score. Aucun âge n'est déduit d'une version logicielle.
"""

from datetime import date
from typing import Any, Dict, List, Optional

HORIZONS = ["immediate", "0-6 months", "6-12 months", "12-24 months", "monitor"]
_RANK = {h: i for i, h in enumerate(HORIZONS)}

WEIGHTS = {
    "lifecycle_hardware": 30, "lifecycle_software": 18, "vulnerability_exposure": 24,
    "network_role": 10, "redundancy": 6, "failure_history": 6, "software_supportability": 6,
}
MATERIAL = ("lifecycle_hardware", "lifecycle_software", "vulnerability_exposure", "network_role")
LABELS = {
    "lifecycle_hardware": "Cycle de vie matériel (jalons constructeur)",
    "lifecycle_software": "Cycle de vie logiciel (jalons du train)",
    "vulnerability_exposure": "Exposition aux vulnérabilités (applicabilité)",
    "network_role": "Rôle réseau (inventaire déclaré)",
    "redundancy": "Redondance observée",
    "failure_history": "Historique de pannes (90 j)",
    "software_supportability": "Disponibilité d'une release corrigée supportée",
}
STATUS_FRACTION = {"end_of_support": 1.0, "end_of_security_support": 0.9, "end_of_maintenance": 0.7, "end_of_sale": 0.4,
                   "approaching_end_of_support": 0.6, "supported": 0.0, "in_sale": 0.0}
ROLE_FRACTION = {"core": 1.0, "firewall": 1.0, "distribution": 0.8, "server": 0.6, "poe": 0.4, "access": 0.3}
CRIT_FRACTION = {
    "low": 0.25, "basse": 0.25, "faible": 0.25,
    "medium": 0.5, "moyenne": 0.5, "moyen": 0.5,
    "high": 0.75, "haute": 0.75, "élevée": 0.75, "elevee": 0.75,
    "critical": 1.0, "critique": 1.0,
}
FORMULA = ("score = Σ poids × fraction pour les composantes connues ; composante inconnue = 0 point + drapeau. "
           "Horizon = max(urgence des jalons de cycle de vie, urgence du score).")


def _comp(cid: str, fraction: Optional[float], value: Any, basis: List[str], evidence_state: str,
          extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    w = WEIGHTS[cid]
    known = fraction is not None
    c = {"id": cid, "label": LABELS[cid], "weight": w, "known": known, "points": round(w * fraction, 1) if known else 0.0,
         "fraction": round(fraction, 3) if known else None, "value": value, "basis": basis, "evidence_state": evidence_state}
    if extra:
        c.update(extra)
    return c


def _lifecycle_fraction(pres: Optional[Dict[str, Any]]) -> Optional[float]:
    if not pres or pres.get("status") == "unknown":
        return None
    st = pres["status"]
    f = STATUS_FRACTION.get(st)
    if f is None:
        return None
    if st == "approaching_end_of_support":
        nm = pres.get("next_milestone") or {}
        f = 0.8 if (nm.get("days") is not None and nm["days"] <= 180) else 0.6
    if pres.get("reliability") == "low":       # jalons inférés : demi-poids
        f *= 0.5
    return f


def _lifecycle_horizon(*press: Optional[Dict[str, Any]]) -> Optional[str]:
    best = None
    for p in press:
        if not p or p.get("status") == "unknown":
            continue
        st = p["status"]
        h = None
        if st in ("end_of_support", "end_of_security_support"):
            h = "immediate"
        elif st == "end_of_maintenance":
            h = "0-6 months"
        else:
            nm = p.get("next_milestone")
            if nm and nm["name"] in ("end_of_security_support", "last_date_of_support"):
                d = nm["days"]
                h = "0-6 months" if d <= 183 else "6-12 months" if d <= 365 else "12-24 months" if d <= 730 else None
        if h and (best is None or _RANK[h] < _RANK[best]):
            best = h
    return best


def _score_horizon(score: float) -> str:
    return "immediate" if score >= 60 else "0-6 months" if score >= 45 else "6-12 months" if score >= 30 else "12-24 months" if score >= 15 else "monitor"


def score_asset(inp: Dict[str, Any]) -> Dict[str, Any]:
    """inp : device{hostname,site,role,criticality?}, hw_presentation, sw_presentation, applicability[], advisories{}, upgrade, ctx{}."""
    dev = inp.get("device") or {}
    ctx = inp.get("ctx") or {}
    hw, sw = inp.get("hw_presentation"), inp.get("sw_presentation")
    comps: List[Dict[str, Any]] = []

    for cid, pres in (("lifecycle_hardware", hw), ("lifecycle_software", sw)):
        f = _lifecycle_fraction(pres)
        basis = ([f"statut calculé : {pres['status']}", f"jalons utilisés : {', '.join(pres.get('basis') or ['—'])}",
                  f"fiabilité : {pres.get('reliability')}"] if f is not None else
                 ["aucun jalon daté disponible : INCONNU (aucune date n'est déduite de l'âge ni de la version)"])
        comps.append(_comp(cid, f, (pres or {}).get("status", "unknown"), basis, "confirmed" if f is not None and pres.get("reliability") in ("high", "medium") else
                           "inferred" if f is not None else "unknown", {"unknown_milestones": (pres or {}).get("unknown_milestones")}))

    app = inp.get("applicability")
    adv = inp.get("advisories") or {}
    if app is None:
        comps.append(_comp("vulnerability_exposure", None, None, ["applicabilité non évaluée (PSIRT non interrogé ou identité insuffisante)"], "unknown"))
    else:
        tot, parts = 0.0, []
        for a in app:
            if a["state"] not in ("confirmed", "possible"):
                continue
            cv = (adv.get(a["advisory_id"], {}) or {}).get("cvss") or 0
            base = 1.0 if cv >= 9 else 0.6 if cv >= 7 else 0.3
            frac = base * (1.0 if a["state"] == "confirmed" else 0.5)
            tot += frac
            parts.append(f"{a['advisory_id']} {a['state']} cvss={cv or '?'} → {round(frac, 2)}")
        unk = sum(1 for a in app if a["state"] == "unknown")
        comps.append(_comp("vulnerability_exposure", min(1.0, tot), {"confirmed": sum(a["state"] == "confirmed" for a in app),
                                                                     "possible": sum(a["state"] == "possible" for a in app),
                                                                     "unknown": unk, "not_applicable": sum(a["state"] == "not_applicable" for a in app)},
                           parts or ["aucun avis confirmé/possible"] + ([f"{unk} avis d'applicabilité inconnue (non comptés)"] if unk else []),
                           "confirmed" if any(a["state"] == "confirmed" for a in app) else "inferred" if parts else "confirmed"))

    rf = ROLE_FRACTION.get((dev.get("role") or "").lower())
    comps.append(_comp("network_role", rf, dev.get("role"), [f"rôle d'inventaire : {dev.get('role')}"] if rf is not None else ["rôle absent de l'inventaire"],
                       "declared" if rf is not None else "unknown"))

    red = ctx.get("redundancy")
    rfrac = 0.0 if red == "redundant_observed" else 1.0 if red == "single_declared" else None
    comps.append(_comp("redundancy", rfrac, red, [ctx.get("redundancy_basis") or "redondance non établie : INCONNUE"] if rfrac is None else [ctx.get("redundancy_basis", red)],
                       "confirmed" if red == "redundant_observed" else "declared" if red == "single_declared" else "unknown"))

    fh = ctx.get("outages_90d")
    mon = ctx.get("monitoring_days")
    ff = min(1.0, fh / 3) if (fh is not None and (mon or 0) >= 30) else None
    comps.append(_comp("failure_history", ff, fh, [f"{fh} indisponibilité(s) sur {mon} j de supervision"] if ff is not None else ["historique de supervision insuffisant (< 30 j) ou absent"],
                       "confirmed" if ff is not None else "unknown"))

    up = inp.get("upgrade")
    if up and up.get("readiness") in ("no_fix_available", "train_change_required"):
        sf, sb = 1.0, [f"readiness={up['readiness']} : " + "; ".join(up.get("blockers") or [])]
    elif up and up.get("readiness") in ("candidate_identified", "candidate_prerequisites_unknown", "not_needed"):
        sf, sb = 0.0, [f"readiness={up['readiness']}"]
    else:
        sf, sb = None, ["supportabilité du correctif non évaluée"]
    comps.append(_comp("software_supportability", sf, (up or {}).get("readiness"), sb, "inferred" if sf is not None else "unknown"))

    score = round(sum(c["points"] for c in comps), 1)
    unknown = [c for c in comps if not c["known"]]
    unk_w = sum(c["weight"] for c in unknown)
    underest = any(c["id"] in MATERIAL and not c["known"] for c in comps)
    lh = _lifecycle_horizon(hw, sw)
    sh = _score_horizon(score)
    horizon = lh if lh and _RANK[lh] < _RANK[sh] else sh
    basis = []
    if lh:
        basis.append(f"jalons de cycle de vie → {lh}")
    basis.append(f"score {score} → {sh}")
    rationale = [f"{c['label']} : {c['points']}/{c['weight']} — {c['basis'][0]}" for c in comps if c["known"] and c["points"] > 0]
    if underest:
        rationale.append("Priorité potentiellement sous-estimée : " + ", ".join(c["label"] for c in unknown if c["id"] in MATERIAL) + " inconnu(s).")
    return {"hostname": dev.get("hostname"), "site": dev.get("site"), "role": dev.get("role"), "score": score,
            "score_range": [score, round(min(100, score + unk_w), 1)], "components": comps,
            "unknown_components": [c["id"] for c in unknown], "priority_may_be_underestimated": underest,
            "horizon": horizon, "horizon_basis": basis, "rationale": rationale, "formula": FORMULA}


def build_plan(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    items = sorted(items, key=lambda i: (_RANK[i["horizon"]], -i["score"], i.get("hostname") or ""))
    by_h = {h: [i["hostname"] for i in items if i["horizon"] == h] for h in HORIZONS}
    by_site: Dict[str, Dict[str, int]] = {}
    for i in items:
        s = by_site.setdefault(i.get("site") or "Inconnu", {h: 0 for h in HORIZONS})
        s[i["horizon"]] += 1
    return {"generated_at": date.today().isoformat(), "formula": FORMULA, "weights": WEIGHTS, "horizons": HORIZONS, "items": items,
            "summary": {"total": len(items), "by_horizon": {h: len(v) for h, v in by_h.items()},
                        "priority_may_be_underestimated": sum(1 for i in items if i["priority_may_be_underestimated"]),
                        "with_known_lifecycle": sum(1 for i in items if not {"lifecycle_hardware"} <= set(i["unknown_components"]))},
            "by_site": by_site}

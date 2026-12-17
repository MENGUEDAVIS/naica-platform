"""
NAICA — Cycle de vie des équipements et plan de renouvellement.

Calcule, pour chaque équipement, un « indice de renouvellement » (0–100) qui combine
quatre facteurs objectifs et explicables, puis produit une recommandation et une
justification rédigée en français simple — destinée aussi bien à l'équipe technique
qu'à un décideur non informaticien (ex. direction financière qui valide les achats).

DÉPRÉCIÉ (v4) : conservé pour compatibilité de /api/v1/lifecycle ; le plan de référence est naica.assurance.renewal.
Facteurs (pondération transparente) :
  - Obsolescence (jusqu'à 45 pts) : fin de vie du logiciel + âge estimé du matériel ;
  - Vulnérabilité (jusqu'à 25 pts) : failles de sécurité non corrigeables (CVE) ;
  - Non-conformité (jusqu'à 15 pts) : écart aux règles de sécurité (score CIS/ANSSI) ;
  - Criticité (jusqu'à 15 pts) : importance de l'équipement (rôle et site).

L'âge n'est affiché que si une date de mise en service est renseignée (jamais déduit du logiciel).
"""

import re
from datetime import date, datetime
from typing import Dict, List, Any, Optional, Tuple

from naica.database import db

_CURRENT_YEAR = date.today().year

# Pondération du rôle dans la criticité (une panne d'un cœur arrête tout un site)
_ROLE_WEIGHT = {"core": 12, "firewall": 12, "server": 10, "distribution": 9,
                "poe": 6, "access": 5}
_HQ_SITE = ""  # résolu dynamiquement depuis site_roles (HQ) dans settings.yaml si configuré

# v4 : plus AUCUNE heuristique de dates ici. Les dates constructeur vivent dans la table curée à provenance par entrée
# (naica/assurance/data/cisco_lifecycle_curated.json, ex-_IOS_XE_EOL) et passent par les fournisseurs de cycle de vie.
# Supprimés : « tout IOS 12.x = EOL », « 15.2(7)+ = supporté », âge matériel = année du logiciel.
# Un train absent des sources reste `unknown` ; un repère de famille n'est qu'un `hint` (inferred, confiance ≤ 0.3, jamais une date).

_PRES_TO_LEGACY = {"end_of_support": "eol", "end_of_security_support": "eol", "approaching_end_of_support": "eos_soon",
                   "supported": "supported", "in_sale": "supported", "end_of_sale": "supported", "end_of_maintenance": "supported",
                   "unknown": "unknown"}


def classify_software(ios: Optional[str]) -> Tuple[Optional[int], str, str]:
    """Compatibilité /lifecycle historique : (None, statut, libellé). La famille d'OS n'étant pas fournie ici, elle est déduite du
    FORMAT de la version (parenthèses = ios, pointée 16./17. = iosxe) — déduction `inferred` utilisée seulement pour consulter la table
    curée ; elle ne produit jamais de date. Voir /api/v1/assets/{id}/lifecycle pour la version exacte (famille issue de `show version`)."""
    from naica.assurance.identity import normalize_version
    from naica.assurance.lifecycle_model import heuristic_hints, presentation
    from naica.assurance.providers import CiscoCuratedLifecycleProvider
    if not ios:
        return None, "unknown", "Version logicielle inconnue"
    fam = "ios" if "(" in ios else "iosxe"
    ver = normalize_version(fam, ios)
    if not ver:
        return None, "unknown", "Forme de version non reconnue"
    res = CiscoCuratedLifecycleProvider().lifecycle({}, {"os_family": fam, "train": ver.get("train")})
    if res.records:
        pres = presentation(res.records[0])
        label = {"end_of_support": "Fin du support constructeur dépassée", "end_of_security_support": "Support de sécurité terminé",
                 "approaching_end_of_support": "Fin de support de sécurité dans moins d'un an", "supported": "Encore supporté (jalons datés)",
                 "in_sale": "Encore commercialisé (fin de support non datée)", "end_of_sale": "Fin de vente dépassée (support non terminé)",
                 "end_of_maintenance": "Maintenance logicielle terminée (sécurité non datée)"}.get(pres["status"], "Statut calculé")
        return None, _PRES_TO_LEGACY.get(pres["status"], "unknown"), label + " — source : table curée"
    hints = heuristic_hints(fam, ver)
    if hints:
        return None, "unknown", "Statut INCONNU (aucune date constructeur) — repère de famille : " + hints[0]["text"]
    return None, "unknown", "Statut INCONNU : train absent des sources de cycle de vie"


def _all_latest_scores() -> Dict[int, int]:
    return {did: row["score"] for did, row in db.latest_scores_by_device().items()}


def _group_by_device(rows: List[Dict], key: str = "device_id") -> Dict[int, List[Dict]]:
    out: Dict[int, List[Dict]] = {}
    for r in rows:
        out.setdefault(r.get(key), []).append(r)
    return out


PRIORITIES = ["Renouvellement prioritaire", "À planifier (sous 12 mois)",
              "À surveiller", "Maintien en service"]


def _priority(risk: int, status: str, role: str) -> str:
    if risk >= 70 or (status == "eol" and role in ("core", "firewall")):
        return PRIORITIES[0]
    if risk >= 45:
        return PRIORITIES[1]
    if risk >= 25:
        return PRIORITIES[2]
    return PRIORITIES[3]


def _service_age(dev: Dict, sw_year: Optional[int]) -> Tuple[Optional[int], str, Optional[str]]:
    """Âge en années UNIQUEMENT si une date de mise en service est renseignée. Jamais dérivé de la version logicielle."""
    raw = dev.get("in_service_since")
    if raw:
        try:
            d = datetime.strptime(str(raw)[:10], "%Y-%m-%d").date()
            return max(0, (date.today() - d).days // 365), "renseignée", d.isoformat()
        except Exception:
            pass
    return None, "inconnue", None


def _justification(dev: Dict, age: Optional[int], age_source: str, year: Optional[int],
                   service_date: Optional[str], status: str, sw_label: str, score: Optional[int],
                   cve_crit: int, priority: str) -> List[str]:
    """Construit une justification factuelle en français simple (sans emphase)."""
    role = dev.get("role") or "access"
    reasons: List[str] = []

    if age is not None and age_source == "renseignée":
        reasons.append(
            f"L'équipement est en service depuis le {service_date} (information renseignée), "
            f"soit environ {age} ans."
        )
    if status == "eol":
        reasons.append(
            f"{sw_label} — le constructeur ne publie plus aucune correction, y compris "
            "pour les failles de sécurité."
        )
    elif status == "eos_soon":
        reasons.append(f"{sw_label} — anticiper la migration avant cette échéance.")
    if cve_crit:
        reasons.append(
            f"{cve_crit} faille(s) de sécurité grave(s) connue(s) affecte(nt) cet "
            "équipement et ne peuvent pas être corrigées sur ce matériel."
        )
    if score is not None and score < 40:
        reasons.append(
            f"Son niveau de conformité aux règles de sécurité est faible ({score}/100)."
        )
    if role in ("core", "distribution", "firewall"):
        reasons.append(
            "Il occupe une fonction centrale dans le réseau : une panne interrompt le "
            "fonctionnement de tout le site."
        )
    elif role == "server":
        reasons.append(
            "Il héberge des services utilisés par les équipes : son indisponibilité "
            "affecte directement l'activité."
        )

    if not reasons:
        reasons.append("Aucun facteur de risque significatif n'a été relevé à ce stade.")
    return reasons


def _conclusion(priority: str) -> str:
    return {
        PRIORITIES[0]: "Remplacement recommandé en priorité.",
        PRIORITIES[1]: "Remplacement à programmer dans les douze prochains mois.",
        PRIORITIES[2]: "Situation à surveiller ; le remplacement n'est pas urgent.",
        PRIORITIES[3]: "Aucune action de renouvellement n'est nécessaire à ce stade.",
    }[priority]


def compute_device_lifecycle(dev: Dict, score: Optional[int],
                             cve_crit: int, cve_high: int) -> Dict[str, Any]:
    year, status, sw_label = classify_software(dev.get("ios_version"))
    age, age_source, service_date = _service_age(dev, year)

    # 1. Obsolescence (0–45)
    obs = {"eol": 45, "eos_soon": 22, "supported": 0, "unknown": 0}[status]   # inconnu = 0 point (jamais un risque arbitraire)
    if age and age >= 10:
        obs = min(45, obs + 5)

    # 2. Vulnérabilité (0–25) — pente adoucie : sature à 5 CVE critiques (au lieu de 3)
    # pour différencier les équipements plutôt que plafonner dès les premières CVE.
    vuln = min(25, cve_crit * 5 + cve_high * 2)

    # 3. Non-conformité (0–15) — courbe quadratique sur l'écart au score CIS : un score
    # « juste médiocre » (14/100, la moyenne actuelle du parc) ne colle plus quasiment
    # au plafond comme avec une pente linéaire ; seuls les scores catastrophiques (proches
    # de 0) s'en approchent, ce qui redonne de la marge de différenciation sur ce parc.
    nonconf = round(15 * (max(0, 100 - score) / 100) ** 2) if score is not None else 0

    # 4. Criticité (0–15)
    role = dev.get("role") or "access"
    crit = min(15, _ROLE_WEIGHT.get(role, 5) + (3 if dev.get("site") == _HQ_SITE else 1))

    risk = int(min(100, obs + vuln + nonconf + crit))
    priority = _priority(risk, status, role)
    reasons = _justification(dev, age, age_source, year, service_date, status, sw_label, score, cve_crit, priority)

    return {
        "hostname": dev.get("hostname"),
        "site": dev.get("site"),
        "role": role,
        "model": dev.get("model") or "—",
        "ios_version": dev.get("ios_version") or "—",
        "age_years": age,
        "age_source": age_source,            # renseignée / estimée / inconnue
        "in_service_since": service_date,
        "software_year": year,
        "software_status": status,        # eol / eos_soon / supported / unknown
        "software_label": sw_label,
        "compliance_score": score,
        "cve_critical": cve_crit,
        "risk_index": risk,
        "factors": {"obsolescence": obs, "vulnerabilite": vuln,
                    "non_conformite": nonconf, "criticite": crit},
        "priority": priority,
        "justification": reasons,
        "conclusion": _conclusion(priority),
        "priority_may_be_underestimated": status == "unknown",
        "deprecated": "Remplacé par /api/v1/renewal-plan (composantes visibles, horizons, jalons séparés).",
    }


def _fill_missing_identity(dev: Dict, versions: Dict[int, str]) -> Dict:
    """Repli : show_version groupé, sans relire le running-config de chaque équipement."""
    if dev.get("model") and dev.get("ios_version"):
        return dev
    show = versions.get(dev["id"]) or ""
    if not show:
        return dev
    from naica.parsers import parse_show_version
    parsed = parse_show_version(show)
    dev = dict(dev)
    dev["model"] = dev.get("model") or parsed.get("model") or dev.get("model")
    dev["ios_version"] = dev.get("ios_version") or parsed.get("ios_version") or dev.get("ios_version")
    return dev


def build_renewal_plan() -> Dict[str, Any]:
    """Construit le plan de renouvellement complet (une passe, requêtes groupées)."""
    versions = db.latest_show_versions()
    devices = [_fill_missing_identity(d, versions) for d in db.list_devices()]
    scores = _all_latest_scores()
    cves_by_dev = _group_by_device(db.list_active_cves(min_cvss=0))

    items: List[Dict[str, Any]] = []
    for d in devices:
        did = d["id"]
        dev_cves = cves_by_dev.get(did, [])
        cve_crit = sum(1 for c in dev_cves if (c.get("cvss_score") or 0) >= 9)
        cve_high = sum(1 for c in dev_cves if 7 <= (c.get("cvss_score") or 0) < 9)
        items.append(compute_device_lifecycle(d, scores.get(did), cve_crit, cve_high))

    items.sort(key=lambda x: x["risk_index"], reverse=True)

    by_priority = {p: [] for p in PRIORITIES}
    for it in items:
        by_priority[it["priority"]].append(it)

    # Synthèse par site (planification budgétaire)
    by_site: Dict[str, Dict[str, int]] = {}
    for it in items:
        s = it["site"] or "Inconnu"
        agg = by_site.setdefault(s, {"prioritaire": 0, "total": 0})
        agg["total"] += 1
        if it["priority"] == PRIORITIES[0]:
            agg["prioritaire"] += 1

    from datetime import datetime
    return {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "items": items,
        "summary": {
            "total": len(items),
            "prioritaire": len(by_priority[PRIORITIES[0]]),
            "a_planifier": len(by_priority[PRIORITIES[1]]),
            "a_surveiller": len(by_priority[PRIORITIES[2]]),
            "maintien": len(by_priority[PRIORITIES[3]]),
            "eol": sum(1 for it in items if it["software_status"] == "eol"),
        },
        "by_site": by_site,
    }

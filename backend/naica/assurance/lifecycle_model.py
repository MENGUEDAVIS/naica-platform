"""
Cycle de vie — calcul du STATUT DE PRÉSENTATION à partir des jalons, fusion de sources, heuristiques isolées.

Règles :
  - Quatre jalons indépendants : end_of_sale, end_of_software_maintenance, end_of_security_support, last_date_of_support.
  - Le statut (end_of_support, supported…) est CALCULÉ à l'affichage ; il n'est jamais stocké comme fait.
  - Aucun jalon connu -> `unknown`. Jamais `supported` faute de jalon, jamais `end_of_support` faute de date.
  - Les heuristiques de famille (« IOS 12.x est ancien ») ne produisent PAS de date : ce sont des `hints`
    {state: inferred, confidence ≤ 0.3, source: naica_heuristic, reason}. Elles ne modifient pas le statut.
"""

from datetime import date, datetime
from typing import Any, Dict, List, Optional

from naica.assurance.model import LifecycleRecord, Milestone, MILESTONES, empty_milestones

# Priorité de source (plus petit = prioritaire). Doc : API officielle > export client > table curée > repli.
SOURCE_PRIORITY = {"official_api": 0, "customer_export": 1, "curated_table": 2, "fallback": 3, "heuristic": 9}

STATUS_SEVERITY = {"unknown": 0, "in_sale": 1, "supported": 1, "approaching_end_of_support": 2, "end_of_sale": 3,
                   "end_of_maintenance": 4, "end_of_security_support": 5, "end_of_support": 6}
APPROACHING_DAYS = 365
_USABLE = ("confirmed", "declared", "inferred")


def _d(s: Optional[str]) -> Optional[date]:
    if not s:
        return None
    try:
        return datetime.strptime(str(s)[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def _ms(m: Any) -> Milestone:
    if isinstance(m, Milestone):
        return m
    return Milestone(**{k: v for k, v in m.items() if k in Milestone.__dataclass_fields__})


def presentation(rec: Optional[Any], today: Optional[date] = None) -> Dict[str, Any]:
    """Statut calculé + base de calcul. `rec` : LifecycleRecord ou dict. None -> unknown."""
    today = today or date.today()
    if rec is None:
        return {"status": "unknown", "basis": [], "next_milestone": None, "unknown_milestones": list(MILESTONES),
                "reliability": "none", "note": "aucun enregistrement de cycle de vie"}
    mil = rec.milestones if isinstance(rec, LifecycleRecord) else rec.get("milestones", {})
    ms = {k: _ms(v) for k, v in mil.items()}
    known = {n: m for n, m in ms.items() if _d(m.date) and m.state in _USABLE}
    unknown = [n for n in MILESTONES if n not in known]
    passed = {n: m for n, m in known.items() if _d(m.date) <= today}
    future = sorted(((_d(m.date), n) for n, m in known.items() if _d(m.date) > today))

    status = "unknown"
    basis: List[str] = []
    if "last_date_of_support" in passed:
        status, basis = "end_of_support", ["last_date_of_support"]
    elif "end_of_security_support" in passed:
        status, basis = "end_of_security_support", ["end_of_security_support"]
    elif "end_of_software_maintenance" in passed:
        status, basis = "end_of_maintenance", ["end_of_software_maintenance"]
    elif "end_of_sale" in passed:
        status, basis = "end_of_sale", ["end_of_sale"]
    elif known:
        support_end = [(d, n) for d, n in future if n in ("end_of_security_support", "last_date_of_support")]
        if support_end and (support_end[0][0] - today).days <= APPROACHING_DAYS:
            status, basis = "approaching_end_of_support", [support_end[0][1]]
        elif support_end:
            status, basis = "supported", [n for _, n in support_end]
        else:       # seuls fin de vente / maintenance logicielle à venir : le support n'est pas daté
            status, basis = "in_sale", [n for _, n in future][:1]
    nxt = None
    if future:
        d0, n0 = future[0]
        nxt = {"name": n0, "date": d0.isoformat(), "days": (d0 - today).days}
    used = [known[n] for n in basis if n in known] or list(known.values())
    if not used:
        reliability = "none"
    elif all(m.state in ("confirmed", "declared") and (m.confidence or 0) >= 0.7 for m in used):
        reliability = "high"
    elif all(m.state in ("confirmed", "declared") for m in used):
        reliability = "medium"
    else:
        reliability = "low"          # au moins un jalon inféré
    note = None
    if status == "supported" and "end_of_security_support" not in known:
        note = "fin du support de sécurité non datée : « supported » repose sur last_date_of_support seul"
    if status == "in_sale":
        note = "la fin de support n'est pas datée ; seul un jalon commercial est connu"
    return {"status": status, "basis": basis, "next_milestone": nxt, "unknown_milestones": unknown, "reliability": reliability,
            "note": note, "stale": bool(getattr(rec, "stale", False) if not isinstance(rec, dict) else rec.get("stale"))}


def worst_status(*statuses: str) -> str:
    return max(statuses, key=lambda s: STATUS_SEVERITY.get(s, 0)) if statuses else "unknown"


# ---------------------------------------------------------------------------------------------
# Fusion de sources (une valeur par jalon, désaccords conservés)
# ---------------------------------------------------------------------------------------------

def merge_records(records: List[LifecycleRecord], source_types: Dict[str, str]) -> Optional[LifecycleRecord]:
    """Fusionne des enregistrements du même sujet. Par jalon : source la plus prioritaire (puis la plus confiante) ;
    toute date divergente est conservée dans `alternatives` — un désaccord est une lacune de connaissance, pas une alerte."""
    if not records:
        return None

    def rank(r: LifecycleRecord, m: Milestone):
        return (SOURCE_PRIORITY.get(source_types.get(r.provider, "fallback"), 5), -(m.confidence or 0))

    base = records[0]
    out = LifecycleRecord(subject_kind=base.subject_kind, subject=base.subject, scope=base.scope, provider="merged",
                          milestones=empty_milestones(), stale=any(r.stale for r in records),
                          error=next((r.error for r in records if r.error), None),
                          hints=[h for r in records for h in r.hints])
    for name in MILESTONES:
        cands = [(rank(r, r.milestones[name]), r, r.milestones[name]) for r in records
                 if name in r.milestones and r.milestones[name].date and r.milestones[name].state in _USABLE]
        if not cands:
            continue
        cands.sort(key=lambda t: t[0])
        win = cands[0][2]
        chosen = Milestone(**{**win.__dict__, "alternatives": list(win.alternatives)})
        for _, r, m in cands[1:]:
            if m.date != win.date:
                chosen.alternatives.append({"date": m.date, "state": m.state, "source": m.source, "provider": r.provider,
                                            "retrieved_at": m.retrieved_at, "confidence": m.confidence})
        out.milestones[name] = chosen
    return out


# ---------------------------------------------------------------------------------------------
# Heuristiques isolées (ex-« tout IOS 12.x = EOL », « 15.2(7)+ = supporté », âge = année du logiciel)
# ---------------------------------------------------------------------------------------------

def heuristic_hints(os_family: Optional[str], version: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Indices de famille : `inferred`, confiance ≤ 0.3, source/raison explicites, JAMAIS une date ni un statut.
    Retourne [] quand rien d'utile : inconnu reste inconnu (pas d'indice « 15.2(7)+ supporté »)."""
    if not version:
        return []
    major, minor = version.get("major"), version.get("minor")
    hint = None
    if os_family == "ios" and major == 12:
        hint = ("IOS_12_GENERATION", "Génération IOS 12.x : famille ancienne ; la date de fin de support de CE train n'est pas dans les sources de NAICA.")
    elif os_family == "ios" and (major, minor) in ((15, 0), (15, 1)):
        hint = ("IOS_15_0_1_GENERATION", "Trains IOS 15.0/15.1 : famille ancienne ; date de fin de support de ce train non disponible.")
    elif os_family == "iosxe" and major == 16:
        hint = ("IOSXE_16_FAMILY", "Famille IOS-XE 16.x : le dernier train (16.12) a un LDoS publié dans la table curée ; ce train précis n'est pas listé.")
    if not hint:
        return []
    code, text = hint
    return [{"code": code, "text": text, "state": "inferred", "confidence": 0.25, "source": "naica_heuristic",
             "reason": "repère de famille, pas un bulletin constructeur ; à confirmer par une source datée",
             "not_a_date": True}]


def attention_from_hints(hints: List[Dict[str, Any]]) -> Optional[str]:
    return "verify_lifecycle_source" if hints else None

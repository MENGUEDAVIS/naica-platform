"""Réponse ciblée de l'assistant : de quel équipement ou site parle la question, et que sait-on de sa panne.

Lecture seule, déterministe : les noms viennent de la base (aucun nom d'entreprise codé en dur), le diagnostic vient du
moteur de localisation de panne (`outage_rca`). Rien n'est affirmé au-delà : cause « probable » jamais « confirmée »,
mesure de plus de 10 minutes = état actuel non vérifiable.
"""
from __future__ import annotations

import re
import unicodedata
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

from naica.status import stale_after_seconds

_CONFIDENCE = {"HIGH": "élevée", "MEDIUM": "moyenne", "LOW": "faible"}


def _fold(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", text or "") if not unicodedata.combining(c)).lower()


def _mentions(question: str, name: str) -> bool:
    """Nom présent comme mot entier (« SW-ACC-1 » ne désigne pas « SW-ACC-10 »)."""
    return bool(name) and re.search(rf"(?<![\w.-]){re.escape(_fold(name))}(?![\w-]|\.\w)", _fold(question)) is not None


def mentioned_devices(question: str, devices: Iterable[Dict[str, Any]]) -> List[str]:
    return [d["hostname"] for d in devices if _mentions(question, d.get("hostname") or "")]


def mentioned_site(question: str, devices: Iterable[Dict[str, Any]]) -> Optional[str]:
    # le nom le plus long d'abord : « Site-Nord-2 » avant « Site-Nord »
    for site in sorted({d.get("site") for d in devices if d.get("site")}, key=len, reverse=True):
        if _mentions(question, site):
            return site
    return None


def ping_age_minutes(last_ping: Optional[str], now: Optional[datetime] = None) -> Optional[int]:
    if not last_ping:
        return None
    try:
        stamp = datetime.fromisoformat(str(last_ping).replace(" ", "T")[:19])
    except ValueError:
        return None
    return max(int(((now or datetime.now()) - stamp).total_seconds() // 60), 0)


def freshness_label(row: Dict[str, Any], default: str, now: Optional[datetime] = None) -> str:
    """Libellé de joignabilité qui ne présente jamais une mesure ancienne comme l'état actuel."""
    age = ping_age_minutes(row.get("last_ping"), now)
    if age is not None and age * 60 > stale_after_seconds():
        return f"état actuel non vérifiable (dernier ping il y a {age} min)"
    return default


def _names(ids: List[str], limit: int = 8) -> str:
    return ", ".join(ids[:limit]) + (f" et {len(ids) - limit} autre(s)" if len(ids) > limit else "")


def explain_device(hostname: str, analysis: Dict[str, Any], row: Dict[str, Any], now: Optional[datetime] = None) -> List[str]:
    """Phrases factuelles sur un équipement, à partir du résultat de `outage_rca.analyze` pour son site."""
    age = ping_age_minutes(row.get("last_ping"), now)
    if age is None:
        return ["Aucune mesure de ping : son état est inconnu."]
    if age * 60 > stale_after_seconds():
        return [f"Dernier ping il y a {age} min (limite : {int(stale_after_seconds() // 60)} min) : son état actuel n'est pas vérifiable.",
                "À faire : relancer une mesure avant toute conclusion."]
    domains = analysis.get("domains") or []
    for d in domains:
        roots = [c["id"] for c in d.get("root_candidates") or []]
        if hostname in roots:
            upstream = sorted({u for c in d["root_candidates"] if c["id"] == hostname for u in c.get("alive_upstream") or []})
            out = [f"Désigné comme **cause probable** (confiance {_CONFIDENCE.get(d.get('confidence'), 'non évaluée')}) : "
                   "il ne répond pas au ping" + (f" alors que son amont {_names(upstream)} répond." if upstream else ".")]
            if d.get("isolated_down"):
                out.append(f"Sans réponse en aval : {_names(d['isolated_down'])}.")
            if d.get("isolated_unverified"):
                out.append(f"En aval, non vérifiables : {_names(d['isolated_unverified'])}.")
            if d.get("alive_despite_cut"):
                out.append(f"En aval mais répondent au ping (lien non observé probable) : {_names(d['alive_despite_cut'])}.")
            out.append("Cause **non confirmée**. À vérifier sur place : alimentation et onduleur, état de l'équipement, "
                       "lien montant et port en amont.")
            return out
    for d in domains:
        if hostname in (d.get("isolated_down") or []):
            roots = [c["id"] for c in d.get("root_candidates") or []]
            return [f"Sans réponse au ping, **en aval** de la cause probable {_names(roots)}.",
                    f"À faire : examiner d'abord {_names(roots)} ; cet équipement est probablement une conséquence."]
    if hostname in (analysis.get("unplaced_down") or []):
        return ["Ne répond pas au ping, mais aucun lien observé ne le rattache au site : cause non localisable."]
    if hostname in (analysis.get("down") or []):
        return ["Ne répond pas au ping ; l'analyse ne permet pas de désigner une cause."]
    if row.get("is_online"):
        out = ["Répond au ping : non désigné dans une panne."]
        if row.get("is_reachable") == 0:
            out.append("Son accès d'administration échoue : ce n'est pas une panne réseau, à vérifier séparément.")
        return out
    return ["Les mesures disponibles ne permettent pas de conclure."]

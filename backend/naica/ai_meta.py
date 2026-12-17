"""
Honnêteté de l'IA (RC2 Phase 0, GAP-005) : états d'ancrage, étiquette et métadonnées.

Règle : NAICA n'a PAS de vérificateur de citations. Une réponse produite par un LLM ne
peut donc jamais être marquée « ancrée » (GROUNDED) : le contexte récupéré est seulement
*fourni au modèle*, il ne prouve pas que chaque affirmation en découle. Tant qu'aucune
validation réelle n'existe, l'état d'une réponse LLM est GROUNDING_NOT_VERIFIED.

États :
  DETERMINISTIC           réponse construite par le code à partir de la base, sans LLM ;
  GROUNDED                réservé : ancrage réellement validé (aucun validateur aujourd'hui) ;
  PARTIALLY_GROUNDED      réservé : validation partielle ;
  UNGROUNDED              LLM sans aucune donnée NAICA fournie ;
  GROUNDING_NOT_VERIFIED  LLM avec contexte fourni, ancrage non vérifié (défaut honnête).
"""

from datetime import datetime
from typing import Any, Dict, Optional

DETERMINISTIC = "DETERMINISTIC"
GROUNDED = "GROUNDED"
PARTIALLY_GROUNDED = "PARTIALLY_GROUNDED"
UNGROUNDED = "UNGROUNDED"
GROUNDING_NOT_VERIFIED = "GROUNDING_NOT_VERIFIED"

AI_DISCLAIMER = "Analyse générée par IA — informative, non autoritaire"
SOURCES_LABEL_LLM = "Sources fournies au modèle"
SOURCES_LABEL_DETERMINISTIC = "Sources de la réponse déterministe"


def grounding_state(*, llm_used: bool, has_context: bool, validated: Optional[str] = None) -> str:
    """État d'ancrage honnête. `validated` ne vaut GROUNDED/PARTIALLY_GROUNDED que si un
    validateur réel l'a établi (aucun n'existe aujourd'hui : l'appelant passe None)."""
    if not llm_used:
        return DETERMINISTIC
    if validated in (GROUNDED, PARTIALLY_GROUNDED):
        return validated
    return GROUNDING_NOT_VERIFIED if has_context else UNGROUNDED


def provider_summary() -> Dict[str, Any]:
    try:
        from naica.llm_client import provider_info
        info = provider_info()
        return {"model": info.get("model"), "provider_mode": info.get("provider_mode"),
                "data_leaves_network": info.get("data_leaves_network")}
    except Exception:
        return {"model": None, "provider_mode": None, "data_leaves_network": None}


def ai_metadata(*, llm_used: bool, has_context: bool = True, fallback: bool = False,
                fallback_reason: Optional[str] = None) -> Dict[str, Any]:
    """Métadonnées à joindre à toute sortie : déterministe ou générée par IA."""
    state = grounding_state(llm_used=llm_used, has_context=has_context)
    meta: Dict[str, Any] = {
        "ai_generated": bool(llm_used),
        "grounding_state": state,
        # Compat. historique : `grounded` n'est vrai que pour un ancrage réellement établi
        # (réponse déterministe construite depuis la base, ou validation réelle).
        "grounded": state in (DETERMINISTIC, GROUNDED),
        "ai_label": AI_DISCLAIMER if llm_used else None,
        "sources_label": SOURCES_LABEL_LLM if llm_used else SOURCES_LABEL_DETERMINISTIC,
        "ai_fallback": bool(fallback),
        "ai_fallback_reason": fallback_reason if fallback else None,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    if llm_used:
        meta.update(provider_summary())
    return meta


def with_ai_disclaimer(markdown: str, meta: Optional[Dict[str, Any]] = None) -> str:
    """Préfixe un texte Markdown généré par IA d'un bandeau d'avertissement (texte brut,
    compatible PDF/e-mail). Ne s'applique PAS au contenu déterministe."""
    meta = meta or provider_summary()
    where = ""
    if meta.get("model"):
        mode = {"remote": "modèle distant", "local": "modèle local"}.get(meta.get("provider_mode") or "", "")
        where = f" (modèle {meta['model']}{', ' + mode if mode else ''})"
    banner = f"> **{AI_DISCLAIMER}**{where}. À vérifier avant toute action."
    return f"{banner}\n\n{markdown}" if markdown else banner

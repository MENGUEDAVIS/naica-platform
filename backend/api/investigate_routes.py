"""NAICA — Routes API de l'agent d'investigation en lecture seule.

Exposition :
  - GET  /api/v1/investigate/tools : métadonnées des 7 outils lecture seule.
  - POST /api/v1/investigate       : exécute une investigation lecture seule (ciblée ou parc complet)
                                     bornée aux vues RBAC autorisées du compte courant.
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from api.rest import access_for, require_viewer
from naica import access as _access
from naica.investigate.agent import run_investigation
from naica.investigate.tools import list_tools_metadata

router = APIRouter(prefix="/api/v1/investigate", tags=["investigate"])


class InvestigateRequest(BaseModel):
    target: str = Field("", description="Hostname, IP, ID équipement ou nom de site (optionnel si une question est fournie)")
    question: str = Field("", description="Question ou contexte de l'opérateur (ex. 'Où y a-t-il un problème ?')")
    use_llm: bool = Field(False, description="Activer l'agent IA avec choix autonome d'outils (repli déterministe automatique si indisponible)")


@router.get("/tools")
def get_investigation_tools(_user: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
    """Retourne les métadonnées des 7 outils d'investigation strictement lecture seule."""
    return {
        "read_only": True,
        "tools": list_tools_metadata(),
    }


@router.post("")
def post_investigation(
    body: InvestigateRequest,
    user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """Exécute une investigation lecture seule (ciblée ou parc complet) avec isolation RBAC par vue."""
    target = (body.target or "").strip()
    question = (body.question or "").strip()
    if not target and not question:
        raise HTTPException(
            status_code=422,
            detail="Renseignez au moins une question ou une cible ('target' ou 'question').",
        )
    allowed = _access.readable_views(access_for(user))
    return run_investigation(
        target,
        question,
        allowed=allowed,
        use_llm=bool(body.use_llm),
    )

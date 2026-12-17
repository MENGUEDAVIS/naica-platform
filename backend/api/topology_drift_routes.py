"""Routes API pour le moteur de détection de dérive de topologie (/api/v1/topology/drift, /api/v1/topology/snapshot).

Permet aux opérateurs et au tableau de bord NAICA de :
- Consulter le rapport de dérive de topologie en temps réel (liens rompus, usurpations STP, dégradations de débit, VLANs modifiés).
- Figer un point de référence (snapshot baseline) lors d'une validation d'infrastructure.
"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from naica.analyze.topology_drift import (
    get_latest_drift_report,
    take_topology_snapshot,
)


class SnapshotCreateRequest(BaseModel):
    tag: Optional[str] = None
    description: Optional[str] = None


def build_router(require_operator=None) -> APIRouter:
    r = APIRouter(prefix="/topology", tags=["topology-drift"])

    @r.get("/drift")
    def get_topology_drift() -> Dict[str, Any]:
        """Rapporte la dérive actuelle de topologie et les alertes de câblage/configuration."""
        try:
            return get_latest_drift_report(persist=False)   # GET : lecture seule
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Erreur lors de l'analyse de dérive : {e}")

    @r.post("/snapshot")
    def create_topology_snapshot_endpoint(body: Optional[SnapshotCreateRequest] = None) -> Dict[str, Any]:
        """Fige un point de référence (snapshot) de la topologie réseau."""
        try:
            snap = take_topology_snapshot(is_reference=True)
            return {
                "status": "ok",
                "message": "Point de référence de topologie figé avec succès.",
                "snapshot_id": snap.get("id"),
                "timestamp": snap.get("timestamp"),
                "snapshot": snap,
            }
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Erreur lors de la capture du snapshot : {e}")

    return r


# Instance par défaut du routeur
router = build_router()

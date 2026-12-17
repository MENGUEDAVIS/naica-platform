"""
NAICA — API REST du Module 4 : Analyse d'Impact & Simulateur « What-If » (SPOF / Digital Twin léger).

Routes exposées sous `/api/v1/simulator` (lecture seule, authentification `require_viewer`) :
  - GET  /api/v1/simulator/spofs
  - POST /api/v1/simulator/what-if/device
  - POST /api/v1/simulator/what-if/wan-link
  - GET  /api/v1/simulator/targets
"""

from typing import Any, Dict, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from api.rest import require_viewer
from naica.analyze.impact_simulator import (
    detect_site_spofs,
    list_simulation_targets,
    simulate_device_failure,
    simulate_wan_link_failure,
)

router = APIRouter(prefix="/api/v1/simulator", tags=["simulator"])


class DeviceFailureRequest(BaseModel):
    hostname: str = Field(..., min_length=1, description="Nom d'hôte de l'équipement à simuler en panne")


class WanLinkFailureRequest(BaseModel):
    site: str = Field(..., min_length=1, description="Nom du site concerné")
    link: str = Field(..., min_length=1, description="Opérateur, interface WAN ou nom de tunnel IPsec")


@router.get("/spofs")
def get_site_spofs(
    site: Optional[str] = Query(default=None, description="Filtre optionnel par site"),
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    spofs = detect_site_spofs(site_filter=site)
    critical = sum(1 for s in spofs if s.get("severity") == "CRITICAL")
    high = sum(1 for s in spofs if s.get("severity") == "HIGH")
    warning = sum(1 for s in spofs if s.get("severity") == "WARNING")
    return {
        "site_filter": site,
        "summary": {
            "total": len(spofs),
            "critical": critical,
            "high": high,
            "warning": warning,
        },
        "spofs": spofs,
    }


@router.post("/what-if/device")
def post_what_if_device(
    body: DeviceFailureRequest,
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    try:
        return simulate_device_failure(body.hostname)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/what-if/wan-link")
def post_what_if_wan_link(
    body: WanLinkFailureRequest,
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    try:
        return simulate_wan_link_failure(body.site, body.link)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/targets")
def get_simulation_targets(
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    return list_simulation_targets()

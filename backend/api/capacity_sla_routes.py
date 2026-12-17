"""
NAICA — Routes API Capacity Planning & Reporting SLA Opérateurs (/api/v1/capacity).

Endpoints (lecture seule, protégés par `require_viewer`) :
- GET /api/v1/capacity/overview
- GET /api/v1/capacity/sla/operators
- GET /api/v1/capacity/sla/report
"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Query

from api.rest import require_viewer
from naica.analyze.capacity_sla import (
    DEFAULT_SLA_DAYS,
    DEFAULT_SLA_TARGET_PCT,
    build_capacity_overview,
    build_operator_sla,
    generate_sla_claim_report,
)

router = APIRouter(prefix="/api/v1/capacity", tags=["capacity"])


@router.get("/overview")
def get_capacity_overview(
    site: Optional[str] = Query(None, description="Filtrer sur un site précis"),
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """Vue consolidée Capacity Planning (Ports switch, PoE, DHCP, CPU/RAM SNMP)."""
    return build_capacity_overview(site_filter=site)


@router.get("/sla/operators")
def get_operator_sla(
    days: int = Query(DEFAULT_SLA_DAYS, ge=1, le=365, description="Fenêtre d'analyse en jours"),
    sla_target_pct: float = Query(
        DEFAULT_SLA_TARGET_PCT,
        ge=50.0,
        le=100.0,
        description="Objectif SLA contractuel en % (défaut 99.5%)",
    ),
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """Calculateur SLA mensuel par liaison (site, opérateur) sur `wan_probes`."""
    return build_operator_sla(days=days, sla_target_pct=sla_target_pct)


@router.get("/sla/report")
def get_sla_claim_report(
    days: int = Query(DEFAULT_SLA_DAYS, ge=1, le=365, description="Fenêtre d'analyse en jours"),
    sla_target_pct: float = Query(
        DEFAULT_SLA_TARGET_PCT,
        ge=50.0,
        le=100.0,
        description="Objectif SLA contractuel en % (défaut 99.5%)",
    ),
    operator: Optional[str] = Query(
        None, description="Filtrer le rapport sur un opérateur (ex: MTN, Orange, Camtel)"
    ),
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """Génère le rapport Markdown de réclamation SLA prêt à envoyer à l'opérateur."""
    return generate_sla_claim_report(
        days=days,
        sla_target_pct=sla_target_pct,
        operator=operator,
    )

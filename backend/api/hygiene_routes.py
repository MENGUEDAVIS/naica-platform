"""
NAICA — Routeur API Hygiène Pare-feu FortiGate & Audit Sécurité L2 (/api/v1/security/hygiene/*).

Expose en lecture seule (authentification viewer requise) :
  - GET /api/v1/security/hygiene/overview           : Vue consolidée (FortiGate + L2 Port-Security + Règles 0-Hit).
  - GET /api/v1/security/hygiene/fortigate-cleanup  : Score d'hygiène par site & plan de nettoyage P1–P4.
  - GET /api/v1/security/hygiene/l2-port-security   : Matrice de durcissement L2 (5 contrôles) & CLI Cisco.
  - GET /api/v1/security/hygiene/unused-policies    : Compteurs hit_count FortiGate & détection règles 0-Hit / > 90j.
"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Query

from api.rest import require_viewer
from naica.analyze.firewall_l2_hygiene import (
    analyze_fortigate_hygiene,
    analyze_unused_policies,
    audit_l2_port_security,
    build_security_hygiene_overview,
)

router = APIRouter(prefix="/api/v1/security/hygiene", tags=["hygiene"])


@router.get("/overview", dependencies=[Depends(require_viewer)])
def security_hygiene_overview(
    site: Optional[str] = Query(None, description="Filtrer par nom de site"),
) -> Dict[str, Any]:
    """Vue consolidée Module 5/7 : hygiène pare-feu FortiGate, audit durcissement L2 et règles 0-Hit."""
    return build_security_hygiene_overview(site_filter=site or None)


@router.get("/fortigate-cleanup", dependencies=[Depends(require_viewer)])
def fortigate_hygiene_cleanup(
    site: Optional[str] = Query(None, description="Filtrer par nom de site"),
) -> Dict[str, Any]:
    """Analyse l'hygiène des politiques FortiGate par site et retourne le plan de nettoyage P1–P4."""
    return analyze_fortigate_hygiene(site_filter=site or None)


@router.get("/l2-port-security", dependencies=[Depends(require_viewer)])
def l2_port_security_audit(
    site: Optional[str] = Query(None, description="Filtrer par nom de site"),
) -> Dict[str, Any]:
    """Audite les 5 contrôles de durcissement L2 sur les switches Cisco et génère la CLI de remédiation."""
    return audit_l2_port_security(site_filter=site or None)


@router.get("/unused-policies", dependencies=[Depends(require_viewer)])
def fortigate_unused_policies(
    site: Optional[str] = Query(None, description="Filtrer par nom de site"),
) -> Dict[str, Any]:
    """Détecte les règles FortiGate jamais utilisées (0 hit) et obsolètes (> 90j) selon les compteurs collectés."""
    return analyze_unused_policies(site_filter=site or None)

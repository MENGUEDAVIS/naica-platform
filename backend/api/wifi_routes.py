"""
NAICA — Routeur API Wi-Fi & Bornes d'Accès (/api/v1/wifi/*).

Expose en lecture seule :
  - GET /api/v1/wifi/infrastructure : Cartographie complète des APs, switchs PoE et VLANs.
  - GET /api/v1/wifi/summary        : Métriques de synthèse pour tableau de bord et assurance.
"""

from typing import Any, Dict, Optional
from fastapi import APIRouter, Depends, Query, HTTPException

from naica.analyze.wifi_engine import (
    discover_wifi_infrastructure,
    get_wifi_summary_metrics,
)


def build_router(require_viewer=None) -> APIRouter:
    """Construit et retourne le routeur APIRouter pour le domaine Wi-Fi."""
    r = APIRouter(prefix="/wifi", tags=["wifi"])

    dependencies = [Depends(require_viewer)] if require_viewer else []

    @r.get("/infrastructure", dependencies=dependencies)
    def wifi_infrastructure(site: Optional[str] = Query(None, description="Filtrer par site")) -> Dict[str, Any]:
        """
        Cartographie complète de l'infrastructure Wi-Fi NAICA.
        
        Retourne :
          - access_points : Liste de toutes les bornes d'accès détectées (CDP, LLDP, PoE, MAC, ARP)
          - poe_switches  : Switchs d'alimentation PoE, budget de puissance et saturation
          - wifi_vlans    : VLANs Wi-Fi dédiés par site
          - site_summary  : Synthèse par site
        """
        data = discover_wifi_infrastructure()
        if site:
            s_clean = site.strip().lower()
            filtered_aps = [a for a in data.get("access_points", []) if a.get("site", "").lower() == s_clean]
            filtered_switches = [sw for sw in data.get("poe_switches", []) if sw.get("site", "").lower() == s_clean]
            filtered_vlans = [v for v in data.get("wifi_vlans", []) if v.get("site", "").lower() == s_clean]
            data["access_points"] = filtered_aps
            data["poe_switches"] = filtered_switches
            data["wifi_vlans"] = filtered_vlans
            data["total_aps"] = len(filtered_aps)
            data["online_aps"] = sum(1 for a in filtered_aps if a.get("status") == "ONLINE")
            data["offline_aps"] = sum(1 for a in filtered_aps if a.get("status") == "OFFLINE")
            data["total_poe_switches"] = len(filtered_switches)
            data["saturated_poe_switches"] = sum(1 for sw in filtered_switches if sw.get("is_saturated"))
        return data

    @r.get("/summary", dependencies=dependencies)
    def wifi_summary() -> Dict[str, Any]:
        """
        Métriques clés Wi-Fi pour la vue de bord opérationnelle et l'assurance infrastructure.
        
        Retourne :
          - total_aps : Nombre total d'APs détectés
          - online_aps / offline_aps / degraded_aps
          - by_site : Ventilation par site avec statut opérationnel
          - total_poe_switches / saturated_poe_switches
          - total_power_watts : Consommation électrique observée
          - models_breakdown / ssids_summary
        """
        return get_wifi_summary_metrics()

    return r


# Instance par défaut du routeur
router = build_router()

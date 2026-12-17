"""
NAICA — Routes API pour le Module 6 : Collecte & Analytique NetFlow / IPFIX Ciblée
(FortiGates + Catalyst 9200L).

Endpoints (lecture seule, protégés par `require_viewer`) :
- GET /api/v1/netflow/readiness
- GET /api/v1/netflow/analytics
- GET /api/v1/netflow/exporter-config/{hostname}
- GET /api/v1/netflow/collector-status
- GET /api/v1/netflow/bundle-script
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Query

from api.rest import require_viewer
from naica.analyze.netflow_fortigate import (
    DEFAULT_COLLECTOR_IP,
    DEFAULT_COLLECTOR_PORT,
    build_deployment_bundle,
    build_netflow_analytics,
    build_netflow_readiness,
    get_collector_status,
    get_exporter_config_for_device,
)

router = APIRouter(prefix="/api/v1/netflow", tags=["netflow"])


@router.get("/readiness")
def get_netflow_readiness(
    collector_ip: str = Query(DEFAULT_COLLECTOR_IP, description="IP du collecteur NetFlow NAICA"),
    collector_port: int = Query(DEFAULT_COLLECTOR_PORT, ge=1, le=65535, description="Port UDP du collecteur NetFlow"),
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """Retourne la matrice de compatibilité ASIC NetFlow/IPFIX et les configs CLI exporteurs."""
    return build_netflow_readiness(
        collector_ip=collector_ip,
        collector_port=collector_port,
    )


@router.get("/analytics")
def get_netflow_analytics(
    hours: int = Query(24, ge=1, le=720, description="Fenêtre d'analyse en heures"),
    collector_ip: str = Query(DEFAULT_COLLECTOR_IP, description="IP du collecteur NetFlow NAICA"),
    collector_port: int = Query(DEFAULT_COLLECTOR_PORT, ge=1, le=65535, description="Port UDP du collecteur NetFlow"),
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """
    Retourne l'analytique NetFlow/IPFIX (Top Talkers, Top Destinations, Ventilation Applicative,
    Anomalies). Retourne status='NO_FLOWS_COLLECTED' et has_data=False si aucun flux n'a été reçu.
    """
    return build_netflow_analytics(
        hours=hours,
        collector_ip=collector_ip,
        collector_port=collector_port,
    )


@router.get("/exporter-config/{hostname}")
def get_netflow_exporter_config(
    hostname: str,
    collector_ip: str = Query(DEFAULT_COLLECTOR_IP, description="IP du collecteur NetFlow NAICA"),
    collector_port: int = Query(DEFAULT_COLLECTOR_PORT, ge=1, le=65535, description="Port UDP du collecteur NetFlow"),
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """Génère la configuration CLI d'export NetFlow/IPFIX prête à déployer pour un équipement."""
    cfg = get_exporter_config_for_device(
        hostname=hostname,
        collector_ip=collector_ip,
        collector_port=collector_port,
    )
    if cfg is None:
        raise HTTPException(status_code=404, detail=f"Équipement '{hostname}' introuvable dans l'inventaire NAICA.")
    return cfg


@router.get("/collector-status")
def get_netflow_collector_status(
    collector_ip: str = Query(DEFAULT_COLLECTOR_IP, description="IP du collecteur NetFlow NAICA"),
    collector_port: int = Query(DEFAULT_COLLECTOR_PORT, ge=1, le=65535, description="Port UDP du collecteur NetFlow"),
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """Retourne le statut du collecteur UDP NetFlow/IPFIX et le volume de flux reçus en base SQLite."""
    return get_collector_status(
        collector_ip=collector_ip,
        collector_port=collector_port,
    )


@router.get("/bundle-script")
def get_netflow_bundle_script(
    collector_ip: str = Query(DEFAULT_COLLECTOR_IP, description="IP du collecteur NetFlow NAICA"),
    collector_port: int = Query(DEFAULT_COLLECTOR_PORT, ge=1, le=65535, description="Port UDP du collecteur NetFlow"),
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """
    Génère le pack de déploiement consolidé (FortiGates + Catalyst 9200L/9300/9500)
    prêt à copier ou télécharger en un fichier .txt.
    """
    return build_deployment_bundle(
        collector_ip=collector_ip,
        collector_port=collector_port,
    )

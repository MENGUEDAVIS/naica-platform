"""
NAICA — Routes API Correction d'Inventaire & Détection Serveurs Multi-NIC
(/api/v1/inventory-correction).

Endpoints :
- GET  /api/v1/inventory-correction/overview        (require_viewer)
- GET  /api/v1/inventory-correction/multi-nic       (require_viewer)
- POST /api/v1/inventory-correction/promote-server  (require_operator)
- POST /api/v1/inventory-correction/link-nics       (require_operator)
- POST /api/v1/inventory-correction/retire-device   (require_operator)
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from api.rest import require_operator, require_viewer
from naica.analyze.inventory_correction import (
    build_inventory_correction_overview,
    confirm_multi_nic_binding,
    detect_multi_nic_servers,
    promote_host_to_server,
    retire_device,
)

router = APIRouter(
    prefix="/api/v1/inventory-correction",
    tags=["inventory-correction"],
)


# ---------------------------------------------------------------------------
# Modèles de requête
# ---------------------------------------------------------------------------

class PromoteServerRequest(BaseModel):
    ip: str = Field(..., description="Adresse IP de l'hôte à promouvoir")
    hostname: str = Field(..., description="Nom d'hôte à enregistrer dans l'inventaire")
    site: str = Field("HQ", description="Site d'appartenance")
    snmp_enabled: bool = Field(True, description="Activer la supervision SNMP")
    snmp_community: Optional[str] = Field(None, description="Communauté SNMP optionnelle")
    note: Optional[str] = Field(None, description="Note opérateur optionnelle")


class NicBindingPayload(BaseModel):
    ip: Optional[str] = None
    mac: Optional[str] = None
    vendor: Optional[str] = None
    switch: Optional[str] = None
    port: Optional[str] = None
    vlan: Optional[str] = None
    detected_via: Optional[str] = None


class LinkNicsRequest(BaseModel):
    server_hostname: str = Field(..., description="Nom d'hôte du serveur principal")
    primary_ip: Optional[str] = Field(None, description="Adresse IP principale du serveur")
    nics: List[NicBindingPayload] = Field(
        ..., min_length=1, description="Liste des interfaces NIC à associer"
    )


class RetireDeviceRequest(BaseModel):
    device_id: int = Field(..., description="ID SQLite de l'équipement à archiver")
    reason: str = Field(
        "Retiré de l'inventaire actif",
        description="Motif d'archivage ajouté au champ note",
    )


# ---------------------------------------------------------------------------
# Endpoints GET (lecture seule, require_viewer)
# ---------------------------------------------------------------------------

@router.get("/overview")
def get_inventory_correction_overview(
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """Vue consolidée : Multi-NIC, serveurs hors inventaire, serveurs inactifs et actifs."""
    return build_inventory_correction_overview()


@router.get("/multi-nic")
def get_multi_nic_servers(
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """Liste des clusters serveurs multi-interfaces (Multi-NIC) détectés ou confirmés."""
    clusters = detect_multi_nic_servers()
    return {
        "count": len(clusters),
        "clusters": clusters,
    }


# ---------------------------------------------------------------------------
# Endpoints POST (écriture, require_operator)
# ---------------------------------------------------------------------------

@router.post("/promote-server")
def post_promote_server(
    body: PromoteServerRequest,
    _user: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Ajoute un hôte détecté à l'inventaire `devices` avec `role='server'` et SNMP."""
    try:
        device = promote_host_to_server(
            ip=body.ip,
            hostname=body.hostname,
            site=body.site,
            snmp_enabled=body.snmp_enabled,
            snmp_community=body.snmp_community,
            note=body.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "device": device}


@router.post("/link-nics")
def post_link_nics(
    body: LinkNicsRequest,
    _user: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Confirme et persiste l'association Multi-NIC d'un serveur dans `server_nic_bindings`."""
    try:
        return confirm_multi_nic_binding(
            server_hostname=body.server_hostname,
            primary_ip=body.primary_ip,
            nics=[n.model_dump() for n in body.nics],
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/retire-device")
def post_retire_device(
    body: RetireDeviceRequest,
    _user: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Archive un serveur inactif (`role='retired'`) sans supprimer son historique."""
    try:
        device = retire_device(device_id=body.device_id, reason=body.reason)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"ok": True, "device": device}

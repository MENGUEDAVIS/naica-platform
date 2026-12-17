"""
NAICA — Routes REST du Module 1 : Config Vault & Change Management (CAB 4-yeux).

Préfixe : /api/v1/netops
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Union

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from api.rest import require_admin, require_change_approver, require_operator, require_viewer
from naica.edit import change_manager

router = APIRouter(prefix="/api/v1/netops", tags=["netops"])


class CreateChangeRequestBody(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    site: Optional[str] = Field(default=None, max_length=100)
    target_hostnames: List[str] = Field(..., min_length=1)
    commands: Union[str, List[str]]


class ApproveChangeRequestBody(BaseModel):
    single_admin_override: bool = False


# =====================================================================
# Config Vault & Diff
# =====================================================================


@router.get("/vault/devices")
def vault_devices(
    site: Optional[str] = Query(default=None),
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    devices = change_manager.list_vault_devices(site=site)
    with_configs = sum(1 for d in devices if d["version_count"] > 0)
    total_versions = sum(d["version_count"] for d in devices)
    sites = sorted({d["site"] for d in devices if d.get("site")})
    return {
        "devices": devices,
        "total": len(devices),
        "with_configs": with_configs,
        "without_configs": len(devices) - with_configs,
        "total_versions": total_versions,
        "sites": sites,
    }


@router.get("/vault/{device_id}/versions")
def vault_device_versions(
    device_id: int,
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    try:
        versions = change_manager.list_device_versions(device_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return {
        "device_id": device_id,
        "total": len(versions),
        "versions": versions,
    }


@router.get("/vault/{device_id}/diff")
def vault_device_diff(
    device_id: int,
    from_id: int = Query(..., description="ID de la version source"),
    to_id: int = Query(..., description="ID de la version cible"),
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    try:
        return change_manager.diff_device_versions(device_id, from_id=from_id, to_id=to_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/vault/{device_id}/export")
def vault_device_export(
    device_id: int,
    version_id: Optional[int] = Query(default=None, description="ID de version (dernière si omis)"),
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    try:
        return change_manager.export_restore_config(device_id, version_id=version_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


# =====================================================================
# Change Management (CAB 4-yeux & Rollback)
# =====================================================================


@router.get("/changes")
def list_changes(
    status: Optional[str] = Query(default=None),
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    try:
        changes = change_manager.list_change_requests(status=status)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    all_changes = changes if not status else change_manager.list_change_requests()
    counts: Dict[str, int] = {
        "total": len(all_changes),
        "DRAFT": 0,
        "DRY_RUN_OK": 0,
        "APPROVED": 0,
        "EXECUTED": 0,
        "ROLLED_BACK": 0,
        "REJECTED": 0,
    }
    for c in all_changes:
        st = c.get("status") or ""
        if st in counts:
            counts[st] += 1

    return {
        "changes": changes,
        "counts": counts,
    }


@router.post("/changes")
def create_change(
    body: CreateChangeRequestBody,
    user: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    creator = user.get("username") or "operator"
    try:
        change = change_manager.create_change_request(
            title=body.title,
            site=body.site,
            target_hostnames=body.target_hostnames,
            commands=body.commands,
            created_by=creator,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return change


@router.post("/changes/{change_id}/dry-run")
def dry_run_change(
    change_id: int,
    _user: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    try:
        return change_manager.run_dry_run(change_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


class ExecuteChangeRequestBody(BaseModel):
    save_config: bool = False
    manual_rollback: bool = False


@router.post("/changes/{change_id}/execute")
def execute_change_route(
    change_id: int,
    body: Optional[ExecuteChangeRequestBody] = None,
    user: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Applique une demande APPROUVÉE. Le verrou de déploiement et les garde-fous s'appliquent toujours."""
    body = body or ExecuteChangeRequestBody()
    try:
        result = change_manager.execute_change(change_id, user.get("username") or "operator",
                                               save_config=body.save_config, auto_rollback=not body.manual_rollback)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    refused = [j for j in result["jobs"] if j.get("status") == "refused"]
    if refused:
        raise HTTPException(status_code=403, detail={"code": refused[0].get("code") or "REFUSED", "message": refused[0].get("message")})
    return result


@router.post("/changes/{change_id}/approve")
def approve_change(
    change_id: int,
    body: Optional[ApproveChangeRequestBody] = None,
    user: Dict[str, Any] = Depends(require_change_approver),
) -> Dict[str, Any]:
    approver = user.get("username") or "admin"
    override = bool(body.single_admin_override) if body else False
    if override and user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="L'override administrateur unique est réservé au rôle admin")
    try:
        return change_manager.approve_change_request(
            change_id=change_id,
            approver=approver,
            single_admin_override=override,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

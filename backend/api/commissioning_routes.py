"""Mise en service, maintenances opérateurs et couverture par module. L'auteur vient TOUJOURS de la session."""
from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field


def build_router() -> APIRouter:
    from api.rest import _audit_api_action, require_admin, require_operator
    from naica import commissioning as cm
    r = APIRouter(tags=["commissioning"])

    class SiteBody(BaseModel):
        name: str = Field(min_length=1, max_length=80)
        role: str = Field(default="", max_length=80)
        note: str = Field(default="", max_length=500)

    class OperatorBody(BaseModel):
        name: str = Field(min_length=1, max_length=80)
        link_types: str = Field(default="", max_length=120)
        support_contact: str = Field(default="", max_length=200)

    class MaintenanceBody(BaseModel):
        operator: str = Field(min_length=1, max_length=80)
        site: str = Field(default="", max_length=80)
        starts_at: str
        ends_at: str
        description: str = Field(min_length=1, max_length=1000)
        reference: str = Field(default="", max_length=120)

    class CancelBody(BaseModel):
        reason: str = Field(min_length=3, max_length=500)

    def _bad(exc: Exception) -> HTTPException:
        return HTTPException(422, str(exc))

    @r.get("/commissioning/status")
    def status() -> Dict[str, Any]:
        return {**cm.commissioning_status(), "sites": cm.list_sites(), "operators": cm.list_operators()}

    @r.post("/commissioning/sites")
    def add_site(body: SiteBody, user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        try:
            cm.declare_site(body.name, user["username"], body.role, body.note)
        except ValueError as exc:
            raise _bad(exc)
        _audit_api_action("site", body.name, "site_declare", user["username"], None, "DECLARED")
        return {"ok": True}

    @r.post("/commissioning/operators")
    def add_operator(body: OperatorBody, user: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        try:
            cm.declare_operator(body.name, user["username"], body.link_types, body.support_contact)
        except ValueError as exc:
            raise _bad(exc)
        _audit_api_action("operator", body.name, "operator_declare", user["username"], None, "DECLARED")
        return {"ok": True}

    @r.get("/operator-maintenances")
    def maintenances() -> Dict[str, Any]:
        items = cm.list_maintenances()
        return {"items": items, "count": len(items), "operators": [o["name"] for o in cm.list_operators()],
                "note": "Saisie manuelle : l'absence d'une maintenance ici ne prouve pas qu'aucune n'est prévue."}

    @r.post("/operator-maintenances")
    def add_maintenance(body: MaintenanceBody, user: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
        try:
            mid = cm.declare_maintenance(body.operator, body.starts_at, body.ends_at, body.description, user["username"],
                                         body.site, body.reference)
        except ValueError as exc:
            raise _bad(exc)
        _audit_api_action("maintenance", str(mid), "maintenance_declare", user["username"], None, "DECLARED")
        return {"id": mid}

    @r.post("/operator-maintenances/{maintenance_id}/cancel")
    def cancel(maintenance_id: int, body: CancelBody, user: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
        try:
            cm.cancel_maintenance(maintenance_id, user["username"], body.reason)
        except ValueError as exc:
            raise _bad(exc)
        except LookupError as exc:
            raise HTTPException(404, str(exc))
        _audit_api_action("maintenance", str(maintenance_id), "maintenance_cancel", user["username"], "DECLARED", "CANCELLED", body.reason)
        return {"ok": True}

    @r.get("/module-coverage")
    def coverage() -> Dict[str, Any]:
        return cm.module_coverage()

    return r

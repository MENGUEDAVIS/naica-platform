"""Explicit business declarations; reads never infer or persist context."""
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from naica.database import db
from naica.executive import business


class Declaration(BaseModel):
    value: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] = "UNKNOWN"
    reason: str = Field(min_length=1, max_length=2000)


def build_router(require_admin):
    router = APIRouter(prefix="/executive/business-criticality")

    @router.get("")
    def declarations():
        with db.get_conn() as conn:
            items = business.list_declarations(conn)
        return {"items": items, "default": "UNKNOWN", "source_type": "DECLARED"}

    @router.post("/{scope}/{subject:path}")
    def declare(scope: Literal["asset", "site", "service"], subject: str, body: Declaration,
                user=Depends(require_admin)):
        subject = subject.strip()
        if not subject or not body.reason.strip():
            raise HTTPException(422, "Subject and reason must not be blank")
        # Asset/site references must already exist. Services are explicitly
        # declared names until a business service registry is connected.
        with db.get_conn() as conn:
            if scope == "asset" and not conn.execute("SELECT 1 FROM devices WHERE hostname=?", (subject,)).fetchone():
                raise HTTPException(404, "Unknown asset")
            if scope == "site" and not conn.execute("SELECT 1 FROM devices WHERE site=?", (subject,)).fetchone():
                raise HTTPException(404, "Unknown site")
            result = business.declare(conn, scope, subject, body.value, user["username"], body.reason.strip())
        from naica.executive.facts import clear_cache
        clear_cache()
        return result

    return router

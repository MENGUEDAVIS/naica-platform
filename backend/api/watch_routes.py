"""Routes Watch Intelligence (/api/v1/watch/*).

GET = lecture du stocké uniquement (aucun fetch, aucune écriture). Les actions qui écrivent ou touchent le réseau
sont des POST admin explicites : import hors-ligne, activation d'une source, récupération d'une source PUBLIQUE
(liste blanche d'hôtes), réévaluation locale.
"""
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import exc as sa_exc
from pydantic import BaseModel


class ImportBody(BaseModel):
    payload: Any
    context: Optional[Dict[str, Any]] = None


class EnableBody(BaseModel):
    enabled: bool


def build_router() -> APIRouter:
    from api.rest import require_admin, require_viewer
    from naica.database import db
    from naica.watch import service

    r = APIRouter(prefix="/watch", tags=["watch"])

    @r.get("/overview")
    def overview(_op: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
        with db.get_conn() as c:
            return service.read_overview(c)

    @r.get("/workspace")
    def workspace(_op: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
        """Vue opérateur : pertinent / à revoir / non applicable / sources / santé d'ingestion. Lecture seule."""
        with db.get_conn() as c:
            return service.read_workspace(c)

    @r.get("/scheduler")
    def scheduler_status(_op: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
        from config.loader import load_settings
        from naica.watch import scheduler
        try:
            return scheduler.status(load_settings().raw())
        except sa_exc.OperationalError:
            raise HTTPException(503, "DATABASE_SCHEMA_NOT_READY")

    @r.post("/sources/{source_id}/enable")
    def enable(source_id: str, body: EnableBody, _op: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        with db.get_conn() as c:
            try:
                service.set_source_enabled(c, source_id, body.enabled)
            except service.WatchError as exc:
                raise HTTPException(404, exc.code)
        return {"source_id": source_id, "enabled": body.enabled}

    @r.post("/sources/{source_id}/import")
    def import_payload(source_id: str, body: ImportBody, op: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        """Import d'un fichier déjà obtenu (aucun réseau)."""
        with db.get_conn() as c:
            try:
                run = service.ingest(c, source_id, body.payload, mode="OFFLINE_IMPORT",
                                     actor=op.get("username", "?"), context=body.context)
            except service.WatchError as exc:
                raise HTTPException(404, exc.code)
            if run["status"] == "OK":
                run.update(service.evaluate(c))
        return run

    @r.post("/sources/{source_id}/fetch")
    def fetch(source_id: str, op: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        """Récupération explicite d'une source publique (source activée uniquement)."""
        with db.get_conn() as c:
            row = c.execute("SELECT enabled FROM watch_sources WHERE id=?", (source_id,)).fetchone()
            if not row:
                raise HTTPException(404, "unknown_source")
            if not row[0]:
                raise HTTPException(409, "SOURCE_DISABLED")
            cves: List[str] = []
            if source_id == "first_epss":
                cves = [r[0] for r in c.execute(
                    "SELECT DISTINCT cve_id FROM cve_findings WHERE COALESCE(is_resolved,0)=0").fetchall()]
            if source_id in ("fortinet_csaf", "fortinet_rss"):
                try:
                    run = service.refresh_fortinet(c, actor=op.get("username", "?"))
                except service.WatchError as exc:
                    raise HTTPException(502 if exc.code.startswith("http_") else 400, exc.code)
                except Exception:
                    raise HTTPException(502, "fetch_failed")
                run.update(service.evaluate(c))
                return run
            try:
                payload = service.fetch_public(source_id, cves=cves)
            except service.WatchError as exc:
                raise HTTPException(502 if exc.code.startswith("http_") else 400, exc.code)
            except Exception:
                raise HTTPException(502, "fetch_failed")
            run = service.ingest(c, source_id, payload, mode="EXPLICIT_FETCH", actor=op.get("username", "?"))
            if run["status"] == "OK":
                run.update(service.evaluate(c))
        return run

    @r.post("/evaluate")
    def evaluate(assess_psirt: bool = False, _op: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        assessed = 0
        if assess_psirt:
            from naica.assurance import service as assurance_service
            devs = [d for d in db.list_devices() if (d.get("role") or "").lower() not in ("firewall", "server")]
            for d in devs:
                try:
                    res = assurance_service.assess_device(d, allow_network=True, persist=True)
                    if res.get("applicability"):
                        assessed += 1
                except Exception:
                    pass
        with db.get_conn() as c:
            out = service.evaluate(c)
        if assess_psirt:
            out["psirt_devices_assessed"] = assessed
        return out

    return r


class CriticalityBody(BaseModel):
    value: str
    note: Optional[str] = None


def build_criticality_router() -> APIRouter:
    """Criticité métier déclarée (site/actif). Jamais inférée ; défaut UNKNOWN ; chaque changement est audité."""
    from api.rest import require_operator, require_viewer
    from naica.persistence.repositories.criticality import CriticalityRepository, VALUES, SCOPES

    r = APIRouter(prefix="/criticality", tags=["criticality"])

    @r.get("/targets")
    def targets(_op: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
        """Noms seulement (sites, équipements) pour choisir à quoi rattacher une criticité : ni IP, ni modèle, ni état."""
        from naica.database import db
        devs = db.list_devices()
        return {"sites": sorted({d["site"] for d in devs if d.get("site")}), "assets": sorted(d["hostname"] for d in devs)}

    @r.get("")
    def list_all(scope: Optional[str] = None, _op: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
        try:
            rows = CriticalityRepository().list(scope)
        except sa_exc.OperationalError:
            raise HTTPException(503, "DATABASE_SCHEMA_NOT_READY")
        return {"values": list(VALUES), "default": "UNKNOWN", "count": len(rows), "declared": rows}

    @r.get("/{scope_kind}/{scope_key}/audit")
    def audit(scope_kind: str, scope_key: str, _op: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
        if scope_kind not in SCOPES:
            raise HTTPException(404, "invalid_scope")
        return {"scope_kind": scope_kind, "scope_key": scope_key, "audit": CriticalityRepository().audit(scope_kind, scope_key)}

    @r.put("/{scope_kind}/{scope_key}")
    def put(scope_kind: str, scope_key: str, body: CriticalityBody, op: Dict[str, Any] = Depends(require_operator)) -> Dict[str, Any]:
        try:
            return {"scope_kind": scope_kind, "scope_key": scope_key, **CriticalityRepository().set(
                scope_kind, scope_key, body.value, op.get("username", "?"), body.note)}
        except ValueError as exc:
            raise HTTPException(422, str(exc))

    return r


def build_notification_validation_router() -> APIRouter:
    from api.rest import require_viewer
    r = APIRouter(prefix="/notifications", tags=["notifications"])

    @r.get("/validation")
    def validation(_op: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
        """État de validation par canal (email / Teams / GLPI). Lecture seule : n'envoie jamais rien."""
        from config.loader import load_settings
        from naica.database import db
        from naica.notify.validation import channel_report
        with db.get_conn() as c:
            return channel_report(c, load_settings().raw())

    return r


def build_validation_log_router() -> APIRouter:
    """Journal « qui a validé quoi » : l'acteur est celui de la SESSION (jamais fourni par le client)."""
    from fastapi import HTTPException
    from pydantic import BaseModel, Field
    from api.rest import require_admin, require_viewer
    from naica import validation_log
    r = APIRouter(prefix="/validations", tags=["validations"])

    class Body(BaseModel):
        subject_kind: str
        subject_key: str = Field(min_length=1, max_length=300)
        verdict: str
        note: str = Field(default="", max_length=2000)
        evidence: Dict[str, Any] = Field(default_factory=dict)

    @r.get("")
    def list_validations(subject_kind: str = None, subject_key: str = None, limit: int = 200,
                         _op: Dict[str, Any] = Depends(require_viewer)) -> Dict[str, Any]:
        from naica.database import db
        with db.get_conn() as c:
            rows = validation_log.list_records(c, subject_kind, subject_key, limit)
        return {"count": len(rows), "items": rows}

    @r.post("")
    def add_validation(body: Body, op: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        from naica.database import db
        try:
            with db.get_conn() as c:
                rid = validation_log.record(c, body.subject_kind, body.subject_key, body.verdict, op["username"],
                                            op.get("role"), body.note or None, body.evidence or None)
        except ValueError as exc:
            raise HTTPException(422, "invalid: %s" % exc)
        return {"id": rid, "actor": op["username"]}

    return r

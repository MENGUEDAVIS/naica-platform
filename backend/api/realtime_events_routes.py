"""
NAICA — Routes API Collecteur Temps Réel Syslog & SNMP Traps (/api/v1/events/*).

Expose :
  - GET  /api/v1/events/realtime                : Flux d'événements temps réel filtrable (viewer)
  - GET  /api/v1/events/realtime/summary        : Synthèse KPI, compteurs 24h, écouteur et règles (viewer)
  - GET  /api/v1/events/realtime/rules          : Catalogue des règles de classification Cisco/FortiGate (viewer)
  - POST /api/v1/events/realtime/ingest         : Ingestion webhook ou test manuel Syslog/SNMP Trap (operator)
  - POST /api/v1/events/realtime/listener/start : Démarre l'écouteur UDP Syslog (operator)
  - POST /api/v1/events/realtime/listener/stop  : Arrête l'écouteur UDP Syslog (operator)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from api.rest import require_operator, require_viewer
from naica.collect.event_receiver import (
    VALID_PROTOCOLS,
    get_listener_status,
    get_realtime_events,
    get_realtime_rules,
    get_realtime_summary,
    ingest_event,
    start_udp_syslog_listener,
    stop_udp_syslog_listener,
)

router = APIRouter(prefix="/api/v1/events", tags=["events"])


class EventIngestRequest(BaseModel):
    protocol: str = Field(default="SYSLOG", description="SYSLOG ou SNMP_TRAP")
    source_ip: str = Field(..., min_length=1, max_length=128, description="Adresse IP source de l'équipement")
    raw_message: str = Field(default="", max_length=8192, description="Message Syslog brut ou varbinds SNMP")
    oid: Optional[str] = Field(default=None, max_length=256, description="OID ou nom symbolique du SNMP Trap")
    varbinds: Optional[Any] = Field(default=None, description="Varbinds SNMP structurés optionnels")


class ListenerStartRequest(BaseModel):
    host: str = Field(default="0.0.0.0", min_length=1, max_length=128, description="Adresse d'écoute UDP Syslog")
    port: int = Field(default=5140, ge=0, le=65535, description="Port UDP Syslog (0 = port éphémère)")


@router.get("/realtime")
def list_realtime_events(
    limit: int = Query(100, ge=1, le=1000, description="Nombre maximum d'événements retournés"),
    severity: Optional[str] = Query(None, description="Filtre sévérité (CRITICAL, HIGH, WARNING, INFO)"),
    category: Optional[str] = Query(None, description="Filtre catégorie (LINK_FLAP, STP_LOOP, etc.)"),
    site: Optional[str] = Query(None, description="Filtre par site"),
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """Liste les événements réseau temps réel (Syslog & SNMP Traps)."""
    events = get_realtime_events(
        limit=limit,
        severity=severity,
        category=category,
        site=site,
    )
    return {
        "events": events,
        "count": len(events),
        "filters": {
            "limit": limit,
            "severity": severity,
            "category": category,
            "site": site,
        },
    }


@router.get("/realtime/summary")
def realtime_events_summary(
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """Synthèse temps réel : compteurs par sévérité, catégorie, 24h, écouteur UDP et règles."""
    return get_realtime_summary()


@router.get("/realtime/rules")
def realtime_events_rules(
    _user: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """Catalogue des règles de détection temps réel (Cisco IOS & FortiGate)."""
    rules = get_realtime_rules()
    return {
        "rules": rules,
        "count": len(rules),
    }


@router.post("/realtime/ingest")
def ingest_realtime_event(
    body: EventIngestRequest,
    user: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Ingère un événement Syslog ou SNMP Trap (webhook externe ou test opérateur)."""
    proto = (body.protocol or "SYSLOG").strip().upper()
    if proto not in VALID_PROTOCOLS:
        raise HTTPException(
            status_code=422,
            detail=f"Protocole invalide: {body.protocol!r}. Attendu: {', '.join(VALID_PROTOCOLS)}",
        )
    source_ip = body.source_ip.strip()
    if not source_ip:
        raise HTTPException(status_code=422, detail="source_ip ne peut pas être vide")
    if proto == "SYSLOG" and not body.raw_message.strip():
        raise HTTPException(status_code=422, detail="raw_message est requis pour un événement SYSLOG")
    if proto == "SNMP_TRAP" and not (body.oid and body.oid.strip()):
        raise HTTPException(status_code=422, detail="oid est requis pour un événement SNMP_TRAP")

    try:
        saved = ingest_event(
            protocol=proto,
            raw_message=body.raw_message,
            source_ip=source_ip,
            oid=body.oid,
            varbinds=body.varbinds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    return {
        "status": "ingested",
        "ingested_by": user.get("username"),
        "event": saved,
    }


@router.post("/realtime/listener/start")
def start_realtime_listener(
    body: Optional[ListenerStartRequest] = Body(default=None),
    _user: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Démarre l'écouteur UDP Syslog temps réel et retourne son état courant."""
    host = body.host.strip() if body and body.host else "0.0.0.0"
    port = body.port if body is not None else 5140
    start_udp_syslog_listener(host=host, port=port)
    return get_listener_status()


@router.post("/realtime/listener/stop")
def stop_realtime_listener(
    _user: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Arrête l'écouteur UDP Syslog temps réel et retourne son état courant."""
    stop_udp_syslog_listener()
    return get_listener_status()

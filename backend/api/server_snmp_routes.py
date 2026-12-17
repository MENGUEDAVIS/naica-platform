"""
NAICA — Server SNMP Poller API (/api/v1/servers/snmp/*)
On-demand HOST-RESOURCES-MIB live probe and registered server polling.
"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Body, Depends, HTTPException
from pydantic import BaseModel, Field

from api.rest import require_operator, require_viewer
from config.loader import get_all_devices
from naica.collect.snmp_poller import (
    get_all_server_disks,
    probe_server_snmp,
    save_server_disks,
)
from naica.database import db

router = APIRouter(prefix="/api/v1/servers/snmp", tags=["servers-snmp"])


class ServerSnmpProbeRequest(BaseModel):
    ip: str = Field(..., min_length=1, description="Target server IP address or hostname")
    community: Optional[str] = Field(default=None, description="SNMP v2c community string")
    port: int = Field(default=161, ge=1, le=65535, description="SNMP UDP port")


class ServerSnmpPollRequest(BaseModel):
    community: Optional[str] = Field(default=None, description="Optional override SNMP v2c community string")
    port: Optional[int] = Field(default=None, ge=1, le=65535, description="Optional override SNMP UDP port")


def _resolve_device_snmp_params(
    device: Dict[str, Any],
    override_community: Optional[str] = None,
    override_port: Optional[int] = None,
) -> tuple[Optional[str], int]:
    community = override_community or device.get("snmp_community")
    port = override_port or device.get("snmp_port")

    if not community or not port:
        try:
            hostname = (device.get("hostname") or "").lower()
            ip = (device.get("ip") or "").strip()
            for inv_dev in get_all_devices():
                if (
                    (hostname and (inv_dev.get("hostname") or "").lower() == hostname)
                    or (ip and (inv_dev.get("ip") or "").strip() == ip)
                ):
                    if not community and inv_dev.get("snmp_community"):
                        community = inv_dev["snmp_community"]
                    if not port and inv_dev.get("snmp_port"):
                        port = inv_dev["snmp_port"]
                    break
        except Exception:
            pass

    return community, int(port or 161)


@router.post("/probe")
def probe_server(
    body: ServerSnmpProbeRequest,
    _op: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Run an on-demand HOST-RESOURCES-MIB SNMP probe against an IP."""
    ip = body.ip.strip()
    if not ip:
        raise HTTPException(status_code=400, detail="IP address is required")
    return probe_server_snmp(ip=ip, community=body.community, port=body.port)


@router.post("/poll/{device_id}")
def poll_registered_server(
    device_id: int,
    body: Optional[ServerSnmpPollRequest] = Body(default=None),
    _op: Dict[str, Any] = Depends(require_operator),
) -> Dict[str, Any]:
    """Poll a registered server by device_id via HOST-RESOURCES-MIB and persist CPU/RAM to snmp_metrics."""
    device = db.get_device(device_id)
    if not device:
        raise HTTPException(status_code=404, detail=f"Device {device_id} not found")

    ip = (device.get("ip") or "").strip()
    if not ip:
        raise HTTPException(status_code=400, detail=f"Device {device_id} has no IP address")

    override_community = body.community if body else None
    override_port = body.port if body else None
    community, port = _resolve_device_snmp_params(
        device,
        override_community=override_community,
        override_port=override_port,
    )

    result = probe_server_snmp(ip=ip, community=community, port=port)

    persisted = 0
    cpu_pct = result.get("cpu_pct")
    mem_pct = result.get("mem_pct")
    if result.get("ok") and (cpu_pct is not None or mem_pct is not None):
        persisted = db.insert_snmp_metrics_batch([
            (device_id, "system", 0.0, 0.0, 0, 0, "up", cpu_pct, mem_pct)
        ])
        if persisted > 0:
            db.mark_device_reachable(device_id)

    disks = result.get("disks") or []
    if result.get("ok") and disks:
        save_server_disks(device_id, disks)

    return {
        **result,
        "device_id": device_id,
        "hostname": device.get("hostname"),
        "persisted": persisted,
    }


@router.get("/disks")
def list_server_disks(
    _viewer: Dict[str, Any] = Depends(require_viewer),
) -> Dict[str, Any]:
    """Return latest persisted disk utilization metrics grouped by device_id."""
    return {"disks_by_device": get_all_server_disks()}

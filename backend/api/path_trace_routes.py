"""
NAICA — Routeur API Path Trace Dynamique (Hop-by-Hop L2/L3/SD-WAN).

Expose le tracé hop-by-hop entre deux adresses IP pour l'analyse
de connectivité intra-site et inter-sites.
"""

from typing import Any, Dict, Optional
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field
from naica.analyze.live_trace import run_live_trace
from naica.analyze.path_trace import trace_path


class LiveTraceRequest(BaseModel):
    dst: str = Field(..., description="Adresse IP (v4/v6) ou nom d'hôte destination")
    max_hops: int = Field(15, description="Nombre maximum de sauts (1..30)")
    timeout_ms: int = Field(1000, description="Délai d'attente par sonde en ms (200..3000)")
    source_device_id: Optional[int] = Field(
        None,
        description="ID d'un équipement NAICA source (lecture seule SSH/Telnet). Si omis, sonde depuis le serveur NAICA.",
    )
    compare_with_model: bool = Field(
        True,
        description="Comparer les sauts temps réel avec le chemin modélisé L2/L3/SD-WAN",
    )


def build_router() -> APIRouter:
    """Factory de router inclus dans le router principal rest_router (prefix /api/v1)."""
    r = APIRouter(tags=["topology"])

    @r.get("/topology/path-trace")
    def path_trace(
        src: str = Query(..., description="Adresse IP source (ex: 10.68.0.7)"),
        dst: str = Query(..., description="Adresse IP destination (ex: 10.68.30.6)"),
    ) -> Dict[str, Any]:
        """Exécute un tracé hop-by-hop (L2 / L3 / SD-WAN) entre deux adresses IP.

        - Analyse l'appartenance de site et sous-réseau source et destination.
        - Détermine le chemin L2 (ports d'accès, VLANs, trunks Port-Channel/LACP).
        - En inter-site, retrace la traversée jusqu'au FortiGate, le tunnel IPsec
          (SD-WAN), le transit WAN et la descente sur le switch d'accès distant.
        - Statut et niveau de confiance explicites pour chaque saut (règle d'or NAICA).
        """
        if not src or not src.strip():
            raise HTTPException(status_code=400, detail="Le paramètre 'src' est obligatoire.")
        if not dst or not dst.strip():
            raise HTTPException(status_code=400, detail="Le paramètre 'dst' est obligatoire.")

        try:
            return trace_path(src_ip=src.strip(), dst_ip=dst.strip())
        except Exception as e:
            return {
                "src_ip": src,
                "dst_ip": dst,
                "status": "FAILED",
                "path_type": "unknown",
                "src_site": None,
                "dst_site": None,
                "src_subnet": None,
                "dst_subnet": None,
                "src_endpoint": None,
                "dst_endpoint": None,
                "hops": [],
                "total_hops": 0,
                "error": f"Erreur interne lors du path trace: {e}",
                "warnings": ["Une exception inattendue a été interceptée."],
            }

    @r.post("/topology/live-trace")
    def live_trace(body: LiveTraceRequest) -> Dict[str, Any]:
        """Exécute une sonde paquet temps réel (traceroute / tracert) enrichie par l'inventaire NAICA.

        - Lecture seule : valide strictement la cible (IP ou hostname RFC), zéro injection shell.
        - Origine au choix : serveur NAICA local ou équipement réseau inventorié (SSH/Telnet).
        - Compare optionnellement les sauts mesurés en direct avec le chemin modélisé NAICA.
        """
        try:
            return run_live_trace(
                dst=body.dst,
                max_hops=body.max_hops,
                timeout_ms=body.timeout_ms,
                source_device_id=body.source_device_id,
                compare_with_model=body.compare_with_model,
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    return r


# Router par défaut
router = build_router()

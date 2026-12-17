"""Routes exécutives DSI (/api/v1/executive/*) — lecture seule, accessibles dès le rôle viewer.

Toutes les vues sont des tranches de LA MÊME synthèse agrégée (`naica.executive.facts.get_overview`) : une seule
collecte backend, cache court de 30 s (`generated_at` / `cache` exposés — la fraîcheur n'est pas masquée). Aucune de ces routes
ne déclenche de collecte, de sonde WAN ni d'appel réseau, et aucune ne modifie l'état.
"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException, Query


def build_router() -> APIRouter:
    r = APIRouter(prefix="/executive", tags=["executive"])

    def _overview(fresh: bool) -> Dict[str, Any]:
        from naica.executive.facts import get_overview
        return get_overview(fresh=fresh)

    @r.get("/overview")
    def overview(fresh: bool = Query(False)) -> Dict[str, Any]:
        return _overview(fresh)

    @r.get("/history")
    def history(days: int = Query(365, ge=1, le=3650)) -> Dict[str, Any]:
        """Tendance longue : snapshots quotidiens stockés (lecture seule). Absence de données = NO_DATA."""
        from naica.database import db
        from naica.executive.snapshot import list_snapshots
        with db.get_conn() as c:
            rows = list_snapshots(c, days)
        return {"state": "OK" if rows else "NO_DATA", "count": len(rows), "snapshots": rows}

    @r.get("/decisions")
    def decisions(decision_class: Optional[str] = Query(None), fresh: bool = Query(False)) -> Dict[str, Any]:
        o = _overview(fresh)
        items = [d for d in o["decisions"] if not decision_class or d["decision_class"] == decision_class.upper()]
        return {"generated_at": o["generated_at"], "count": len(items), "decisions": items}

    @r.get("/decisions/{decision_id:path}")
    def decision(decision_id: str, fresh: bool = Query(False)) -> Dict[str, Any]:
        o = _overview(fresh)
        for d in o["decisions"]:
            if d["id"] == decision_id:
                return d
        raise HTTPException(404, "Decision Item inconnu (peut-être résolu depuis)")

    @r.get("/risks")
    def risks(fresh: bool = Query(False)) -> Dict[str, Any]:
        o = _overview(fresh)
        return {"generated_at": o["generated_at"], "risks": o["risks"], "cyber_exposure": o["cyber_exposure"], "trends": o["trends"]}

    @r.get("/renewal")
    def renewal(fresh: bool = Query(False)) -> Dict[str, Any]:
        o = _overview(fresh)
        return {"generated_at": o["generated_at"], **o["renewal"]}

    @r.get("/sites")
    def sites(fresh: bool = Query(False)) -> Dict[str, Any]:
        o = _overview(fresh)
        return {"generated_at": o["generated_at"], "sites": o["sites"]}

    return r

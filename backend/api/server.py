"""
NAICA FastAPI Server — Points d'entrée HTTP, datasource SimpleJSON Grafana et passerelle REST.

Gouvernance et taxonomie des routes :
  • GET  /                                  -> PUBLIC_LIVENESS
  • GET  /health, /api/v1/health             -> PUBLIC_LIVENESS
  • GET  /ready, /api/v1/ready               -> PUBLIC_READINESS
  • GET  /metrics                           -> INTERNAL_MONITORING (Prometheus)
  • POST /search, /metrics, /query, etc.    -> INTERNAL_MONITORING (SimpleJSON Grafana)
  • GET  /api/v1/*                          -> AUTHENTICATED_VIEWER (défaut via rest_router)
  • POST /api/v1/alerts/*, /incidents/*     -> OPERATOR
  • POST /api/v1/users/*, /settings         -> ADMIN
  • GET  /sites/:site/assurance [legacy root alias]   -> REMOVE_LEGACY_ROUTE (supprimé : contournait le RBAC ;
                                               utiliser GET /api/v1/sites/{site}/assurance)
"""

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
import uvicorn

from config.loader import load_settings
from naica.database import db

import time
import uuid

app = FastAPI(title="NAICA SimpleJSON", version="2.0")


@app.middleware("http")
async def request_correlation_middleware(request: Request, call_next):
    request_id = request.headers.get("x-request-id") or f"req-{uuid.uuid4().hex[:12]}"
    correlation_id = request.headers.get("x-correlation-id") or request_id
    request.state.request_id = request_id
    request.state.correlation_id = correlation_id
    t0 = time.perf_counter()
    response = await call_next(request)
    duration_ms = round((time.perf_counter() - t0) * 1000, 2)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Correlation-ID"] = correlation_id
    response.headers["X-Response-Time-Ms"] = str(duration_ms)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response


# Compression : les vues de site (Network Truth v2) dépassent régulièrement 100 ko en JSON ; gzip ≥ 1 ko.
from fastapi.middleware.gzip import GZipMiddleware
app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=5)

# CORS durci : origines explicitement autorisées (jamais allow_origins=["*"] avec credentials en production).
# Précédence : variable d'environnement NAICA_ALLOWED_ORIGINS ou origines internes sécurisées.
import os
from fastapi.middleware.cors import CORSMiddleware

_raw_origins = os.environ.get("NAICA_ALLOWED_ORIGINS", "").strip()
if _raw_origins:
    allowed_origins = [o.strip() for o in _raw_origins.split(",") if o.strip()]
elif os.environ.get("ENVIRONMENT", "production").lower() in ("dev", "development", "test"):
    allowed_origins = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]
else:
    allowed_origins = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://frontend:3000",
        "http://backend:8000",
    ]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# Couche REST JSON (/api/v1) consommée par le frontend Next.js
import secrets
from fastapi import Depends
from api.rest import router as rest_router, auth_router, enforce_view_access, require_viewer
from api.change_vault_routes import router as change_vault_router
from api.realtime_events_routes import router as realtime_events_router
from api.capacity_sla_routes import router as capacity_sla_router
from api.impact_routes import router as impact_router
from api.hygiene_routes import router as hygiene_router
from api.netflow_intel_routes import router as netflow_intel_router
from api.inventory_correction_routes import router as inventory_correction_router
from api.server_snmp_routes import router as server_snmp_router
from api.connectors_routes import router as connectors_router
from api.investigate_routes import router as investigate_router

app.include_router(auth_router)
app.include_router(rest_router)
# Droit par vue appliqué à TOUTES les routes métier, y compris les routeurs montés hors de /api/v1 principal.
_by_view = [Depends(enforce_view_access)]
app.include_router(change_vault_router, dependencies=_by_view)
app.include_router(realtime_events_router, dependencies=_by_view)
app.include_router(capacity_sla_router, dependencies=_by_view)
app.include_router(impact_router, dependencies=_by_view)
app.include_router(hygiene_router, dependencies=_by_view)
app.include_router(netflow_intel_router, dependencies=_by_view)
app.include_router(inventory_correction_router, dependencies=_by_view)
app.include_router(server_snmp_router, dependencies=_by_view)
app.include_router(connectors_router, dependencies=_by_view)
app.include_router(investigate_router, dependencies=_by_view)


@app.on_event("startup")
async def _start_operational_runtime():
    """Démarre le worker outbox + l'évaluation de fond (idempotent, jamais sous pytest)."""
    try:
        db.init_db()
    except Exception as e:
        print(f"[DB] init_db startup: {e}")
    from naica.runtime import get_runtime
    get_runtime().start()


@app.on_event("shutdown")
async def _stop_operational_runtime():
    from naica.runtime import get_runtime
    get_runtime().stop()


@app.get("/")
async def root():
    return "OK"


@app.get("/health")
@app.get("/api/v1/health")
async def health():
    """Liveness check: lightweight process + DB stats check."""
    from naica.runtime import get_runtime
    stats = db.get_global_stats()
    rt = get_runtime().health()
    return {"status": "ok" if rt["ok"] else "degraded", "stats": stats, "runtime": rt}


@app.get("/ready")
@app.get("/api/v1/ready")
async def ready():
    """
    Readiness check (Section 21):
    - DB reachable
    - migrations up to date
    - event worker / outbox queue health
    - projection tables readable
    - vault status
    """
    from naica.events.worker import get_worker_health_snapshot
    db_reachable = False
    migrations_status: Dict[str, Any] = {"up_to_date": False}
    worker_snapshot: Dict[str, Any] = {}
    projections_readable = False
    vault_status: Dict[str, str] = {"status": "error", "reason": "implementation_error"}
    errors: List[str] = []

    try:
        with db.get_conn() as conn:
            conn.execute("SELECT 1").fetchone()
            db_reachable = True
            migrations_status = db.get_migration_status(conn)
            if db.table_exists(conn, "assurance_outbox"):
                worker_snapshot = get_worker_health_snapshot(conn)
            if db.table_exists(conn, "site_assurance_projection"):
                _ = conn.execute("SELECT COUNT(*) FROM site_assurance_projection").fetchone()[0]
                projections_readable = True
    except Exception as exc:
        errors.append(f"db_check: {exc}")

    # Lecture seule : aucune clé générée, aucun secret ni chemin dans la réponse (statut + code sûr uniquement).
    try:
        from config.vault import inspect_vault
        vault_status = inspect_vault()
    except Exception:
        vault_status = {"status": "error", "reason": "implementation_error"}

    # Politique de déploiement (lecture seule, aucun contact externe) : « IA désactivée par politique » n'est pas « IA cassée ».
    try:
        from naica.llm_client import _policy_status
        ai_policy = _policy_status()
    except Exception:
        ai_policy = {"profile": "A", "active": False, "disabled_by_policy": True, "reason": "deployment_policy"}

    from naica.runtime import get_runtime
    runtime_health = get_runtime().health()
    is_ready = bool(
        db_reachable
        and migrations_status.get("up_to_date", False)
        and projections_readable
        and runtime_health["ok"]
    )
    status_code = 200 if is_ready else 503
    return JSONResponse(
        status_code=status_code,
        content={
            "status": "ready" if is_ready else "not_ready",
            "ready": is_ready,
            "checks": {
                "db_reachable": db_reachable,
                "migrations_up_to_date": bool(migrations_status.get("up_to_date", False)),
                "applied_migrations": migrations_status.get("applied_versions", []),
                "missing_migrations": migrations_status.get("missing_versions", []),
                "projections_readable": projections_readable,
                "event_worker": worker_snapshot,
                "runtime": runtime_health,
                "vault_status": vault_status,
                "ai": ai_policy,
            },
            "errors": errors,
        },
    )



def _require_metrics_access(request: Request) -> None:
    """Protège /metrics : exige NAICA_METRICS_TOKEN si configuré, sinon une session viewer ou une requête locale/interne."""
    expected = (os.environ.get("NAICA_METRICS_TOKEN") or "").strip()
    auth_header = (request.headers.get("authorization") or "").strip()
    bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    if expected:
        if bearer and secrets.compare_digest(bearer, expected):
            return
        raise HTTPException(status_code=401, detail="Jeton Prometheus invalide ou manquant")
    # Sans NAICA_METRICS_TOKEN explicite : autorise un viewer authentifié OU Prometheus local/réseau Docker privé
    if bearer and db.get_session(bearer):
        return
    client_host = (request.client.host if request.client else "") or ""
    if client_host in ("127.0.0.1", "::1", "testclient") or client_host.startswith(("172.", "10.", "192.168.")):
        return
    raise HTTPException(status_code=401, detail="Authentification requise pour /metrics")


@app.get("/metrics")
def prometheus_metrics(request: Request):
    """Exposition Prometheus (TSDB) — scrutée par Prometheus, lue par Grafana."""
    _require_metrics_access(request)
    from fastapi.responses import PlainTextResponse
    from api.metrics_exporter import build_metrics
    return PlainTextResponse(build_metrics(), media_type="text/plain; version=0.0.4")


BASE_METRICS = [
    "naica.compliance.score",
    "naica.compliance.score.site",
    "naica.findings.count.critique",
    "naica.findings.count.haute",
    "naica.alerts.active",
    "naica.devices.unreachable",
    "naica.devices.reachable",
    "naica.cve.critical.count",
    "naica.config.drifts.count",
]


def _all_metric_names() -> List[str]:
    metrics = list(BASE_METRICS)
    try:
        for d in db.list_devices():
            metrics.append(f"naica.compliance.score.{d['hostname']}")
    except Exception:
        pass
    return metrics


@app.post("/search")
async def search(request: Request, _user: Dict[str, Any] = Depends(require_viewer)):
    """Ancien protocole SimpleJSON — liste plate des métriques."""
    return _all_metric_names()


@app.post("/metrics")
async def simplejson_metrics(request: Request, _user: Dict[str, Any] = Depends(require_viewer)):
    """
    Endpoint utilisé par simpod-json-datasource pour peupler le menu déroulant 'Metric'.
    Réponse attendue : liste de {"label": ..., "value": ...}.
    """
    return [{"label": m, "value": m} for m in _all_metric_names()]


@app.post("/metric-payload-options")
async def metric_payload_options(request: Request, _user: Dict[str, Any] = Depends(require_viewer)):
    """Options de payload pour simpod (aucune nécessaire ici)."""
    return []


def _time_range_from_body(body: Dict) -> (datetime, datetime):
    now = datetime.now()
    try:
        from_str = body.get("range", {}).get("from")
        to_str = body.get("range", {}).get("to")
        if from_str:
            from_dt = datetime.fromisoformat(from_str.replace("Z", "+00:00").replace("T", " ")[:19])
        else:
            from_dt = now - timedelta(days=7)
        if to_str:
            to_dt = datetime.fromisoformat(to_str.replace("Z", "+00:00").replace("T", " ")[:19])
        else:
            to_dt = now
    except Exception:
        from_dt = now - timedelta(days=7)
        to_dt = now
    return from_dt, to_dt


@app.post("/query")
async def query(request: Request, _user: Dict[str, Any] = Depends(require_viewer)):
    body = await request.json()
    targets = body.get("targets", [])
    from_dt, to_dt = _time_range_from_body(body)

    results = []

    for t in targets:
        target = t.get("target", "") if isinstance(t, dict) else str(t)
        data = None

        if target == "naica.compliance.score":
            # Return average score over time (simplified — one series)
            with db.get_conn() as conn:
                rows = conn.execute(
                    """
                    SELECT SUBSTR(CAST(scored_at AS TEXT), 1, 16) as t, AVG(score) as s
                    FROM compliance_scores
                    WHERE scored_at BETWEEN ? AND ?
                    GROUP BY SUBSTR(CAST(scored_at AS TEXT), 1, 16)
                    ORDER BY t
                    """,
                    (from_dt.isoformat(), to_dt.isoformat()),
                ).fetchall()
            datapoints = [[r["s"], int(datetime.fromisoformat(r["t"]).timestamp() * 1000)] for r in rows]
            results.append({"target": target, "datapoints": datapoints})

        elif target.startswith("naica.compliance.score.") and not target.endswith(".site"):
            hostname = target.split(".", 3)[-1]
            dev = db.get_device_by_hostname(hostname)
            if dev:
                hist = db.get_device_score_history(dev["id"], days=30)
                datapoints = [[h["score"], int(datetime.fromisoformat(h["time"].replace(" ", "T")).timestamp()*1000)] for h in hist]
                results.append({"target": target, "datapoints": datapoints})

        elif target == "naica.compliance.score.site":
            # One series per site (table or multiple)
            sites = db.get_latest_scores_by_site()
            for site, avg in sites.items():
                results.append({"target": f"naica.compliance.score.site.{site}", "datapoints": [[avg, int(datetime.now().timestamp()*1000)]]})

        elif target == "naica.findings.count.critique":
            count = len(db.list_active_findings(severity="CRITIQUE"))
            results.append({"target": target, "datapoints": [[count, int(datetime.now().timestamp()*1000)]]})

        elif target == "naica.findings.count.haute":
            count = len(db.list_active_findings(severity="HAUTE"))
            results.append({"target": target, "datapoints": [[count, int(datetime.now().timestamp()*1000)]]})

        elif target == "naica.alerts.active":
            count = len(db.list_active_alerts())
            results.append({"target": target, "datapoints": [[count, int(datetime.now().timestamp()*1000)]]})

        elif target == "naica.devices.unreachable":
            stats = db.get_global_stats()
            results.append({"target": target, "datapoints": [[stats["unreachable"], int(datetime.now().timestamp()*1000)]]})

        elif target == "naica.devices.reachable":
            stats = db.get_global_stats()
            results.append({"target": target, "datapoints": [[stats["reachable"], int(datetime.now().timestamp()*1000)]]})

        elif target == "naica.cve.critical.count":
            cves = db.list_active_cves(min_cvss=9.0)
            results.append({"target": target, "datapoints": [[len(cves), int(datetime.now().timestamp()*1000)]]})

        elif target == "naica.config.drifts.count":
            drifts = db.list_recent_diffs(hours=24)
            results.append({"target": target, "datapoints": [[len(drifts), int(datetime.now().timestamp()*1000)]]})

        else:
            # Unknown — return empty
            results.append({"target": target, "datapoints": []})

    return results


@app.post("/annotations")
async def annotations(request: Request, _user: Dict[str, Any] = Depends(require_viewer)):
    """Return annotations for important events (drifts, critical findings)."""
    body = await request.json()
    from_dt, to_dt = _time_range_from_body(body)

    anns = []
    drifts = db.list_recent_diffs(hours=48)
    for d in drifts:
        anns.append({
            "text": f"Config drift {d['hostname']}: {d.get('affected_sections','')}",
            "time": int(datetime.fromisoformat(d["detected_at"].replace(" ", "T")).timestamp() * 1000),
            "tags": ["config", d.get("severity", "MOYENNE")],
        })

    crits = db.list_active_findings(severity="CRITIQUE")
    for f in crits[:20]:
        anns.append({
            "text": f"{f['hostname']}: {f['rule_name']}",
            "time": int(datetime.fromisoformat(f["detected_at"].replace(" ", "T")).timestamp() * 1000) if f.get("detected_at") else int(datetime.now().timestamp()*1000),
            "tags": ["cis", "critique"],
        })

    return anns


def run_server(host: str = "0.0.0.0", port: Optional[int] = None):
    db.init_db()
    try:
        from naica.auth import ensure_default_admin
        ensure_default_admin()
    except Exception as e:
        print(f"[AUTH] init admin: {e}")
    settings = load_settings()
    port = port or int(settings.get("grafana.simpleJSON_port", 8000))
    print(f"[NAICA] Starting SimpleJSON API on {host}:{port}")
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    run_server()

"""Routes Infrastructure Assurance v4 (/api/v1/assets, /renewal-plan, /sources, /discovery, /knowledge-gaps, /evidence-conflicts).
Les endpoints historiques (/lifecycle, /cves…) sont conservés. Les réponses par défaut sont des RÉSUMÉS ; le détail est demandé
explicitement (?detail=true) — ni running-config, ni table de routage, ni table MAC complète n'est jamais renvoyée."""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from naica.database import db


def build_router(require_operator, require_admin) -> APIRouter:
    r = APIRouter()

    def _device(asset: str) -> Dict[str, Any]:
        d = db.get_device(int(asset)) if asset.isdigit() else db.get_device_by_hostname(asset)
        if not d:
            raise HTTPException(404, "Équipement inconnu")
        return d

    @r.get("/assets/{asset}/summary")
    def asset_summary(asset: str) -> Dict[str, Any]:
        """Résumé en lecture seule (état, joignabilité, score de conformité, compteurs CVE/constats) sans configuration brute."""
        d = _device(asset)
        did = d["id"]
        with db.get_conn() as conn:
            sc_row = conn.execute(
                """SELECT score, technical_score, architecture_score, system_score, coverage_pct, scored_at
                   FROM compliance_scores WHERE device_id = ? ORDER BY id DESC LIMIT 1""",
                (did,),
            ).fetchone()
            sc = dict(sc_row) if sc_row else {}

            f_rows = [
                dict(row)
                for row in conn.execute(
                    """SELECT rule_name, severity, description
                       FROM findings WHERE device_id = ? AND is_resolved = 0
                       ORDER BY CASE WHEN UPPER(severity) IN ('CRITIQUE','CRITICAL') THEN 0
                                     WHEN UPPER(severity) IN ('HAUTE','HIGH') THEN 1
                                     ELSE 2 END, id DESC""",
                    (did,),
                ).fetchall()
            ]
            c_rows = [
                dict(row)
                for row in conn.execute(
                    """SELECT cve_id, cvss_score
                       FROM cve_findings WHERE device_id = ? AND is_resolved = 0""",
                    (did,),
                ).fetchall()
            ]

        crit_findings = sum(1 for f in f_rows if str(f.get("severity") or "").upper() in ("CRITIQUE", "CRITICAL"))
        high_findings = sum(1 for f in f_rows if str(f.get("severity") or "").upper() in ("HAUTE", "HIGH"))
        crit_cves = sum(1 for c in c_rows if isinstance(c.get("cvss_score"), (int, float)) and c["cvss_score"] >= 9.0)
        latest_finding = f_rows[0] if f_rows else None

        is_online = d.get("is_online")
        reachable = d.get("reachable")
        if is_online and reachable:
            status = "online_reachable"
        elif is_online and reachable is False:
            status = "online_unreachable"
        elif is_online:
            status = "online_console_unknown"
        elif is_online is False:
            status = "offline"
        else:
            status = "unknown"

        return {
            "hostname": d["hostname"],
            "device": {
                "hostname": d["hostname"],
                "ip": d.get("ip"),
                "site": d.get("site"),
                "role": d.get("role"),
                "model": d.get("model"),
                "os_version": d.get("ios_version") or d.get("os_version"),
                "status": status,
                "is_online": is_online,
                "reachable": reachable,
                "reachability_state": d.get("reachability_state"),
                "ping_latency_ms": d.get("ping_latency_ms"),
                "last_seen": d.get("last_seen"),
                "last_observed_at": d.get("last_observed_at") or d.get("last_seen") or sc.get("scored_at"),
                "score": sc.get("score"),
                "technical_score": sc.get("technical_score"),
                "architecture_score": sc.get("architecture_score"),
                "system_score": sc.get("system_score"),
                "coverage_pct": sc.get("coverage_pct"),
            },
            "cves_count": len(c_rows),
            "critical_cves": crit_cves,
            "findings_count": len(f_rows),
            "critical_findings": crit_findings,
            "high_findings": high_findings,
            "latest_finding": latest_finding,
        }

    @r.get("/assets/{asset}/identity")
    def asset_identity(asset: str, detail: bool = Query(False)) -> Dict[str, Any]:
        from naica.assurance import service
        d = _device(asset)
        ident = service.identity_for(d)
        if ident is None:
            return {"hostname": d["hostname"], "identity": None, "reason": "aucune configuration collectée : identité inconnue"}
        if not detail:
            ident = {**ident, "components": [c for c in ident["components"] if c["kind"] in ("chassis", "stack", "module")]}
        return {"hostname": d["hostname"], "identity": ident,
                "legend": {"confirmed": "observé (ex. PID de `show inventory`)", "inferred": "déduit (ex. modèle de `show version`)",
                           "declared": "saisi dans l'inventaire", "unknown": "aucune preuve"}}

    @r.get("/assets/{asset}/lifecycle")
    def asset_lifecycle(asset: str) -> Dict[str, Any]:
        from naica.assurance import service
        d = _device(asset)
        ident = service.identity_for(d)
        if ident is None:
            return {"hostname": d["hostname"], "lifecycle": None, "reason": "identité inconnue"}
        return {"hostname": d["hostname"], "identity_state": ident["identity_state"], **service.lifecycle_view(ident),
                "note": "Chaque jalon est indépendant ; le statut est calculé, jamais stocké. Inconnu reste inconnu."}

    @r.post("/assets/{asset}/lifecycle/refresh")
    def asset_lifecycle_refresh(asset: str, _u=Depends(require_operator)) -> Dict[str, Any]:
        from naica.assurance import service
        return service.refresh_lifecycle(_device(asset))

    @r.get("/assets/{asset}/vulnerabilities")
    def asset_vulns(asset: str, applicability: Optional[str] = Query(None), detail: bool = Query(False)) -> Dict[str, Any]:
        from naica.assurance import service
        d = _device(asset)
        st = service.stored_assessment(d)
        rows = [a for a in st["applicability"] if not applicability or a["state"] == applicability]
        items = []
        for a in sorted(rows, key=lambda x: -(st["advisories"].get(x["advisory_id"], {}).get("cvss") or 0)):
            adv = st["advisories"].get(a["advisory_id"], {})
            it = {"advisory_id": a["advisory_id"], "title": adv.get("title"), "cvss": adv.get("cvss"), "vendor_severity": adv.get("vendor_severity"),
                  "cve_ids": adv.get("cve_ids", []), "applicability": a["state"], "confidence": a["confidence"],
                  "vendor_says_release_affected": bool(a["vendor_says_release_affected"]) if a["vendor_says_release_affected"] is not None else None,
                  "reasons": a["reasons"], "first_fixed": adv.get("first_fixed", []), "url": adv.get("url"), "assessed_at": a["assessed_at"]}
            if detail:
                it.update(conditions=a["conditions"], required_features=adv.get("required_features"), affected_platforms=adv.get("affected_platforms"),
                          workarounds=adv.get("workarounds"), published_at=adv.get("published_at"), affected_releases=(adv.get("affected_releases") or [])[:50])
            items.append(it)
        return {"hostname": d["hostname"], "summary": st["summary"], "items": items,
                "note": "« release affectée selon le constructeur » ≠ « équipement exposé » : voir applicability + reasons. Les avis non applicables sont conservés."}

    class RefreshBody(BaseModel):
        allow_network: bool = True

    @r.post("/assets/{asset}/vulnerabilities/refresh")
    def asset_vulns_refresh(asset: str, body: RefreshBody, _u=Depends(require_operator)) -> Dict[str, Any]:
        from naica.assurance import service
        d = _device(asset)
        res = service.assess_device(d, allow_network=body.allow_network)
        return {"hostname": d["hostname"], "summary": res.get("summary"), "provider": res.get("provider"), "stale": res.get("stale"), "error": res.get("error")}

    @r.get("/assets/{asset}/upgrade")
    def asset_upgrade(asset: str) -> Dict[str, Any]:
        from naica.assurance import service
        return service.upgrade_for(_device(asset))

    @r.get("/renewal-plan")
    def renewal_plan(site: Optional[str] = Query(None), view: str = Query("full")) -> Dict[str, Any]:
        from naica.assurance import service
        plan = service.renewal_plan(site)
        if view == "summary":
            plan["items"] = [{k: i[k] for k in ("hostname", "site", "role", "score", "score_range", "horizon", "priority_may_be_underestimated", "unknown_components")}
                             for i in plan["items"]]
        return plan

    @r.get("/sources")
    def sources() -> Dict[str, Any]:
        from naica.assurance import service
        return service.sources_status()

    class ImportRow(BaseModel):
        scope_kind: str = "product"            # product | release | family
        key: str
        end_of_sale: Optional[str] = None
        end_of_software_maintenance: Optional[str] = None
        end_of_security_support: Optional[str] = None
        last_date_of_support: Optional[str] = None
        source_label: str
        source_url: Optional[str] = None
        retrieved_at: str
        confidence: Optional[float] = None

    class ImportBody(BaseModel):
        rows: List[ImportRow]

    @r.post("/sources/lifecycle-import")
    def lifecycle_import(body: ImportBody, user=Depends(require_admin)) -> Dict[str, Any]:
        from naica.assurance import store
        n = 0
        for row in body.rows:
            if row.scope_kind not in ("product", "release", "family"):
                raise HTTPException(400, f"scope_kind invalide : {row.scope_kind}")
            dates = {k: getattr(row, k) for k in ("end_of_sale", "end_of_software_maintenance", "end_of_security_support", "last_date_of_support")}
            store.add_lifecycle_entry(row.scope_kind, row.key, dates, row.source_label, row.source_url, row.retrieved_at, row.confidence, user.get("username"))
            n += 1
        return {"imported": n}

    @r.post("/sites/{site}/discovery/recompute")
    def discovery_recompute(site: str, user=Depends(require_operator)) -> Dict[str, Any]:
        from naica.assurance import service
        from api.rest import _audit_api_action
        result = service.recompute_site_knowledge(site)
        if result is None:
            raise HTTPException(404, f"Site inconnu : {site}")
        _audit_api_action("discovery", site, "recompute", user.get("username"), new_state="CURRENT")
        return result

    @r.get("/discovery/coverage")
    def discovery_coverage(site: Optional[str] = Query(None), fresh: bool = Query(False)) -> Dict[str, Any]:
        from naica.assurance import service
        if site:
            k = service.site_knowledge(site, fresh=fresh)
            if k is None:
                raise HTTPException(404, f"Site inconnu : {site}")
            return k["coverage"] | {"site": site, "gap_summary": k["gap_summary"],
                                    "state": k["state"], "computed_at": k["computed_at"]}
        sites = sorted({(d.get("site") or "Inconnu") for d in db.list_devices()})
        out = []
        for s in sites:
            k = service.site_knowledge(s)
            if k:
                out.append({"site": s, "score": k["coverage"]["score"], "gap_summary": k["gap_summary"],
                            "state": k["state"], "computed_at": k["computed_at"],
                            "components": [{"id": c["id"], "ratio": c["ratio"]} for c in k["coverage"]["components"]]})
        observed = [s for s in out if s["state"] != "NO_DATA"]
        return {"state": ("STALE" if any(s["state"] == "STALE" for s in observed) else "CURRENT") if observed else "NO_DATA",
                "computed_at": max((s["computed_at"] for s in observed), default=None),
                "label": "Network Knowledge Coverage", "sites": out if observed else [], "accuracy_claim": False,
                "caveat": "Quantité de faits observés, pas exactitude."}

    @r.get("/knowledge-gaps")
    def knowledge_gaps(site: str = Query(...), registry: bool = Query(False), include_resolved: bool = Query(False)) -> Dict[str, Any]:
        from naica.assurance import service, store
        k = service.site_knowledge(site)
        if k is None:
            raise HTTPException(404, f"Site inconnu : {site}")
        res = {"site": site, "state": k["state"], "computed_at": k["computed_at"],
               "gaps": k["gaps"], "summary": k["gap_summary"], "note": k["note"]}
        if registry:
            res["registry"] = store.list_gaps(site, include_resolved=include_resolved)
        return res

    @r.get("/discovery/layers")
    def discovery_layers(site: str = Query(...)) -> Dict[str, Any]:
        from naica.assurance import service
        res = service.layers_status(site)
        if res is None:
            raise HTTPException(404, f"Site inconnu : {site}")
        return res

    @r.get("/evidence-conflicts")
    def evidence_conflicts(status: Optional[str] = Query("open")) -> Dict[str, Any]:
        from naica.assurance import store
        return {"items": store.list_conflicts(status=status)}

    class ConflictStatus(BaseModel):
        status: str
        note: Optional[str] = None

    @r.post("/evidence-conflicts/{cid}/status")
    def evidence_conflict_status(cid: int, body: ConflictStatus, _u=Depends(require_operator)) -> Dict[str, Any]:
        from naica.assurance import store
        if body.status not in ("open", "acknowledged", "resolved"):
            raise HTTPException(400, "statut invalide")
        if not store.set_conflict_status(cid, body.status, body.note):
            raise HTTPException(404, "conflit inconnu")
        return {"ok": True}

    # ----- découverte lecture seule + console de validation
    class SessionBody(BaseModel):
        mode: str = "dry_inventory"            # dry_inventory | read_only
        scope: Dict[str, Any]
        layers: Optional[List[int]] = None
        max_workers: int = 2
        device_timeout_s: int = 240
        command_timeout_s: int = 40

    @r.post("/discovery/sessions")
    def discovery_start(body: SessionBody, user=Depends(require_operator)) -> Dict[str, Any]:
        from naica.assurance import discovery
        opts = {"layers": body.layers, "max_workers": body.max_workers, "device_timeout_s": body.device_timeout_s, "command_timeout_s": body.command_timeout_s}
        try:
            return discovery.start_session(body.mode, body.scope, opts, user.get("username"))
        except ValueError as e:
            raise HTTPException(400, str(e))

    @r.get("/discovery/sessions")
    def discovery_list() -> Dict[str, Any]:
        from naica.assurance import store
        return {"items": store.list_sessions(30)}

    @r.get("/discovery/sessions/{sid}")
    def discovery_report(sid: str, format: str = Query("json")):
        from naica.assurance import discovery
        from naica.assurance.validation_report import render_markdown
        rep = discovery.session_report(sid)
        if rep is None:
            raise HTTPException(404, "Session inconnue")
        if format == "markdown":
            from fastapi.responses import PlainTextResponse
            return PlainTextResponse(render_markdown(rep), media_type="text/markdown; charset=utf-8")
        return rep

    @r.post("/discovery/sessions/{sid}/stop")
    def discovery_stop(sid: str, _u=Depends(require_operator)) -> Dict[str, Any]:
        from naica.assurance import discovery
        return {"stopped": discovery.stop_session(sid)}

    @r.get("/discovery/sessions/{sid}/commands")
    def discovery_commands(sid: str, hostname: Optional[str] = Query(None)) -> Dict[str, Any]:
        from naica.assurance import store
        return {"items": store.list_commands(sid, hostname)}

    return r

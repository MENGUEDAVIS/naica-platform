"""Orchestration (R4): stored watch items + inventory facts -> applicability -> relevance -> decision. No network.

Also bridges the EXISTING Cisco machinery so there is one advisory, one normalized representation, several consumers:
  psirt_advisories (PSIRT cache)    -> watch_items  (source cisco_psirt)
  advisory_applicability (assurance) -> reused as-is for Cisco assets (never re-derived here)
  lifecycle_entries (EoX/curated/export) -> watch_items (kind LIFECYCLE); lifecycle logic stays in the assurance layer.
"""
import json
import hashlib
from datetime import datetime
from typing import Any, Dict, List, Optional

from naica.watch import assess as A

_ENRICH_KINDS = ("ENRICHMENT", "EXPLOITED_VULNERABILITY")


def _ts(now: datetime) -> str:
    return now.strftime("%Y-%m-%d %H:%M:%S")


def _hash(item: Dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(item, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _upsert_item(conn, source_id: str, item: Dict[str, Any], stamp: str) -> None:
    item_id = source_id + ":" + item["external_id"]
    digest, payload = _hash(item), json.dumps(item, sort_keys=True, default=str)
    row = conn.execute("SELECT content_hash FROM watch_items WHERE id=?", (item_id,)).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO watch_items (id,source_id,external_id,kind,vendor,product_family,product_id,title,summary,published_at,updated_at,"
            "cve_ids,severity,url,content_hash,first_seen,last_seen,payload,advisory_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (item_id, source_id, item["external_id"], item["kind"], item.get("vendor"), item.get("product_family"), item.get("product_id"),
             item["title"], item.get("summary", ""), item.get("published_at"), item.get("updated_at"), json.dumps(item.get("cve_ids", [])),
             item.get("severity"), item.get("url"), digest, stamp, stamp, payload, item.get("advisory_id")))
    elif row[0] != digest:
        conn.execute("UPDATE watch_items SET title=?, summary=?, updated_at=?, cve_ids=?, severity=?, content_hash=?, last_seen=?, payload=?, advisory_id=? WHERE id=?",
                     (item["title"], item.get("summary", ""), item.get("updated_at"), json.dumps(item.get("cve_ids", [])), item.get("severity"),
                      digest, stamp, payload, item.get("advisory_id"), item_id))


def bridge_assurance(conn, stamp: str) -> Dict[str, int]:
    """Local-only import of what the assurance layer already holds. Empty caches import nothing (never invented)."""
    from naica.database import db
    tables = db.list_tables(conn)
    out = {"psirt": 0, "lifecycle": 0}
    if "psirt_advisories" in tables:
        for (payload,) in conn.execute("SELECT payload FROM psirt_advisories").fetchall():
            try:
                adv = json.loads(payload)
            except ValueError:
                continue
            factors = {"cvss": adv.get("cvss"), "fix_available": bool(adv.get("first_fixed")), "required_features": adv.get("required_features", []),
                       "feature_independent": bool(adv.get("feature_independent"))}
            _upsert_item(conn, "cisco_psirt", {
                "external_id": adv["advisory_id"], "kind": "VULNERABILITY", "vendor": "cisco", "advisory_id": adv["advisory_id"],
                "title": adv.get("title") or adv["advisory_id"], "summary": adv.get("summary", ""), "cve_ids": adv.get("cve_ids", []),
                "severity": adv.get("vendor_severity"), "url": adv.get("url"), "published_at": adv.get("published_at"),
                "updated_at": adv.get("updated_at"), "selectors": [], "factors": {k: v for k, v in factors.items() if v is not None}}, stamp)
            out["psirt"] += 1
    if "lifecycle_entries" in tables:
        for scope, key, dates in conn.execute("SELECT scope_kind, key, dates FROM lifecycle_entries ORDER BY id").fetchall():
            try:
                d = json.loads(dates) if isinstance(dates, str) else (dates or {})
            except ValueError:
                continue
            ms = {m: (d.get(m) if isinstance(d.get(m), str) else (d.get(m) or {}).get("date") if isinstance(d.get(m), dict) else None)
                  for m in ("end_of_sale", "end_of_software_maintenance", "end_of_security_support", "last_date_of_support")}
            factors = {"milestones": ms, "scope": scope}
            if scope == "family":
                factors["family_prefix"] = key
            _upsert_item(conn, "cisco_eox", {
                "external_id": "%s:%s" % (scope, key), "kind": "LIFECYCLE", "vendor": "cisco", "product_id": key, "title": "Cycle de vie " + key,
                "summary": "", "cve_ids": [], "selectors": [], "factors": factors, "advisory_id": None}, stamp)
            out["lifecycle"] += 1
    return out


def _enrichment(items: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    by_cve: Dict[str, Dict[str, Any]] = {}
    for it in items:
        if it["kind"] not in _ENRICH_KINDS:
            continue
        for cve in it["cve_ids"]:
            e = by_cve.setdefault(cve, {})
            f = it["factors"]
            if f.get("cisa_kev"):
                e["cisa_kev"], e["cisa_due_date"] = True, f.get("cisa_due_date")
            for k in ("epss_score", "epss_percentile"):
                if isinstance(f.get(k), (int, float)):
                    e[k] = max(e.get(k, 0), f[k])
            if isinstance(f.get("cvss"), (int, float)):
                e["nvd_cvss"] = max(e.get("nvd_cvss", 0), f["cvss"])
    return by_cve


def evaluate_all(conn, now: Optional[datetime] = None) -> Dict[str, Any]:
    from naica.persistence.repositories.criticality import CriticalityRepository
    now = now or datetime.now()
    stamp = _ts(now)
    bridged = bridge_assurance(conn, stamp)
    try:
        resolver = CriticalityRepository().resolver()
    except Exception:
        resolver = lambda site, host: {"value": "UNKNOWN", "source": "default"}
    assets = A.build_assets(conn, resolver)
    by_id = {a["id"]: a for a in assets}
    items = []
    for row in conn.execute("SELECT id, source_id, kind, vendor, advisory_id, severity, cve_ids, payload FROM watch_items"):
        p = json.loads(row[7])
        items.append({**p, "id": row[0], "source_id": row[1], "kind": row[2], "vendor": row[3], "advisory_id": row[4],
                      "severity": row[5], "cve_ids": json.loads(row[6]) if row[6] else []})
    enrich = _enrichment(items)
    csaf_by_advisory: Dict[str, str] = {}
    for it in items:
        if it["source_id"] == "fortinet_csaf" and it.get("advisory_id"):
            csaf_by_advisory.setdefault(it["advisory_id"], it["id"])
    from naica.database import db
    tables = db.list_tables(conn)
    adv_rows: Dict[str, List[Dict[str, Any]]] = {}
    if "advisory_applicability" in tables:
        cur = conn.execute("SELECT device_id, advisory_id, state, confidence, reasons, conditions FROM advisory_applicability")
        for r in cur.fetchall():
            adv_rows.setdefault(r[1], []).append(dict(zip(("device_id", "advisory_id", "state", "confidence", "reasons", "conditions"), r)))
    findings: Dict[str, List[Dict[str, Any]]] = {}
    for dev, cve, appl, score in conn.execute("SELECT device_id, cve_id, applicability, cvss_score FROM cve_findings WHERE COALESCE(is_resolved,0)=0"):
        findings.setdefault(cve, []).append({"device_id": dev, "applicability": appl, "cvss": score})
    fleet = {(a["vendor"], a["family"]) for a in assets if a["vendor"]}

    conn.execute("DELETE FROM watch_assessments")
    conn.execute("DELETE FROM watch_item_outcomes")
    counts = {k: 0 for k in (A.CONFIRMED, A.POSSIBLE, A.NOT_APPLICABLE, A.UNKNOWN, A.NOT_EVALUATED)}
    decisions = {"DECIDE": 0, "MONITOR": 0, "INFORM": 0}
    for it in items:
        if it["kind"] in _ENRICH_KINDS and it["kind"] == "ENRICHMENT":
            continue
        superseded = csaf_by_advisory.get(it.get("advisory_id")) if it["kind"] == "ADVISORY_DISCOVERY" else None
        if superseded:
            _outcome(conn, it, "SUPERSEDED", "Doublon de découverte : le CSAF du même bulletin fait foi.", {}, stamp, superseded)
            continue
        cves_enrich = {}
        for cve in it["cve_ids"]:
            for k, v in enrich.get(cve, {}).items():
                if k in ("epss_score", "epss_percentile", "nvd_cvss"):
                    cves_enrich[k] = max(cves_enrich.get(k, 0), v)
                else:
                    cves_enrich[k] = v
        factors = {**it["factors"], **{k: v for k, v in cves_enrich.items() if k != "nvd_cvss"}}
        if not isinstance(factors.get("cvss"), (int, float)) and "nvd_cvss" in cves_enrich:
            factors["cvss"] = cves_enrich["nvd_cvss"]
        pairs = []
        if it["kind"] == "LIFECYCLE":
            pairs = [(a, A.applicability_lifecycle(it, a), {}) for a in assets]
        elif it.get("selectors"):
            pairs = [(a, A.applicability_vendor_selectors(it, a), {}) for a in assets]
        elif it["source_id"] == "cisco_psirt":
            pairs = [(by_id[r["device_id"]], A.applicability_from_existing_engine(r), {}) for r in adv_rows.get(it.get("advisory_id"), []) if r["device_id"] in by_id]
        elif it["kind"] == "EXPLOITED_VULNERABILITY":
            for cve in it["cve_ids"]:
                # the finding's own CVSS is a fact about this CVE on this asset: used only when no other severity is known
                pairs += [(by_id[f["device_id"]], A.applicability_from_finding(f), {"cvss": f["cvss"]} if isinstance(f.get("cvss"), (int, float)) else {})
                          for f in findings.get(cve, []) if f["device_id"] in by_id]
        local = {k: 0 for k in counts}
        for asset, app, extra in pairs:
            if app is None:
                continue
            pf = {**factors, **{k: v for k, v in extra.items() if not isinstance(factors.get(k), (int, float))}}
            rel = A.relevance(it, app, asset, pf, now)
            cls, dtype = A.decide(it, app, rel, pf)
            conn.execute(
                """INSERT INTO watch_assessments (
                       item_id, device_id, applicability, confidence, match_level,
                       reasons, conditions, technical_priority, operational_priority,
                       executive_priority, business_impact, priority_factors,
                       decision_class, decision_type, evaluated_at
                   ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(item_id, device_id) DO UPDATE SET
                       applicability = excluded.applicability,
                       confidence = excluded.confidence,
                       match_level = excluded.match_level,
                       reasons = excluded.reasons,
                       conditions = excluded.conditions,
                       technical_priority = excluded.technical_priority,
                       operational_priority = excluded.operational_priority,
                       executive_priority = excluded.executive_priority,
                       business_impact = excluded.business_impact,
                       priority_factors = excluded.priority_factors,
                       decision_class = excluded.decision_class,
                       decision_type = excluded.decision_type,
                       evaluated_at = excluded.evaluated_at""",
                (it["id"], asset["id"], app["applicability"], app["confidence"], app["match_level"],
                 json.dumps(app["reasons"], ensure_ascii=False), json.dumps(app["conditions"], ensure_ascii=False),
                 rel["technical_priority"], rel["operational_priority"], rel["executive_priority"], rel["business_impact"],
                 json.dumps({"factors": rel["priority_factors"], "needs_maintenance_window": rel["needs_maintenance_window"],
                             "enrichment": {k: pf.get(k) for k in ("cisa_kev", "cisa_due_date", "epss_score", "epss_percentile", "cvss", "fix_available", "mitigation_available") if pf.get(k) is not None}},
                            ensure_ascii=False, default=str), cls, dtype, stamp),
            )
            local[app["applicability"]] += 1
            counts[app["applicability"]] += 1
            if cls in decisions:
                decisions[cls] += 1
        _outcome_for(conn, it, local, factors, fleet, stamp)
    conn.commit()
    return {"bridged": bridged, "assets": len(assets), "applicability": counts, "assessments": sum(counts.values()), "decisions": decisions}


def _outcome_for(conn, it, local, factors, fleet, stamp):
    n = sum(local.values())
    if it["kind"] == "EXPLOITED_VULNERABILITY" and not n:
        return                      # KEV entry with no asset finding: enrichment of a CVE, not a bulletin to act on
    if local[A.CONFIRMED]:
        out, text = "IMPACT", "%d équipement(s) concerné(s) (confirmé)." % local[A.CONFIRMED]
    elif local[A.POSSIBLE]:
        out, text = "POSSIBLE_IMPACT", "%d équipement(s) possiblement concerné(s) : vérification requise." % local[A.POSSIBLE]
    elif n and local[A.NOT_APPLICABLE] == n:
        out, text = "NO_IMPACT", "Aucune version observée n'est affectée (%d équipement(s) évalué(s))." % n
    elif it.get("selectors") and not any((it["vendor"], s.get("product_family")) in fleet for s in it["selectors"]):
        fams = sorted({s.get("product_family") for s in it["selectors"] if s.get("product_family")})
        out, text = "NO_IMPACT_OBSERVED", "Aucun produit de la famille %s dans l'inventaire observé (l'inventaire peut être incomplet)." % ", ".join(fams)
    elif n:
        out, text = "UNVERIFIED", "Applicabilité inconnue ou non évaluée pour %d équipement(s)." % n
    elif it["kind"] in ("ADVISORY", "ADVISORY_DISCOVERY") or not it.get("selectors"):
        out, text = "NOT_EVALUATED", "Aucune donnée structurée permettant d'évaluer l'applicabilité."
    else:
        out, text = "UNVERIFIED", "Aucun équipement évaluable."
    _outcome(conn, it, out, text, local, stamp, None)


def _outcome(conn, it, outcome, summary, local, stamp, superseded_by):
    g = lambda k: local.get(k, 0)
    conn.execute(
        """INSERT INTO watch_item_outcomes (
               item_id, outcome, summary, assets_evaluated, confirmed, possible,
               not_applicable, unknown, not_evaluated, superseded_by, evaluated_at
           ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(item_id) DO UPDATE SET
               outcome = excluded.outcome,
               summary = excluded.summary,
               assets_evaluated = excluded.assets_evaluated,
               confirmed = excluded.confirmed,
               possible = excluded.possible,
               not_applicable = excluded.not_applicable,
               unknown = excluded.unknown,
               not_evaluated = excluded.not_evaluated,
               superseded_by = excluded.superseded_by,
               evaluated_at = excluded.evaluated_at""",
        (it["id"], outcome, summary, sum(local.values()) if local else 0, g(A.CONFIRMED), g(A.POSSIBLE), g(A.NOT_APPLICABLE),
         g(A.UNKNOWN), g(A.NOT_EVALUATED), superseded_by, stamp),
    )

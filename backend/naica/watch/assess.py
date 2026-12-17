"""Watch assessment (R4): APPLICABILITY, then RELEVANCE, then DECISION. Three separate questions, never one score.

APPLICABILITY  (is OUR asset concerned?)   CONFIRMED | POSSIBLE | NOT_APPLICABLE | UNKNOWN | NOT_EVALUATED
  - UNKNOWN (a fact is missing) and NOT_EVALUATED (no assessment exists/possible) are never promoted to POSSIBLE to get a result.
  - a version match alone is never CONFIRMED when the advisory may depend on a configuration we have not evaluated:
    vendor-listed affected version + unevaluated configuration dependency = POSSIBLE.
  - KEV / EPSS / NVD only ENRICH a CVE that already has an applicability; they never create an exposure on an asset.
RELEVANCE      technical_priority, operational_priority, executive_priority, each with visible factors.
  - technical impact is not business criticality: a core switch with business criticality UNKNOWN is never executive CRITICAL.
DECISION       DECIDE | MONITOR | INFORM | NONE   (+ decision_type for DECIDE)

Everything here reads stored facts. No network, no write outside the derived watch_* tables.
"""
import json
import re
import sqlite3
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from naica.watch import versions as vs

CONFIRMED, POSSIBLE, NOT_APPLICABLE, UNKNOWN, NOT_EVALUATED = "CONFIRMED", "POSSIBLE", "NOT_APPLICABLE", "UNKNOWN", "NOT_EVALUATED"
LEVELS = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
CRITICAL_ROLES = {"core", "firewall", "distribution", "router"}


# --------------------------------------------------------------------------------------- assets
def _vendor_of(model: Optional[str]) -> Optional[str]:
    m = (model or "").upper()
    if m.startswith(("FG", "FORTIGATE", "FGT")):
        return "fortinet"
    if m.startswith(("C9", "C3", "C2", "C1", "WS-", "ISR", "ASR", "N9K", "N5K", "N3K", "ASA", "CATALYST")):
        return "cisco"
    return None


def normalize_pid(pid: Optional[str]) -> str:
    return re.sub(r"\s+", "", (pid or "").upper()).rstrip("=")


def build_assets(conn, criticality) -> List[Dict[str, Any]]:
    """Inventory facts only where actually recorded; never guessed. `criticality(site, hostname)` is the declared business value."""
    from naica.database import db
    tables = db.list_tables(conn)
    devices = [dict(r) if hasattr(r, "keys") else dict(zip(("id", "hostname", "site", "role", "model", "ios_version"), r))
               for r in conn.execute("SELECT id, hostname, site, role, model, ios_version FROM devices")]
    forti: Dict[str, str] = {}
    forti_at: Dict[str, str] = {}
    if "fortigate_snapshots" in tables:
        for host, data, at in conn.execute("SELECT hostname, data, collected_at FROM fortigate_snapshots WHERE ok=1 ORDER BY collected_at"):
            try:
                v = json.loads(data).get("version")
                if v:
                    forti[host], forti_at[host] = str(v), at
            except (ValueError, TypeError, AttributeError):
                continue
    ident: Dict[int, Dict[str, Any]] = {}
    if "asset_identity" in tables:
        for row in conn.execute("SELECT device_id, os_family, version_raw, exact_pid, pid_state FROM asset_identity"):
            ident[row[0]] = {"os_family": row[1], "version_raw": row[2], "exact_pid": row[3], "pid_state": row[4]}
    assets = []
    for d in devices:
        i = ident.get(d["id"], {})
        vendor, family, version = _vendor_of(d["model"]), None, d.get("ios_version")
        observed_at = None
        if d["hostname"] in forti:
            vendor, family, version = "fortinet", "fortios", forti[d["hostname"]]
            observed_at = forti_at.get(d["hostname"])
        elif vendor == "fortinet":
            family = "fortios"
        elif i.get("os_family"):
            vendor, family = vendor or "cisco", str(i["os_family"]).lower()
            version = i.get("version_raw") or version
        pid_confirmed = i.get("pid_state") == "confirmed" and bool(i.get("exact_pid"))
        crit = criticality(d.get("site"), d["hostname"])
        assets.append({**d, "vendor": vendor, "family": family, "version": version, "version_observed_at": observed_at,
                       "pid": i.get("exact_pid") if pid_confirmed else None, "pid_confirmed": pid_confirmed,
                       "business_criticality": crit["value"], "business_criticality_source": crit["source"]})
    return assets


# --------------------------------------------------------------------------------------- applicability
def _a(state, conf, level, reasons, conditions=None):
    return {"applicability": state, "confidence": conf, "match_level": level, "reasons": reasons, "conditions": conditions or []}


def applicability_vendor_selectors(item: Dict[str, Any], asset: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Fortinet-style advisories with structured affected/not-affected versions. None = asset out of scope for this item."""
    selectors = item.get("selectors") or []
    fams = {s.get("product_family") for s in selectors}
    if asset.get("vendor") != item.get("vendor") or asset.get("family") not in fams:
        return None
    ver = asset.get("version")
    cond = [{"name": "product_family", "status": "met", "evidence": "%s / %s" % (asset["vendor"], asset["family"])}]
    for na in (item.get("factors") or {}).get("known_not_affected", []):
        if na.get("product_family") == asset["family"] and vs.in_spec(ver, na) is True:
            return _a(NOT_APPLICABLE, 0.95, "VENDOR_VERSION",
                      [{"code": "VENDOR_LISTS_NOT_AFFECTED", "text": "Le constructeur liste la version %s comme non affectée." % ver}],
                      cond + [{"name": "version", "status": "unmet", "evidence": "version listée non affectée"}])
    if vs.parse_version(ver) is None:
        return _a(UNKNOWN, 0.2, "VENDOR_VERSION", [{"code": "VERSION_UNKNOWN", "text": "Version installée absente ou illisible."}],
                  cond + [{"name": "version", "status": "unknown", "evidence": "aucune version observée"}])
    fam_sel = [s for s in selectors if s.get("product_family") == asset["family"]]
    results = [vs.in_spec(ver, s) for s in fam_sel]
    unresolved = (item.get("factors") or {}).get("unresolved_product_ids") or []
    seen_at = asset.get("version_observed_at")
    stale = [{"code": "VERSION_OBSERVATION_AGE", "text": "Version observée le %s : à reconfirmer par une collecte récente avant toute action." % seen_at}] if seen_at else []
    if any(r is True for r in results):
        hit = next(s for s, r in zip(fam_sel, results) if r is True)
        return _a(POSSIBLE, 0.6, "VENDOR_VERSION",
                  [{"code": "VERSION_IN_AFFECTED_RANGE", "text": "La version %s est dans une plage listée affectée (%s)." % (ver, hit.get("basis"))}] + stale + [
                   {"code": "CONFIG_DEPENDENCY_NOT_EVALUATED",
                    "text": "L'exposition peut dépendre d'une configuration non évaluée : une version affectée ne suffit pas à confirmer."}],
                  cond + [{"name": "version", "status": "met", "evidence": "%s dans la plage listée" % ver},
                          {"name": "configuration", "status": "unknown", "evidence": "dépendance de configuration non évaluée"}])
    if unresolved or any(r is None for r in results):
        return _a(UNKNOWN, 0.3, "VENDOR_VERSION", [{"code": "AFFECTED_LIST_INCOMPLETE", "text": "Des produits affectés n'ont pas pu être résolus en versions."}],
                  cond + [{"name": "version", "status": "unknown", "evidence": "liste affectée incomplète"}])
    return _a(NOT_APPLICABLE, 0.8, "VENDOR_VERSION",
              [{"code": "VERSION_OUTSIDE_AFFECTED_RANGES", "text": "La version %s n'appartient à aucune plage listée affectée." % ver}],
              cond + [{"name": "version", "status": "unmet", "evidence": "hors plages affectées"}])


def applicability_lifecycle(item: Dict[str, Any], asset: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Exact PID first; weaker, distinctly labelled levels after. Never vendor-wide ("Catalyst 2960" != "all Catalyst")."""
    pid = normalize_pid(item.get("product_id"))
    if not pid:
        return None
    if asset.get("pid_confirmed") and asset.get("pid") == item.get("product_id"):
        return _a(CONFIRMED, 0.95, "EXACT_PID", [{"code": "EXACT_PID", "text": "PID confirmé identique : %s" % pid}])
    if asset.get("pid_confirmed") and normalize_pid(asset["pid"]) == pid:
        return _a(POSSIBLE, 0.8, "NORMALIZED_PID", [{"code": "NORMALIZED_PID", "text": "PID identique après normalisation (casse/« = »)."}])
    if normalize_pid(asset.get("model")) == pid:
        return _a(POSSIBLE, 0.6, "MODEL_DECLARED",
                  [{"code": "MODEL_DECLARED", "text": "Le modèle inventorié correspond, mais le PID n'est pas confirmé par l'équipement."}])
    prefix = normalize_pid((item.get("factors") or {}).get("family_prefix"))
    if prefix and normalize_pid(asset.get("pid") or asset.get("model")).startswith(prefix):
        return _a(POSSIBLE, 0.4, "FAMILY", [{"code": "FAMILY_LEVEL", "text": "Correspondance au niveau famille (%s), pas propre à cet équipement." % prefix}])
    return None


_STATE_MAP = {"confirmed": CONFIRMED, "possible": POSSIBLE, "not_applicable": NOT_APPLICABLE, "unknown": UNKNOWN}


def applicability_from_existing_engine(row: Dict[str, Any]) -> Dict[str, Any]:
    """Cisco: the assurance engine (assess_applicability) already evaluated version train, platform and features."""
    def j(v):
        try:
            return json.loads(v) if isinstance(v, str) else (v or [])
        except ValueError:
            return []
    return _a(_STATE_MAP.get(str(row.get("state")).lower(), UNKNOWN), row.get("confidence"), "ASSURANCE_ENGINE",
              j(row.get("reasons")), j(row.get("conditions")))


def applicability_from_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    st = str(finding.get("applicability") or "").lower()
    if st in _STATE_MAP:
        return _a(_STATE_MAP[st], 0.7, "CVE_FINDING", [{"code": "FINDING_ASSESSED", "text": "Applicabilité évaluée sur le constat : %s." % st}])
    return _a(NOT_EVALUATED, None, "CVE_FINDING",
              [{"code": "FINDING_NOT_ASSESSED", "text": "Constat hérité sans évaluation d'applicabilité : sa seule présence ne prouve pas l'exposition."}])


# --------------------------------------------------------------------------------------- relevance
def _lvl(i: int) -> str:
    return LEVELS[max(0, min(i, len(LEVELS) - 1))]


def _severity_level(factors: Dict[str, Any], vendor_severity: Optional[str]) -> Tuple[Optional[int], str]:
    cvss = factors.get("cvss")
    if isinstance(cvss, (int, float)):
        return (4 if cvss >= 9 else 3 if cvss >= 7 else 2 if cvss >= 4 else 1), "cvss=%s" % cvss
    sev = (vendor_severity or "").strip().lower()
    mapping = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    return (mapping[sev], "vendor_severity=%s" % sev) if sev in mapping else (None, "severity_unknown")


def relevance(item: Dict[str, Any], app: Dict[str, Any], asset: Dict[str, Any], factors: Dict[str, Any],
              now: datetime) -> Dict[str, Any]:
    state, trail = app["applicability"], []
    if item["kind"] == "LIFECYCLE":
        base, why = _lifecycle_level(factors, now)
        trail.append({"factor": "lifecycle", "value": why, "effect": "base=" + _lvl(base)})
        tech = _lvl(base) if state in (CONFIRMED, POSSIBLE) else ("NONE" if state == NOT_APPLICABLE else "UNASSESSED")
        if state == POSSIBLE and tech == "CRITICAL":
            tech = "HIGH"
    elif state == NOT_APPLICABLE:
        tech = "NONE"
        trail.append({"factor": "applicability", "value": state, "effect": "no technical priority"})
    elif state in (UNKNOWN, NOT_EVALUATED):
        tech = "UNASSESSED"
        trail.append({"factor": "applicability", "value": state, "effect": "unassessed: priority withheld, not invented"})
    else:
        sev, sev_note = _severity_level(factors, item.get("severity"))
        trail.append({"factor": "severity", "value": sev_note, "effect": "base=%s" % (_lvl(sev) if sev else "MEDIUM (unknown severity)")})
        idx = sev if sev else 2
        trail.append({"factor": "applicability", "value": state, "effect": "confirmed may reach CRITICAL; possible is capped at HIGH"})
        if factors.get("cisa_kev"):
            idx += 1
            trail.append({"factor": "cisa_kev", "value": True, "effect": "+1 (known exploited)"})
        pct, score = factors.get("epss_percentile"), factors.get("epss_score")
        if (isinstance(pct, (int, float)) and pct >= 0.9) or (pct is None and isinstance(score, (int, float)) and score >= 0.5):
            idx += 1
            trail.append({"factor": "epss", "value": "percentile=%s score=%s" % (pct, score), "effect": "+1 (high exploitation likelihood)"})
        idx = min(idx, 4 if state == CONFIRMED else 3)
        tech = _lvl(idx)
    role_critical = (asset.get("role") or "") in CRITICAL_ROLES
    maintenance = bool(factors.get("fix_available")) and role_critical
    oper = tech
    trail.append({"factor": "asset_role", "value": asset.get("role"), "effect": "critical network role" if role_critical else "standard role"})
    if tech in ("UNASSESSED", "NONE"):
        exec_p = tech
    else:
        e = LEVELS.index(tech)
        if not role_critical:
            e -= 1
            trail.append({"factor": "executive", "value": "role not critical", "effect": "-1"})
        bc = asset.get("business_criticality", "UNKNOWN")
        if bc in ("CRITICAL", "HIGH") and role_critical:
            e += 1
            trail.append({"factor": "business_criticality", "value": bc, "effect": "+1"})
        elif bc in ("LOW", "MEDIUM"):
            drop = 2 if bc == "LOW" else 1       # a declared "low" is a human decision and must weigh more than ignorance
            e -= drop
            trail.append({"factor": "business_criticality", "value": bc, "effect": "-%d" % drop})
        elif bc == "UNKNOWN":
            if e > LEVELS.index("HIGH"):
                e = LEVELS.index("HIGH")
            trail.append({"factor": "business_criticality", "value": "UNKNOWN", "effect": "executive priority capped at HIGH; business impact not invented"})
        exec_p = _lvl(max(e, 1))
    return {"technical_priority": tech, "operational_priority": oper, "executive_priority": exec_p,
            "business_impact": asset.get("business_criticality", "UNKNOWN"), "needs_maintenance_window": maintenance,
            "priority_factors": trail}


def _lifecycle_level(factors: Dict[str, Any], now: datetime) -> Tuple[int, str]:
    ms = factors.get("milestones") or {}
    for key in ("end_of_security_support", "last_date_of_support"):
        raw = ms.get(key)
        if raw:
            try:
                due = datetime.fromisoformat(str(raw)[:10])
            except ValueError:
                continue
            if due <= now:
                return 3, "%s=%s (passed)" % (key, raw[:10])
            if due <= now + timedelta(days=365):
                return 2, "%s=%s (within 12 months)" % (key, raw[:10])
            return 1, "%s=%s (later than 12 months)" % (key, raw[:10])
    return 1, "no support-end date known"


def decide(item: Dict[str, Any], app: Dict[str, Any], rel: Dict[str, Any], factors: Dict[str, Any]) -> Tuple[str, Optional[str]]:
    state, exec_p, tech = app["applicability"], rel["executive_priority"], rel["technical_priority"]
    if state == NOT_APPLICABLE:
        return "NONE", None
    if item["kind"] == "LIFECYCLE":
        if state == CONFIRMED and exec_p in ("HIGH", "CRITICAL"):
            return "DECIDE", "RENEWAL_PLANNING"
        return ("MONITOR", None) if state in (CONFIRMED, POSSIBLE) and tech not in ("NONE", "LOW") else ("NONE", None)
    if state == CONFIRMED and exec_p in ("HIGH", "CRITICAL"):
        return "DECIDE", ("MAINTENANCE_WINDOW" if factors.get("fix_available") else "MITIGATE_OR_ACCEPT")
    if state == POSSIBLE and (factors.get("cisa_kev") or tech in ("HIGH", "CRITICAL")):
        return "MONITOR", None            # verification incomplete: an operator must verify before the DSI is asked to decide
    if state in (UNKNOWN, NOT_EVALUATED) and factors.get("cisa_kev"):
        return "MONITOR", None
    return "NONE", None

"""Watch Intelligence pipeline (R4): fetch -> parse -> store -> match -> relevance.

Rules:
  - everything here is WRITE-side. HTTP GET routes only read stored rows (see api/watch_routes.py).
  - network access exists for four PUBLIC sources only, on an explicit host allowlist, bounded in size and time,
    never from a GET handler and never for a source whose `enabled` flag is 0 (default).
  - a parse failure never touches stored items: the run is journaled FAILED and the source is marked failed.
  - matching is conservative and explainable: a vendor name alone never creates a match.
"""
import hashlib
import json
import os
import sqlite3
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlencode, urlparse

from naica.watch import parsers

PUBLIC_FETCH_HOSTS = {
    "cisa_kev": {"www.cisa.gov"},
    "first_epss": {"api.first.org"},
    "fortinet_rss": {"filestore.fortinet.com"},
    "fortinet_csaf": {"filestore.fortinet.com"},
    "nvd": {"services.nvd.nist.gov"},
}
MAX_FETCH_BYTES = parsers.MAX_BYTES
FETCH_TIMEOUT_S = 30
EPSS_BATCH = 100


class WatchError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _ts(now: Optional[datetime] = None) -> str:
    return (now or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")


def _hash(item: Dict[str, Any]) -> str:
    volatile = {"last_seen"}
    body = {k: v for k, v in item.items() if k not in volatile}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- sources
def list_sources(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    cur = conn.execute("SELECT * FROM watch_sources ORDER BY id")
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def set_source_enabled(conn: sqlite3.Connection, source_id: str, enabled: bool) -> None:
    cur = conn.execute("UPDATE watch_sources SET enabled=? WHERE id=?", (1 if enabled else 0, source_id))
    if cur.rowcount == 0:
        raise WatchError("unknown_source")
    conn.commit()


# --------------------------------------------------------------------------- ingest
def ingest(conn: sqlite3.Connection, source_id: str, payload: Any, *, mode: str, actor: str,
           context: Optional[Dict[str, Any]] = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Parse and store one payload atomically. Returns the run record."""
    started = _ts(now)
    run_id = uuid.uuid4().hex
    if not conn.execute("SELECT 1 FROM watch_sources WHERE id=?", (source_id,)).fetchone():
        raise WatchError("unknown_source")
    try:
        items = parsers.parse(source_id, payload, context)
    except parsers.InvalidFeed as exc:
        code = str(exc)
        conn.execute("INSERT INTO watch_runs (id,source_id,started_at,finished_at,status,items_count,matches_count,mode,error_code,actor)"
                     " VALUES (?,?,?,?,?,?,?,?,?,?)", (run_id, source_id, started, _ts(now), "FAILED", 0, 0, mode, code, actor))
        conn.execute("UPDATE watch_sources SET last_failure=?, last_error=? WHERE id=?", (started, code, source_id))
        conn.commit()
        return {"run_id": run_id, "status": "FAILED", "error_code": code, "items": 0, "new": 0, "changed": 0}
    new = changed = 0
    newest = None
    try:
        for item in items:
            item_id = source_id + ":" + item["external_id"]
            digest = _hash(item)
            row = conn.execute("SELECT content_hash FROM watch_items WHERE id=?", (item_id,)).fetchone()
            payload_json = json.dumps(item, sort_keys=True, default=str)
            if row is None:
                new += 1
                conn.execute(
                    "INSERT INTO watch_items (id,source_id,external_id,kind,vendor,product_family,product_id,title,summary,"
                    "published_at,updated_at,cve_ids,severity,url,content_hash,first_seen,last_seen,payload,advisory_id) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (item_id, source_id, item["external_id"], item["kind"], item.get("vendor"), item.get("product_family"),
                     item.get("product_id"), item["title"], item["summary"], item["published_at"], item["updated_at"],
                     json.dumps(item["cve_ids"]), item.get("severity"), item.get("url"), digest, started, started, payload_json, item.get("advisory_id")))
            elif row[0] != digest:
                changed += 1
                conn.execute(
                    "UPDATE watch_items SET kind=?,vendor=?,product_family=?,product_id=?,title=?,summary=?,published_at=?,"
                    "updated_at=?,cve_ids=?,severity=?,url=?,content_hash=?,last_seen=?,payload=?,advisory_id=? WHERE id=?",
                    (item["kind"], item.get("vendor"), item.get("product_family"), item.get("product_id"), item["title"],
                     item["summary"], item["published_at"], item["updated_at"], json.dumps(item["cve_ids"]),
                     item.get("severity"), item.get("url"), digest, started, payload_json, item.get("advisory_id"), item_id))
            else:
                conn.execute("UPDATE watch_items SET last_seen=? WHERE id=?", (started, item_id))
            stamp = item.get("updated_at") or item.get("published_at")
            if stamp and (newest is None or stamp > newest):
                newest = stamp
        conn.execute("INSERT INTO watch_runs (id,source_id,started_at,finished_at,status,items_count,matches_count,mode,error_code,actor)"
                     " VALUES (?,?,?,?,?,?,?,?,?,?)", (run_id, source_id, started, _ts(now), "OK", len(items), 0, mode, None, actor))
        conn.execute("UPDATE watch_sources SET last_success=?, last_error=NULL, last_item_date=COALESCE(?,last_item_date) WHERE id=?",
                     (started, newest, source_id))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return {"run_id": run_id, "status": "OK", "error_code": None, "items": len(items), "new": new, "changed": changed}


# --------------------------------------------------------------------------- public fetch
def fetch_public(source_id: str, *, http: Optional[Callable[..., Any]] = None, cves: Optional[List[str]] = None) -> Any:
    """Explicit read-only HTTP GET of a public feed. Raises WatchError on any policy violation."""
    hosts = PUBLIC_FETCH_HOSTS.get(source_id)
    if not hosts:
        raise WatchError("source_not_publicly_fetchable")
    if http is None:
        import requests
        http = requests.get
    from naica.watch.schema import SOURCES
    base = SOURCES[source_id]["url"]
    urls = [base]
    if source_id == "first_epss":
        wanted = sorted({c for c in (cves or []) if isinstance(c, str)})
        if not wanted:
            raise WatchError("epss_requires_cve_list")  # never download the full catalogue blindly
        urls = [base + "?cve=" + ",".join(wanted[i:i + EPSS_BATCH]) for i in range(0, len(wanted), EPSS_BATCH)]
    bodies = []
    for url in urls:
        if urlparse(url).hostname not in hosts or urlparse(url).scheme != "https":
            raise WatchError("host_not_allowed")
        resp = http(url, timeout=FETCH_TIMEOUT_S, allow_redirects=False, stream=True,
                    headers={"User-Agent": "NAICA-watch/1 (read-only)"})
        if resp.status_code != 200:
            raise WatchError("http_" + str(resp.status_code))
        size = 0
        chunks = []
        for chunk in resp.iter_content(65536):
            size += len(chunk)
            if size > MAX_FETCH_BYTES:
                raise WatchError("feed_too_large")
            chunks.append(chunk)
        bodies.append(b"".join(chunks))
    if source_id == "first_epss":
        merged = {"data": []}
        for body in bodies:
            try:
                merged["data"].extend(json.loads(body.decode("utf-8-sig")).get("data", []))
            except (ValueError, AttributeError):
                raise WatchError("epss_invalid_json")
        return merged
    return bodies[0]


def _bounded_get(url: str, hosts, http: Callable[..., Any]) -> bytes:
    if urlparse(url).hostname not in hosts or urlparse(url).scheme != "https":
        raise WatchError("host_not_allowed")
    resp = http(url, timeout=FETCH_TIMEOUT_S, allow_redirects=False, stream=True, headers={"User-Agent": "NAICA-watch/1 (read-only)"})
    if resp.status_code != 200:
        raise WatchError("http_" + str(resp.status_code))
    size, chunks = 0, []
    for chunk in resp.iter_content(65536):
        size += len(chunk)
        if size > MAX_FETCH_BYTES:
            raise WatchError("feed_too_large")
        chunks.append(chunk)
    return b"".join(chunks)


def refresh_fortinet(conn, *, actor: str, http: Optional[Callable[..., Any]] = None, limit: int = 60,
                     pause_s: float = 0.25, still_held: Callable[[], bool] = lambda: True) -> Dict[str, Any]:
    """RSS = discovery, CSAF = structured detail (same advisory id). One run per document: a bad document is journaled and skipped.
    Documents already stored with the same last-update stamp are not fetched again."""
    import time
    if http is None:
        import requests
        http = requests.get
    out = {"rss": None, "csaf_fetched": 0, "csaf_skipped_unchanged": 0, "csaf_failed": 0, "stopped": None}
    rss = ingest(conn, "fortinet_rss", _bounded_get(SOURCES_URL_RSS, PUBLIC_FETCH_HOSTS["fortinet_rss"], http), mode="EXPLICIT_FETCH", actor=actor)
    out["rss"] = rss
    if rss["status"] != "OK":
        return out
    rows = conn.execute("SELECT payload FROM watch_items WHERE source_id='fortinet_rss' ORDER BY published_at DESC").fetchall()
    known = {r[0]: r[1] for r in conn.execute("SELECT advisory_id, MAX(updated_at) FROM watch_items WHERE source_id='fortinet_csaf' GROUP BY advisory_id")}
    for (payload,) in rows[:limit]:
        item = json.loads(payload)
        url = (item.get("factors") or {}).get("csaf_url")
        if not url:
            continue
        if not still_held():
            out["stopped"] = "LEASE_LOST"
            break
        if item.get("advisory_id") in known and known[item["advisory_id"]]:
            out["csaf_skipped_unchanged"] += 1
            continue
        try:
            body = _bounded_get(url, PUBLIC_FETCH_HOSTS["fortinet_csaf"], http)
        except WatchError:
            out["csaf_failed"] += 1
            continue
        run = ingest(conn, "fortinet_csaf", body, mode="EXPLICIT_FETCH", actor=actor)
        out["csaf_fetched" if run["status"] == "OK" else "csaf_failed"] += 1
        time.sleep(pause_s)
    return out


SOURCES_URL_RSS = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_MAX_CVES_PER_RUN = 50


def _resolve_nvd_api_key(api_key: Optional[str] = None) -> str:
    if api_key is not None:
        return api_key.strip()
    env_key = (os.environ.get("NAICA_NVD_API_KEY") or "").strip()
    if env_key:
        return env_key
    try:
        from naica.connectors.base import get_connector_config, resolve_secret
        cfg = get_connector_config("nvd")
        return resolve_secret(cfg.get("api_key"), fallback_vault_key="nvd_api_key")
    except Exception:
        return ""


def fetch_nvd_cves(
    cves: Optional[List[str]] = None,
    days_back: int = 7,
    api_key: Optional[str] = None,
    http: Optional[Callable[..., Any]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """Client NVD API v2.0 (lecture seule, limité à services.nvd.nist.gov, respect du rate-limit).

    Rate-limit NVD officiel :
      - Avec clé API (`apiKey` header) : 50 req / 30 s -> pause >= 0.7 s
      - Sans clé API : 5 req / 30 s -> pause >= 6.0 s
    """
    if http is None and "PYTEST_CURRENT_TEST" in os.environ and not os.environ.get("NAICA_ALLOW_TEST_NETWORK"):
        raise WatchError("network_forbidden_in_test")

    if http is None:
        import requests
        http = requests.get

    resolved_key = _resolve_nvd_api_key(api_key)
    pause_s = 0.7 if resolved_key else 6.0
    headers = {"User-Agent": "NAICA-watch/1 (read-only)"}
    if resolved_key:
        headers["apiKey"] = resolved_key

    hosts = PUBLIC_FETCH_HOSTS["nvd"]
    urls: List[str] = []
    if cves:
        cleaned = sorted({c.strip().upper() for c in cves if isinstance(c, str) and parsers.CVE.fullmatch(c.strip().upper())})
        for cve_id in cleaned[:NVD_MAX_CVES_PER_RUN]:
            urls.append(f"{NVD_API_URL}?{urlencode({'cveId': cve_id})}")
    else:
        window_days = max(1, min(int(days_back or 7), 120))
        end_dt = datetime.now(timezone.utc)
        start_dt = end_dt - timedelta(days=window_days)
        qs = urlencode({
            "pubStartDate": start_dt.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate": end_dt.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": 200,
        })
        urls.append(f"{NVD_API_URL}?{qs}")

    merged_vulns: List[Dict[str, Any]] = []
    seen_ids = set()
    for idx, url in enumerate(urls):
        parsed = urlparse(url)
        if parsed.hostname not in hosts or parsed.scheme != "https":
            raise WatchError("host_not_allowed")
        resp = http(url, timeout=FETCH_TIMEOUT_S, allow_redirects=False, stream=True, headers=headers)
        if resp.status_code != 200:
            raise WatchError("http_" + str(resp.status_code))
        size, chunks = 0, []
        if hasattr(resp, "iter_content"):
            for chunk in resp.iter_content(65536):
                size += len(chunk)
                if size > MAX_FETCH_BYTES:
                    raise WatchError("feed_too_large")
                chunks.append(chunk)
            raw = b"".join(chunks)
            try:
                doc = json.loads(raw.decode("utf-8-sig"))
            except (ValueError, UnicodeError):
                raise WatchError("nvd_invalid_json")
        else:
            try:
                doc = resp.json()
            except Exception:
                raise WatchError("nvd_invalid_json")

        vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else None
        if isinstance(vulns, list):
            for entry in vulns:
                cve_id = ((entry.get("cve") or {}).get("id") if isinstance(entry, dict) else None)
                if cve_id and cve_id not in seen_ids:
                    seen_ids.add(cve_id)
                    merged_vulns.append(entry)

        if idx + 1 < len(urls):
            sleep_fn(pause_s)

    return {"vulnerabilities": merged_vulns}


# --------------------------------------------------------------------------- assessment
def evaluate(conn: sqlite3.Connection, *, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Applicability -> relevance -> decision from stored items and inventory. No network. See naica.watch.evaluate."""
    from naica.watch.evaluate import evaluate_all
    return evaluate_all(conn, now)


# --------------------------------------------------------------------------- read side (never writes)
def read_overview(conn: sqlite3.Connection) -> Dict[str, Any]:
    from naica.database import db
    names = db.list_tables(conn)
    if "watch_sources" not in names or "watch_assessments" not in names:
        return {"state": "NO_DATA", "reason": "DATABASE_SCHEMA_NOT_READY", "sources": [], "assessments": []}
    sources = list_sources(conn)
    n_items = conn.execute("SELECT COUNT(*) FROM watch_items").fetchone()[0]
    rows = conn.execute(
        "SELECT a.item_id, a.device_id, d.hostname, a.applicability, a.match_level, a.technical_priority, a.executive_priority, "
        "a.decision_class, a.decision_type, i.title, i.url FROM watch_assessments a JOIN watch_items i ON i.id=a.item_id "
        "LEFT JOIN devices d ON d.id=a.device_id ORDER BY CASE a.decision_class WHEN 'DECIDE' THEN 0 WHEN 'MONITOR' THEN 1 ELSE 2 END, "
        "a.item_id LIMIT 500").fetchall()
    keys = ("item_id", "device_id", "hostname", "applicability", "match_level", "technical_priority", "executive_priority", "decision_class",
            "decision_type", "title", "url")
    return {"state": "OK" if n_items else "NO_DATA", "items": n_items, "sources": sources,
            "assessments": [dict(zip(keys, r)) for r in rows]}


def _group(rows, items, limit):
    out = {}
    for r in rows:
        g = out.setdefault(r["item_id"], {"item_id": r["item_id"], "assets": [], "applicability": {}, "technical_priority": "NONE",
                                          "executive_priority": "NONE", "decision_class": "NONE", "decision_type": None, "kev": False,
                                          "epss_score": None})
        g["assets"].append(r["hostname"])
        g["applicability"][r["applicability"]] = g["applicability"].get(r["applicability"], 0) + 1
        order = ["NONE", "UNASSESSED", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        for key in ("technical_priority", "executive_priority"):
            if order.index(r[key]) > order.index(g[key]):
                g[key] = r[key]
        rank = {"NONE": 0, "MONITOR": 1, "DECIDE": 2}
        if rank.get(r["decision_class"], 0) > rank[g["decision_class"]]:
            g["decision_class"], g["decision_type"] = r["decision_class"], r["decision_type"]
        try:
            enr = json.loads(r["priority_factors"]).get("enrichment", {})
        except (ValueError, TypeError):
            enr = {}
        g["kev"] = g["kev"] or bool(enr.get("cisa_kev"))
        if isinstance(enr.get("epss_score"), (int, float)):
            g["epss_score"] = max(g["epss_score"] or 0, enr["epss_score"])
    rows_out = []
    for g in out.values():
        it = items.get(g["item_id"], {})
        g.update({"title": it.get("title"), "vendor": it.get("vendor"), "source": it.get("source_id"), "advisory_id": it.get("advisory_id"),
                  "cve_ids": it.get("cve_ids", [])[:5], "severity": it.get("severity"), "cvss": it.get("cvss"), "url": it.get("url"),
                  "published_at": it.get("published_at"), "updated_at": it.get("updated_at"), "assets_count": len(g["assets"]), "assets": g["assets"][:10]})
        rows_out.append(g)
    rows_out.sort(key=lambda g: (-["NONE", "UNASSESSED", "LOW", "MEDIUM", "HIGH", "CRITICAL"].index(g["technical_priority"]), -(g["cvss"] or 0), g["item_id"]))
    return {"total": len(rows_out), "rows": rows_out[:limit]}


def read_workspace(conn: sqlite3.Connection, limit: int = 100, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Operator view (read-only): Relevant / To review / Not applicable / Sources / Ingestion health."""
    from naica.database import db
    now = now or datetime.now()
    names = db.list_tables(conn)
    if "watch_assessments" not in names or "watch_item_outcomes" not in names:
        return {"state": "NO_DATA", "reason": "DATABASE_SCHEMA_NOT_READY"}
    items = {}
    for row in conn.execute("SELECT id, source_id, vendor, advisory_id, title, url, severity, cve_ids, published_at, updated_at, payload FROM watch_items"):
        p = json.loads(row[10])
        items[row[0]] = {"source_id": row[1], "vendor": row[2], "advisory_id": row[3], "title": row[4], "url": row[5], "severity": row[6],
                         "cve_ids": json.loads(row[7]) if row[7] else [], "published_at": row[8], "updated_at": row[9],
                         "cvss": (p.get("factors") or {}).get("cvss")}
    cur = conn.execute("SELECT a.item_id, d.hostname, a.applicability, a.technical_priority, a.executive_priority, a.decision_class, a.decision_type, "
                       "a.priority_factors FROM watch_assessments a LEFT JOIN devices d ON d.id=a.device_id")
    keys = ("item_id", "hostname", "applicability", "technical_priority", "executive_priority", "decision_class", "decision_type", "priority_factors")
    rows = [dict(zip(keys, r)) for r in cur.fetchall()]
    relevant = _group([r for r in rows if r["applicability"] in ("CONFIRMED", "POSSIBLE")], items, limit)
    review = _group([r for r in rows if r["applicability"] in ("UNKNOWN", "NOT_EVALUATED")], items, limit)
    na_items = _group([r for r in rows if r["applicability"] == "NOT_APPLICABLE"], items, limit)
    outcomes = [dict(zip(("item_id", "outcome", "summary"), r)) for r in conn.execute(
        "SELECT item_id, outcome, summary FROM watch_item_outcomes WHERE outcome IN ('NO_IMPACT','NO_IMPACT_OBSERVED')")]
    not_applicable = {"total": len(outcomes), "rows": [{**o, "title": items.get(o["item_id"], {}).get("title"), "advisory_id": items.get(o["item_id"], {}).get("advisory_id"),
                                                         "cvss": items.get(o["item_id"], {}).get("cvss"), "url": items.get(o["item_id"], {}).get("url"),
                                                         "published_at": items.get(o["item_id"], {}).get("published_at")} for o in outcomes[:limit]],
                      "assessed_not_applicable_assets": na_items["total"]}
    sources, health = list_sources(conn), []
    for src in sources:
        counts = {r[0]: r[1] for r in conn.execute("SELECT status, COUNT(*) FROM watch_runs WHERE source_id=? AND started_at >= ? GROUP BY status",
                                                   (src["id"], (now - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")))}
        last = src.get("last_success")
        if not src.get("enabled"):
            fresh = "DISABLED"
        elif not last:
            fresh = "NEVER_SUCCEEDED"
        else:
            age_h = (now - datetime.strptime(last[:19], "%Y-%m-%d %H:%M:%S")).total_seconds() / 3600
            fresh = "FRESH" if age_h <= src["ttl_hours"] else "STALE"
        health.append({"source": src["id"], "mode": src["mode"], "enabled": bool(src["enabled"]), "freshness": fresh, "ttl_hours": src["ttl_hours"],
                       "last_success": last, "last_failure": src.get("last_failure"), "last_error": src.get("last_error"),
                       "runs_ok_7d": counts.get("OK", 0), "runs_failed_7d": counts.get("FAILED", 0),
                       "items": conn.execute("SELECT COUNT(*) FROM watch_items WHERE source_id=?", (src["id"],)).fetchone()[0]})
    return {"state": "OK" if items else "NO_DATA", "generated_at": now.strftime("%Y-%m-%d %H:%M:%S"), "relevant": relevant, "to_review": review,
            "not_applicable": not_applicable, "sources": sources, "ingestion_health": health}

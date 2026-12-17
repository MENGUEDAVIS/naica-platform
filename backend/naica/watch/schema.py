"""Watch schema, applied by the normal database migration runner only."""
import json

SOURCES = {
    "cisco_psirt": {"source_type": "JSON", "url": "https://apix.cisco.com/security/advisories/v2/", "ttl_hours": 24, "mode": "STORED_CACHE_IMPORT"},
    "cisco_eox": {"source_type": "JSON", "url": "https://apix.cisco.com/supporttools/eox/rest/5/", "ttl_hours": 168, "mode": "STORED_CACHE_IMPORT"},
    "fortinet_csaf": {"source_type": "CSAF", "url": "https://www.fortiguard.com/psirt", "ttl_hours": 24, "mode": "OFFLINE_IMPORT"},
    "fortinet_rss": {"source_type": "RSS", "url": "https://filestore.fortinet.com/fortiguard/rss/ir.xml", "ttl_hours": 24, "mode": "EXPLICIT_FETCH"},
    "cisa_kev": {"source_type": "JSON", "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "ttl_hours": 24, "mode": "EXPLICIT_FETCH"},
    "first_epss": {"source_type": "CSV_OR_JSON", "url": "https://api.first.org/data/v1/epss", "ttl_hours": 24, "mode": "EXPLICIT_FETCH"},
    "nvd": {"source_type": "JSON", "url": "https://services.nvd.nist.gov/rest/json/cves/2.0", "ttl_hours": 24, "mode": "OFFLINE_ENRICHMENT"},
}

MIGRATIONS = [
    """CREATE TABLE IF NOT EXISTS watch_sources (
      id TEXT PRIMARY KEY, source_type TEXT NOT NULL, url TEXT NOT NULL,
      mode TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0, ttl_hours INTEGER NOT NULL,
      parser_version TEXT NOT NULL, last_success TEXT, last_failure TEXT,
      last_item_date TEXT, last_error TEXT)""",
    """CREATE TABLE IF NOT EXISTS watch_runs (
      id TEXT PRIMARY KEY, source_id TEXT NOT NULL REFERENCES watch_sources(id),
      started_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL,
      items_count INTEGER NOT NULL DEFAULT 0, matches_count INTEGER NOT NULL DEFAULT 0,
      mode TEXT NOT NULL, error_code TEXT, actor TEXT)""",
    "CREATE INDEX IF NOT EXISTS idx_watch_runs_source_time ON watch_runs(source_id, started_at DESC)",
    """CREATE TABLE IF NOT EXISTS watch_items (
      id TEXT PRIMARY KEY, source_id TEXT NOT NULL REFERENCES watch_sources(id),
      external_id TEXT NOT NULL, kind TEXT NOT NULL, vendor TEXT, product_family TEXT, product_id TEXT,
      title TEXT NOT NULL, summary TEXT NOT NULL, published_at TEXT, updated_at TEXT,
      cve_ids TEXT NOT NULL, severity TEXT, url TEXT, content_hash TEXT NOT NULL,
      first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, payload TEXT NOT NULL,
      UNIQUE(source_id, external_id))""",
    "CREATE INDEX IF NOT EXISTS idx_watch_items_source_seen ON watch_items(source_id, last_seen DESC)",
    """CREATE TABLE IF NOT EXISTS watch_asset_matches (
      item_id TEXT NOT NULL REFERENCES watch_items(id), device_id INTEGER NOT NULL REFERENCES devices(id),
      match_type TEXT NOT NULL, match_confidence REAL NOT NULL, match_evidence TEXT NOT NULL,
      applicability TEXT NOT NULL, evaluated_at TEXT NOT NULL,
      PRIMARY KEY(item_id, device_id))""",
    "CREATE INDEX IF NOT EXISTS idx_watch_matches_device ON watch_asset_matches(device_id)",
    """CREATE TABLE IF NOT EXISTS watch_relevance (
      item_id TEXT NOT NULL REFERENCES watch_items(id), device_id INTEGER NOT NULL REFERENCES devices(id),
      state TEXT NOT NULL, factors TEXT NOT NULL, executive_action TEXT NOT NULL,
      rationale TEXT NOT NULL, evaluated_at TEXT NOT NULL,
      PRIMARY KEY(item_id, device_id))""",
]
for source_id, source in SOURCES.items():
    vals = [source_id, source["source_type"], source["url"], source["mode"], source["ttl_hours"], "r4-watch-1"]
    quoted = ["'" + str(v).replace("'", "''") + "'" for v in vals]
    MIGRATIONS.append("INSERT OR IGNORE INTO watch_sources (id,source_type,url,mode,ttl_hours,parser_version) VALUES (" + ",".join(quoted) + ")")


# Applied as its own batch (0012) so the checksum of the original batch 0008 never changes.
MIGRATIONS_V2 = [
    "ALTER TABLE watch_items ADD COLUMN advisory_id TEXT",
    "CREATE INDEX IF NOT EXISTS idx_watch_items_advisory ON watch_items(advisory_id)",
    """CREATE TABLE IF NOT EXISTS watch_assessments (
      item_id TEXT NOT NULL REFERENCES watch_items(id), device_id INTEGER NOT NULL REFERENCES devices(id),
      applicability TEXT NOT NULL, confidence REAL, match_level TEXT NOT NULL,
      reasons TEXT NOT NULL, conditions TEXT NOT NULL,
      technical_priority TEXT NOT NULL, operational_priority TEXT NOT NULL, executive_priority TEXT NOT NULL,
      business_impact TEXT NOT NULL, priority_factors TEXT NOT NULL,
      decision_class TEXT NOT NULL, decision_type TEXT, evaluated_at TEXT NOT NULL,
      PRIMARY KEY(item_id, device_id))""",
    "CREATE INDEX IF NOT EXISTS idx_watch_assess_device ON watch_assessments(device_id)",
    "CREATE INDEX IF NOT EXISTS idx_watch_assess_decision ON watch_assessments(decision_class, executive_priority)",
    """CREATE TABLE IF NOT EXISTS watch_item_outcomes (
      item_id TEXT PRIMARY KEY REFERENCES watch_items(id), outcome TEXT NOT NULL, summary TEXT NOT NULL,
      assets_evaluated INTEGER NOT NULL DEFAULT 0, confirmed INTEGER NOT NULL DEFAULT 0, possible INTEGER NOT NULL DEFAULT 0,
      not_applicable INTEGER NOT NULL DEFAULT 0, unknown INTEGER NOT NULL DEFAULT 0, not_evaluated INTEGER NOT NULL DEFAULT 0,
      superseded_by TEXT, evaluated_at TEXT NOT NULL)""",
    "UPDATE watch_sources SET mode='EXPLICIT_FETCH', url='https://filestore.fortinet.com/fortiguard/psirt/' WHERE id='fortinet_csaf'",
]

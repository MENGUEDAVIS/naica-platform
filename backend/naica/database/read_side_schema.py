"""R4 additive schema owned by startup migrations, never HTTP readers."""
import json
from naica.notify.policy_engine import DEFAULT_POLICIES

MIGRATIONS = [
    "CREATE INDEX IF NOT EXISTS idx_notif_audit_entity ON notification_audit_log(entity_id, sent_at)",
    """CREATE TABLE IF NOT EXISTS wan_links (
        id INTEGER PRIMARY KEY AUTOINCREMENT, site TEXT NOT NULL, operator TEXT NOT NULL,
        target TEXT NOT NULL, source_ip TEXT, enabled INTEGER DEFAULT 1, updated_at TEXT)""",
    "ALTER TABLE wan_links ADD COLUMN source_ip TEXT",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_wan_links_uniq ON wan_links(site, operator)",
    """CREATE TABLE IF NOT EXISTS wan_probes (
        id INTEGER PRIMARY KEY AUTOINCREMENT, probed_at TEXT NOT NULL, site TEXT NOT NULL,
        operator TEXT, target TEXT, latency_ms REAL, jitter_ms REAL, loss_pct REAL, status TEXT, up INTEGER)""",
]
for column, kind in (("operator", "TEXT"), ("source_ip", "TEXT"), ("path_hops", "TEXT"),
                     ("path_fingerprint", "TEXT"), ("observed_operator", "TEXT"),
                     ("path_mismatch", "INTEGER"), ("probe_source", "TEXT"), ("iface", "TEXT"),
                     ("provider", "TEXT"), ("provider_source", "TEXT"), ("provider_confidence", "REAL")):
    MIGRATIONS.append(f"ALTER TABLE wan_probes ADD COLUMN {column} {kind}")
MIGRATIONS += [
    "CREATE INDEX IF NOT EXISTS idx_wan_site_op_probed ON wan_probes(site,operator,probed_at DESC,id DESC)",
    "CREATE INDEX IF NOT EXISTS idx_wan_site ON wan_probes(site,id)",
    "CREATE INDEX IF NOT EXISTS idx_wan_src ON wan_probes(probe_source,site,operator,id)",
]

# Bootstrap once at migration time. Deleting policies afterwards must stay deleted.
def _literal(value):
    return "'" + str(value).replace("'", "''") + "'"

_rows = []
for policy in DEFAULT_POLICIES:
    values = (policy["id"], policy["name"], policy["scope_type"], policy["scope_value"],
              policy["min_severity"], json.dumps(policy["channels"]), policy["dedup_window_minutes"],
              int(policy["allow_quiet_hours_override"]), int(policy["active"]), json.dumps(policy["events"]))
    _rows.append("SELECT " + ",".join(_literal(v) for v in values) +
                 " WHERE NOT EXISTS (SELECT 1 FROM notification_policies)")
MIGRATIONS.append("INSERT INTO notification_policies "
                  "(id,name,scope_type,scope_value,min_severity,channels_json,dedup_window_minutes,"
                  "allow_quiet_hours_override,active,events_json) " + " UNION ALL ".join(_rows))


def bootstrap_wan_links(conn):
    """One-time migration of the existing declared bootstrap; no probe or network."""
    from naica.analyze.wan_monitor import _defaults_links
    if conn.execute("SELECT 1 FROM wan_links LIMIT 1").fetchone():
        return
    for site, operators in _defaults_links().items():
        for operator, target in (operators or {}).items():
            if target:
                conn.execute(
                    "INSERT INTO wan_links(site,operator,target,enabled) VALUES (?,?,?,1) ON CONFLICT DO NOTHING",
                    (site, operator, str(target)),
                )

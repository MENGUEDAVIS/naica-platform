"""Additional default notification policy (R4), applied once by migration 0015, independent of what the table already holds.

Why: found by the end-to-end test. A localized core outage becomes a canonical alert of type `legacy_site_outage` (HAUTE),
and none of the three original defaults matched it (they cover `reachability` / `wan_link` incidents and CRITICAL severity),
so a confirmed core outage notified nobody. This policy routes it. It does not widen anything else:
  - HAUTE and above, only the `site_outage` alert type, opening/reopening events;
  - quiet hours do NOT delay it (a core outage must not wait for the morning);
  - delivery remains `mock` unless the deployment explicitly enables live notifications.
It is an ordinary row: an operator can disable or edit it, and a deleted/disabled row is never re-created (one-time migration).
"""
import json

POLICY_ID = "default-localized-outage"
POLICY = {"id": POLICY_ID, "name": "Panne localisée (site / cœur de réseau)", "scope_type": "finding_type", "scope_value": "legacy_site_outage",
          "min_severity": "HAUTE", "channels": ["mail", "teams"], "dedup_window_minutes": 30, "allow_quiet_hours_override": 1,
          "active": 1, "events": ["AlertOpened", "AlertReopened"]}


VANTAGE_POLICY = {"id": "default-vantage-lost", "name": "Perte de visibilité (serveur NAICA)", "scope_type": "finding_type",
                  "scope_value": "legacy_vantage_lost", "min_severity": "HAUTE", "channels": ["mail", "teams"], "dedup_window_minutes": 60,
                  "allow_quiet_hours_override": 1, "active": 1, "events": ["AlertOpened", "AlertReopened"]}


def _lit(v) -> str:
    return "'" + str(v).replace("'", "''") + "'" if isinstance(v, str) else str(int(v))


def _insert(p) -> str:
    return ("INSERT INTO notification_policies (id,name,scope_type,scope_value,min_severity,channels_json,dedup_window_minutes,"
            "allow_quiet_hours_override,active,events_json) SELECT %s WHERE NOT EXISTS (SELECT 1 FROM notification_policies WHERE id=%s)" % (
                ",".join(_lit(v) for v in (p["id"], p["name"], p["scope_type"], p["scope_value"], p["min_severity"], json.dumps(p["channels"]),
                                          p["dedup_window_minutes"], p["allow_quiet_hours_override"], p["active"], json.dumps(p["events"]))),
                _lit(p["id"])))


MIGRATIONS = [_insert(POLICY), _insert(VANTAGE_POLICY)]

# Retention policy (R4.0)

Single source: `backend/naica/retention.py` (`DEFAULTS`), overridable by the `retention:` block of settings.yaml.
Daily job `job_cleanup` (03:00) runs `run_retention`; each table is isolated (one failure never skips the others), deletes are batched (5,000 rows, max 200 batches per table per pass; remainder resumes next pass), and every run is journaled in `retention_runs` (migration `0006_retention_runs_v1`).

| Key | Default | Table.column |
|---|---|---|
| wan_raw_days | 7 | wan_probes.probed_at |
| snmp_raw_days | 14 | snmp_metrics.collected_at |
| flows_raw_hours | 72 | flows.collected_at |
| config_observations_days | 90 | config_observations.observed_at |
| operational_events_days | 180 | operational_events.created_at |
| discovery_commands_days | 30 | discovery_commands.started_at |
| fortigate_scans_days | 90 | fortigate_scans.scanned_at |
| notification_audit_days | 365 | notification_audit_log.sent_at |
| sessions_expired_grace_days | 0 | sessions.expires_at |

Invalid or non-positive overrides are ignored (default kept).

## Deliberately NOT purged (need a rollup or a decision first)
compliance_scores, policy_evaluation_history, operational_audit_log, assurance_outbox / assurance_processed_events (needs consumer-lag guard), alerts, cve_findings, configs. `chat_*` needs a privacy decision.

## Observability
`GET /api/v1/system/storage` (admin): engine, db/WAL bytes, row counts, largest tables, last run per covered table, outbox backlog. Prometheus health is `NOT_EVALUATED` (a read never contacts Prometheus).

## Caveats
- Values above are proposals from the audit (`retention-audit-r4.md`); none was validated on a production-scale copy.
- SQLite quirk: an unknown column in double quotes is read as a string literal, so retention quotes columns with backticks.
- Moving raw SNMP/WAN to Prometheus (and removing SQL writes) is a later step; until then SQL retention bounds growth.

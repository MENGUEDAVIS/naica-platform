# Watch Intelligence (R4)

A watch source has no value because it was ingested. It becomes useful when NAICA can say: what happened, whether **our** infrastructure is concerned, at what confidence, what technical impact it has, whether a person must act, and whether the DSI must decide. This document describes that chain as implemented and states what is not done.

## Chain
`fetch -> parse -> store (watch_items) -> applicability -> relevance -> decision -> projections (operator view, Direction view)`

| Layer | Module | Reads | Writes |
|---|---|---|---|
| Fetch (explicit, allow-listed, bounded) | `watch/service.py` | public HTTPS only | nothing |
| Parse (bounded, versioned) | `watch/parsers.py` | payload | nothing |
| Store | `watch/service.py::ingest` | parsed items | `watch_items`, `watch_runs` (atomic per payload) |
| Applicability, relevance, decision | `watch/assess.py`, `watch/evaluate.py` | items + inventory + caches | `watch_assessments`, `watch_item_outcomes` (derived, recomputed) |
| Direction projection | `executive/watch_signals.py` | derived tables | nothing |
| Operator view | `service.read_workspace` | derived tables | nothing |
| Schedule | `watch/scheduler.py` | settings | job leases only |

No GET handler fetches or writes. Every source is seeded disabled.

## Sources
| Source | Role | Implemented | Live-validated |
|---|---|---|---|
| Fortinet RSS | discovery (advisory id, CVSS, link to CSAF) | yes | **yes** (50 items) |
| Fortinet CSAF | structured detail: affected ranges, not-affected versions, fix, CVSS | yes | **yes** (real documents; 24 then 26 fetched on two passes) |
| CISA KEV | enriches a CVE | yes | **yes** (1,781 entries) |
| FIRST EPSS | enriches a CVE (only the CVEs present in findings) | yes | **yes** (149 CVEs) |
| Cisco PSIRT | existing provider cache is bridged into `watch_items`; applicability is the existing assurance engine's | bridge yes | **no** - `CONFIGURED_NOT_VALIDATED` (credentials) |
| Cisco EoX | existing `lifecycle_entries` bridged; lifecycle logic stays in the assurance layer | bridge yes | **no** - `CONFIGURED_NOT_VALIDATED` (credentials) |
| NVD | would enrich CVSS | parser only | **no** - `NOT_IMPLEMENTED` fetch client (per-CVE, rate limit, key) |

**One advisory, one representation.** Fortinet RSS and CSAF describe the same bulletin: both carry `advisory_id` (`FG-IR-yy-nnn`); when a CSAF exists the RSS discovery item is marked `SUPERSEDED` and counted once. On the real feed all 50 RSS items had a CSAF link and were superseded. A CSAF with no `vulnerabilities` (third-party component bulletins) is kept as `NOT_EVALUATED`, never given an invented scope. The same CVE listed twice in one CSAF is merged, not rejected (found on real data: 26 of 50 documents failed before this).

## Applicability (is our asset concerned?)
States: `CONFIRMED | POSSIBLE | NOT_APPLICABLE | UNKNOWN | NOT_EVALUATED`. UNKNOWN is never promoted to POSSIBLE to obtain a result.

- **Fortinet (CSAF)**: asset vendor/family/version vs `known_affected` selectors (exact, range, "x.y all versions") and `known_not_affected` versions. Version listed not affected -> `NOT_APPLICABLE`; in an affected range -> `POSSIBLE` (the exposure may depend on a configuration NAICA has not evaluated, so a version match is **never CONFIRMED**); outside every range -> `NOT_APPLICABLE`; no readable version -> `UNKNOWN`.
- **Cisco**: the existing `assess_applicability` verdicts in `advisory_applicability` are reused as they are. No parallel logic.
- **Lifecycle**: exact PID first (`CONFIRMED`, 0.95), then normalized PID, then declared model, then family prefix, each a distinct match level with lower confidence and never above POSSIBLE. Never vendor- or series-wide.
- **KEV / EPSS / NVD enrich an existing CVE; they never create an exposure.** A KEV entry matters for an asset only through a finding or an advisory that already links the CVE to it. A legacy finding with no applicability assessment is `NOT_EVALUATED`.

## Relevance (three priorities, factors visible)
`technical_priority` (CVSS band, +1 KEV, +1 high EPSS; POSSIBLE capped at HIGH; unassessed states give `UNASSESSED`, not LOW), `operational_priority` (technical, plus whether a maintenance window is needed), `executive_priority` (lowered for a non-critical role; raised by declared business criticality; **capped at HIGH while business criticality is UNKNOWN**). Business criticality is declared by a person (site / asset, audited), never inferred from the role. The thresholds are an internal policy (`HEURISTIC`, see matrix M31), not a standard.

## Decision
`DECIDE` (confirmed applicability and executive HIGH/CRITICAL; type `MAINTENANCE_WINDOW` if a fix exists, else `MITIGATE_OR_ACCEPT`; lifecycle: `RENEWAL_PLANNING`), `MONITOR` (possible or unverified: an operator verifies before the DSI is asked), `INFORM` (a critical bulletin that does **not** concern the observed fleet: kept as information, never an operational alert). The Direction sees only CONFIRMED/POSSIBLE applicability, at most 5 signals; UNKNOWN/NOT_EVALUATED rows are operator work in `/veille`.

## Live result (disposable copy of the reference DB, public feeds, 2026-11-17)
76 assets; 50 Fortinet bulletins (55 CSAF vulnerability items), 1,781 KEV, 149 EPSS.
- **5 FortiOS bulletins possibly affect all 7 FortiGates** (FG-IR-26-193, -267 (CVSS 9.3), -268 (9.6), -269, -273 (9.0)); a fix exists for each. All `POSSIBLE`, technical priority HIGH, class MONITOR: configuration dependency not evaluated.
- 1 bulletin does not apply (the observed version is listed as not affected); 48 target products absent from the observed inventory (`NO_IMPACT_OBSERVED`, with the inventory-completeness caveat).
- 657 legacy findings that match KEV CVEs stay `NOT_EVALUATED` (no applicability assessment exists in the base): operator work, not Direction signals.
- Direction view: **0 DECIDE, 5 MONITOR, 7 INFORM**.
- The FortiOS versions come from snapshots dated 2026-10-14: the reasons say so and ask for a fresh collection before action.

## Scheduler (prepared, not enabled)
`watch.scheduler.enabled: false` by default **and** each source disabled by default (two independent gates). Jobs: `watch_cisa_kev`, `watch_first_epss`, `watch_fortinet`, `watch_evaluate`, each with cadence, timeout, retries with backoff, rate limit, max runtime, last success / failure, estimated next run (`GET /api/v1/watch/scheduler`). A lease per job prevents a second run while the first is active, takes over a hung job only after its maximum runtime, and fences a late finisher (a lost lease writes nothing). NVD, Cisco PSIRT and Cisco EoX are listed as not schedulable with the reason.

## Not done
- Fortinet CONFIRMED needs configuration evidence (feature enabled) which is not collected.
- Cisco PSIRT/EoX live acquisition and applicability on real data (no credentials; empty caches on the reference snapshot).
- NVD fetch client.
- Watch signals are not merged into the executive `decisions` list (the existing CVE path keeps its own); they appear in `watch`.
- Compliance and outbox retention, Prometheus-first telemetry, NetFlow aggregation (other workstreams).

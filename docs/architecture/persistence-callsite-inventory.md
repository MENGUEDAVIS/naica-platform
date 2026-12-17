# Persistence call-site inventory (R4, measured 2026-11-17)

Method: AST scan of `backend/` (tests, scripts' caches and `migrations_pg` excluded) counting every call to `get_conn()`, attributed to a domain and a nature from the **file path and function name** (regex heuristics). It is a planning aid, not a proof: a miss-classified function changes a count, never a behaviour.

**219 call sites in 42 files** (260 at the start, 233 after domain 3; the earlier "about 215" estimate was not measured).

## By nature
| Nature | Sites | Meaning |
|---|---|---|
| repository candidate | 88 | CRUD-style functions, mostly in `naica/database/db.py`; map one-to-one to a repository method |
| domain query | 155 | queries owned by a feature module (assurance store, operational service/harness/tickets/queries); move **with their domain**, not one by one |
| admin tooling | 9 | scripts / CLI; may stay SQLite-only or follow the repository they call |
| migration-only | 3 | schema creation and bootstrap; stay SQLite-specific by design (Alembic owns PostgreSQL) |
| legacy compatibility (SQLite-specific) | 3 | `checkpoint_wal`, migration status, inventory corrections |
| time-series path | 2 | Prometheus-first target, see below |

## By domain, in migration order
| # | Domain | Sites | Heaviest files | Status |
|---|---|---|---|---|
| 1 | identity / assets | 10 | `assurance/store.py` (4), `database/db.py` (4) | **devices repository DONE** (both backends); identity store pending |
| 2 | configs / evidence | 5 | `database/db.py` (3) | **config repository DONE** (both backends) |
| 3 | assurance | 9 (was 32) | `multisite.py` (2), `assurance/service.py` (2), `site_intel.py`, `assurance/context.py` | **store PORTED** (`AssuranceRepository`, 10 tables, 28 operations); 9 isolated raw queries remain in 4 modules |
| 4 | incidents / alerts | 54 (was 67) | `operational/service.py` (11), `harness.py` (10), `tickets.py` (10), `runner.py` (6) | **PARTIAL**: read model (`queries.py`) and legacy `alerts` writes PORTED; the transactional write path is pending, see below |
| 5 | vulnerabilities / watch | 26 | `database/db.py` (15), `api/watch_routes.py` (7) | watch uses raw `sqlite3` connections; not portable yet |
| 6 | lifecycle / renewal | (inside 3 and 5) | | pending |
| 7 | executive | 4 | `executive/facts.py` (2) | pending, depends on 1 to 6 |
| 8 | auth / users | 19 | `database/db.py` (19) | pending |
| 9 | ticketing / notifications | 4 | `api/rest.py`, `policy_engine.py` | pending |
| 10 | time-series | 28 | `wan_monitor.py` (14), `db.py` (13) | target: Prometheus for history, PostgreSQL for latest/aggregates |
| 11 | auxiliary / audit | 30 | `db.py` (12), `compliance/store.py` (8) | pending |
| - | other | 35 | `db.py` miscellany | to classify by function |

## Portable repositories today (contract-tested on SQLite and PostgreSQL)
devices, configs, assurance (10 tables), **operational read model (alerts, incidents, trust snapshots, ticket counts)**, **legacy alerts writes**, device_state_history, inventory_drift, outage_tracker, business_criticality, job_leases. **Ten repositories; everything else still opens `sqlite3` directly.**

## Consequence for `BACKEND_POSTGRES`
Running the application on PostgreSQL needs domains 1-9 (the minimal functional suite of the brief: auth, devices, configs, assurance read, executive overview, watch read). Today domains 1, 2 and the assurance store are portable; auth, incidents/alerts, watch and the executive facts are not, so **`POSTGRES_RUNTIME = PARTIAL`** and `BACKEND_POSTGRES = NOT_EXECUTED`. Domains 3 and the *read side* of 4 are done. What still blocks PostgreSQL is the **write path** of domain 4 and the executive facts' remaining direct reads (see below), then auth (19 sites) and the watch service (raw `sqlite3` connection).

## Parity traps found while doing domains 1-2 and the new repositories
- `INSERT .. ON CONFLICT` reports `rowcount = -1` with psycopg: use `RETURNING` to know if a row was written (found by the lease contract test).
- Boolean columns must surface as 0/1 on both engines (legacy callers compare with `0/1`).
- A failed statement aborts a PostgreSQL transaction: SQLite-era `try/except` around optional statements cannot be ported as is.
- Text collation differs: ordering of non-ASCII names needs an explicit decision.

## Domain 3 method (assurance store), reusable for the next domains
1. Freeze the legacy module as an oracle (`tests/legacy_assurance_store.py`, never edited).
2. Port it to a repository (SQLAlchemy Core) with the same function names.
3. **Differential test**: the same 60-result scenario runs on the legacy store and on the repository over two databases and must match exactly (timestamps masked); then the repository on SQLite must match the repository on PostgreSQL.
4. Turn the legacy module into a thin facade (caches and invalidations stay there); run the full suite.
5. Only then optimise, and prove the optimised path returns the identical result.
Port-time findings: `SUM()` returns Decimal on PostgreSQL (cast to int); `COALESCE(NULL param, col)` cannot be typed on PostgreSQL (done in Python); `list_sessions` re-read every session separately (now one query).

## Domain 4 status (2026-11-17)
**Ported with a differential test each** (frozen legacy code as oracle, then SQLite vs PostgreSQL):
- **Read model** (`operational/queries.py`, 8 sites -> 0): alerts, incidents with correlations, site-trust snapshots, ticket counts. Both versions read the **same database** (read-only), 5 tests, 40+ argument combinations. Preserved on purpose: the French `CRITIQUE` priority sorts in the "other" bucket (rank 4) while `CRITICAL` sorts first; `id` is added as a final tie-break so equal timestamps order the same on both engines.
- **Legacy `alerts` writes** (`insert_alert` with its dedup, `cleanup_alert_spam`, `has_active_alert`, `ack_alert`, `mark_alert_notified`, `mark_device_reachable`): 6 functions, identical return values and identical final table state. `mark_device_reachable` now updates the device and acknowledges its alerts in **one** transaction (two separate statements before, in one connection).

**Not ported, and why it is a different kind of work**: `operational/service.py` (2,311 lines, 15 functions that take a shared `conn`), `harness.py`, `tickets.py`, `runner.py`, `wan.py`, `events/worker.py`, `events/projections.py` (80+ writes). They write operational rows **and** emit outbox events inside the same transaction (idempotence, ordering, retry and DLQ depend on it). Porting them needs a unit-of-work that hands one SQLAlchemy `Connection` through the same call chain, with the outbox write in that same transaction; doing it function by function would silently split transactions. Suggested order: `tickets.py` (one table, self-contained), then `wan.py`/`runner.py`, then `service.py` with its outbox emission, then the worker.

**Parity traps found in this step**
- SQLite accepts `NULL` in a **TEXT primary key** column (`operational_tickets.id`); PostgreSQL rejects it. Any code that inserts a ticket without an id works on SQLite only.
- `alerts.is_acked / notified_*` are BOOLEAN while `operational_alerts.notified_*` are INTEGER: each table needs its own value type.
- `COUNT()` must be cast to int and `SUM()` returns Decimal on PostgreSQL.

## Tickets (domain 4c) and the unit of work (2026-11-17)
**Ported**: `operational/tickets.py` (10 database sites -> 1; the remaining one is `_maintenance` in `operational/wan.py`, which still reads through sqlite3 and is ported with that module). New pieces:
- `persistence/uow.py` **Unit**: SQLAlchemy code runs on the caller's own `sqlite3` connection without ever committing, rolling back or closing it (a proxy swallows SQLAlchemy's transaction-ending calls), so ticket row + audit rows + outbox event stay in ONE transaction. 7 tests, including repeated units on one connection and an exception inside a unit.
- `events/outbox.py::emit_outbox_event` accepts a SQLAlchemy connection as well as `sqlite3` (same rows, same sequence numbers; parity-tested on SQLite and PostgreSQL).
- `persistence/repositories/tickets.py` (13 operations) and `engine.insert_ignore`.

**Proof**: the repository-backed module is compared with the FROZEN legacy module over a full scenario (create, dedup, additional ticket, alert attached to an incident, failed then successful delivery, attempt cap, forced retry, recovery, local resolution with follow-up, next generation after a resolution, unknown entity): same results and same final rows in `operational_tickets`, `operational_audit_log` and `assurance_outbox`. Also tested: 6 concurrent creations give exactly one ticket, an outbox failure leaves no orphan ticket, and the ticket state machine on PostgreSQL. The 209 pre-existing ticket, downstream and worker tests pass unchanged.

**Parity trap found by the pre-existing suite**: `idx_optick_dedup` is a PARTIAL unique index (`WHERE dedup_key IS NOT NULL`). `ON CONFLICT (dedup_key)` must repeat the predicate, otherwise SQLite and PostgreSQL both refuse it; the first version returned HTTP 500 on every duplicate click.

**Ticket spam bound (measured)**: tickets are never created automatically unless `ticketing.auto_create.enabled` is true (default false), a second creation for the same entity and generation returns the existing ticket (unique key), automatic delivery stops at `max_attempts`, and delivery is forced to `mock` unless `external_effects.ticketing_live` is true, even when GLPI REST is configured.

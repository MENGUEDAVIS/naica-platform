# PostgreSQL migration — R4 preparation and gates

Status: **DESIGN ONLY / NOT MIGRATED / POSTGRESQL NOT TESTED**. SQLite remains the active backend. No production URL was inspected or changed. This document is not a cutover instruction.

## Current constraints and target

`naica.database.db` and multiple domain stores expose sqlite3 connections, positional `?` SQL, PRAGMA, sqlite_master, SQLite conflict syntax, row mappings and startup migration batches. Adding a PostgreSQL driver would leave these contracts broken. SQLAlchemy, Alembic and psycopg are currently absent from the inspected virtual environment. Docker CLI and daemon are available (server version 29.8.2 checked); no PostgreSQL instance or database connectivity has been validated.

Target `naica/persistence/`: explicit engine/session configuration, typed domain repositories and transaction ownership. Start with inventory/config evidence, then compliance/lifecycle, operational/outbox projections and executive snapshots. Keep a SQLite adapter during transition; business logic consumes repository records rather than SQLite rows. New API reads must stay acquisition-free on both adapters. Avoid a SQL string-replacement shim: rowid, boolean expressions, datetime handling and conflict clauses need semantic translations.

[SQLAlchemy Core engine/dialect documentation](https://docs.sqlalchemy.org/en/20/core/engines.html) defines the engine/driver boundary. [PostgreSQL dialect documentation](https://docs.sqlalchemy.org/en/20/dialects/postgresql.html) covers its backend-specific behavior. [Alembic's tutorial](https://alembic.sqlalchemy.org/en/latest/tutorial.html) describes the separate migration environment. These are target dependencies, not evidence of an implemented integration.

## Ordered staging plan

1. Freeze reviewed source schema and compare against a disposable database's sqlite_master/foreign keys/indexes. Record SQLite migration versions 0001–0007, schema hash and table manifest; include FTS indexes separately from business truth. No raw regex/DDL translation is accepted as a finished PostgreSQL schema.
2. Define portable SQLAlchemy metadata with explicit keys, constraints, referential actions, types and indexes. Verify nullable booleans and JSON/text compatibility. Preserve NAICA's documented local-naive timestamp convention at the adapter boundary until a separately reviewed timezone migration exists.
3. Create an Alembic baseline and forward-only staging upgrades. Never execute legacy inventory-correction code against PostgreSQL simply to reproduce a journal number.
4. Implement a migration utility that refuses source=runtime DB and destination=production. Require an explicitly declared disposable SQLite copy and empty staging database. Source opens read-only; target writes in bounded transactions; no source cleanup, checkpoint or VACUUM.
5. Transfer business tables in FK order with original keys; set generated sequences after import. Record exclusions and aggregate/raw ownership decisions explicitly. Do not copy millions of metrics by default while their consumer migration is incomplete.
6. Reconcile row counts, canonical content hashes and foreign keys before exposing staging to application repositories. Retain failed reports; never suppress a mismatch.
7. Run backend and executive suites against PostgreSQL, then compare normalized API responses on identical SQLite/PostgreSQL fixtures. Normalize only response clock/cache metadata, never decisions, state, confidence, deadlines or unknown values.
8. Run shadow/staging workload and synthetic scale budgets. Prepare explicit cutover and rollback procedure only after all prior gates pass. SQLite rollback copy stays read-only and retained; there is no silent production switch.

## Reconciliation contract

Per table: table, sqlite_rows, postgres_rows, difference, status, source_hash, target_hash, excluded_columns/reason. Counts are necessary but not sufficient.

| Invariant | Required parity |
|---|---|
| Device identity | Stable ids, hostname/IP conflicts reported, no automatic merge or deletion |
| Config chronology | Latest configuration identical per device; A→B→A remains three versions; unchanged observations do not duplicate running-config |
| Findings/CVE | Active/resolved counts and applicability facts identical, not just advisory totals |
| Incidents/tickets | Same lifecycle/status/ownership and relationship keys |
| Outbox | Event ids, ordering, retries, claims and consumer offsets preserved; no event replay into external effects |
| Site projections | State, authority, evidence and freshness retained |
| Renewal | Scores, ranges, unknown components, horizons and active policy identical |
| Executive | Decisions, decision_required, source refs, state and unavailable values identical |

Identity conflicts and data anomalies are migration findings, not instructions to repair assets. Any changed domain invariant blocks advancement.

## Raw telemetry

See `data-architecture-r4.md`. Prometheus is the target owner of high-frequency SNMP/WAN series. Existing SQL readers keep bounded raw compatibility until replaced. If transitional PostgreSQL raw storage is required, use timestamp range partitioning, matching latest-state indexes, batched insert and explicit retention; partition lifecycle must respect evidence dependencies. [PostgreSQL partitioning documentation](https://www.postgresql.org/docs/current/ddl-partitioning.html) describes the mechanisms; no partition DDL or measured throughput is claimed here.

## Current gate status (updated 2026-11-16, executed on a disposable PostgreSQL 17.12 container)

| Gate | Status | Evidence |
|---|---|---|
| Schema freeze (SQLite 0001-0008) | DONE | `naica/persistence/schema_manifest.json` regenerated from a freshly migrated DB; a test fails on drift |
| Portable metadata (SQLAlchemy Core) | DONE | `naica/persistence/schema.py`: 62 tables, 24 FKs, 0 untranslated defaults/indexes |
| Alembic baseline | DONE | `backend/migrations_pg/` + `alembic_pg.ini`, applied on an empty DB (62 tables + 24 FKs), idempotent, refuses non-staging names |
| Migration utility with guards | DONE | `naica/persistence/migrate.py`: refuses runtime source, non-`naica_(stage|test|disposable)*` or non-empty destination |
| Reconciliation (counts + order-independent content hash) | DONE | 62/62 tables MATCH on a copy of the reference DB (76 devices, 2,891 findings); independent `psql` counts agree; a single tampered value is flagged |
| FK parity | DONE | 24/24 added after load; an orphan row is reported as FAIL, never hidden |
| Rollback proof | DONE | PostgreSQL -> fresh application-created SQLite: every table fingerprint identical |
| Executive parity on migrated data | DONE (data level) | Whole executive overview identical on source vs round-tripped DB, only `created_at/updated_at/generated_at` ignored (they already differ between two runs on the same DB) |
| **Application running ON PostgreSQL** (`BACKEND_POSTGRES`) | **NOT IMPLEMENTED** | The application and its tests still use `sqlite3` directly; no repository layer exists |
| API parity served from PostgreSQL, shadow run, cutover | NOT IMPLEMENTED / NOT EXECUTED | Blocked by the previous row |

Excluded from the migration and reported: FTS5 virtual table `rag_fts` and its shadow tables (derived index, absent from a fresh `init_db`). Raw telemetry was copied in full because the reference copy is small; the "do not copy millions of metrics" rule still applies to a production-scale source.

Honest limits: results come from a copy of the reference snapshot, not from production. Passing reconciliation proves the data and schema survive SQLite -> PostgreSQL -> SQLite; it does **not** prove the application behaves identically on PostgreSQL, which needs the repository layer.

Reproduce: `docker run -d --name naica-pg-stage -e POSTGRES_PASSWORD=<random> -e POSTGRES_DB=naica_stage_r4 -p 127.0.0.1:55432:5432 postgres:17-alpine`, then `NAICA_PG_TEST_URL=postgresql+psycopg://postgres:<pw>@127.0.0.1:55432/naica_stage_r4 pytest backend/tests/test_persistence_postgres.py`.

## Persistence layer (started 2026-11-16)

Package `naica/persistence/`: `engine.py` (backend choice, engines, `transaction()`, dialect-aware `upsert()`, 0/1 boolean normalisation) and `repositories/`. Repositories use SQLAlchemy Core tables built from the frozen manifest, so the same code renders SQLite or PostgreSQL SQL; there is no string-replacement shim. `NAICA_DB_BACKEND` defaults to `sqlite`; `postgres` additionally needs `NAICA_PG_URL` and is **refused unless the database name is a staging name** (production cutover stays a separate decision).

| Slice | Status |
|---|---|
| Foundation (engine, transactions, upsert, boolean parity) | DONE |
| **Devices** (inventory root): upsert, ping/check results, protocol, rename, delete, get, list | DONE: `db.py` functions delegate to `DeviceRepository`; 8 contract tests run identically on SQLite and PostgreSQL |
| **Config evidence** (`configs`, `config_observations`, `config_diffs`): versions, A->B->A, refresh, latest-by-id reads, batched lookups, diffs | DONE: 11 `db.py` functions delegate to `ConfigRepository`; 10 contract tests on both backends; reads on the reference copy (202 versions, 59 devices) identical SQLite vs PostgreSQL |
| Compliance, lifecycle/CVE, operational/outbox, executive snapshots, watch, retention | NOT STARTED (about 230 `get_conn` call sites remain) |

Pattern for each next slice: (1) write the repository against `eng.table(...)`; (2) write contract tests parametrised over sqlite/postgres, covering NULL-vs-0, ordering, boolean parity, rollback; (3) turn the matching `db.py` functions into thin delegates; (4) run the full suite. SQLite-only operations (`checkpoint_wal`, PRAGMAs, `sqlite_master` introspection) stay in `db.py` as backend-specific code.

Known parity traps found so far: boolean columns (legacy callers compare with 0/1 and the API serialises 0/1), `ORDER BY` collation differs between engines (contract tests use ASCII keys; a collation decision is still needed for non-ASCII hostnames), and a failed statement aborts a PostgreSQL transaction, so SQLite-era `try/except` around optional statements cannot be ported as is.

Config-evidence notes: a deterministic `id DESC` tie-break was added to `get_last_diff` (the legacy query left same-second ties to the engine); the A->B->A `~rN` path has no occurrence in the reference data (0 suffixed versions), so it is proven by contract tests only. Other modules still read `configs` through `get_conn` (`config_collector`, `change_correlation`, `multisite`, `reports/structured`, `retention`, `assurance/schema`); they move with their own domains.

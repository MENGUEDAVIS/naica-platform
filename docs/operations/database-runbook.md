# Database operations — SQLite and PostgreSQL

NAICA supports SQLite and PostgreSQL. The deployment Compose file includes PostgreSQL, but an existing server remains on SQLite until its data has been migrated and the backend is recreated with `NAICA_DB_BACKEND=postgres`.

The image update and the database cutover are separate operations: pulling a new image never migrates `data/naica.db`.

## Production cutover

Use the detailed procedure in [`postgres-production-cutover.md`](./postgres-production-cutover.md). Before the maintenance window:

1. Update and transfer the server-specific Compose file in the ignored `deploy/` bundle. Preserve its local mounts and ports; a push to `main` does not update this ignored deployment copy.
2. Set `NAICA_IMAGE_TAG` to `latest` or a specific published commit SHA.
3. Set `NAICA_DB_BACKEND=postgres`, `NAICA_ALLOW_PROD_POSTGRES=true`, `NAICA_PG_DB`, `NAICA_PG_USER`, and a strong alphanumeric `NAICA_PG_PASSWORD`. Do not expose PostgreSQL's port on the Windows host.
4. Validate the Compose file and pull the images without starting the backend:

   ```powershell
   docker compose -f docker-compose.prod.yml config --quiet
   docker compose -f docker-compose.prod.yml pull backend frontend
   ```

If the deployment directory is a standalone copy and does not contain `..\scripts\prod-migrate-postgres.ps1`, perform the steps below manually from that directory. The backend image must include the PostgreSQL driver (`psycopg`). After that dependency is merged to `main` and its CI image build succeeds, pull the new backend image. First validate Compose and pull the images; these commands do not start NAICA:

```powershell
docker compose -f .\docker-compose.prod.yml config --quiet
docker compose -f .\docker-compose.prod.yml pull backend frontend
```

For the maintenance window, stop the backend and create a timestamped backup of SQLite and its WAL sidecars:

```powershell
docker compose -f .\docker-compose.prod.yml stop backend
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$backup = ".\data\backups\pre-pg-cutover-$stamp"
New-Item -ItemType Directory -Path $backup -Force | Out-Null
Copy-Item .\data\naica.db* -Destination $backup
Get-ChildItem -LiteralPath $backup -File | Get-FileHash -Algorithm SHA256
```

Start PostgreSQL, then run the migration in a one-off backend container. This command requires the Compose environment to contain the PostgreSQL settings above; it does not start the API backend:

```powershell
docker compose -f .\docker-compose.prod.yml up -d postgres
docker exec naica-postgres pg_isready -U naica -d naica
docker compose -f .\docker-compose.prod.yml run --rm --no-deps backend `
  python /app/scripts/migrate_sqlite_to_postgres.py --source /app/data/naica.db
```

If `pg_isready` has not succeeded yet, wait and retry it. Proceed only when migration exits with code `0` and reports `Status : PASS`. Then start the stack and verify health and representative API reads:

```powershell
docker compose -f .\docker-compose.prod.yml up -d
Invoke-RestMethod "http://localhost:18405/api/v1/health"
```

Do not run the migration again against an already populated PostgreSQL database or use `--truncate` as a first retry. If migration fails, leave the backend stopped, retain SQLite and PostgreSQL for diagnosis, and follow the rollback procedure.

## Performance and storage

Do not treat PostgreSQL migration as a substitute for measuring slow endpoints. Record request latency and backend/proxy logs separately; run scale benchmarks against disposable data, never a production database. SQLite WAL sidecars must be included in any approved backup and must not be deleted or checkpointed manually.

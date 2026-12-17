# NAICA CFAO — Operational Runbook (`rc-1.0.0`)

This runbook provides step-by-step standard operating procedures for CFAO Mobility Cameroon network & security administrators operating NAICA.

---

## 1. Starting & Stopping NAICA

### Start Services
```powershell
# 1. Start Backend API (port 8000)
$env:PYTHONPATH = "backend"
python -m uvicorn api.server:app --host 127.0.0.1 --port 8000

# 2. Verify Readiness
curl http://127.0.0.1:8000/ready

# 3. Start Production Frontend (port 3000)
cd frontend
npm run build
npm run start
```

### Verify Health vs Readiness
- **Liveness (`GET /health`)**: Returns `200 OK` if the FastAPI process is alive and can read global KPIs.
- **Readiness (`GET /ready`)**: Returns `200 OK` (`"ready": true`) only when:
  - `db_reachable == true`
  - `migrations_up_to_date == true` (`0001_core_v3` .. `0004_inventory_corrections_v1`)
  - `projections_readable == true`
  - `event_worker` outbox snapshot is healthy (`dead_letter_count`, `pending_count`, `oldest_pending_age_seconds`)

---

## 2. Backup & Restore Procedure

### Create a Verified Online Backup
NAICA uses `sqlite3.Connection.backup` via `naica.operations.backup.create_rc_backup` to snapshot the database safely even while in WAL mode, producing a `manifest.json` with SHA-256 digests and domain row counts:

```powershell
$env:PYTHONPATH = "backend"
python -c "from pathlib import Path; from naica.operations.backup import create_rc_backup; print(create_rc_backup(Path('backend/data/naica.db'), Path('backups/rc_snapshot_$(Get-Date -Format yyyyMMdd_HHmm)'), config_files=[Path('config/settings.yaml')]))"
```

### Restore & Verify a Backup
```powershell
$env:PYTHONPATH = "backend"
python -c "from pathlib import Path; from naica.operations.backup import restore_and_verify_rc_backup; print(restore_and_verify_rc_backup(Path('backups/rc_snapshot_YYYYMMDD_HHMM'), Path('backups/verify_restore')))"
```
1. Ensure `"RESTORE_SUCCESS": true`, `"integrity_ok": true`, and `"foreign_key_violations": 0`.
2. Stop the FastAPI backend service.
3. Copy `backups/verify_restore/naica_restored.db` to `backend/data/naica.db` (removing any stale `naica.db-wal` / `naica.db-shm` files).
4. Start the FastAPI backend and verify `GET /ready` returns `200 OK`.

---

## 3. Upgrade & Rollback Procedure

### Safe Upgrade Procedure
1. **Pre-Upgrade Backup**: Run `create_rc_backup` and verify `BACKUP_CREATED == true`.
2. **Stop Services**: Stop Next.js and FastAPI.
3. **Deploy New Release Code**: Pull the release tag/branch and install pinned dependencies (`pip install -r requirements.txt` and `npm ci && npm run build`).
4. **Start Backend & Verify Migrations**: Start FastAPI. `db.init_db()` automatically applies any unapplied migrations in `schema_migrations`.
5. **Check Readiness**: Query `GET /ready`. Confirm `migrations_up_to_date == true` and `status == "ready"`.

### Rollback Procedure (If Upgrade Fails)
1. Stop FastAPI and Next.js.
2. Restore `naica_backup.db` from the pre-upgrade backup bundle to `backend/data/naica.db` (and remove `naica.db-wal` / `naica.db-shm`).
3. Check out the previous release tag.
4. Start FastAPI and verify `GET /ready` returns `200 OK`.

---

## 4. Inspecting Outbox & Dead-Letter Events

### Check Outbox Queue Health
Query `GET /ready` or run:
```powershell
$env:PYTHONPATH = "backend"
python -c "from naica.database import db; from naica.events import get_worker_health_snapshot; conn = db.get_conn(); print(get_worker_health_snapshot(conn))"
```

### Inspect Dead-Letter Events
```powershell
$env:PYTHONPATH = "backend"
python -c "from naica.database import db; from naica.events import list_outbox_events; conn = db.get_conn(); print(list_outbox_events(conn, status='DEAD_LETTER'))"
```
- Events in `DEAD_LETTER` preserve `last_error`, `retry_count`, `schema_version`, and full JSON `payload`.
- Once the underlying handler or schema issue is resolved, reset the event for reprocessing:
  ```sql
  UPDATE assurance_outbox
  SET status = 'PENDING', retry_count = 0, next_retry_at = NULL, claimed_by = NULL, claimed_at = NULL
  WHERE status = 'DEAD_LETTER' AND event_id = '<EVENT_ID>';
  ```

---

## 5. Rebuilding Projections

Because `assurance_projections` is a derived read model and `assurance_outbox` + domain tables are the source of truth, projections can be deterministically rebuilt at any time without losing domain history:

```powershell
$env:PYTHONPATH = "backend"
python -c "from naica.database import db; from naica.events import rebuild_projection; conn = db.get_conn(); print(rebuild_projection(conn))"
```
- You can also rebuild a single scope (`scope_type='site', scope_key='Yaounde'` or `scope_type='incident', scope_key='<INCIDENT_ID>'`).

---

## 6. Rotating Credentials & Vault Keys

### Rotating Admin / Operator Passwords
- Via UI: **Administration → Utilisateurs → Réinitialiser le mot de passe**
- Via API: `POST /api/v1/users/{username}/password` (Admin role required; action is recorded in `operational_audit_log`).

### Updating Device / Service Secrets in the Encrypted Vault
- Via API: `POST /api/v1/settings` with `{"secrets": {"fortigate_token": "...", "smtp_pass": "...", "ollama_api_key": "..."}}` or `POST /api/v1/devices` with device credentials.
- All secrets are encrypted via `Fernet` (`AES-128-CBC + HMAC-SHA256`) into `config/vault.yaml.enc`.

---

## 7. Handling Stale Evidence & Offline Mode

- When NAICA cannot reach a site or device, or when collected evidence exceeds its freshness window (`> 72h`), NAICA transitions compliance evaluations to `UNKNOWN` (`stale=True`) and marks operational alerts as `evidence_missing`.
- **Missing or stale evidence never auto-resolves an open alert or incident.**
- To clear `evidence_missing` on a site:
  1. Restore management connectivity (SSH/SNMP/FortiOS API) to the site.
  2. Trigger a collection via `POST /api/v1/collections/trigger` (`{"site": "Yaounde"}`).
  3. Or, if the issue was remediated during a maintenance window and verified manually, resolve the alert/incident with an explicit human actor and reason (`fixed`).

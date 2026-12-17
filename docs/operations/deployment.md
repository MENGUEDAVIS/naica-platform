# NAICA CFAO — Deployment & Runtime Architecture Guide (`rc-1.0.0`)

## 1. Runtime Architecture Overview

NAICA is deployed as an internal on-premises Continuous Infrastructure Assurance appliance for **CFAO Mobility Cameroon**. All telemetry, configuration evidence, compliance evaluations, vulnerability assessments, and operational incidents remain inside the CFAO perimeter.

```
                   +-------------------------------------------+
                   |       Reverse Proxy (Nginx / Caddy)       |
                   |     TLS 1.2/1.3  |  Port 443 -> 3000/8000 |
                   +---------------------+---------------------+
                                         |
            +----------------------------+----------------------------+
            |                                                         |
            v                                                         v
+---------------------------+                             +---------------------------+
|   Next.js Frontend UI     |                             |   FastAPI Backend API     |
|   (Port 3000, Node 20+)   | --------------------------> |   (Port 8000, Python 3.11)|
|   App Router / Proxy      |   /api/v1/* (Bearer Auth)   |   REST + /health + /ready |
+---------------------------+                             +-------------+-------------+
                                                                        |
                                         +------------------------------+------------------------------+
                                         |                              |                              |
                                         v                              v                              v
                           +---------------------------+  +---------------------------+  +---------------------------+
                           |   SQLite Database (WAL)   |  |  AssuranceOutboxWorker    |  |   Fernet Secret Vault     |
                           |   backend/data/naica.db   |  |  Single-Leader / Lease    |  |   config/vault.yaml.enc   |
                           |   + schema_migrations     |  |  Outbox -> Projections    |  |   + config/.vault_key     |
                           +---------------------------+  +---------------------------+  +---------------------------+
```

---

## 2. Process & Worker Topology

| Component | Entrypoint | Recommended Concurrency | Role |
| :--- | :--- | :--- | :--- |
| **FastAPI API Server** | `python -m uvicorn api.server:app --host 127.0.0.1 --port 8000 --workers 1` | `1` process (async + threadpool) | Serves `/api/v1/*`, `/health`, `/ready`, `/metrics`; enforces RBAC, redaction, and transactional outbox writes. |
| **Assurance Outbox Worker** | `AssuranceOutboxWorker(worker_id="naica-worker-1")` | `1` active leader (supports lease contention & recovery) | Claims `PENDING`/`FAILED` events from `assurance_outbox`, updates `assurance_projections`, invalidates caches, recovers stale leases. |
| **Next.js Frontend** | `npm run start -- -p 3000 -H 127.0.0.1` | `1` process | Serves the Square UI operator console and proxies `/api/v1/*` requests to FastAPI. |
| **Collector / Scheduler** | Triggered via `POST /api/v1/collections/trigger` or scheduled CLI | `1` job at a time (`_col_lock` mutex) | Executes read-only SSH/Telnet/SNMP/FortiOS collection when connected to the CFAO management VLAN. |

> **Important SQLite Concurrency Constraint**: Because NAICA uses SQLite in `WAL` mode (`busy_timeout = 30000 ms`, `synchronous = NORMAL`), run FastAPI and the outbox worker on the **same host filesystem** (local SSD/NVMe, never over SMB/NFS network shares).

---

## 3. Environment Variables & Configuration Files

| Variable / File | Default / Location | Purpose |
| :--- | :--- | :--- |
| `PYTHONPATH` | `backend` | Ensures `naica.*`, `api.*`, and `config.*` packages resolve deterministically. |
| `NAICA_BACKEND_URL` | `http://127.0.0.1:8000` | Upstream FastAPI URL used by the Next.js server-side proxy (`frontend/app/api/v1/[...path]/route.ts`). |
| `config/settings.yaml` | Repository `config/settings.yaml` | Operational parameters (collection intervals, site subnets, Ollama URL/model, schedules). Contains `VAULT:<key>` pointers instead of plaintext secrets. |
| `config/vault.yaml.enc` | Repository `config/vault.yaml.enc` | Fernet-encrypted secret store containing device credentials (`<hostname>_pass`, `<hostname>_enable`, `<hostname>_snmp`), `fortigate_token`, `smtp_pass`, and `ollama_api_key`. |
| `config/.vault_key` | Repository `config/.vault_key` | 32-byte URL-safe base64 Fernet master key. Must have `0600` permissions (owner read/write only) and be stored outside version control. |

---

## 4. File Permissions & Host Hardening

On Linux/Windows production hosts:
1. **Service Account**: Run NAICA under a dedicated non-root account (`naica-svc`).
2. **Secret Key Permissions**:
   - Linux: `chmod 600 config/.vault_key config/vault.yaml.enc`
   - Windows: Restrict NTFS ACL on `config\.vault_key` and `config\vault.yaml.enc` to `naica-svc` and `Administrators` only.
3. **Database Directory Permissions**:
   - `chmod 750 backend/data` and `chmod 640 backend/data/naica.db*` (must allow write access to `backend/data/` so SQLite can create `-wal` and `-shm` files).
4. **Bootstrap Admin Rotation**:
   - Immediately after initial deployment, rotate the bootstrap `admin` password via `POST /api/v1/users/admin/password` or the UI Administration screen.

---

## 5. Startup & Shutdown Ordering

### Startup Sequence
1. Verify `config/.vault_key` and `config/vault.yaml.enc` exist and are readable.
2. Start **FastAPI Backend** (`uvicorn api.server:app --host 127.0.0.1 --port 8000`):
   - `db.init_db()` automatically checks `schema_migrations` and applies any pending versioned migrations (`0001_core_v3` through `0004_inventory_corrections_v1`).
3. Poll `GET http://127.0.0.1:8000/ready` until HTTP `200` (`"ready": true`) is returned.
4. Start **Next.js Frontend** (`npm run start`).
5. Enable reverse proxy traffic on port `443`.

### Graceful Shutdown Sequence
1. Drain reverse proxy traffic.
2. Stop Next.js Frontend (`SIGTERM`).
3. Stop Collector / Outbox Worker (allow in-flight leased events to complete or rely on automatic lease expiry recovery on next startup).
4. Stop FastAPI Backend (`SIGTERM`) so SQLite checkpoints the WAL cleanly.

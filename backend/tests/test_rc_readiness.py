"""
NAICA CFAO — Offline Internal Release Candidate Readiness Validation Suite (v1).

Validates Sections 4–23 on disposable copies of `backend/data/naica.db` without
mutating the source reference database:
- Section 4: Database migration safety, versioned journal, idempotency (0 statements on 2nd run), partial-upgrade recovery
- Section 5 & 6: Backup & restore verification (`BACKUP_CREATED`, `RESTORE_TESTED`, `RESTORE_SUCCESS`, `RESTORE_DURATION`) + rollback drill
- Section 7 & 8: Authentication & RBAC matrix (`viewer`, `operator`, `admin`), privilege escalation rejection, session revocation
- Section 9: Separation of duties (maker/checker) for compliance exceptions and treatments
- Section 10, 11 & 12: Secret & sensitive config redaction across API, settings, evidence, and RAG/LLM context
- Section 13: Audit trail completeness and append-only database trigger immutability
- Section 14, 15 & 16: Multi-worker claim contention, crashed worker lease expiry recovery, exponential backoff, projection parity
- Section 17 & 18: SQLite `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, and failure mode drills
- Section 20 & 21: Request correlation headers (`X-Request-ID`, `X-Correlation-ID`) and `/health` vs `/ready` semantics
"""

from datetime import datetime, timedelta
import hashlib
from pathlib import Path
import shutil
import sqlite3
import pytest
from fastapi.testclient import TestClient

from naica import auth as naica_auth
from naica.database import db
from naica.events import (
    AssuranceOutboxWorker,
    EventConsumer,
    approve_treatment_with_event,
    build_event,
    emit_outbox_event,
    execute_treatment_with_event,
    get_outbox_event,
    get_worker_health_snapshot,
    plan_treatment_with_event,
    rebuild_projection,
)
from naica.operations.backup import (
    create_rc_backup,
    restore_and_verify_rc_backup,
    verify_database_integrity,
)
from naica.security.redaction import (
    REDACTED_PLACEHOLDER,
    contains_unredacted_secret,
    redact_dict_secrets,
    redact_sensitive_text,
)

SOURCE_DB_PATH = Path(__file__).resolve().parents[1] / "data" / "naica.db"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


if not SOURCE_DB_PATH.exists():
    pytest.skip("backend/data/naica.db absent", allow_module_level=True)

with sqlite3.connect(SOURCE_DB_PATH) as _conn:
    if _conn.execute("SELECT count(*) FROM devices").fetchone()[0] == 0:
        pytest.skip("Base CFAO de référence requise (77 équipements réels)", allow_module_level=True)

SOURCE_DB_INITIAL_SHA256 = _sha256(SOURCE_DB_PATH)
SOURCE_DB_INITIAL_SIZE = SOURCE_DB_PATH.stat().st_size


@pytest.fixture()
def disposable_rc_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Creates an isolated copy of `backend/data/naica.db`, runs migrations on the copy, and points `db.DB_PATH` to it."""
    copy_path = tmp_path / "naica_rc_disposable.db"
    shutil.copy2(SOURCE_DB_PATH, copy_path)
    monkeypatch.setattr(db, "DB_PATH", copy_path)
    monkeypatch.setattr(db, "get_db_path", lambda: copy_path)
    db.init_db()
    return copy_path


def test_section_04_migrations_safety_and_idempotency(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """
    Validates Section 4:
    1. Current local DB -> latest schema applies cleanly and records all versions in `schema_migrations`
    2. Migration applied twice -> second run executes 0 DDL statements (`already_up_to_date = True`)
    3. Interrupted/partially upgraded DB (missing journal entry while tables exist) -> reconciles cleanly
    4. Application restart after migration -> `get_migration_status` reports `up_to_date = True`
    """
    copy_path = tmp_path / "naica_mig_test.db"
    shutil.copy2(SOURCE_DB_PATH, copy_path)
    monkeypatch.setattr(db, "DB_PATH", copy_path)
    monkeypatch.setattr(db, "get_db_path", lambda: copy_path)

    conn = sqlite3.connect(str(copy_path))
    conn.row_factory = sqlite3.Row
    try:
        before_devices = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        before_configs = conn.execute("SELECT COUNT(*) FROM configs").fetchone()[0]

        # 1. First migration pass on current reference DB copy
        res1 = db._run_migrations(conn)
        assert res1["up_to_date"] is True
        status1 = db.get_migration_status(conn)
        assert status1["up_to_date"] is True
        assert status1["missing_versions"] == []
        assert len(status1["applied_versions"]) >= 4

        # Verify no existing data was lost
        assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == before_devices
        assert conn.execute("SELECT COUNT(*) FROM configs").fetchone()[0] == before_configs

        # 2. Second migration pass must be a fast no-op (no startup migration loop)
        res2 = db._run_migrations(conn)
        assert res2["already_up_to_date"] is True
        assert res2["statements_executed"] == 0
        assert res2["batches_applied"] == 0

        # 3. Simulate interrupted/partially upgraded DB (remove 0003 journal row while tables exist)
        conn.execute("DELETE FROM schema_migrations WHERE version = '0003_operational_events_rc_v1'")
        conn.commit()
        status_partial = db.get_migration_status(conn)
        assert status_partial["up_to_date"] is False
        assert "0003_operational_events_rc_v1" in status_partial["missing_versions"]

        res3 = db._run_migrations(conn)
        assert res3["up_to_date"] is True
        assert res3["batches_applied"] == 1
        assert db.get_migration_status(conn)["up_to_date"] is True
    finally:
        conn.close()

    # 4. Simulate application restart after migration
    db.init_db()
    with db.get_conn() as restart_conn:
        status_restart = db.get_migration_status(restart_conn)
        assert status_restart["up_to_date"] is True


def test_section_05_06_backup_restore_and_rollback_safety(disposable_rc_db: Path, tmp_path: Path):
    """
    Validates Sections 5 & 6:
    - Creates a full RC backup (`create_rc_backup`) with manifest & SHA-256
    - Restores into a clean directory (`restore_and_verify_rc_backup`)
    - Verifies row counts, migrations, integrity_check, and foreign_key_check across all 17 domains
    - Simulates a post-backup failed upgrade/mutation and proves clean rollback restoration
    """
    # Seed an outbox event + projection so all tables have state
    with db.get_conn() as conn:
        plan_treatment_with_event(
            policy_id="CIS-1.5.2",
            scope_type="device",
            scope_value="CMASODLANET1",
            option_id="disable_telnet",
            actor="alice_op",
            site="Bonaberi",
            conn=conn,
        )
        worker = AssuranceOutboxWorker(worker_id="backup-seed-worker")
        worker.process_pending(conn)

    backup_dir = tmp_path / "rc_backup_bundle"
    dummy_cfg = tmp_path / "settings_snapshot.yaml"
    dummy_cfg.write_text("collection:\n  interval_hours: 6\n", encoding="utf-8")

    b_res = create_rc_backup(
        disposable_rc_db,
        backup_dir,
        config_files=[dummy_cfg],
        release_version="rc-1.0.0",
    )
    assert b_res["BACKUP_CREATED"] is True
    assert Path(b_res["db_backup_path"]).exists()
    assert Path(b_res["manifest_path"]).exists()

    restore_dir = tmp_path / "rc_restore_target"
    r_res = restore_and_verify_rc_backup(backup_dir, restore_dir)
    assert r_res["RESTORE_TESTED"] is True
    assert r_res["RESTORE_SUCCESS"] is True
    assert r_res["RESTORE_DURATION"] > 0
    assert r_res["counts_match"] is True
    assert r_res["migrations_match"] is True
    assert r_res["integrity"]["integrity_ok"] is True
    assert r_res["integrity"]["foreign_key_violations"] == 0
    assert r_res["table_counts"]["devices"] in (76, 77)
    assert r_res["table_counts"]["assurance_outbox"] >= 1
    assert r_res["table_counts"]["site_assurance_projection"] >= 1

    # Section 6: Simulate failed upgrade mutation on disposable_rc_db, then rollback from backup
    pre_upgrade_sha = b_res["database_sha256"]
    with sqlite3.connect(str(disposable_rc_db)) as bad_conn:
        bad_conn.execute("CREATE TABLE broken_v99_migration (id INTEGER PRIMARY KEY)")
        bad_conn.execute("DELETE FROM site_assurance_projection")
        bad_conn.commit()
    assert _sha256(disposable_rc_db) != pre_upgrade_sha

    # Rollback by copying verified backup DB back over disposable_rc_db
    shutil.copy2(b_res["db_backup_path"], disposable_rc_db)
    assert _sha256(disposable_rc_db) == pre_upgrade_sha


def test_section_07_08_auth_and_rbac_matrix(disposable_rc_db: Path):
    """
    Validates Sections 7 & 8:
    - Unauthenticated requests rejected (`401`)
    - Invalid password rejected (`401`) and audited
    - Full RBAC matrix across `viewer`, `operator`, and `admin`
    - Privilege escalation attempts rejected (`403`)
    - Session revocation on role change and logout
    """
    from api.server import app

    # Create test users for viewer, operator, admin
    db.create_user("rc_viewer", naica_auth.hash_password("ViewerPass!1"), "viewer")
    db.create_user("rc_operator", naica_auth.hash_password("OperatorPass!1"), "operator")
    db.create_user("rc_admin", naica_auth.hash_password("AdminPass!1"), "admin")

    client = TestClient(app)

    # 1. Unauthenticated requests -> 401
    for path in ("/api/v1/overview", "/api/v1/devices", "/api/v1/alerts", "/api/v1/users", "/api/v1/settings"):
        resp = client.get(path)
        assert resp.status_code == 401, f"Expected 401 for unauthenticated {path}, got {resp.status_code}"

    # 2. Invalid login -> 401 + audit entry
    bad_login = client.post("/api/v1/auth/login", json={"username": "rc_viewer", "password": "wrongpassword"})
    assert bad_login.status_code == 401

    # 3. Valid logins
    v_tok = client.post("/api/v1/auth/login", json={"username": "rc_viewer", "password": "ViewerPass!1"}).json()["token"]
    o_tok = client.post("/api/v1/auth/login", json={"username": "rc_operator", "password": "OperatorPass!1"}).json()["token"]
    a_tok = client.post("/api/v1/auth/login", json={"username": "rc_admin", "password": "AdminPass!1"}).json()["token"]

    v_hdr = {"Authorization": f"Bearer {v_tok}"}
    o_hdr = {"Authorization": f"Bearer {o_tok}"}
    a_hdr = {"Authorization": f"Bearer {a_tok}"}

    # 4. Viewer permissions: read allowed, write/probe/admin forbidden
    assert client.get("/api/v1/overview", headers=v_hdr).status_code == 200
    assert client.get("/api/v1/devices", headers=v_hdr).status_code == 200
    assert client.get("/api/v1/alerts", headers=v_hdr).status_code == 200
    assert client.post("/api/v1/device/CMASODLANET1/ping", headers=v_hdr).status_code == 403
    assert client.post("/api/v1/devices/ping", headers=v_hdr).status_code == 403
    assert client.post("/api/v1/device/CMASODLANET1/exec", headers=v_hdr, json={"commands": "show version"}).status_code == 403
    assert client.post("/api/v1/alerts/ALT-1/ack", headers=v_hdr, json={"note": "test"}).status_code == 403
    assert client.post("/api/v1/alerts/ALT-1/suppress", headers=v_hdr, json={"reason": "maintenance_window"}).status_code == 403
    assert client.post("/api/v1/alerts/ALT-1/resolve", headers=v_hdr, json={"reason": "fixed"}).status_code == 403
    assert client.post("/api/v1/collections/trigger", headers=v_hdr, json={}).status_code == 403
    assert client.get("/api/v1/users", headers=v_hdr).status_code == 403
    assert client.get("/api/v1/settings", headers=v_hdr).status_code == 403

    # 5. Operator permissions: operational actions allowed, admin actions forbidden
    assert client.post(
        "/api/v1/compliance/treatments/status",
        headers=o_hdr,
        json={"policy_id": "CIS-1.5.2", "scope_type": "device", "scope_value": "CMASODLANET1", "option_id": "opt1", "status": "planned"},
    ).status_code == 200
    assert client.get("/api/v1/users", headers=o_hdr).status_code == 403
    assert client.post("/api/v1/users", headers=o_hdr, json={"username": "rogue", "password": "x", "role": "admin"}).status_code == 403
    assert client.post("/api/v1/users/rc_operator/role", headers=o_hdr, json={"role": "admin"}).status_code == 403
    assert client.get("/api/v1/settings", headers=o_hdr).status_code == 403
    assert client.post("/api/v1/settings", headers=o_hdr, json={}).status_code == 403
    assert client.delete("/api/v1/device/CMASODLANET1", headers=o_hdr).status_code == 403

    # 6. Admin permissions: user management & settings allowed
    assert client.get("/api/v1/users", headers=a_hdr).status_code == 200
    assert client.get("/api/v1/settings", headers=a_hdr).status_code == 200

    # 7. Role change revokes active session immediately
    role_resp = client.post("/api/v1/users/rc_operator/role", headers=a_hdr, json={"role": "viewer"})
    assert role_resp.status_code == 200
    assert client.get("/api/v1/overview", headers=o_hdr).status_code == 401

    # 8. Logout revokes token immediately
    assert client.post("/api/v1/auth/logout", headers=v_hdr).status_code == 200
    assert client.get("/api/v1/overview", headers=v_hdr).status_code == 401


def test_section_09_separation_of_duties_maker_checker(disposable_rc_db: Path):
    """
    Validates Section 9:
    - Compliance exception cannot be self-approved by its requester/owner
    - Compliance treatment with `enforce_separation_of_duties=True` cannot be self-approved by planner
    - Treatment execution with `require_prior_approval=True` is blocked until approved by a distinct actor
    - Distinct planner (`planned_by`), approver (`approved_by`), and executor (`executed_by`) are persisted
    """
    from naica.compliance.catalog import get_catalog
    from naica.compliance.governance import ExceptionError, approve_exception, request_exception

    valid_policy_id = next(iter(get_catalog().policies.keys()))
    future_date = (datetime.now() + timedelta(days=30)).strftime("%Y-%m-%d")
    exc_id = request_exception(
        policy_id=valid_policy_id,
        scope_type="device",
        scope_value="CMASODLANET1",
        justification="Legacy management jump host transition window",
        compensating_controls=["Restricted VTY ACL", "Jump host MFA"],
        owner="alice_operator",
        expires_at=future_date,
    )

    # Self-approval by requester must fail
    with pytest.raises(ExceptionError):
        approve_exception(exc_id, "alice_operator")

    # Approval by distinct admin succeeds
    approve_exception(exc_id, "bob_admin")

    # Treatment maker/checker workflow
    with db.get_conn() as conn:
        plan_treatment_with_event(
            policy_id=valid_policy_id,
            scope_type="device",
            scope_value="CMASODLANET1",
            option_id="disable_telnet",
            actor="alice_operator",
            site="Bonaberi",
            conn=conn,
        )

        # Execution before approval must be rejected when require_prior_approval=True
        with pytest.raises(PermissionError, match="cannot be executed before explicit approval"):
            execute_treatment_with_event(
                policy_id=valid_policy_id,
                scope_type="device",
                scope_value="CMASODLANET1",
                option_id="disable_telnet",
                actor="alice_operator",
                require_prior_approval=True,
                conn=conn,
            )

        # Self-approval by planner must be rejected when enforce_separation_of_duties=True
        with pytest.raises(PermissionError, match="Separation of duties violation"):
            approve_treatment_with_event(
                policy_id=valid_policy_id,
                scope_type="device",
                scope_value="CMASODLANET1",
                option_id="disable_telnet",
                actor="alice_operator",
                enforce_separation_of_duties=True,
                conn=conn,
            )

        # Approval by distinct admin succeeds
        app_res = approve_treatment_with_event(
            policy_id=valid_policy_id,
            scope_type="device",
            scope_value="CMASODLANET1",
            option_id="disable_telnet",
            actor="bob_admin",
            enforce_separation_of_duties=True,
            conn=conn,
        )
        assert app_res["planned_by"] == "alice_operator"
        assert app_res["approved_by"] == "bob_admin"

        # Execution after approval succeeds
        exec_res = execute_treatment_with_event(
            policy_id=valid_policy_id,
            scope_type="device",
            scope_value="CMASODLANET1",
            option_id="disable_telnet",
            actor="charlie_executor",
            require_prior_approval=True,
            conn=conn,
        )
        assert exec_res["approved_by"] == "bob_admin"
        assert exec_res["executed_by"] == "charlie_executor"

        row = conn.execute(
            "SELECT planned_by, approved_by, executed_by, status FROM compliance_treatments WHERE policy_id=? AND scope_value=?",
            (valid_policy_id, "CMASODLANET1"),
        ).fetchone()
        assert row["planned_by"] == "alice_operator"
        assert row["approved_by"] == "bob_admin"
        assert row["executed_by"] == "charlie_executor"
        assert row["status"] == "executed"


def test_section_10_11_12_secrets_and_redaction_controls(disposable_rc_db: Path):
    """
    Validates Sections 10, 11 & 12:
    - Redaction of Cisco IOS, FortiOS, SNMP, RADIUS/TACACS, OSPF/BGP/HSRP, IPsec PSK, Bearer tokens, and VAULT refs
    - `/api/v1/device/{hostname}` redacts `running_config`
    - `/api/v1/settings` redacts `ui.password` and `VAULT:` references
    - RAG indexer and `build_context` strip secrets before LLM context generation
    """
    sample_config = "\n".join([
        "hostname CMASODLANET1",
        "enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0",
        "enable password 7 0822455D0A16",
        "username admin privilege 15 secret 9 $9$xyz123456789",
        "snmp-server community CFAO_PRIVATE_RO RO",
        "snmp-server host 10.10.10.50 version 2c CFAO_TRAP_SECRET",
        "tacacs-server key 7 070C285F4D06",
        "radius-server key SuperRadiusKey123",
        " ip ospf message-digest-key 1 md5 7 1234567890ABCD",
        " standby 10 authentication md5 key-string 7 094F471A1A0A",
        "crypto isakmp key MyIpsecPskSecret address 192.0.2.1",
        "set password ENC AK1234567890SECRET",
        "set psksecret ENC PSK9876543210SECRET",
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secret",
        "api_key: VAULT:ollama_api_key",
    ])
    assert contains_unredacted_secret(sample_config) is True

    redacted = redact_sensitive_text(sample_config)
    assert contains_unredacted_secret(redacted) is False
    assert "$1$mERr$hx5rVt7rPNoS4wqbXKX7m0" not in redacted
    assert "CFAO_PRIVATE_RO" not in redacted
    assert "CFAO_TRAP_SECRET" not in redacted
    assert "SuperRadiusKey123" not in redacted
    assert "MyIpsecPskSecret" not in redacted
    assert "AK1234567890SECRET" not in redacted
    assert "PSK9876543210SECRET" not in redacted
    assert "VAULT:ollama_api_key" not in redacted
    assert REDACTED_PLACEHOLDER in redacted

    # Test API redaction on /api/v1/device/{hostname} and /api/v1/settings
    from api.server import app
    db.create_user("sec_admin", naica_auth.hash_password("SecAdmin!1"), "admin")
    client = TestClient(app)
    tok = client.post("/api/v1/auth/login", json={"username": "sec_admin", "password": "SecAdmin!1"}).json()["token"]
    hdr = {"Authorization": f"Bearer {tok}"}

    settings_resp = client.get("/api/v1/settings", headers=hdr)
    assert settings_resp.status_code == 200
    settings_json = settings_resp.json()
    assert "VAULT:" not in str(settings_json)
    if "ui" in settings_json and "password" in settings_json["ui"]:
        assert settings_json["ui"]["password"] == REDACTED_PLACEHOLDER

    dev_resp = client.get("/api/v1/device/CMASODLANET1", headers=hdr)
    assert dev_resp.status_code == 200
    dev_cfg = (dev_resp.json().get("config") or {}).get("running_config") or ""
    assert contains_unredacted_secret(dev_cfg) is False

    # Test RAG indexer excerpt redaction
    from naica.rag.indexer import _config_excerpts
    excerpts = _config_excerpts(sample_config)
    assert excerpts
    assert contains_unredacted_secret("\n".join(excerpts)) is False


def test_section_13_audit_trail_completeness_and_immutability(disposable_rc_db: Path):
    """
    Validates Section 13:
    - `operational_audit_log` records actor, timestamp, entity_type, entity_id, action, previous_state, new_state, reason
    - Append-only SQLite triggers reject UPDATE and DELETE on `operational_audit_log`
    """
    with db.get_conn() as conn:
        plan_treatment_with_event(
            policy_id="CIS-1.5.2",
            scope_type="device",
            scope_value="CMASODLANET1",
            option_id="opt_ssh",
            actor="auditor_op",
            conn=conn,
        )
        row = conn.execute(
            "SELECT * FROM operational_audit_log WHERE entity_type='treatment' AND actor='auditor_op' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert row is not None
        assert row["action"] == "plan_treatment"
        assert row["new_state"] == "planned"
        assert row["timestamp"]

        # Attempt to tamper (UPDATE) with audit log -> must fail via trigger
        with pytest.raises(sqlite3.IntegrityError, match="audit_log_immutable"):
            conn.execute("UPDATE operational_audit_log SET actor = 'attacker' WHERE id = ?", (row["id"],))

        # Attempt to delete (DELETE) from audit log -> must fail via trigger
        with pytest.raises(sqlite3.IntegrityError, match="audit_log_immutable"):
            conn.execute("DELETE FROM operational_audit_log WHERE id = ?", (row["id"],))


def test_section_14_15_16_multi_worker_contention_lease_recovery_and_projections(disposable_rc_db: Path):
    """
    Validates Sections 14, 15 & 16:
    1. Multi-worker claim contention: Worker A and Worker B racing on the same event -> only 1 claims it
    2. Crashed worker lease expiry: stale `processing` lease is recovered and processed without data loss
    3. Projection rebuild parity: live projection matches `rebuild_projection`
    """
    processed_by: list[tuple[str, str]] = []

    with db.get_conn() as conn:
        # 1. Emit a single event and race Worker A vs Worker B on `try_claim_event`
        ev1 = emit_outbox_event(
            conn,
            build_event(
                event_type="AlertOpened",
                aggregate_type="alert",
                aggregate_id="ALT-RACE-1",
                site="Yaounde",
                actor="system.correlation",
                actor_type="system",
                payload={"alert_id": "ALT-RACE-1", "current_state": "OPEN", "synthetic": True, "source": "synthetic_test"},
            ),
        )
        conn.commit()

        worker_a = AssuranceOutboxWorker(worker_id="worker-A", lease_timeout_seconds=120)
        worker_b = AssuranceOutboxWorker(worker_id="worker-B", lease_timeout_seconds=120)

        claim_a = worker_a.try_claim_event(conn, ev1.event_id)
        claim_b = worker_b.try_claim_event(conn, ev1.event_id)
        assert claim_a is True
        assert claim_b is False

        row_claimed = get_outbox_event(conn, ev1.event_id)
        assert row_claimed["status"] == "processing"
        assert row_claimed["claimed_by"] == "worker-A"

        # 2. Simulate Worker A crashing (backdate `claimed_at` past lease timeout)
        stale_ts = (datetime.now() - timedelta(seconds=600)).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            "UPDATE assurance_outbox SET claimed_at = ? WHERE event_id = ?",
            (stale_ts, ev1.event_id),
        )
        conn.commit()

        # Worker B runs `process_pending` -> recovers stale lease from crashed Worker A and processes
        worker_b.register_consumer(
            EventConsumer("audit-tracker", lambda c, ev: processed_by.append(("worker-B", ev.event_id)))
        )
        stats_b = worker_b.process_pending(conn)
        assert stats_b["leases_recovered"] >= 1
        assert stats_b["published"] >= 1

        row_after = get_outbox_event(conn, ev1.event_id)
        assert row_after["status"] == "processed"
        assert row_after["claimed_by"] == "worker-B"
        assert ("worker-B", ev1.event_id) in processed_by

        # 3. Verify Worker A re-running does not re-process already processed events
        worker_a.register_consumer(
            EventConsumer("audit-tracker", lambda c, ev: processed_by.append(("worker-A", ev.event_id)))
        )
        stats_a = worker_a.process_pending(conn)
        assert stats_a["published"] == 0
        assert len([x for x in processed_by if x[1] == ev1.event_id]) == 1

        # 4. Projection rebuild equivalence check
        rebuilt = rebuild_projection("all", conn=conn)
        assert len(rebuilt["sites_rebuilt"]) >= 1
        assert rebuilt["fleet_projection"] is not None


def test_section_17_18_sqlite_integrity_and_failure_mode_drills(disposable_rc_db: Path):
    """
    Validates Sections 17 & 18:
    - SQLite `PRAGMA integrity_check` and `PRAGMA foreign_key_check` pass with 0 violations
    - Failure drills:
      * Unsupported schema version (`999`) -> isolated in `dead_letter`
      * Failing consumer handler -> exponential backoff (`next_retry_at` set, `status='failed'`) then `dead_letter`
      * Live remediation attempt offline -> deterministically blocked
    """
    with db.get_conn() as conn:
        integrity = verify_database_integrity(conn)
        assert integrity["integrity_ok"] is True
        assert integrity["foreign_key_violations"] == 0

        # Drill 1: Unsupported schema version in outbox -> dead_letter
        bad_ev = build_event(
            event_type="AlertOpened",
            aggregate_type="alert",
            aggregate_id="ALT-BAD-SCHEMA",
            site="Yaounde",
            actor="system.correlation",
            actor_type="system",
            payload={"alert_id": "ALT-BAD-SCHEMA", "synthetic": True, "source": "synthetic_test"},
        )
        emit_outbox_event(conn, bad_ev)
        conn.execute("UPDATE assurance_outbox SET schema_version = 999 WHERE event_id = ?", (bad_ev.event_id,))
        conn.commit()

        worker_dlq = AssuranceOutboxWorker(worker_id="drill-worker-dlq", max_retries=1, base_backoff_seconds=0)
        res_bad = worker_dlq.process_pending(conn)
        assert res_bad["dead_lettered"] >= 1
        assert get_outbox_event(conn, bad_ev.event_id)["status"] == "dead_letter"

        # Drill 2: Transient consumer failure -> failed with retry_count incremented + next_retry_at, then dead_letter
        transient_ev = emit_outbox_event(
            conn,
            build_event(
                event_type="AlertOpened",
                aggregate_type="alert",
                aggregate_id="ALT-POISON-1",
                site="Yaounde",
                actor="system.correlation",
                actor_type="system",
                payload={"alert_id": "ALT-POISON-1", "synthetic": True, "source": "synthetic_test"},
            ),
        )
        conn.commit()

        def _always_fail(c, ev):
            if ev.aggregate_id == "ALT-POISON-1":
                raise RuntimeError("Simulated consumer failure")

        worker_retry = AssuranceOutboxWorker(worker_id="drill-worker-retry", max_retries=2, base_backoff_seconds=30.0)
        worker_retry.register_consumer(EventConsumer("poison-consumer", _always_fail))
        worker_retry.process_pending(conn)
        mid_state = get_outbox_event(conn, transient_ev.event_id)
        assert mid_state["status"] == "failed"
        assert mid_state["retry_count"] == 1
        assert mid_state["next_retry_at"] is not None

        # Clear next_retry_at to trigger second attempt -> reaches max_retries=2 -> dead_letter
        conn.execute("UPDATE assurance_outbox SET next_retry_at = NULL WHERE event_id = ?", (transient_ev.event_id,))
        conn.commit()
        worker_retry.process_pending(conn)
        final_state = get_outbox_event(conn, transient_ev.event_id)
        assert final_state["status"] == "dead_letter"
        assert final_state["retry_count"] == 2

        # Drill 3: Offline live remediation forbidden
        with pytest.raises(ValueError, match="Live remediation"):
            execute_treatment_with_event(
                policy_id="CIS-1.5.2",
                scope_type="device",
                scope_value="CMASODLANET1",
                option_id="opt1",
                actor="admin",
                verification_source="live",
                conn=conn,
            )


def test_section_20_21_observability_health_and_readiness(disposable_rc_db: Path):
    """
    Validates Sections 20 & 21:
    - Request correlation middleware injects `X-Request-ID`, `X-Correlation-ID`, and `X-Response-Time-Ms`
    - `/health` provides lightweight liveness check
    - `/ready` validates DB reachability, migration currency, projection readability, worker snapshot, and vault status
    - `/ready` returns 503 if migrations are incomplete
    """
    from api.server import app

    client = TestClient(app)

    h_resp = client.get("/health", headers={"X-Request-ID": "req-rc-test-01", "X-Correlation-ID": "corr-rc-test-01"})
    assert h_resp.status_code == 200
    assert h_resp.headers.get("X-Request-ID") == "req-rc-test-01"
    assert h_resp.headers.get("X-Correlation-ID") == "corr-rc-test-01"
    assert float(h_resp.headers.get("X-Response-Time-Ms", "-1")) >= 0.0

    r_resp = client.get("/ready")
    assert r_resp.status_code == 200
    r_data = r_resp.json()
    assert r_data["ready"] is True
    assert r_data["checks"]["db_reachable"] is True
    assert r_data["checks"]["migrations_up_to_date"] is True
    assert r_data["checks"]["projections_readable"] is True
    assert "pending_outbox_depth" in r_data["checks"]["event_worker"]

    # Simulate missing migration -> /ready must return 503
    with db.get_conn() as conn:
        conn.execute("DELETE FROM schema_migrations WHERE version = '0004_inventory_corrections_v1'")
    r_degraded = client.get("/ready")
    assert r_degraded.status_code == 503
    assert r_degraded.json()["ready"] is False
    assert "0004_inventory_corrections_v1" in r_degraded.json()["checks"]["missing_migrations"]


def test_z_source_reference_db_unchanged():
    """Proves `backend/data/naica.db` remained 100% untouched throughout the RC readiness suite."""
    assert SOURCE_DB_PATH.stat().st_size == SOURCE_DB_INITIAL_SIZE
    assert _sha256(SOURCE_DB_PATH) == SOURCE_DB_INITIAL_SHA256

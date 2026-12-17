"""Une écriture réelle exige une demande approuvée ; elle s'annule si le contrôle échoue. Aucun équipement contacté."""
import json

import pytest

from naica.database import db
from naica.edit import change_manager, executor, guarded_apply as ga

CMDS = "interface GigabitEthernet0/10\n description unused"


class Conn:
    def __init__(self, fail_commands=False, archive=True, confirm="", revert=""):
        self.fail, self.archive, self.confirm, self.revert, self.log = fail_commands, archive, confirm, revert, []

    def send_command(self, cmd, **kw):
        self.log.append(cmd)
        if cmd == "show archive":
            return "The maximum archive configurations allowed is 10." if self.archive else "Archive feature not enabled"
        return "10:00:00 UTC"

    def send_config_set(self, commands, **kw):
        self.log.append(kw.get("config_mode_command", "configure terminal"))
        if self.fail:
            raise RuntimeError("% Invalid input")
        self.log.extend(commands)
        return "ok"

    def send_command_timing(self, cmd, **kw):
        self.log.append(cmd)
        return self.confirm if cmd == "configure confirm" else self.revert

    def enable(self): pass
    def exit_config_mode(self): pass
    def disconnect(self): pass


def test_change_is_confirmed_only_after_a_new_session_check():
    main, check = Conn(), Conn()
    state, _ = ga.apply_with_revert(main, ["x"], lambda: check, 5)
    assert state == ga.CONFIRMED and main.log[0].startswith("configure terminal revert timer")
    assert check.log[-1] == "configure confirm" and "configure revert now" not in main.log


def test_refused_command_stops_and_reverts():
    main = Conn(fail_commands=True)
    with pytest.raises(ga.ApplyError) as e:
        ga.apply_with_revert(main, ["bad"], lambda: Conn(), 5)
    assert e.value.rollback == ga.REVERTED and "configure revert now" in main.log


def test_lost_management_access_never_confirms():
    def lost():
        raise OSError("unreachable")
    main = Conn()
    with pytest.raises(ga.ApplyError) as e:
        ga.apply_with_revert(main, ["x"], lost, 5)
    assert e.value.rollback == ga.REVERTED and "configure confirm" not in main.log

    class Dead(Conn):
        def send_command_timing(self, cmd, **kw):
            raise OSError("session lost")
    with pytest.raises(ga.ApplyError) as e:
        ga.apply_with_revert(Dead(), ["x"], lost, 5)
    assert e.value.rollback == ga.REVERT_PENDING           # le minuteur de l'équipement annulera


def test_auto_revert_needs_positive_proof_of_support():
    assert ga.supports_auto_revert(Conn(), 5) and not ga.supports_auto_revert(Conn(archive=False), 5)


@pytest.fixture
def approved(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "chg.db")
    db.init_db()
    db.upsert_device({"hostname": "SW-T1", "ip": "192.0.2.21", "site": "T", "role": "access"})
    monkeypatch.setenv("NAICA_LIVE_CONFIG_APPLY_ENABLED", "true")
    monkeypatch.delenv("NAICA_REQUIRE_APPROVED_CHANGE", raising=False)
    monkeypatch.setattr(executor, "_ensure_worker", lambda: None)
    monkeypatch.setattr(executor._queue, "put", lambda job_id: None)       # aucun worker : rien ne part
    cr = change_manager.create_change_request("t", "T", ["SW-T1"], CMDS, "alice")
    change_manager.run_dry_run(cr["id"])
    return cr["id"]


def test_direct_apply_without_approval_is_refused_and_logged(approved):
    res = executor.submit_job("SW-T1", CMDS.splitlines(), "bob", dry_run=False)
    assert res["status"] == "refused" and res["code"] == "APPROVED_CHANGE_REQUIRED"
    assert db.get_edit_job(res["job_id"])["status"] == "refused"
    res = executor.submit_job("SW-T1", CMDS.splitlines(), "bob", dry_run=False, change_id=approved)   # pas encore approuvée
    assert res["code"] == "APPROVED_CHANGE_REQUIRED"
    with pytest.raises(ValueError):
        change_manager.execute_change(approved, "bob")


def test_only_the_approved_commands_on_the_targeted_device(approved):
    change_manager.approve_change_request(approved, "carol")
    other = executor.submit_job("SW-T1", ["hostname PWNED"], "bob", dry_run=False, change_id=approved)
    assert other["code"] == "APPROVED_CHANGE_REQUIRED" and "différentes" in other["message"] + db.get_edit_job(other["job_id"])["error"]
    out = change_manager.execute_change(approved, "bob")
    job = db.get_edit_job(out["jobs"][0]["job_id"])
    assert job["status"] == "queued" and job["change_id"] == approved and json.loads(job["commands"]) == CMDS.splitlines()
    with pytest.raises(ValueError):
        change_manager.execute_change(approved, "bob")                      # déjà en cours


def test_request_status_follows_the_jobs(approved):
    change_manager.approve_change_request(approved, "carol")
    job_id = change_manager.execute_change(approved, "bob")["jobs"][0]["job_id"]
    db.update_edit_job(job_id, status="failed", rollback_state="reverted")
    assert change_manager.sync_execution_status(approved) == "ROLLED_BACK"


def test_deployment_can_lift_the_requirement_explicitly(approved, monkeypatch):
    monkeypatch.setenv("NAICA_REQUIRE_APPROVED_CHANGE", "false")
    assert executor.submit_job("SW-T1", ["logging host 192.0.2.9"], "bob", dry_run=False)["status"] == "queued"


def test_second_device_is_stopped_after_a_first_failure(approved, monkeypatch):
    db.upsert_device({"hostname": "SW-T2", "ip": "192.0.2.22", "site": "T", "role": "access"})
    cr = change_manager.create_change_request("deux", "T", ["SW-T1", "SW-T2"], CMDS, "alice")
    change_manager.run_dry_run(cr["id"])
    change_manager.approve_change_request(cr["id"], "carol")
    jobs = change_manager.execute_change(cr["id"], "bob")["jobs"]
    db.update_edit_job(jobs[0]["job_id"], status="failed", finished_at="2999-01-01 00:00:00")
    executor._run_job(jobs[1]["job_id"])                                    # aucune connexion : refusé avant
    assert "STOPPED_AFTER_FAILURE" in db.get_edit_job(jobs[1]["job_id"])["error"]

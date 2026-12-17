"""Exceptions : le FAIL technique n'est jamais converti en PASS ; expiration ; séparation des rôles."""
from datetime import datetime, timedelta

import pytest

from naica.compliance import model as M, store
from naica.compliance.bridge import evaluate_and_store
from naica.compliance.governance import (
    request_exception, approve_exception, revoke_exception, governance_for, ExceptionError,
)
from naica.database import db

NOW = datetime(2026, 10, 14, 12, 0, 0)
DEV = {"id": 1, "hostname": "GOV-SW1", "site": "GOV", "role": "access"}
BAD = "line vty 0 4\n transport input telnet\n!\n"


def _req(**kw):
    a = dict(policy_id="NAICA-MGMT-001", scope_type="device", scope_value="GOV-SW1", justification="Migration SSH planifiée T1",
             compensating_controls=["ACL VTY restreinte au serveur NAICA"], owner="alice",
             expires_at=(NOW + timedict(90)).strftime("%Y-%m-%d"), now=NOW)
    a.update(kw)
    return request_exception(**a)


def timedict(d):
    return timedelta(days=d)


def test_exception_requires_justification_owner_controls_and_bounded_expiry():
    for bad in (dict(justification="x"), dict(owner=" "), dict(compensating_controls=[]), dict(compensating_controls=["  "]),
                dict(expires_at="2026-10-01"), dict(expires_at="2028-01-01"), dict(scope_type="galaxy"), dict(policy_id="NOPE")):
        with pytest.raises(ExceptionError):
            _req(**bad)


def test_pending_or_unapproved_exception_changes_nothing():
    _req(scope_value="GOV-PEND")
    g = governance_for({**DEV, "hostname": "GOV-PEND"}, "NAICA-MGMT-001", M.FAIL, store.list_exceptions(), NOW)
    assert g["governance_status"] == "NONE"


def test_owner_cannot_approve_own_exception():
    eid = _req(scope_value="GOV-SELF")
    with pytest.raises(ExceptionError):
        approve_exception(eid, "Alice", NOW)
    approve_exception(eid, "bob", NOW)


def test_approved_exception_keeps_technical_fail_and_adds_governance_axis():
    did = db.upsert_device({"hostname": "GOV-SW1", "ip": "10.5.5.5", "site": "GOV", "role": "access"})
    evs = evaluate_and_store({"id": did, "hostname": "GOV-SW1", "site": "GOV", "role": "access", "ip": "10.5.5.5", "ios_version": "15.2(7)E4"}, BAD)
    tech = next(e for e in evs if e.policy_id == "NAICA-MGMT-001")
    assert tech.state == M.FAIL
    eid = _req()
    approve_exception(eid, "bob", NOW)
    g = governance_for(DEV, "NAICA-MGMT-001", tech.state, store.list_exceptions(), NOW)
    assert g["technical_status"] == "FAIL" and g["governance_status"] == "ACCEPTED_EXCEPTION"
    assert g["exception"]["owner"] == "alice" and g["exception"]["compensating_controls"] and g["exception"]["days_left"] == 90
    # l'évaluation stockée reste FAIL : l'exception ne la réécrit pas
    cur = [r for r in store.list_current(did) if r["policy_id"] == "NAICA-MGMT-001"][0]
    assert cur["state"] == "FAIL"


def test_exception_does_not_apply_to_pass_or_other_scope_or_policy():
    eid = _req(scope_value="GOV-SW1")
    approve_exception(eid, "bob", NOW)
    exc = store.list_exceptions()
    assert governance_for(DEV, "NAICA-MGMT-001", M.PASS, exc, NOW)["governance_status"] == "NONE"
    assert governance_for(DEV, "NAICA-MGMT-001", M.UNKNOWN, exc, NOW)["governance_status"] == "NONE"
    assert governance_for({**DEV, "hostname": "AUTRE"}, "NAICA-MGMT-001", M.FAIL, exc, NOW)["governance_status"] == "NONE"
    assert governance_for(DEV, "NAICA-MGMT-004", M.FAIL, exc, NOW)["governance_status"] == "NONE"


def test_exception_expires_and_fail_returns_to_ungoverned():
    eid = _req(scope_value="GOV-EXP", expires_at=(NOW + timedelta(days=10)).strftime("%Y-%m-%d"))
    approve_exception(eid, "bob", NOW)
    exc = store.list_exceptions()
    dev = {**DEV, "hostname": "GOV-EXP"}
    soon = governance_for(dev, "NAICA-MGMT-001", M.FAIL, exc, NOW)
    assert soon["governance_status"] == "ACCEPTED_EXCEPTION" and soon["exception"]["expiring_soon"]
    later = governance_for(dev, "NAICA-MGMT-001", M.FAIL, exc, NOW + timedelta(days=11))
    assert later["governance_status"] == "EXCEPTION_EXPIRED" and later["technical_status"] == "FAIL"


def test_site_and_role_scopes_and_revocation():
    e1 = _req(scope_type="site", scope_value="GOV"); approve_exception(e1, "bob", NOW)
    assert governance_for(DEV, "NAICA-MGMT-001", M.FAIL, store.list_exceptions(), NOW)["governance_status"] == "ACCEPTED_EXCEPTION"
    revoke_exception(e1)
    exc = [e for e in store.list_exceptions() if e["id"] == e1]
    assert governance_for(DEV, "NAICA-MGMT-001", M.FAIL, exc, NOW)["governance_status"] == "NONE"
    with pytest.raises(ExceptionError):
        approve_exception(e1, "carol", NOW)


def test_evaluation_history_tracks_state_changes():
    did = db.upsert_device({"hostname": "GOV-HIST", "ip": "10.5.5.6", "site": "GOV", "role": "access"})
    dev = {"id": did, "hostname": "GOV-HIST", "site": "GOV", "role": "access", "ip": "10.5.5.6", "ios_version": "15.2(7)E4"}
    evaluate_and_store(dev, BAD)
    evaluate_and_store(dev, BAD)                                  # inchangé : pas de nouvelle ligne d'historique
    evaluate_and_store(dev, "line vty 0 4\n transport input ssh\n!\n")
    with db.get_conn() as c:
        rows = c.execute("SELECT state FROM policy_evaluation_history WHERE device_id=? AND policy_id='NAICA-MGMT-001' ORDER BY id", (did,)).fetchall()
    assert [r["state"] for r in rows] == ["FAIL", "PASS"]

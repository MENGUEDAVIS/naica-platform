"""Mise en service, maintenances opérateurs (module 11) et couverture par module."""
from datetime import datetime

import pytest

from naica import access, commissioning as cm, situations
from naica.database import db


@pytest.fixture
def fresh(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "naica.db")
    db.init_db()
    return db


def test_nothing_declared_reads_empty_and_commissioning_is_todo(fresh):
    assert cm.list_maintenances() == [] and cm.list_sites() == []
    st = cm.commissioning_status()
    assert {s["id"]: s["state"] for s in st["steps"]}["sites"] == "TODO" and st["total"] == 5


def test_maintenance_validation_state_and_cancellation_keep_trace(fresh):
    with pytest.raises(ValueError):
        cm.declare_maintenance("MTN", "2026-12-01 10:00", "2026-12-01 09:00", "x", "op")
    with pytest.raises(ValueError):
        cm.declare_maintenance("", "2026-12-01 10:00", "2026-12-01 11:00", "x", "op")
    mid = cm.declare_maintenance("MTN", "2026-12-01T10:00", "2026-12-01 12:00", "Coupure fibre", "op", site="Beach")
    now = datetime(2026, 12, 1, 11, 0)
    assert [m["id"] for m in cm.relevant_maintenances("Beach", now)] == [mid]
    assert cm.relevant_maintenances("Garoua", now) == []
    with pytest.raises(ValueError):
        cm.cancel_maintenance(mid, "op", "")
    cm.cancel_maintenance(mid, "chef", "reportée")
    row = cm.list_maintenances()[0]
    assert row["state"] == "CANCELLED" and row["declared_by"] == "op" and row["cancelled_by"] == "chef"
    assert cm.relevant_maintenances("Beach", now) == []
    with pytest.raises(LookupError):
        cm.cancel_maintenance(mid, "chef", "deux fois")


def test_fleet_wide_maintenance_reaches_situation_veille_as_declared_context(fresh, monkeypatch):
    start = datetime.now().strftime("%Y-%m-%d %H:%M")
    cm.declare_maintenance("Orange", start, "2099-01-01 00:00", "Travaux nationaux", "op")
    v = situations._veille("Beach")
    assert v["state"] == "DECLARED" and "ne prouve pas la cause" in v["message"]


def test_module_coverage_never_invents_a_percentage(fresh):
    mods = cm.module_coverage()["modules"]
    assert all(m["field_pct"] is None for m in mods)      # parc vide : rien de mesurable, jamais 0 % ni 100 %
    assert {m["code"] for m in mods} >= {"Livré", "Absent"}


def test_view_rights_for_new_routes():
    op = access.effective_access("network_operator", {}, "operator")
    aud = access.effective_access("security_auditor", {}, "viewer")
    assert access.decide("POST", "/api/v1/operator-maintenances", op)[0]
    assert access.decide("GET", "/api/v1/operator-maintenances", aud)[0]
    assert not access.decide("POST", "/api/v1/operator-maintenances", aud)[0]
    assert not access.decide("GET", "/api/v1/commissioning/status", op)[0]
    assert access.decide("GET", "/api/v1/commissioning/status", access.effective_access("it_manager", {}, "operator"))[0]

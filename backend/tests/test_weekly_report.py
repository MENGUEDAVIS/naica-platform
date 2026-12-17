"""Tests des rapports d'activité (journalier / hebdomadaire / mensuel)."""

import pytest
from pathlib import Path

from naica.database import db
from naica.reports import weekly_activity as wa
from naica.reports.weekly_activity import (
    build_activity_report,
    build_weekly_report,
    find_report,
    list_saved_reports,
    normalize_period,
    period_of_report,
    report_schedules,
    resolve_period,
    save_activity_report,
    save_weekly_report,
)
from naica.reports.renderer import render_weekly_html


@pytest.fixture(autouse=True)
def _init():
    db.init_db()


@pytest.fixture
def reports_tmp(tmp_path, monkeypatch):
    """Redirige la sortie des rapports vers un dossier temporaire."""
    out = tmp_path / "reports"
    out.mkdir()
    monkeypatch.setattr(wa, "reports_dir", lambda period_key="weekly": out)
    return out


def test_build_weekly_report_structure():
    data = build_weekly_report(days=7, include_llm_summary=False)
    assert "meta" in data
    assert "kpis" in data
    assert "site_scores" in data
    assert "priorities" in data
    assert data["meta"]["period"]["week_number"] >= 1
    assert "equipements" in data["kpis"]


def test_render_weekly_html():
    data = build_weekly_report(days=7, include_llm_summary=False)
    html = render_weekly_html(data)
    assert "Rapport hebdomadaire NAICA" in html
    assert "CFAO Mobility" in html
    assert "Activité du système" in html


def test_save_weekly_report_html():
    path = save_weekly_report(days=7, fmt="html", include_llm_summary=False)
    assert path.exists()
    assert path.suffix == ".html"
    content = path.read_text(encoding="utf-8")
    assert len(content) > 500
    saved = list_saved_reports()
    assert any(s["name"] == path.name for s in saved)

# --- Multi-périodicité : journalier / hebdomadaire / mensuel ---

@pytest.mark.parametrize(
    "period, expected_key, expected_days, expected_label",
    [
        ("daily", "daily", 1, "Journalier"),
        ("journalier", "daily", 1, "Journalier"),
        ("weekly", "weekly", 7, "Hebdomadaire"),
        ("hebdo", "weekly", 7, "Hebdomadaire"),
        ("monthly", "monthly", 30, "Mensuel"),
        ("mensuel", "monthly", 30, "Mensuel"),
        ("n_importe_quoi", "weekly", 7, "Hebdomadaire"),
    ],
)
def test_resolve_period(period, expected_key, expected_days, expected_label):
    key, days, _title, label, _slug = resolve_period(period)
    assert key == expected_key
    assert days == expected_days
    assert label == expected_label


def test_resolve_period_days_override():
    key, days, _t, _l, _s = resolve_period("daily", days=3)
    assert (key, days) == ("daily", 3)


def test_normalize_period():
    assert normalize_period("MOIS") == "monthly"
    assert normalize_period(None) == "weekly"


@pytest.mark.parametrize("period", ["daily", "weekly", "monthly"])
def test_build_activity_report_per_period(period):
    data = build_activity_report(period=period, include_llm_summary=False)
    assert data["meta"]["period_key"] == period
    assert data["meta"]["period"]["days"] == {"daily": 1, "weekly": 7, "monthly": 30}[period]
    assert data["meta"]["period"]["phrase"]
    # alias neutres exposés au template en plus des clés historiques
    assert data["kpis"]["nouvelles_nc_periode"] == data["kpis"]["nouvelles_nc_semaine"]
    assert data["kpis"]["alertes_periode"] == data["kpis"]["alertes_semaine"]


@pytest.mark.parametrize(
    "period, marker",
    [
        ("daily", "Rapport journalier NAICA"),
        ("weekly", "Rapport hebdomadaire NAICA"),
        ("monthly", "Rapport mensuel NAICA"),
    ],
)
def test_render_html_per_period(period, marker):
    html = render_weekly_html(build_activity_report(period=period, include_llm_summary=False))
    assert marker in html
    assert "CFAO Mobility" in html
    # le gabarit ne parle plus de « semaine » hors du rapport hebdomadaire
    if period != "weekly":
        assert "cette semaine" not in html


@pytest.mark.parametrize(
    "period, slug",
    [("daily", "journalier"), ("weekly", "hebdo"), ("monthly", "mensuel")],
)
def test_save_activity_report_per_period(period, slug, reports_tmp):
    path = save_activity_report(period=period, fmt="html", include_llm_summary=False)
    assert path.exists()
    assert path.parent == reports_tmp
    assert f"_{slug}_" in path.name
    assert period_of_report(path.name) == period
    assert find_report(path.name) == path


def test_list_saved_reports_filtered_by_period(reports_tmp):
    for period in ("daily", "weekly", "monthly"):
        save_activity_report(period=period, fmt="html", include_llm_summary=False)

    assert len(list_saved_reports()) == 3
    for period in ("daily", "weekly", "monthly"):
        subset = list_saved_reports(period=period)
        assert len(subset) == 1
        assert subset[0]["period"] == period
    assert list_saved_reports(limit=2) and len(list_saved_reports(limit=2)) == 2


def test_report_schedules_covers_three_periods():
    scheds = report_schedules()
    assert [s["period"] for s in scheds] == ["daily", "weekly", "monthly"]
    for s in scheds:
        assert s["when"] and isinstance(s["enabled"], bool)


def test_ping_down_is_not_counted_as_console_and_null_stays_unknown(monkeypatch):
    """Hors ligne = ping KO. Console fermée = ping OK. NULL = inconnu (ni joignable ni en panne)."""
    def boom(_device_id):
        raise AssertionError("score lu équipement par équipement")

    monkeypatch.setattr(db, "get_latest_score", boom)
    monkeypatch.setenv("NAICA_NOW", "2026-10-18 10:01:00")  # mesures fraîches (règle des 10 min)
    hosts = ("RPT_PING_KO", "RPT_CONSOLE_KO", "RPT_OK", "RPT_NULL")
    try:
        ping_id = db.upsert_device({
            "hostname": "RPT_PING_KO", "ip": "10.9.0.1", "site": "Test",
            "role": "access", "is_online": 0, "is_reachable": 1, "last_ping": "2026-10-18 10:00:00", "last_seen": "2026-10-18 10:00:00"
        })
        db.insert_compliance_score(ping_id, "Test", 42)
        db.upsert_device({
            "hostname": "RPT_CONSOLE_KO", "ip": "10.9.0.2", "site": "Test",
            "role": "access", "is_online": 1, "is_reachable": 0, "last_ping": "2026-10-18 10:00:00", "last_seen": "2026-10-18 10:00:00"
        })
        db.upsert_device({
            "hostname": "RPT_OK", "ip": "10.9.0.3", "site": "Test",
            "role": "access", "is_online": 1, "is_reachable": 1, "last_ping": "2026-10-18 10:00:00", "last_seen": "2026-10-18 10:00:00"
        })
        db.upsert_device({
            "hostname": "RPT_NULL", "ip": "10.9.0.4", "site": "Test",
            "role": "access", "is_online": None, "is_reachable": None,
        })

        data = build_activity_report(period="daily", include_llm_summary=False)
        down = {d["hostname"]: d for d in data["down_devices"]}
        console = {d["hostname"] for d in data["console_down_devices"]}
        assert "RPT_PING_KO" in down
        assert down["RPT_PING_KO"]["score"] == 42
        assert "RPT_CONSOLE_KO" not in down
        assert "RPT_CONSOLE_KO" in console
        assert "RPT_OK" not in console and "RPT_NULL" not in console
        assert "RPT_OK" not in down and "RPT_NULL" not in down
        k = data["kpis"]
        assert k["hors_ligne"] == len(data["down_devices"])
        assert k["console_fermee"] == len(data["console_down_devices"])
        # tri-état : joignables + hors ligne + console fermée + non mesurés == parc
        assert k["joignables"] + k["hors_ligne"] + k["console_fermee"] + k["non_mesures"] == k["equipements"]
        assert k["non_mesures"] >= 1  # RPT_NULL

        prios = " ".join(data["priorities"])
        assert "RPT_PING_KO" in prios and "hors ligne (ping)" in prios
        assert "RPT_CONSOLE_KO" in prios and "console" in prios
        assert "Rétablir la joignabilité" not in prios

        html = render_weekly_html(data)
        assert "Hors ligne (ping)" in html
        assert html.index("RPT_PING_KO") < html.index("En ligne, console fermée")
        assert html.index("En ligne, console fermée") < html.index("RPT_CONSOLE_KO")
        assert "cette semaine" not in html
    finally:
        for hostname in hosts:
            db.delete_device(hostname)


def test_save_reuses_built_data(monkeypatch, reports_tmp):
    data = build_activity_report(period="daily", include_llm_summary=False)

    def boom(*_a, **_k):
        raise AssertionError("second calcul du rapport")

    monkeypatch.setattr(wa, "build_activity_report", boom)
    path = save_activity_report(period="daily", fmt="html", data=data)
    assert path.parent == reports_tmp
    assert "Rapport journalier NAICA" in path.read_text(encoding="utf-8")

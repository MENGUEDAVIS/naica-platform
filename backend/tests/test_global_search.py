"""Recherche globale (palette de commandes) : tous les types, liens profonds, lecture seule."""

import pytest

from naica.database import db
from naica.search import global_search
from tests.test_rc2_reporting import add_alert, add_device, add_incident, add_ticket


@pytest.fixture(autouse=True)
def _init():
    db.init_db()


def find(res, kind):
    return [i for g in res["groups"] if g["type"] == kind for i in g["items"]]


def test_short_query_returns_nothing_and_says_so():
    r = global_search("a")
    assert r["too_short"] is True and r["groups"] == [] and r["total"] == 0


def test_finds_site_device_ip_and_serial_with_deep_links():
    add_device("srch-sw-01", "SRCH-Site", ip="10.99.7.21", serial="FOC99SRCH01", model="WS-C2960X")
    assert [i["href"] for i in find(global_search("SRCH-Site"), "site")] == ["/sites/SRCH-Site"]
    assert find(global_search("srch-sw-01"), "device")[0]["href"] == "/device/srch-sw-01"
    assert find(global_search("10.99.7.21"), "device")[0]["id"] == "srch-sw-01"
    by_serial = find(global_search("foc99srch01"), "device")
    assert by_serial and "S/N FOC99SRCH01" in by_serial[0]["sub"]


def test_finds_alert_incident_ticket_and_links_back_to_their_pages():
    add_device("srch-sw-02", "SRCH-Ops")
    add_incident("INC-SRCH-1", 9801, "SRCH-Ops")
    add_alert("ALT-SRCH-1", "SRCH-Ops", host="srch-sw-02", incident_id="INC-SRCH-1")
    add_ticket("TCK-SRCH-1", "SRCH-Ops", incident_id="INC-SRCH-1", status="RESOLVED_LOCALLY", delivery="SENT")
    assert find(global_search("ALT-SRCH-1"), "alert")[0]["href"] == "/alertes?search=ALT-SRCH-1"
    assert find(global_search("INC-SRCH-1"), "incident")[0]["href"] == "/incidents/INC-SRCH-1"
    assert find(global_search("#9801"), "incident")[0]["id"] == "INC-SRCH-1"
    t = find(global_search("TCK-SRCH-1"), "ticket")[0]
    assert t["href"] == "/incidents/INC-SRCH-1"
    assert "état local RESOLVED_LOCALLY" in t["sub"]          # état local, jamais « clos GLPI »
    assert "GLPI" not in t["sub"]


def test_finds_cve_and_treatment_policy():
    did = add_device("srch-sw-03", "SRCH-Vuln")
    with db.get_conn() as c:
        c.execute("INSERT INTO cve_findings (device_id, cve_id, cvss_score, description) VALUES (?, 'CVE-2099-12345', 9.8, 'CVE de test')", (did,))
        c.commit()
    cve = find(global_search("CVE-2099-12345"), "cve")[0]
    assert cve["href"] == "/vulnerabilites?search=CVE-2099-12345" and "CVSS 9.8" in cve["sub"]
    pol = find(global_search("NAICA-MGMT-001"), "treatment")
    assert pol and pol[0]["href"] == "/conformite/policy/NAICA-MGMT-001"


def test_wildcards_are_literal_and_unknown_query_is_empty_not_healthy():
    r = global_search("%%")
    assert r["total"] == 0 and r["too_short"] is False
    assert global_search("zzz-no-such-object")["groups"] == []


def test_search_is_read_only():
    before = global_search("srch")
    with db.get_conn() as c:
        n1 = c.execute("SELECT (SELECT COUNT(*) FROM devices)+(SELECT COUNT(*) FROM operational_alerts)").fetchone()[0]
    global_search("srch")
    with db.get_conn() as c:
        n2 = c.execute("SELECT (SELECT COUNT(*) FROM devices)+(SELECT COUNT(*) FROM operational_alerts)").fetchone()[0]
    assert n1 == n2 and before["query"] == "srch"


def test_overview_fleet_truth_is_none_or_real_never_invented():
    """Le centre d'action n'affiche que des comptes réels ; une source absente = None (« non évalué »)."""
    from api.rest import _fleet_truth_block
    b = _fleet_truth_block()
    assert set(b) == {"trust_by_state", "limited_or_unknown_sites", "knowledge_gaps_open",
                      "cve_critical_by_applicability", "treatments_blocked"}
    assert b["treatments_blocked"] is None                       # non calculable au niveau flotte : jamais un chiffre inventé
    did = add_device("srch-sw-fx", "SRCH-FX")
    with db.get_conn() as c:
        c.execute("INSERT INTO cve_findings (device_id, cve_id, cvss_score, applicability, description) VALUES (?, 'CVE-2099-0001', 9.9, 'possible', 'CVE de test')", (did,))
        c.execute("INSERT INTO cve_findings (device_id, cve_id, cvss_score, description) VALUES (?, 'CVE-2099-0002', 9.5, 'CVE de test')", (did,))
        c.commit()
    by = _fleet_truth_block()["cve_critical_by_applicability"]
    assert by.get("possible", 0) >= 1 and by.get("unassessed", 0) >= 1


def test_global_stats_flag_unknown_score_instead_of_zero(monkeypatch, tmp_path):
    """Sans évaluation sur 7 jours, le score est INCONNU (pas un 0 présenté comme une mesure)."""
    from naica.database import db as _db
    original = _db.DB_PATH
    _db.DB_PATH = tmp_path / "empty.db"
    try:
        _db.init_db()
        stats = _db.get_global_stats()
        assert stats["avg_score_known"] is False and stats["avg_score"] == 0   # clé numérique conservée pour compatibilité
        from api.rest import overview
        assert overview()["kpis"]["score"] is None
        from api.metrics_exporter import build_metrics
        assert not [l for l in build_metrics().splitlines() if l.startswith("naica_compliance_avg")]   # pas d'échantillon
    finally:
        _db.DB_PATH = original


def test_guard_blocks_background_wan_probe_in_tests():
    """Régression de l'incident du 19/10/2026 : une base vide ne doit jamais déclencher de ping réel depuis un test."""
    from naica.analyze import wan_monitor
    assert wan_monitor.probe_async()["started"] is False


def test_metrics_and_weather_access_cannot_reach_any_network_transport(monkeypatch, tmp_path):
    """Régression du 19/10/2026 : accéder aux métriques / à la météo WAN sur base vide ne lance aucun ping ni thread de sonde.

    Tous les transports de `wan_monitor` sont piégés (AssertionError s'ils sont appelés) ; on attend ensuite qu'un éventuel
    thread ait eu le temps d'agir et on vérifie qu'aucune ligne n'a été écrite, ni dans la base du test ni dans la base courante.
    """
    import threading
    import time
    from naica.analyze import wan_monitor
    from naica.database import db as _db

    def tripwire(*a, **k):
        raise AssertionError("transport réseau appelé depuis un test")

    for name in ("_ping", "_ping_subprocess", "_ping_icmplib", "probe_sites"):
        monkeypatch.setattr(wan_monitor, name, tripwire, raising=False)
    monkeypatch.setattr(wan_monitor.subprocess, "run", tripwire)

    original = _db.DB_PATH
    _db.DB_PATH = tmp_path / "empty_weather.db"
    threads_before = {t.name for t in threading.enumerate()}
    from datetime import datetime
    started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        _db.init_db()
        from api.metrics_exporter import build_metrics
        from api import rest
        wan_monitor.latest_weather()
        build_metrics()
        rest.wan_weather()
        time.sleep(0.6)                                    # laisse agir un thread éventuel
        assert not wan_monitor._probing["running"]
        with _db.get_conn() as c:
            has = c.execute("SELECT 1 FROM sqlite_master WHERE name='wan_probes'").fetchone()
            assert not has or c.execute("SELECT COUNT(*) FROM wan_probes").fetchone()[0] == 0
    finally:
        _db.DB_PATH = original
    time.sleep(0.3)                                        # un thread tardif écrirait maintenant dans la base COURANTE
    with _db.get_conn() as c:                              # base de session (jetable)
        has = c.execute("SELECT 1 FROM sqlite_master WHERE name='wan_probes'").fetchone()
        assert not has or c.execute("SELECT COUNT(*) FROM wan_probes WHERE probed_at >= ?", (started,)).fetchone()[0] == 0
    # base de référence : lecture seule, immuable (aucune écriture possible depuis ce test)
    import sqlite3
    from pathlib import Path
    ref = Path(__file__).resolve().parent.parent / "data" / "naica.db"
    if ref.exists():
        ro = sqlite3.connect(f"file:{ref.as_posix()}?mode=ro&immutable=1", uri=True)
        try:
            has = ro.execute("SELECT 1 FROM sqlite_master WHERE name='wan_probes'").fetchone()
            assert not has or ro.execute("SELECT COUNT(*) FROM wan_probes WHERE probed_at >= ?", (started,)).fetchone()[0] == 0
        finally:
            ro.close()
    assert {t.name for t in threading.enumerate()} - threads_before == set()

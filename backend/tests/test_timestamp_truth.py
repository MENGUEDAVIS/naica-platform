"""Vérité des horodatages (RC2 A3.5) : une seule règle — heure LOCALE naïve du serveur ; jamais CURRENT_TIMESTAMP (UTC).

Constat live du 19/10/2026 : `devices.last_ping` / `last_seen` écrits en UTC (13:00) alors que le reste du modèle est en
heure locale (14:03). Ces tests échouent sur une machine en UTC+1 si un écrivain repasse en UTC.
"""

import re
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from naica.database import db
from naica.netmodel.evidence import age_hours
from tests.test_rc2_reporting import add_alert, add_device

BACKEND = Path(__file__).resolve().parent.parent
TS = "%Y-%m-%d %H:%M:%S"


@pytest.fixture(autouse=True)
def _init():
    db.init_db()


def _row(host: str):
    with db.get_conn() as c:
        return dict(c.execute("SELECT * FROM devices WHERE hostname = ?", (host,)).fetchone())


def _skew(value: str) -> float:
    """Écart en secondes entre une valeur persistée et l'heure locale du serveur."""
    return abs((datetime.now() - datetime.strptime(value[:19], TS)).total_seconds())


def test_device_writers_persist_local_wall_clock():
    host = "tz-truth-sw1"
    did = add_device(host, "TZ-SITE")
    db.set_device_ping_result(host, True, 12.5)
    r = _row(host)
    assert _skew(r["last_ping"]) < 15 and _skew(r["updated_at"]) < 15
    db.mark_device_unreachable(host)
    assert _skew(_row(host)["last_seen"]) < 15
    db.mark_device_reachable(did)
    assert _skew(_row(host)["last_seen"]) < 15
    db.set_device_check_result(host, True, model="WS-TEST", ios_version="15.2", is_online=True)
    r = _row(host)
    assert _skew(r["last_seen"]) < 15 and _skew(r["updated_at"]) < 15
    db.set_device_protocol(host, "ssh")
    assert _skew(_row(host)["updated_at"]) < 15


def test_updated_at_trigger_is_local_not_utc():
    host = "tz-truth-sw2"
    add_device(host, "TZ-SITE")
    with db.get_conn() as c:
        c.execute("UPDATE devices SET note = 'x' WHERE hostname = ?", (host,))
        c.commit()
    assert _skew(_row(host)["updated_at"]) < 15


def test_finding_and_alert_resolution_timestamps_are_local():
    did = add_device("tz-truth-sw3", "TZ-SITE")
    fid = db.insert_finding(did, None, "CIS-X", "t", "d", "HAUTE", "cmd")
    db.resolve_finding(fid)
    with db.get_conn() as c:
        assert _skew(c.execute("SELECT resolved_at FROM findings WHERE id = ?", (fid,)).fetchone()[0]) < 15


def test_freshness_is_not_shifted_by_an_hour_and_the_48h_threshold_holds():
    host = "tz-truth-sw4"
    add_device(host, "TZ-SITE")
    db.set_device_ping_result(host, True, 1.0)
    fresh = age_hours(_row(host)["last_ping"])
    assert fresh is not None and fresh < 0.1                  # une écriture UTC donnerait ≈ 1,0 h sur une machine UTC+1
    now = datetime.now()
    assert age_hours((now - timedelta(hours=47, minutes=50)).strftime(TS), now=now) < 48
    assert age_hours((now - timedelta(hours=48, minutes=10)).strftime(TS), now=now) > 48


def test_ordering_is_chronological_across_successive_writes():
    host = "tz-truth-sw5"
    add_device(host, "TZ-SITE")
    older = (datetime.now() - timedelta(minutes=2)).strftime(TS)        # écrit « par la collecte », en heure locale
    with db.get_conn() as c:
        c.execute("UPDATE devices SET last_seen = ? WHERE hostname = ?", (older, host))
        c.commit()
    db.mark_device_reachable(_row(host)["id"])
    assert _row(host)["last_seen"] > older                              # comparaison lexicographique = chronologique


def test_report_data_cutoff_and_incident_chronology_use_the_same_clock():
    from naica.operational import service
    from naica.reports import structured as S
    rep = S.build_structured_report("weekly", sites=["TZ-SITE"])
    p = rep["provenance"]
    assert _skew(p["data_cutoff"]) < 30 and p["data_cutoff"] <= p["generated_at"]
    add_alert("ALT-TZ-1", "TZ-SITE", first_seen=(datetime.now() - timedelta(hours=1)).strftime(TS))
    service.acknowledge_alert("ALT-TZ-1", "tz-tester")
    with db.get_conn() as c:
        ack = c.execute("SELECT acknowledged_at FROM operational_alerts WHERE id = 'ALT-TZ-1'").fetchone()[0]
        first_seen = c.execute("SELECT first_seen FROM operational_alerts WHERE id = 'ALT-TZ-1'").fetchone()[0]
        audit = c.execute("SELECT timestamp FROM operational_audit_log WHERE entity_id = 'ALT-TZ-1' ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert _skew(ack) < 15 and first_seen < ack                         # chronologie : apparition < prise en charge
    assert _skew(audit) < 15


def test_no_utc_sql_clock_is_used_in_application_code():
    """Règle de code : CURRENT_TIMESTAMP / datetime('now') sont interdits hors DEFAULT de schéma et commentaires."""
    offenders = []
    for base in (BACKEND / "naica", BACKEND / "api", BACKEND / "main.py"):
        files = [base] if base.is_file() else base.rglob("*.py")
        for f in files:
            if "__pycache__" in f.parts:
                continue
            for n, line in enumerate(f.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                code = line.split("#", 1)[0]
                if re.search(r"CURRENT_TIMESTAMP|datetime\(\s*['\"]now['\"]", code) and "DEFAULT CURRENT_TIMESTAMP" not in code \
                        and "localtime" not in code and '"""' not in line:
                    offenders.append(f"{f.relative_to(BACKEND)}:{n}: {line.strip()[:90]}")
    assert not offenders, offenders

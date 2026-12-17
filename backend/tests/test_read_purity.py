"""Pureté de lecture (RC2 remédiation live A4) : un GET ne mute JAMAIS l'état opérationnel canonique.

Constat live : `GET /sites/Yaounde/assurance?fresh=true` a fait passer operational_alerts de 6 à 68,
operational_incidents de 4 à 13 et assurance_outbox de 1 à 136. Base jetable par test ; aucun réseau.
"""

import pytest

from naica.database import db
from tests.test_rc2_reporting import add_alert, add_device, add_incident

TABLES = ("operational_alerts", "operational_incidents", "assurance_outbox", "operational_audit_log")
SITE = "PURE-SITE"


@pytest.fixture
def fresh_db(tmp_path):
    original = db.DB_PATH
    db.DB_PATH = tmp_path / "purity.db"
    db.init_db()
    from naica.operational import service
    service.clear_operational_caches()
    try:
        yield
    finally:
        db.DB_PATH = original
        service.clear_operational_caches()


def _counts():
    with db.get_conn() as c:
        return {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in TABLES}


def _seed(*, with_incident=False):
    """Site avec preuves de nature à produire des alertes SI on les évalue : équipement injoignable + findings."""
    add_device("pure-sw1", SITE, ip="10.99.0.1")
    did = add_device("pure-sw2", SITE, ip="10.99.0.2")
    db.insert_config(did, "hostname pure-sw2\nline vty 0 4\n transport input telnet\n", "Cisco IOS Software, Version 15.2(7)E2")
    db.mark_device_unreachable("pure-sw1")
    if with_incident:
        add_alert("ALT-PURE-1", SITE, host="pure-sw1", incident_id="INC-PURE-1")
        add_incident("INC-PURE-1", 1, SITE)


def _get_assurance(fresh):
    from api import rest
    return rest.site_assurance(SITE, fresh=fresh, include_details=False)


@pytest.mark.parametrize("fresh", [False, True])
def test_get_assurance_does_not_mutate(fresh_db, fresh):
    _seed()
    before = _counts()
    try:
        _get_assurance(fresh)
    except Exception as e:     # un 404 « sans données » n'est pas une mutation
        assert "404" in str(e) or "inconnu" in str(e).lower()
    assert _counts() == before


def test_get_assurance_twice_is_stable(fresh_db):
    _seed()
    before = _counts()
    for fresh in (True, True, False, True):
        try:
            _get_assurance(fresh)
        except Exception:
            pass
    assert _counts() == before


def test_get_with_existing_incident_does_not_mutate(fresh_db):
    _seed(with_incident=True)
    before = _counts()
    try:
        _get_assurance(True)
    except Exception:
        pass
    assert _counts() == before


def test_get_limited_trust_site_does_not_mutate(fresh_db):
    # site sans aucune configuration collectée : confiance minimale
    add_device("pure-lim1", SITE, ip="10.99.1.1")
    before = _counts()
    try:
        _get_assurance(True)
    except Exception:
        pass
    assert _counts() == before


def test_get_operations_and_fleet_summary_do_not_mutate(fresh_db):
    from api import rest
    _seed()
    before = _counts()
    rest.site_operations(SITE, fresh=True)
    rest.fleet_operations_summary(fresh=True)
    rest.site_operations(SITE, fresh=False)
    assert _counts() == before


@pytest.fixture
def cfao_copy(tmp_path):
    """Copie JETABLE de la base de référence (lecture seule de la source) : site réaliste avec preuves et incidents."""
    import os
    import shutil
    from pathlib import Path
    src = Path(__file__).resolve().parents[1] / "data" / "naica.db"
    if not src.exists():
        pytest.skip("Base de référence indisponible")
    dst = tmp_path / "cfao_copy.db"
    shutil.copy2(src, dst)
    original = db.DB_PATH
    db.DB_PATH = dst
    db.init_db()
    from naica.operational import service
    service.clear_operational_caches()
    prev_now = os.environ.get("NAICA_NOW")
    os.environ["NAICA_NOW"] = "2026-10-14T18:20:51"
    try:
        yield
    finally:
        db.DB_PATH = original
        service.clear_operational_caches()
        if prev_now is None:
            os.environ.pop("NAICA_NOW", None)
        else:
            os.environ["NAICA_NOW"] = prev_now


def test_realistic_site_get_never_mutates_but_explicit_evaluation_does(cfao_copy):
    from api import rest
    site = "Yaounde"
    before = _counts()
    for fresh in (False, True, True):
        rest.site_assurance(site, fresh=fresh, include_details=False)
    rest.site_operations(site, fresh=True)
    rest.fleet_operations_summary(fresh=True)
    assert _counts() == before, "un GET a muté l'état canonique"
    # évaluation explicite : seule voie autorisée à créer alertes / incidents / outbox
    out = rest.operations_evaluate(_op={"username": "tester"})
    after = _counts()
    assert out.get("status") in ("ok", "partial"), out
    assert after["assurance_outbox"] > before["assurance_outbox"], "l'évaluation explicite doit produire des événements outbox"
    # relecture : reflète l'évaluation persistée, sans nouvelle mutation
    data = rest.site_assurance(site, fresh=True, include_details=False)
    assert _counts() == after
    assert data["operations"]["summary"]["open_alerts_count"] >= 1

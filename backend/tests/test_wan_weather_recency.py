"""Météo WAN : « dernier » = temporellement dernier (observed_at), jamais « source la plus riche » (RC2 remédiation live).

Constat live A6 : /wan/weather affichait les mesures FortiGate du 16/09 comme météo courante alors que des mesures
ICMP du 19/10 existaient. Base jetable par test ; aucune sonde ni réseau.
"""

import pytest

from naica.analyze import wan_monitor as wm
from naica.database import db


@pytest.fixture
def wan_db(tmp_path):
    original = db.DB_PATH
    db.DB_PATH = tmp_path / "wan.db"
    db.init_db()
    wm._ensure_table()
    try:
        yield
    finally:
        db.DB_PATH = original


def _put(site, operator, source, at, *, status="ok", latency=10.0, row_id=None):
    with db.get_conn() as c:
        c.execute(
            "INSERT INTO wan_probes (id, probed_at, site, target, latency_ms, jitter_ms, loss_pct, status, up, operator, probe_source, iface) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (row_id, at, site, "1.1.1.1", latency, 1.0, 0.0, status, 0 if status == "down" else 1, operator, source,
             "wan1" if source == "fortigate" else None))
        c.commit()


def _link(weather, site, operator):
    for s in weather["sites"]:
        if s["site"] == site:
            for l in s["links"]:
                if l["operator"] == operator:
                    return l
    raise AssertionError(f"lien absent {site}/{operator}")


def test_old_fortigate_new_icmp_shows_icmp(wan_db):
    _put("S1", "MTN", "fortigate", "2026-09-16 15:16:56", status="degraded")
    _put("S1", "MTN", "ping", "2026-10-19 14:36:30", status="ok")
    l = _link(wm.latest_weather(), "S1", "MTN")
    assert l["probe_source"] == "ping" and l["observed_at"] == "2026-10-19 14:36:30" and l["status"] == "ok"
    # preuve parallèle conservée, mais jamais appelée « dernière »
    assert l["latest_fortigate_observation"]["observed_at"] == "2026-09-16 15:16:56"
    assert l["latest_icmp_observation"]["observed_at"] == "2026-10-19 14:36:30"


def test_new_fortigate_old_icmp_shows_fortigate(wan_db):
    _put("S1", "MTN", "ping", "2026-10-01 10:00:00", status="degraded")
    _put("S1", "MTN", "fortigate", "2026-10-19 09:00:00", status="ok")
    l = _link(wm.latest_weather(), "S1", "MTN")
    assert l["probe_source"] == "fortigate" and l["observed_at"] == "2026-10-19 09:00:00"
    assert l["evidence_quality"] == wm.EVIDENCE_QUALITY["fortigate"]


def test_multiple_rows_per_source_pick_latest_by_time_not_id(wan_db):
    # ids inversés volontairement : la ligne d'id le plus grand est la plus ANCIENNE
    _put("S1", "Orange", "ping", "2026-10-19 12:00:00", status="ok", row_id=10)
    _put("S1", "Orange", "ping", "2026-10-19 08:00:00", status="down", row_id=11)
    _put("S1", "Orange", "fortigate", "2026-10-18 08:00:00", row_id=12)
    _put("S1", "Orange", "fortigate", "2026-10-17 08:00:00", row_id=13)
    l = _link(wm.latest_weather(), "S1", "Orange")
    assert l["id"] == 10 and l["status"] == "ok"
    assert l["latest_fortigate_observation"]["id"] == 12
    assert l["latest_icmp_observation"]["id"] == 10


def test_same_timestamp_tie_breaks_on_id(wan_db):
    _put("S1", "MTN", "fortigate", "2026-10-19 10:00:00", row_id=20)
    _put("S1", "MTN", "ping", "2026-10-19 10:00:00", row_id=21)
    l = _link(wm.latest_weather(), "S1", "MTN")
    assert l["id"] == 21


def test_unknown_timestamp_never_beats_a_known_one(wan_db):
    _put("S1", "MTN", "ping", "2026-10-01 10:00:00", row_id=30)
    with db.get_conn() as c:     # observation sans date (donnée héritée) et d'id supérieur
        c.execute("INSERT INTO wan_probes (id, probed_at, site, target, status, up, operator, probe_source) "
                  "VALUES (31, '', 'S1', 't', 'ok', 1, 'MTN', 'fortigate')")
        c.commit()
    l = _link(wm.latest_weather(), "S1", "MTN")
    assert l["id"] == 30


def test_different_sites_and_providers_are_independent(wan_db):
    _put("S1", "MTN", "fortigate", "2026-09-16 10:00:00")
    _put("S1", "Orange", "ping", "2026-10-19 10:00:00")
    _put("S2", "MTN", "ping", "2026-10-19 11:00:00")
    _put("S2", "MTN", "fortigate", "2026-10-20 11:00:00")
    w = wm.latest_weather()
    assert _link(w, "S1", "MTN")["probe_source"] == "fortigate"
    assert _link(w, "S1", "Orange")["probe_source"] == "ping"
    assert _link(w, "S2", "MTN")["probe_source"] == "fortigate"
    assert w["generated_at"] == "2026-10-20 11:00:00", "generated_at = mesure la plus récente, pas une ligne arbitraire"
    assert w["metric_source"] == "mixed"


def test_every_link_exposes_status_observed_at_and_source(wan_db):
    _put("S1", "MTN", "ping", "2026-10-19 10:00:00", status="degraded")
    l = _link(wm.latest_weather(), "S1", "MTN")
    for k in ("status", "observed_at", "probe_source", "evidence_quality"):
        assert l.get(k), k


def test_site_wan_state_for_map_follows_recency(wan_db):
    _put("S1", "MTN", "fortigate", "2026-09-16 10:00:00", status="degraded")
    _put("S1", "MTN", "ping", "2026-10-19 10:00:00", status="ok")
    obs = wm.wan_facts_by_site()["S1"]["observed"]
    assert len(obs) == 1 and obs[0]["probed_at"] == "2026-10-19 10:00:00"

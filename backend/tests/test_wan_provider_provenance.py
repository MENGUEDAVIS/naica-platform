"""Provenance du fournisseur WAN persistée (RC2 remédiation live).

Constat live A6 : `wan_links` portait l'étiquette de l'opérateur, mais `wan_probes` ne conservait ni `provider`,
ni `provider_source`, ni `provider_confidence`. Migration additive ; lignes historiques jamais réécrites ni déduites.
Base jetable par test ; aucune sonde.
"""

import sqlite3

import pytest

from naica.analyze import wan_monitor as wm
from naica.database import db


@pytest.fixture
def wan_db(tmp_path):
    original = db.DB_PATH
    db.DB_PATH = tmp_path / "prov.db"
    db.init_db()
    wm._ensure_table()
    try:
        yield
    finally:
        db.DB_PATH = original


def _row(rid):
    with db.get_conn() as c:
        return dict(c.execute("SELECT * FROM wan_probes WHERE id = ?", (rid,)).fetchone())


def _link(**kw):
    base = {"site": "S1", "operator": "MTN", "target": "203.0.113.86", "latency_ms": 10.0, "jitter_ms": 1.0,
            "loss_pct": 0.0, "status": "ok", "up": True}
    base.update(kw)
    return base


def test_configured_ping_provider_is_persisted_with_documented_semantics(wan_db):
    with db.get_conn() as c:
        wm._insert_probe_rows(c, "2026-10-20 10:00:00", [_link(provider_source="configured")], "ping")
        c.commit()
    r = _row(1)
    assert (r["provider"], r["provider_source"], r["provider_confidence"]) == ("MTN", "configured", 1.0)
    assert r["probe_source"] == "ping"


def test_fortigate_inferred_provider_stays_heuristic(wan_db):
    with db.get_conn() as c:
        wm._insert_probe_rows(c, "2026-10-20 10:00:00", [_link(operator="Orange", provider_source="heuristic", iface="wan1")], "fortigate")
        c.commit()
    r = _row(1)
    assert (r["provider"], r["provider_source"], r["provider_confidence"]) == ("Orange", "heuristic", 0.5)


def test_no_declared_source_stays_null_and_is_never_inferred_from_ip_prefix(wan_db):
    # cible 129.0.x (préfixe « MTN ») mais aucune source déclarée : rien n'est déduit
    with db.get_conn() as c:
        wm._insert_probe_rows(c, "2026-10-20 10:00:00", [_link(target="203.0.113.86")], "ping")
        c.commit()
    r = _row(1)
    assert r["provider_source"] is None and r["provider_confidence"] is None


def test_unknown_source_value_is_not_persisted_as_valid(wan_db):
    with db.get_conn() as c:
        wm._insert_probe_rows(c, "2026-10-20 10:00:00", [_link(provider_source="made-up")], "ping")
        c.commit()
    assert _row(1)["provider_source"] is None


def test_additive_migration_keeps_historical_rows_readable_and_unfabricated(tmp_path):
    original = db.DB_PATH
    path = tmp_path / "legacy.db"
    db.DB_PATH = path
    try:
        raw = sqlite3.connect(path)       # schéma ANCIEN, avant les colonnes de provenance
        raw.execute("CREATE TABLE wan_probes (id INTEGER PRIMARY KEY AUTOINCREMENT, probed_at TEXT NOT NULL, site TEXT NOT NULL,"
                    " operator TEXT, target TEXT, latency_ms REAL, jitter_ms REAL, loss_pct REAL, status TEXT, up INTEGER)")
        raw.execute("INSERT INTO wan_probes (probed_at, site, operator, target, latency_ms, jitter_ms, loss_pct, status, up)"
                    " VALUES ('2026-10-19 12:41:05','Yaounde','MTN','203.0.113.86',335.5,101.3,0.0,'degraded',1)")
        raw.commit()
        raw.close()
        db.init_db()
        wm._ensure_table()
        r = _row(1)
        assert r["provider"] is None and r["provider_source"] is None and r["provider_confidence"] is None
        assert r["latency_ms"] == 335.5 and r["operator"] == "MTN"       # ligne intacte
        link = wm.latest_weather()["sites"][0]["links"][0]
        assert link["provider_source"] == "unknown" and link["provider_confidence"] == 0.0 and link["provider"] is None
    finally:
        db.DB_PATH = original


def test_migration_is_idempotent(wan_db):
    wm._ensure_table()
    wm._ensure_table()
    with db.get_conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(wan_probes)").fetchall()]
    assert cols.count("provider_source") == 1 and "provider_confidence" in cols and "provider" in cols

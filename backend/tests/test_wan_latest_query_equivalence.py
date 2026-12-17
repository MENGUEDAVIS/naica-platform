"""Indexed latest-link query must preserve the original ranking semantics."""
import random
import pytest
from naica.database import db
from naica.analyze import wan_monitor as wm


@pytest.mark.parametrize("source", (None, "ping", "fortigate", "other"))
@pytest.mark.parametrize("indexed", (True, False))
def test_latest_query_matches_original_window_ranking(tmp_path, monkeypatch, source, indexed):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "query.db")
    db.init_db()
    rng = random.Random(401)
    with db.get_conn() as conn:
        if not indexed:
            conn.execute("DROP INDEX idx_wan_site_op_probed")
        conn.executemany("INSERT INTO wan_probes(probed_at,site,operator,probe_source,status,up) VALUES(?,?,?,?,?,?)",
                         ((rng.choice(("", "2026-11-01 12:00:00", "2026-11-02 12:00:00")),
                           rng.choice(("A", "B", "C")), rng.choice((None, "MTN", "Orange")),
                           rng.choice((None, "ping", "fortigate", "other")), rng.choice(("ok", "down", "unknown")), None)
                          for _ in range(500)))
        suffix, params = (" AND COALESCE(probe_source,'ping')=?", [source]) if source else ("", [])
        expected = conn.execute(f"""WITH ranked AS (
            SELECT id, ROW_NUMBER() OVER (PARTITION BY site,operator
                ORDER BY (probed_at IS NULL OR probed_at='') ASC,probed_at DESC,id DESC) rn
            FROM wan_probes WHERE operator IS NOT NULL {suffix})
            SELECT w.* FROM wan_probes w JOIN ranked r ON w.id=r.id AND r.rn=1
            ORDER BY w.site,w.operator""", params).fetchall()
        actual = wm._latest_probe_rows(source=source, conn=conn)
    assert [dict(row) for row in actual] == [dict(row) for row in expected]

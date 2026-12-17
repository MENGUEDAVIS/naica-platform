"""Config evidence repository contract: identical on SQLite and PostgreSQL (PostgreSQL needs NAICA_PG_TEST_URL)."""
import json
import os
from datetime import datetime
import pytest
import sqlalchemy as sa

from naica.database import db
from naica.persistence import engine as eng
from naica.persistence.repositories import configs as cfg_mod
from naica.persistence.repositories.configs import ConfigRepository
from naica.persistence.repositories.devices import DeviceRepository

PG_URL = os.environ.get("NAICA_PG_TEST_URL")
A, B = "hostname SW\n! config A\n", "hostname SW\n! config B\n"


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=pytest.mark.skipif(not PG_URL, reason="NAICA_PG_TEST_URL not set"))])
def repos(request, tmp_path, monkeypatch):
    if request.param == "sqlite":
        monkeypatch.setattr(db, "DB_PATH", tmp_path / "contract.db")
        db.init_db()
        engine = eng.sqlite_engine(db.DB_PATH)
    else:
        engine = eng.postgres_engine(PG_URL)
        with engine.begin() as c:
            c.execute(sa.text("DROP SCHEMA public CASCADE"))
            c.execute(sa.text("CREATE SCHEMA public"))
        eng.metadata().create_all(engine)
        with engine.begin() as c:  # FKs matter for this domain: add the manifest's, as the migration utility does
            for fk in eng.pschema.build_metadata(eng.pschema.load_manifest())[1]:
                if fk["table"] in ("configs", "config_observations", "config_diffs"):
                    c.execute(sa.text('ALTER TABLE "%s" ADD FOREIGN KEY (%s) REFERENCES "%s" (%s)' % (
                        fk["table"], ",".join(fk["columns"]), fk["ref_table"], ",".join(fk["ref_columns"]))))
    devices = DeviceRepository(engine)
    return ConfigRepository(engine), devices, engine


def _dev(devices, host="SW1", site="S1"):
    return devices.upsert({"hostname": host, "ip": "10.0.0.1", "site": site})


def test_unchanged_content_adds_no_version_but_an_observation(repos):
    cfg, devices, _ = repos
    d = _dev(devices)
    first = cfg.insert_config(d, A, now="2026-01-01 00:00:00")
    assert first is not None
    assert cfg.insert_config(d, A, now="2026-01-01 01:00:00") is None
    obs = cfg.list_observations(d)
    assert [o["kind"] for o in obs] == ["unchanged", "new"]
    assert obs[0]["config_id"] == first and obs[0]["observed_at"] == "2026-01-01 01:00:00"


def test_a_b_a_is_three_versions_with_real_hash_preserved(repos):
    cfg, devices, _ = repos
    d = _dev(devices)
    ids = [cfg.insert_config(d, x) for x in (A, B, A)]
    assert len(set(ids)) == 3
    rows = [cfg.get(i) for i in ids]
    assert rows[0]["checksum"] == rows[0]["content_checksum"]
    assert rows[2]["checksum"] == rows[0]["checksum"] + "~r1"       # legacy UNIQUE(device_id, checksum) workaround
    assert rows[2]["content_checksum"] == rows[0]["content_checksum"]  # real hash kept
    assert [o["kind"] for o in cfg.list_observations(d)] == ["reverted", "new", "new"]
    assert cfg.get_latest(d)["id"] == ids[2]


def test_repeated_flip_flops_keep_counting(repos):
    cfg, devices, _ = repos
    d = _dev(devices)
    ids = [cfg.insert_config(d, x) for x in (A, B, A, B, A)]
    assert len(set(ids)) == 5
    assert [cfg.get(i)["checksum"].split("~")[-1][:2] for i in ids] == [cfg.get(ids[0])["checksum"][:2], cfg.get(ids[1])["checksum"][:2], "r1", "r1", "r2"]


def test_versions_are_per_device(repos):
    cfg, devices, _ = repos
    d1, d2 = _dev(devices, "SW1"), _dev(devices, "SW2")
    a, b = cfg.insert_config(d1, A), cfg.insert_config(d2, A)
    assert a != b and cfg.get(b)["checksum"] == cfg.get(b)["content_checksum"]  # same content, other device: no suffix


def test_refresh_updates_only_the_latest_row_and_creates_no_version(repos):
    cfg, devices, _ = repos
    d = _dev(devices)
    assert cfg.refresh_latest_observation(d) is False  # nothing to refresh
    old = cfg.insert_config(d, A, show_trunk="t0", now="2026-01-01 00:00:00")
    new = cfg.insert_config(d, B, show_trunk="t1", now="2026-01-02 00:00:00")
    assert cfg.refresh_latest_observation(d, show_trunk="t2", extra_shows={"x": "é"}, now="2026-01-03 00:00:00") is True
    assert cfg.get(old)["show_trunk"] == "t0"
    latest = cfg.get(new)
    assert (latest["show_trunk"], latest["observed_at"], latest["collected_at"]) == ("t2", "2026-01-03 00:00:00", "2026-01-02 00:00:00")
    assert json.loads(latest["extra_shows"]) == {"x": "é"}


def test_latest_is_by_id_not_by_timestamp(repos):
    cfg, devices, _ = repos
    d = _dev(devices)
    cfg.insert_config(d, A, now="2026-06-01 00:00:00")
    later_id = cfg.insert_config(d, B, now="2020-01-01 00:00:00")  # clock went backwards
    assert cfg.get_latest(d)["id"] == later_id


def test_list_latest_joins_device_and_filters_by_site(repos):
    cfg, devices, _ = repos
    d1, d2 = _dev(devices, "SW1", "S1"), _dev(devices, "SW2", "S2")
    cfg.insert_config(d1, A)
    last1 = cfg.insert_config(d1, B)
    cfg.insert_config(d2, A)
    rows = sorted(cfg.list_latest(), key=lambda r: r["hostname"])
    assert [(r["hostname"], r["site"]) for r in rows] == [("SW1", "S1"), ("SW2", "S2")]
    assert rows[0]["config_id"] == last1 and rows[0]["observed_at"]
    assert [r["hostname"] for r in cfg.list_latest("S2")] == ["SW2"]
    assert cfg.list_latest("nope") == []


def test_batched_lookups_return_only_the_latest_per_device(repos, monkeypatch):
    cfg, devices, _ = repos
    monkeypatch.setattr(cfg_mod, "_BATCH", 2)  # force several batches
    ids = [_dev(devices, "SW%d" % i) for i in range(5)]
    for i, d in enumerate(ids):
        cfg.insert_config(d, A, show_version="v-old-%d" % i)
        cfg.insert_config(d, B + str(i), show_version="v-new-%d" % i)
    versions = cfg.latest_show_versions(ids)
    assert versions == {d: "v-new-%d" % i for i, d in enumerate(ids)}
    full = cfg.latest_by_device_ids(ids)
    assert set(full) == set(ids) and all("running_config" in v for v in full.values())
    running = cfg.latest_running_configs(ids)
    assert running[ids[3]]["running_config"].endswith("3") and running[ids[3]]["observed_at"]
    assert cfg.latest_by_device_ids([]) == {} and cfg.latest_show_versions([]) == {}


def test_diffs_ordering_window_and_json(repos):
    cfg, devices, _ = repos
    d = _dev(devices)
    c1, c2 = cfg.insert_config(d, A), cfg.insert_config(d, B)
    first = cfg.insert_diff(d, None, c1, "+a", ["ntp"], "low", now="2026-03-01 10:00:00")
    second = cfg.insert_diff(d, c1, c2, "-a\n+b", ["aaa", "snmp"], "high", now="2026-03-01 10:00:00")  # same second
    assert cfg.get_last_diff(d)["id"] == second                       # deterministic tie-break
    assert json.loads(cfg.get_last_diff(d)["affected_sections"]) == ["aaa", "snmp"]
    got = cfg.list_recent_diffs(24, now=datetime(2026, 3, 1, 12, 0, 0))
    assert [g["id"] for g in got] == [second, first] and got[0]["hostname"] == "SW1" and got[0]["site"] == "S1"
    assert cfg.list_recent_diffs(1, now=datetime(2026, 3, 1, 12, 0, 0)) == []
    assert cfg.get_last_diff(999999) is None


def test_foreign_keys_are_enforced_and_failures_roll_back(repos):
    cfg, devices, _ = repos
    with pytest.raises(Exception):
        cfg.insert_config(424242, A)  # unknown device
    d = _dev(devices)
    assert cfg.get_latest(d) is None
    cfg.insert_config(d, A)
    with pytest.raises(Exception):
        cfg.insert_diff(d, None, 999999, "x", [], "low")  # unknown config id
    assert cfg.get_last_diff(d) is None

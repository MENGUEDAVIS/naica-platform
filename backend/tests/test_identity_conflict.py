"""Conflit d'identité inventaire ↔ configuration observée : visible, jamais résolu automatiquement (RC2 remédiation live).

Constat live : l'inventaire déclare CMASOYDENET2 (10.68.48.251) alors que la configuration porte `hostname CMACAYDENET9`.
Base jetable ; aucun réseau.
"""

import pytest

from naica.assurance.identity_conflict import IDENTITY_CONFLICT, detect_identity_conflicts
from naica.database import db

SITE = "ID-SITE"
CONFLICT_CFG = "!\nhostname CMACAYDENET9\n!\nline vty 0 4\n"
CONFLICT_VER = "CMACAYDENET9 uptime is 3 weeks\nCisco IOS Software, Version 12.2(35)SE5\n"


@pytest.fixture
def idb(tmp_path):
    original = db.DB_PATH
    db.DB_PATH = tmp_path / "ident.db"
    db.init_db()
    from naica.operational import service
    service.clear_operational_caches()
    try:
        yield
    finally:
        db.DB_PATH = original
        service.clear_operational_caches()


def _device(host, ip, cfg_host=None):
    did = db.upsert_device({"hostname": host, "ip": ip, "site": SITE, "role": "distribution", "is_reachable": 1})
    if cfg_host is not None:
        db.insert_config(did, f"!\nhostname {cfg_host}\n!\n", f"{cfg_host} uptime is 1 day\nCisco IOS Software, Version 15.2(7)E2\n")
    return did


def _conflicts_for_site():
    devs = [d for d in db.list_devices() if d.get("site") == SITE]
    cfgs = db.get_latest_configs_by_device_ids([d["id"] for d in devs])
    return detect_identity_conflicts(devs, cfgs)


def test_conflict_detected_with_full_representation(idb):
    did = _device("CMASOYDENET2", "10.68.48.251")
    db.insert_config(did, CONFLICT_CFG, CONFLICT_VER)
    cs = _conflicts_for_site()
    assert len(cs) == 1
    c = cs[0]
    assert c["code"] == IDENTITY_CONFLICT
    assert c["inventory_identity"]["hostname"] == "CMASOYDENET2" and c["inventory_identity"]["ip"] == "10.68.48.251"
    assert c["observed_identity"]["hostname"] == "CMACAYDENET9"
    assert c["source_evidence"]["source"] == "running-config" and "show version" in c["source_evidence"]["corroborated_by"]
    assert c["observed_at"] and c["resolution_state"] == "unresolved"


def test_matching_identity_creates_no_conflict(idb):
    _device("SW-OK", "10.0.0.1", cfg_host="SW-OK")
    _device("SW-CASE", "10.0.0.2", cfg_host="sw-case")          # casse différente = même identité
    assert _conflicts_for_site() == []


def test_device_without_config_creates_no_conflict(idb):
    _device("NO-CFG", "10.0.0.3")
    assert _conflicts_for_site() == []


def test_conflict_is_visible_in_site_assurance_without_changing_identity(idb):
    from api import rest
    did = _device("CMASOYDENET2", "10.68.48.251")
    db.insert_config(did, CONFLICT_CFG, CONFLICT_VER)
    _device("OTHER-SW", "10.68.48.250", cfg_host="OTHER-SW")
    before = {d["hostname"]: (d["id"], d["ip"]) for d in db.list_devices() if d.get("site") == SITE}

    data = rest.site_assurance(SITE, fresh=True, include_details=False)

    assert [c["inventory_identity"]["hostname"] for c in data["identity_conflicts"]] == ["CMASOYDENET2"]
    gaps = [g for g in data["knowledge_coverage"]["active_knowledge_gaps"] if g["code"] == IDENTITY_CONFLICT]
    assert len(gaps) == 1 and "CMACAYDENET9" in gaps[0]["message"] and gaps[0]["subject"] == "CMASOYDENET2"
    assert gaps in [[g for g in data["network_truth"]["knowledge_gaps"] if g["code"] == IDENTITY_CONFLICT]]
    # aucune fusion, aucun renommage, aucun doublon
    after = {d["hostname"]: (d["id"], d["ip"]) for d in db.list_devices() if d.get("site") == SITE}
    assert after == before
    assert "CMACAYDENET9" not in after


def test_matching_site_has_no_identity_conflict_in_assurance(idb):
    from api import rest
    _device("SW-A", "10.0.1.1", cfg_host="SW-A")
    data = rest.site_assurance(SITE, fresh=True, include_details=False)
    assert data["identity_conflicts"] == []
    assert not [g for g in data["knowledge_coverage"]["active_knowledge_gaps"] if g["code"] == IDENTITY_CONFLICT]

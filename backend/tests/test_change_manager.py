"""
Tests unitaires et d'intégration API pour le Module 1 :
Config Vault, Diff, Export de restauration & Change Management (CAB 4-yeux).
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.change_vault_routes import router as netops_router
from api.rest import require_admin, require_operator, require_viewer
from naica.database import db
from naica.edit import change_manager, guardrails


def _seed_vault_fixture():
    """Insère 2 équipements et 2 versions de configuration sur SW-CORE-DLA."""
    guardrails.clear_guardrails_cache()
    dev1_id = db.upsert_device(
        {
            "hostname": "SW-CORE-DLA",
            "ip": "10.10.1.1",
            "site": "DOUALA",
            "role": "core",
            "model": "WS-C3850-48P",
            "ios_version": "16.12.4",
        }
    )
    dev2_id = db.upsert_device(
        {
            "hostname": "SW-ACC-YDE",
            "ip": "10.20.1.2",
            "site": "YAOUNDE",
            "role": "access",
            "model": "WS-C2960X-24PS-L",
            "ios_version": "15.2(7)E",
        }
    )

    cfg_v1 = (
        "Building configuration...\n"
        "Current configuration : 120 bytes\n"
        "!\n"
        "hostname SW-CORE-DLA\n"
        "vlan 10\n"
        " name DATA\n"
        "interface GigabitEthernet1/0/1\n"
        " switchport access vlan 10\n"
        "end\n"
    )
    cfg_v2 = (
        "Building configuration...\n"
        "Current configuration : 155 bytes\n"
        "!\n"
        "hostname SW-CORE-DLA\n"
        "vlan 10\n"
        " name DATA\n"
        "vlan 20\n"
        " name VOICE\n"
        "interface GigabitEthernet1/0/1\n"
        " switchport access vlan 10\n"
        " switchport voice vlan 20\n"
        "end\n"
    )
    show_trunk = (
        "Port        Mode             Encapsulation  Status        Native vlan\n"
        "Gi1/0/49    on               802.1q         trunking      1\n"
    )

    v1_id = db.insert_config(dev1_id, cfg_v1, show_trunk=show_trunk)
    v2_id = db.insert_config(dev1_id, cfg_v2, show_trunk=show_trunk)
    assert v1_id is not None and v2_id is not None
    return dev1_id, dev2_id, v1_id, v2_id


# =====================================================================
# Tests unitaires Config Vault
# =====================================================================


def test_vault_list_versions_diff_and_export():
    dev1_id, dev2_id, v1_id, v2_id = _seed_vault_fixture()

    # 1. Liste globale et filtrée par site
    all_devs = change_manager.list_vault_devices()
    by_host = {d["hostname"]: d for d in all_devs}
    assert "SW-CORE-DLA" in by_host
    assert by_host["SW-CORE-DLA"]["version_count"] >= 2
    assert by_host["SW-CORE-DLA"]["latest_config_id"] == v2_id
    assert by_host["SW-CORE-DLA"]["latest_checksum"]
    assert by_host["SW-CORE-DLA"]["latest_collected_at"]
    assert by_host["SW-CORE-DLA"]["model"] == "WS-C3850-48P"

    dla_devs = change_manager.list_vault_devices(site="DOUALA")
    assert all(d["site"] == "DOUALA" for d in dla_devs)
    assert any(d["device_id"] == dev1_id for d in dla_devs)

    # 2. Historique de versions
    versions = change_manager.list_device_versions(dev1_id)
    assert len(versions) >= 2
    assert versions[0]["id"] == v2_id
    assert versions[1]["id"] == v1_id
    assert versions[0]["size_bytes"] > 0

    # 3. Diff unifié
    diff = change_manager.diff_device_versions(dev1_id, v1_id, v2_id)
    assert diff["has_changes"] is True
    assert diff["added_lines"] >= 3
    assert "+vlan 20" in diff["diff_text"]
    assert "+ switchport voice vlan 20" in diff["diff_text"]

    # 4. Export propre pour remplacement matériel
    exported = change_manager.export_restore_config(dev1_id)
    assert exported["version_id"] == v2_id
    assert exported["hostname"] == "SW-CORE-DLA"
    assert not exported["config_text"].startswith("Building configuration")
    assert "hostname SW-CORE-DLA" in exported["config_text"]
    assert "configure replace" in exported["restore_instructions"]

    exported_v1 = change_manager.export_restore_config(dev1_id, version_id=v1_id)
    assert exported_v1["version_id"] == v1_id
    assert "vlan 20" not in exported_v1["config_text"]

    # Equipement sans config
    with pytest.raises(LookupError):
        change_manager.export_restore_config(dev2_id)


# =====================================================================
# Tests unitaires Change Management (CAB 4-yeux & Dry-Run)
# =====================================================================


def test_change_request_lifecycle_and_4_eyes():
    _seed_vault_fixture()

    cr = change_manager.create_change_request(
        title="Ajout VLAN 30 invité",
        site="DOUALA",
        target_hostnames=["SW-CORE-DLA"],
        commands="vlan 30\n name GUEST\nexit",
        created_by="alice_ops",
    )
    assert cr["status"] == "DRAFT"
    assert cr["created_by"] == "alice_ops"
    assert "reload in 10" in cr["rollback_commands_text"]
    assert "configure replace" in cr["rollback_commands_text"]

    # Impossible d'approuver un DRAFT avant Dry-Run
    with pytest.raises(ValueError, match="DRY_RUN_OK"):
        change_manager.approve_change_request(cr["id"], approver="bob_admin")

    # Dry-Run valide -> DRY_RUN_OK
    res = change_manager.run_dry_run(cr["id"])
    assert res["dry_run"]["ok"] is True
    assert res["dry_run"]["blocking_issues"] == []
    assert len(res["dry_run"]["found_devices"]) == 1
    assert res["change"]["status"] == "DRY_RUN_OK"

    # Règle des 4 yeux : alice_ops ne peut pas s'auto-approuver
    with pytest.raises(PermissionError, match="4 yeux"):
        change_manager.approve_change_request(cr["id"], approver="alice_ops")

    # Approbation par un second administrateur -> APPROVED
    approved = change_manager.approve_change_request(cr["id"], approver="bob_admin")
    assert approved["status"] == "APPROVED"
    assert approved["approved_by"] == "bob_admin"

    # Filtrage par statut
    approved_list = change_manager.list_change_requests(status="APPROVED")
    assert any(c["id"] == cr["id"] for c in approved_list)


def test_dry_run_flags_dangerous_commands_and_missing_devices():
    _seed_vault_fixture()

    cr_bad = change_manager.create_change_request(
        title="Commande dangereuse",
        site="DOUALA",
        target_hostnames=["SW-CORE-DLA", "SW-INCONNU-99"],
        commands=(
            "write erase\n"
            "reload\n"
            "no ip routing\n"
            "interface GigabitEthernet1/0/49\n"
            " shutdown\n"
        ),
        created_by="alice_ops",
    )
    res = change_manager.run_dry_run(cr_bad["id"])
    assert res["dry_run"]["ok"] is False
    assert res["change"]["status"] == "DRAFT"
    assert "SW-INCONNU-99" in res["dry_run"]["missing_devices"]

    joined = "\n".join(res["dry_run"]["blocking_issues"]).lower()
    assert "write erase" in joined
    assert "reload" in joined
    assert "no ip routing" in joined
    assert "shutdown" in joined or "uplink" in joined or "trunk" in joined


def test_single_admin_override_allows_self_approval():
    _seed_vault_fixture()

    cr = change_manager.create_change_request(
        title="Urgence NTP",
        site="DOUALA",
        target_hostnames=["SW-CORE-DLA"],
        commands="ntp server 10.10.0.10",
        created_by="solo_admin",
    )
    res = change_manager.run_dry_run(cr["id"])
    assert res["dry_run"]["ok"] is True

    approved = change_manager.approve_change_request(
        cr["id"], approver="solo_admin", single_admin_override=True
    )
    assert approved["status"] == "APPROVED"
    assert "single-admin-override" in approved["approved_by"]


# =====================================================================
# Tests d'intégration FastAPI (/api/v1/netops)
# =====================================================================


def _make_client(username: str = "alice_ops", role: str = "admin") -> TestClient:
    app = FastAPI()
    app.include_router(netops_router)
    user_payload = {"username": username, "role": role}
    app.dependency_overrides[require_viewer] = lambda: user_payload
    app.dependency_overrides[require_operator] = lambda: user_payload
    app.dependency_overrides[require_admin] = lambda: user_payload
    return TestClient(app)


def test_api_vault_and_cab_endpoints():
    dev1_id, _dev2_id, v1_id, v2_id = _seed_vault_fixture()
    client_alice = _make_client("alice_ops", "admin")

    # GET /vault/devices
    r = client_alice.get("/api/v1/netops/vault/devices")
    assert r.status_code == 200
    body = r.json()
    assert body["total"] >= 2
    assert body["total_versions"] >= 2

    # GET /vault/{id}/versions
    r = client_alice.get(f"/api/v1/netops/vault/{dev1_id}/versions")
    assert r.status_code == 200
    assert len(r.json()["versions"]) >= 2

    # GET /vault/{id}/diff
    r = client_alice.get(f"/api/v1/netops/vault/{dev1_id}/diff", params={"from_id": v1_id, "to_id": v2_id})
    assert r.status_code == 200
    assert r.json()["has_changes"] is True

    # GET /vault/{id}/export
    r = client_alice.get(f"/api/v1/netops/vault/{dev1_id}/export")
    assert r.status_code == 200
    assert r.json()["version_id"] == v2_id

    # POST /changes
    r = client_alice.post(
        "/api/v1/netops/changes",
        json={
            "title": "Durcissement SSH",
            "site": "DOUALA",
            "target_hostnames": ["SW-CORE-DLA"],
            "commands": "ip ssh version 2\nip ssh time-out 60",
        },
    )
    assert r.status_code == 200
    change_id = r.json()["id"]
    assert r.json()["status"] == "DRAFT"

    # POST /changes/{id}/dry-run
    r = client_alice.post(f"/api/v1/netops/changes/{change_id}/dry-run")
    assert r.status_code == 200
    assert r.json()["dry_run"]["ok"] is True
    assert r.json()["change"]["status"] == "DRY_RUN_OK"

    # POST /changes/{id}/approve par le même utilisateur -> 403 (4-yeux)
    r = client_alice.post(f"/api/v1/netops/changes/{change_id}/approve", json={"single_admin_override": False})
    assert r.status_code == 403

    # POST /changes/{id}/approve par un second admin -> 200
    client_bob = _make_client("bob_admin", "admin")
    r = client_bob.post(f"/api/v1/netops/changes/{change_id}/approve", json={"single_admin_override": False})
    assert r.status_code == 200
    assert r.json()["status"] == "APPROVED"
    assert r.json()["approved_by"] == "bob_admin"

    # GET /changes
    r = client_bob.get("/api/v1/netops/changes")
    assert r.status_code == 200
    assert r.json()["counts"]["APPROVED"] >= 1

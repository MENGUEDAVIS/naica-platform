"""Synthetic-only identity reconciliation policy and provenance contracts."""
from copy import deepcopy

import pytest

from naica.assurance.identity_reconciliation import canonical_identity, reconcile_pair


def observed(value, **kw):
    return {"value": value, "state": "observed", "source": "show_inventory",
            "observed_at": "2026-11-16 12:00:00", "freshness": "CURRENT", **kw}


def pair(a, b):
    return reconcile_pair(canonical_identity(a), canonical_identity(b))


def test_hostname_only_is_never_confirmed_or_merged():
    result = pair({"hostname": "SW1"}, {"hostname": " sw1. "})
    assert result["classification"] == "duplicate_candidate"
    assert not result["automatic_merge_allowed"] and not result["automatic_delete_allowed"]


def test_hostname_collision_with_different_serial_is_conflict():
    assert pair({"hostname": "SW1", "serial": "ABC"}, {"hostname": "SW1", "serial": "XYZ"})["classification"] == "identity_conflict"


def test_shared_ip_with_different_hardware_is_conflict():
    assert pair({"ip": "192.0.2.1", "serial": "ABC"}, {"ip": "192.0.2.1", "serial": "XYZ"})["classification"] == "identity_conflict"


def test_confirmed_requires_two_current_observed_identifiers():
    a = {"serial": observed("ABC"), "mac": observed("00:11:22:33:44:55"), "hostname": "old-name"}
    b = {"serial": observed("abc"), "mac": observed("0011.2233.4455"), "hostname": "new-name"}
    before = deepcopy((a, b))
    result = pair(a, b)
    assert result["classification"] == "confirmed_duplicate"
    assert result["source"] == "internal_governance_policy"
    assert (a, b) == before
    assert {e["field"] for e in result["evidence"] if e["relation"] == "equal"} == {"serial", "mac"}


@pytest.mark.parametrize("change", [
    {"state": "declared"}, {"state": "inferred", "confidence": .99},
    {"freshness": "STALE"}, {"freshness": "UNKNOWN"}, {"observed_at": None}, {"source": None},
])
def test_weaker_or_stale_evidence_never_confirms(change):
    a = {"serial": observed("ABC"), "mac": observed("001122334455")}
    b = {"serial": observed("ABC", **change), "mac": observed("001122334455")}
    assert pair(a, b)["classification"] == "duplicate_candidate"


def test_same_serial_with_pid_conflict_is_not_duplicate():
    assert pair({"serial": "ABC", "pid": "C9200"}, {"serial": "ABC", "pid": "C9300"})["classification"] == "identity_conflict"


def test_same_model_role_site_does_not_identify_an_asset():
    result = pair({"pid": "C9200", "site": "A", "role": "core"}, {"pid": "C9200", "site": "A", "role": "core"})
    assert result["classification"] == "distinct_asset" and result["certainty"] == "UNKNOWN"


def test_distinct_observed_hardware_is_supported():
    result = pair({"serial": observed("ABC"), "mac": observed("001122334455")},
                  {"serial": observed("XYZ"), "mac": observed("001122334466")})
    assert result["classification"] == "distinct_asset" and result["certainty"] == "SUPPORTED"


def test_missing_and_placeholder_identifiers_never_match():
    result = pair({"serial": "UNKNOWN", "mac": "00:00:00:00:00:00"},
                  {"serial": "UNKNOWN", "mac": "ff:ff:ff:ff:ff:ff"})
    assert result["classification"] == "distinct_asset" and result["evidence"] == []


def test_observed_hostname_alias_is_reviewable_but_fqdn_not_guessed():
    assert pair({"hostname": "old", "observed_hostname": observed("new")}, {"hostname": "NEW"})["classification"] == "duplicate_candidate"
    assert pair({"hostname": "sw.example.org"}, {"hostname": "sw"})["classification"] == "distinct_asset"


def test_management_ip_is_normalized_and_invalid_ip_not_used():
    assert pair({"ip": "2001:db8::1"}, {"ip": "2001:0db8:0:0::1"})["classification"] == "duplicate_candidate"
    assert pair({"ip": "not-an-ip"}, {"ip": "not-an-ip"})["classification"] == "distinct_asset"


def test_row_ids_are_not_canonical_inventory_identity():
    assert pair({"id": 1}, {"id": 1})["classification"] == "distinct_asset"
    assert pair({"inventory_identity": "CMDB:1"}, {"inventory_identity": "CMDB:1"})["classification"] == "duplicate_candidate"


def test_existing_asset_identity_adapter_preserves_origin_and_conflict():
    identity = {"chassis_serial": observed("OBS-1"), "product": {"exact_pid": {"value": "C9200", "state": "inferred"}},
                "member_serials": [{"serial": "DO-NOT-MATCH"}], "hostname": "inventory-name"}
    record = canonical_identity({"serial": "DECL-1", "hostname": "inventory-name"}, identity)
    assert record["fields"]["serial"]["source_type"] == "OBSERVED"
    assert record["fields"]["pid"]["source_type"] == "INFERRED"
    assert record["fields"]["hostname"]["source_type"] == "DECLARED"
    assert record["fields"]["observed_hostname"]["value"] is None
    assert len(record["internal_conflicts"]) == 1
    assert reconcile_pair(record, canonical_identity({"serial": "OBS-1"}))["classification"] == "identity_conflict"


def test_site_conflict_blocks_confirmation():
    a = {"serial": observed("ABC"), "mac": observed("001122334455"), "site": "A"}
    b = {**a, "site": "B"}
    assert pair(a, b)["classification"] == "duplicate_candidate"


@pytest.mark.parametrize("source", [None, "curated_table", "external_api", "inventory", "show_inventory"])
def test_generic_legacy_confirmed_is_not_promoted(source):
    value = {"value": "ABC", "state": "confirmed", "source": source, "confidence": .99,
             "freshness": "CURRENT", "observed_at": "2026-11-16 12:00:00"}
    record = canonical_identity({"serial": value})
    assert record["fields"]["serial"]["source_type"] == "UNKNOWN"
    other = canonical_identity({"serial": observed("ABC"), "mac": observed("001122334455")})
    assert reconcile_pair(record, other)["classification"] == "duplicate_candidate"


def test_legacy_device_parser_adapter_has_narrow_source_contract():
    raw = {"value": "ABC", "state": "confirmed", "source": "show_inventory"}
    record = canonical_identity({}, {"chassis_serial": raw, "product": {"exact_pid": {**raw, "value": "C9200"}}})
    assert record["fields"]["serial"]["source_type"] == "OBSERVED"
    assert record["fields"]["pid"]["source_type"] == "OBSERVED"
    for source in ("curated_table", "external_api", "inventory", None):
        record = canonical_identity({}, {"chassis_serial": {**raw, "source": source}})
        assert record["fields"]["serial"]["source_type"] == "UNKNOWN"


def test_explicit_external_provenance_overrides_device_source_label():
    record = canonical_identity({}, {"chassis_serial": {
        "value": "ABC", "state": "confirmed", "source": "show_inventory", "source_type": "EXTERNAL"}})
    assert record["fields"]["serial"]["source_type"] == "EXTERNAL"

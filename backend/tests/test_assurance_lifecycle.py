import uuid
from datetime import date

import pytest

from naica.analyze.lifecycle import classify_software
from naica.assurance import store
from naica.assurance.identity import build_asset_identity
from naica.assurance.lifecycle_model import heuristic_hints, merge_records, presentation
from naica.assurance.model import LifecycleRecord, Milestone, MILESTONES, empty_milestones
from naica.assurance.providers import (
    CiscoCuratedLifecycleProvider, CiscoEoXLifecycleProvider, CustomerExportLifecycleProvider, ProviderInfo, LifecycleProvider,
    ProviderResult, cached_call, parse_eox_response, resolve_lifecycle,
)
from tests import assurance_fixtures as F

TODAY = date(2026, 10, 14)


def rec(**dates):
    ms = empty_milestones()
    for k, (d, st, conf) in dates.items():
        ms[k] = Milestone(name=k, date=d, state=st, source="t", retrieved_at="2026-01-01", confidence=conf)
    return LifecycleRecord("product", "X", "exact", "t", ms)


def test_milestones_are_separate_and_unknown_by_default():
    r = empty_milestones()
    assert set(r) == set(MILESTONES) and all(m.date is None and m.state == "unknown" for m in r.values())
    p = presentation(None, TODAY)
    assert p["status"] == "unknown" and p["unknown_milestones"] == list(MILESTONES)


def test_status_is_computed_from_known_milestones_only():
    # seule la fin de vente est connue et dépassée : PAS « fin de support »
    p = presentation(rec(end_of_sale=("2020-01-01", "confirmed", 0.9)), TODAY)
    assert p["status"] == "end_of_sale" and "last_date_of_support" in p["unknown_milestones"]
    assert presentation(rec(last_date_of_support=("2026-01-01", "confirmed", 0.9)), TODAY)["status"] == "end_of_support"
    assert presentation(rec(end_of_security_support=("2026-06-01", "confirmed", 0.9)), TODAY)["status"] == "end_of_security_support"
    assert presentation(rec(end_of_security_support=("2027-03-01", "confirmed", 0.9)), TODAY)["status"] == "approaching_end_of_support"
    assert presentation(rec(end_of_security_support=("2030-03-01", "confirmed", 0.9)), TODAY)["status"] == "supported"
    # seule une fin de vente FUTURE : le support n'est pas daté -> jamais « supported »
    assert presentation(rec(end_of_sale=("2030-01-01", "confirmed", 0.9)), TODAY)["status"] == "in_sale"


def test_inferred_milestone_gives_low_reliability():
    p = presentation(rec(last_date_of_support=("2026-01-01", "inferred", 0.5)), TODAY)
    assert p["status"] == "end_of_support" and p["reliability"] == "low"


def test_lifecycle_date_is_never_invented_from_age_or_version():
    ident = build_asset_identity("X", {"show_version": F.SV_IOS_122, "show_inventory": F.INV_2960}).to_dict()
    res = resolve_lifecycle(ident)
    assert res["hardware"] is None                                    # aucune source pour ce PID : pas de date
    sw = res["software"]
    assert all(m.date is None for m in sw.milestones.values())       # IOS 12.2 : uniquement un repère de famille
    assert sw.hints and sw.hints[0]["state"] == "inferred" and sw.hints[0]["confidence"] <= 0.3 and sw.hints[0]["not_a_date"]
    assert presentation(sw)["status"] == "unknown"


def test_legacy_heuristics_removed():
    assert classify_software("12.2(55)SE7")[1] == "unknown"        # ex. « tout 12.x = eol »
    assert classify_software("15.2(7)E4")[1] == "unknown"          # ex. « 15.2(7)+ = supporté »
    assert classify_software("16.99.1")[1] == "unknown"            # ex. « tout 16.x = eol »
    assert heuristic_hints("ios", {"major": 15, "minor": 2}) == []   # pas de repère inventé


def test_curated_train_has_per_entry_provenance_and_known_dates():
    ident = build_asset_identity("X", {"show_version": F.SV_XE_179_STACK, "show_inventory": F.INV_C9300_STACK}).to_dict()
    res = CiscoCuratedLifecycleProvider().lifecycle(ident["product"], ident["software"])
    r = res.records[0]
    assert r.subject == "iosxe 17.9" and r.milestones["end_of_security_support"].date == "2026-09-30"
    m = r.milestones["end_of_sale"]
    assert m.retrieved_at == "2026-09-25" and m.source_url and m.confidence < 0.8 and "bulletin" in (m.note or "").lower()


def test_customer_export_exact_pid_confirmed_family_inferred():
    pid = "C9300-48P-" + uuid.uuid4().hex[:4].upper()
    store.add_lifecycle_entry("product", pid, {"end_of_sale": "2030-01-01", "last_date_of_support": "2035-01-01"}, "export test", "https://x", "2026-10-01", 0.85, "t")
    fam = "Famille test " + uuid.uuid4().hex[:6]
    store.add_lifecycle_entry("family", fam, {"end_of_sale": "2031-01-01"}, "export fam", None, "2026-10-01", None, "t")
    prod = {"exact_pid": {"value": pid, "state": "confirmed"}, "product_family": {"value": fam, "state": "confirmed"}}
    recs = CustomerExportLifecycleProvider().lifecycle(prod, {}).records
    by_scope = {r.scope: r for r in recs}
    assert by_scope["exact"].milestones["end_of_sale"].state == "confirmed"
    assert by_scope["family"].milestones["end_of_sale"].state == "inferred"          # date de famille ≠ date du produit


def test_source_priority_and_conflict_preserved():
    off = LifecycleRecord("product", "X", "exact", "cisco_eox", empty_milestones())
    off.milestones["end_of_sale"] = Milestone("end_of_sale", "2025-01-01", "confirmed", "eox", "2026-10-01", 0.95)
    cur = LifecycleRecord("product", "X", "exact", "cisco_curated", empty_milestones())
    cur.milestones["end_of_sale"] = Milestone("end_of_sale", "2025-06-01", "confirmed", "curated", "2026-09-25", 0.8)
    m = merge_records([cur, off], {"cisco_eox": "official_api", "cisco_curated": "curated_table"})
    win = m.milestones["end_of_sale"]
    assert win.date == "2025-01-01" and win.alternatives and win.alternatives[0]["date"] == "2025-06-01"      # désaccord conservé


class _Flaky(LifecycleProvider):
    info = ProviderInfo("flaky_" + uuid.uuid4().hex[:5], "flaky", "official_api", ("cisco",), ("*",), "lifecycle", ttl_s=0)

    def __init__(self):
        super().__init__()
        self.fail = False
        self.calls = 0

    def lifecycle(self, product, release):
        return ProviderResult()


def test_stale_while_revalidate_keeps_last_valid_value_on_failure():
    p = _Flaky()
    r1 = cached_call(p, "k", lambda: {"v": 1}, allow_network=True)
    assert r1["payload"] == {"v": 1} and not r1["stale"]

    def boom():
        raise RuntimeError("503")
    r2 = cached_call(p, "k", boom, allow_network=True)        # explicit acquisition
    assert r2["payload"] == {"v": 1} and r2["stale"] and "503" in r2["error"]
    assert store.cache_get(p.info.id, "k")["payload"] == {"v": 1}      # la valeur valide n'est pas effacée
    r3 = cached_call(p, "k", boom, allow_network=False)
    assert r3["payload"] == {"v": 1} and r3["stale"]


def test_failure_without_prior_value_is_error_not_empty_success():
    p = _Flaky()
    r = cached_call(p, "never", lambda: (_ for _ in ()).throw(RuntimeError("down")), allow_network=True)
    assert r["payload"] is None and r["error"]


def test_rate_limit_serves_cache():
    p = _Flaky()
    p.limiter.per_min = 1
    cached_call(p, "a", lambda: 1, allow_network=True)
    r = cached_call(p, "a", lambda: 2, allow_network=True)    # explicit acquisition
    assert r["payload"] == 1 and r["error"] == "rate_limited" and r["stale"]


def test_eox_provider_disabled_without_credentials_and_parse():
    prov = CiscoEoXLifecycleProvider(settings={})
    assert prov.info.enabled is False
    res = prov.lifecycle({"exact_pid": {"value": "WS-C2960-24TT-L", "state": "confirmed"}}, {})
    assert res.error and not res.records
    recs = parse_eox_response({"EOXRecord": [{"EndOfSaleDate": {"value": "2020-01-31"}, "LastDateOfSupport": {"value": "2025-01-31"},
                                              "EndOfSecurityVulSupportDate": {"value": ""}}]}, "X")
    assert recs[0].milestones["end_of_sale"].date == "2020-01-31" and recs[0].milestones["end_of_security_support"].date is None
    # EoX refuse sans PID confirmé
    assert CiscoEoXLifecycleProvider(settings={"client_id": "a", "client_secret": "b"}).lifecycle({"exact_pid": {"value": "X", "state": "inferred"}}, {}).error

import pytest

from naica.assurance.identity import (
    build_asset_identity, command_status, compare_release, family_from_pid, normalize_version, parse_inventory,
    parse_license_summary, parse_show_module, parse_show_switch, parse_show_version_full,
)
from tests import assurance_fixtures as F


def ident(**outs):
    return build_asset_identity("X", outs, observed_at="2026-10-13 10:00:00")


def test_ios_122_without_inventory_is_inferred_never_confirmed():
    i = ident(show_version=F.SV_IOS_122)
    pid = i.product.exact_pid
    assert pid["value"] == "WS-C2960-24TT-L" and pid["state"] == "inferred"
    assert i.identity_state != "confirmed" and "PRODUCT_PID_NOT_CONFIRMED" in i.gaps
    assert i.software.os_family["value"] == "ios" and i.software.train == "12.2SE"
    assert i.software.rommon and "boot loader" in i.software.rommon.lower()


def test_exact_pid_from_inventory_is_confirmed_and_family_follows():
    i = ident(show_version=F.SV_IOS_122, show_inventory=F.INV_2960)
    assert i.product.exact_pid["state"] == "confirmed" and i.product.exact_pid["source"] == "show_inventory"
    assert i.product.product_family["value"] == "Catalyst 2960" and i.product.product_family["state"] == "confirmed"
    assert i.chassis_serial["value"] == "FOC1234X0AB" and i.identity_state == "confirmed"
    assert i.product.hardware_revision["value"] == "V05"


def test_high_confidence_inference_stays_inferred():
    i = ident(show_version=F.SV_IOS_152)
    assert i.product.exact_pid["state"] == "inferred"
    assert i.product.exact_pid["confidence"] >= 0.7          # forte confiance…
    assert i.identity_state == "inferred"                    # …mais jamais promue


def test_unknown_stays_unknown_without_any_source():
    i = ident()
    assert i.product.exact_pid["state"] == "unknown" and i.product.exact_pid["value"] is None
    assert i.identity_state == "unknown" and "PRODUCT_PID_UNKNOWN" in i.gaps and i.identity_confidence == 0.0


def test_declared_model_is_declared_only():
    i = build_asset_identity("X", {}, declared={"model": "WS-C2960-24TT-L"})
    assert i.product.exact_pid["state"] == "declared" and i.identity_state == "declared"


def test_family_from_image_is_not_a_pid():
    sv = F.SV_IOS_152.replace("cisco WS-C2960X-48FPD-L (APM86XXX) processor (revision A0)", "unknown line").replace("Model number                    : WS-C2960X-48FPD-L\n", "")
    i = ident(show_version=sv)
    assert i.product.exact_pid["value"] is None
    assert i.product.product_family["state"] == "inferred" and "Catalyst 2960-X" in i.product.product_family["value"]


def test_iosxe_17_stack_members_and_serials():
    i = ident(show_version=F.SV_XE_179_STACK, show_inventory=F.INV_C9300_STACK, show_switch=F.SHOW_SWITCH, show_license=F.INVALID)
    assert i.software.os_family["value"] == "iosxe" and i.software.version["canonical"] == "17.9.4a" and i.software.train == "17.9"
    assert i.product.form_factor == "stack"
    assert [m["serial"] for m in i.member_serials] == ["FCW2145L0AB", "FCW2145L0CD"]       # la ligne « Stack » n'est pas comptée deux fois
    assert [m["role"] for m in i.stack_members] == ["active", "standby"]
    assert i.commands["show_license"] == "unsupported"
    kinds = {c.kind for c in i.components}
    assert {"stack", "chassis", "power_supply", "transceiver"} <= kinds


def test_iosxe_03x_old_naming():
    i = ident(show_version=F.SV_XE_03)
    assert i.software.os_family["value"] == "iosxe"
    assert i.software.version["canonical"] == "3.6.6E" and i.software.train == "3.6E"
    assert i.product.exact_pid["value"] == "WS-C4507R+E"


def test_modular_chassis_with_modules():
    i = ident(show_version=F.SV_XE_03, show_inventory=F.INV_4507, show_module=F.SHOW_MODULE_4507)
    assert i.product.exact_pid["state"] == "confirmed" and i.product.form_factor == "modular"
    mods = [c for c in i.components if c.kind == "module"]
    assert {m.pid for m in mods} >= {"WS-X4748-RJ45V+E", "WS-X45-SUP7-E"}


def test_old_ios_stack_table_without_serial_column():
    sv = parse_show_version_full(F.SV_STACK_OLD)
    assert [m["model"] for m in sv["members"]] == ["WS-C3750X-48", "WS-C3750X-48"] and sv["members"][0]["current"]
    i = ident(show_version=F.SV_STACK_OLD)
    assert i.product.form_factor == "stack" and i.product.exact_pid["state"] == "inferred"


def test_missing_and_unsupported_commands_are_unknown_not_failures():
    assert command_status(None) == "missing" and command_status("") == "empty" and command_status(F.INVALID) == "unsupported"
    i = ident(show_version=F.SV_IOS_122, show_inventory=F.INVALID)
    assert "INVENTORY_COMMAND_UNSUPPORTED" in i.gaps and i.commands["show_inventory"] == "unsupported"


def test_malformed_inventory_is_tolerated():
    comps = parse_inventory(F.INV_MALFORMED)
    assert len(comps) == 1 and comps[0].pid is None and comps[0].serial == "FOC1234X0AB"
    i = ident(show_version=F.SV_IOS_122, show_inventory=F.INV_MALFORMED)
    assert i.product.exact_pid["state"] == "inferred"          # pas de PID exploitable dans l'inventaire : repli, jamais confirmé


def test_identity_conflict_is_reported_not_overwritten():
    inv = F.INV_2960.replace("WS-C2960-24TT-L", "WS-C3850-24P")
    i = ident(show_version=F.SV_IOS_122, show_inventory=inv)
    assert i.product.exact_pid["value"] == "WS-C3850-24P" and "IDENTITY_CONFLICT" in i.gaps
    assert i.conflicts[0]["other"] == "WS-C2960-24TT-L"


def test_version_normalisation_and_comparison():
    a, b, c = normalize_version("ios", "15.2(7)E4"), normalize_version("ios", "15.2(7)E10"), normalize_version("ios", "15.0(2)SE11")
    assert compare_release(a, b) == -1 and compare_release(b, a) == 1 and compare_release(a, c) is None     # autre train : incomparable
    assert normalize_version("iosxe", "17.09.08")["canonical"] == "17.9.8"
    assert compare_release(normalize_version("iosxe", "17.3.5"), normalize_version("iosxe", "17.3.5b")) == -1
    assert normalize_version("ios", "garbage") == {} and normalize_version(None, None) == {}
    # famille inconnue : jamais comparable
    assert compare_release(normalize_version(None, "15.2(7)E4"), normalize_version(None, "15.2(7)E5")) is None


def test_family_from_pid_unknown_pid_gives_none():
    assert family_from_pid("C9300-48P") == "Catalyst 9300" and family_from_pid("ZZZ-9") is None and family_from_pid(None) is None


def test_show_switch_and_license_parsers():
    assert len(parse_show_switch(F.SHOW_SWITCH)["members"]) == 2 and parse_show_switch(F.INVALID)["supported"] is False
    assert parse_license_summary(F.INVALID)["supported"] is False
    assert len(parse_show_module(F.SHOW_MODULE_4507)["modules"]) == 2

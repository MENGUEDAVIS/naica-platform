"""FHRP : l'actif n'est jamais déduit de la configuration."""
from datetime import datetime

from naica.netmodel.fhrp import build_fhrp, ip_owners
from naica.parsers import parse_l3_interfaces, parse_standby, parse_vrrp

NOW = datetime(2026, 10, 13, 12, 0, 0)
RC_A = "interface Vlan30\n ip address 10.68.30.251 255.255.255.0\n standby 30 ip 10.68.30.253\n standby 30 priority 120\n standby 30 preempt\n"
RC_B = "interface Vlan30\n ip address 10.68.30.252 255.255.255.0\n standby 30 ip 10.68.30.253\n standby 30 priority 100\n"
A_STATE = "Vl30        30   120 P Active  local           10.68.30.252    10.68.30.253\n"
B_STATE = "Vl30        30   100   Standby 10.68.30.251    local           10.68.30.253\n"


def _inputs(a_state=None, b_state=None, a_obs="2026-10-13 11:00:00", b_obs="2026-10-13 11:00:00"):
    cfg = {"A": parse_l3_interfaces(RC_A), "B": parse_l3_interfaces(RC_B)}
    parsed = {"A": {"standby": parse_standby(a_state or ""), "vrrp": []},
              "B": {"standby": parse_standby(b_state or ""), "vrrp": []}}
    owners = ip_owners(cfg, {"A": "10.0.0.1", "B": "10.0.0.2"})
    return cfg, parsed, {"A": a_obs, "B": b_obs}, owners


def test_configuration_alone_never_yields_an_active_member():
    cfg, parsed, obs, owners = _inputs()
    g = build_fhrp(cfg, parsed, obs, owners, NOW)
    assert len(g) == 1 and g[0]["state"] == "configured_only"
    assert g[0]["active"] is None and g[0]["standby"] is None and g[0]["observations"] == []
    assert g[0]["evidence"]["state"] == "declared"
    # la priorité 120 + preempt de A ne le rend pas « actif »
    assert {c["device"]: c["priority"] for c in g[0]["configured_on"]} == {"A": 120, "B": 100}


def test_both_members_agree_confirmed_by_two_observers():
    cfg, parsed, obs, owners = _inputs(A_STATE, B_STATE)
    g = build_fhrp(cfg, parsed, obs, owners, NOW)[0]
    assert g["state"] == "observed" and g["active"]["device"] == "A" and g["standby"]["device"] == "B"
    assert g["active"]["evidence"]["state"] == "confirmed" and g["active"]["evidence"]["confidence"] == 0.95
    assert g["active"]["reported_by"] == ["A", "B"]


def test_single_observer_still_names_the_peer_it_reports():
    cfg, parsed, obs, owners = _inputs(a_state=A_STATE)
    g = build_fhrp(cfg, parsed, obs, owners, NOW)[0]
    assert g["active"]["device"] == "A" and g["active"]["evidence"]["confidence"] == 0.9
    assert g["standby"]["device"] == "B" and g["standby"]["evidence"]["confidence"] == 0.8   # B vu par A uniquement


def test_contradicting_observations_are_a_conflict_not_a_choice():
    cfg, parsed, obs, owners = _inputs(A_STATE, A_STATE.replace("10.68.30.252    10.68.30.253", "10.68.30.251    10.68.30.253"))
    g = build_fhrp(cfg, parsed, obs, owners, NOW)[0]
    assert g["state"] == "conflict" and g["active"]["conflict"] and g["active"]["device"] is None
    assert g["active"]["evidence"]["state"] == "unknown"
    assert {c["device"] for c in g["active"]["claims"]} == {"A", "B"}


def test_stale_observation_is_demoted_to_last_known():
    cfg, parsed, obs, owners = _inputs(A_STATE, B_STATE, a_obs="2026-10-10 08:00:00", b_obs="2026-10-10 08:00:00")
    g = build_fhrp(cfg, parsed, obs, owners, NOW)[0]
    assert g["active"]["device"] == "A" and g["active"]["evidence"]["state"] == "inferred"
    assert g["observations"][0]["evidence"]["state"] == "inferred" and "obsolète" in g["observations"][0]["evidence"]["detail"]


def test_unresolved_peer_ip_is_kept_as_ip_without_inventing_a_device():
    cfg, parsed, obs, owners = _inputs(b_state=B_STATE)
    cfg.pop("A")                                    # A hors inventaire / config non collectée
    owners = ip_owners(cfg, {"B": "10.0.0.2"})
    g = build_fhrp(cfg, parsed, obs, owners, NOW)[0]
    assert g["active"]["device"] is None and g["active"]["ip"] == "10.68.30.251"
    assert g["active"]["evidence"]["state"] == "confirmed"


def test_speak_listen_states_do_not_create_an_active():
    cfg, parsed, obs, owners = _inputs(a_state="Vl30  30  100 P Speak unknown unknown 10.68.30.253\n")
    g = build_fhrp(cfg, parsed, obs, owners, NOW)[0]
    assert g["state"] == "observed" and g["active"] is None
    assert g["observations"][0]["local_state"] == "speak"


def test_vrrp_master_backup():
    rc = "interface Vlan50\n ip address 10.68.50.2 255.255.255.0\n vrrp 50 ip 10.68.50.1\n"
    cfg = {"A": parse_l3_interfaces(rc)}
    parsed = {"A": {"standby": [], "vrrp": parse_vrrp("Vl50  50 110 3570  Y  Master  10.68.50.2  10.68.50.1\n")}}
    g = build_fhrp(cfg, parsed, {"A": "2026-10-13 11:30:00"}, ip_owners(cfg, {}), NOW)[0]
    assert g["protocol"] == "vrrp" and g["active"]["device"] == "A" and g["active"]["evidence"]["source"] == "show_vrrp"


def test_vip_disagreement_between_members_is_flagged():
    cfg = {"A": parse_l3_interfaces(RC_A), "B": parse_l3_interfaces(RC_B.replace("253", "254"))}
    g = build_fhrp(cfg, {}, {}, ip_owners(cfg, {}), NOW)[0]
    assert g["vip_conflict"] is True

"""L'état opérationnel (voisins, EtherChannel, HSRP…) doit survivre à un running-config inchangé."""
import json
from unittest.mock import MagicMock, patch

from naica.database import db
from naica.collect.config_collector import ConfigCollector
from naica.topology import parsed_config

RC = "hostname REFRESH-CORE\ninterface Vlan9\n ip address 10.9.9.2 255.255.255.0\n"


def _dev(name):
    return db.upsert_device({"hostname": name, "ip": "10.9.9.2", "site": "TSI_REFRESH", "role": "core"})


def test_unchanged_running_config_refreshes_operational_shows():
    did = _dev("REFRESH-CORE")
    first = db.insert_config(did, RC, "", "", "", "", extra_shows={"show_standby": ""})
    assert first is not None
    assert db.insert_config(did, RC, "", "", "", "", extra_shows={"show_standby": "x"}) is None   # dédoublonné
    assert db.refresh_latest_observation(did, extra_shows={"show_standby": "Vlan9 - Group 9\n  State is Active\n"})
    row = next(c for c in db.list_latest_configs() if c["device_id"] == did)
    assert row["config_id"] == first                                          # pas de nouvelle version de config
    assert "State is Active" in json.loads(row["extra_shows"])["show_standby"]
    assert row["observed_at"] >= row["collected_at"]
    assert parsed_config(row)["standby"][0]["state"] == "active"


def test_parse_cache_is_invalidated_by_a_new_observation():
    did = _dev("REFRESH-CORE2")
    db.insert_config(did, RC + "! 2\n", "", "", "", "", extra_shows={"show_standby": ""})
    c1 = next(c for c in db.list_latest_configs() if c["device_id"] == did)
    p1 = parsed_config(c1)
    assert p1["standby"] == []
    import time; time.sleep(1.1)       # observed_at a une précision seconde
    db.refresh_latest_observation(did, extra_shows={"show_standby": "Vl9  9  100 P Active local 10.9.9.3 10.9.9.1\n"})
    c2 = next(c for c in db.list_latest_configs() if c["device_id"] == did)
    assert c2["config_id"] == c1["config_id"] and c2["observed_at"] != c1["observed_at"]
    assert parsed_config(c2)["standby"][0]["state"] == "active"      # pas de lecture du cache périmé


def test_list_latest_configs_can_be_scoped_to_a_site():
    _dev("REFRESH-CORE3")
    db.insert_config(db.upsert_device({"hostname": "OTHER-SITE-SW", "ip": "10.8.8.8", "site": "TSI_OTHER", "role": "access"}),
                     "hostname OTHER\n", "", "", "", "", extra_shows={})
    db.insert_config(_dev("REFRESH-CORE3"), RC + "! 3\n", "", "", "", "", extra_shows={})
    assert {c["site"] for c in db.list_latest_configs("TSI_OTHER")} == {"TSI_OTHER"}
    assert {c["site"] for c in db.list_latest_configs()} >= {"TSI_OTHER", "TSI_REFRESH"}


def test_collector_asks_for_standby_and_vrrp_with_fallbacks_and_only_show_commands():
    sent = []

    def send(cmd, **kw):
        sent.append(cmd)
        return "% Invalid input detected at '^' marker." if cmd in ("show standby", "show vrrp") else "ok"

    conn = MagicMock()
    conn.send_command.side_effect = send
    out = ConfigCollector()._collect_shows(conn)
    assert "show standby" in sent and "show standby brief" in sent        # repli quand la forme détaillée échoue
    assert "show vrrp" in sent and "show vrrp brief" in sent
    assert out["show_standby"] == "ok" and out["show_vrrp"] == "ok"
    for key in ("show_stp_root", "show_stp_active", "show_stp_tcn", "show_vtp_status",
                "show_int_errors", "show_interfaces", "show_storm_control"):
        assert key in out and out[key] == "ok"
    assert all(c.startswith("show ") for c in sent)                        # aucune commande de configuration


def test_collect_device_refreshes_state_when_config_is_unchanged():
    did = _dev("REFRESH-COLLECT")
    db.insert_config(did, RC, "", "", "", "", extra_shows={"show_standby": ""})
    shows = {"running_config": RC, "show_version": "", "show_trunk": "", "show_vlan": "", "show_stp": "",
             "show_standby": "Vl9  9  100 P Active local 10.9.9.3 10.9.9.1\n"}
    dev = {"hostname": "REFRESH-COLLECT", "ip": "10.9.9.2", "site": "TSI_REFRESH", "role": "core",
           "protocol": "ssh", "username": "u", "password": "p"}
    coll = ConfigCollector()
    with patch("naica.collect.config_collector.get_device", return_value=dev), \
            patch.object(ConfigCollector, "_connect_with_pivot", return_value=MagicMock()), \
            patch.object(ConfigCollector, "_collect_shows", return_value=shows), \
            patch.object(ConfigCollector, "_disconnect"):
        res = coll.collect_device("REFRESH-COLLECT")
    assert res["success"] and res.get("message") == "No change (checksum match)"
    row = next(c for c in db.list_latest_configs() if c["device_id"] == did)
    assert parsed_config(row)["standby"][0]["state"] == "active"

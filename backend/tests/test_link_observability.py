import pytest
from naica.analyze.link_observability import (
    parse_interfaces_text,
    parse_interface_errors_text,
    get_merged_device_interfaces,
    detect_saturation_risks,
    detect_physical_degradation,
    detect_config_observability_anomalies,
    analyze_device_link_observability,
)

SAMPLE_SHOW_INTERFACES = """
GigabitEthernet1/0/1 is up, line protocol is up 
  Hardware is Gigabit Ethernet, address is 00cc.fc9a.e101
  MTU 1500 bytes, BW 1000000 Kbit, DLY 10 usec, 
  Full-duplex, 1000Mb/s, media type is 10/100/1000BaseTX
  5 minute input rate 870000000 bits/sec, 90000 packets/sec
  5 minute output rate 250000000 bits/sec, 30000 packets/sec
  12 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored
  0 output errors, 0 collisions, 0 interface resets
  Total output drops: 1200

FastEthernet0/24 is up, line protocol is up 
  Hardware is Fast Ethernet, address is 9caf.cada.a958
  MTU 1500 bytes, BW 100000 Kbit, DLY 100 usec, 
  Full-duplex, 100Mb/s, media type is 10/100BaseTX
  5 minute input rate 12000000 bits/sec, 1500 packets/sec
  5 minute output rate 75000000 bits/sec, 8000 packets/sec
  550 input errors, 120 CRC, 0 frame, 0 overrun, 0 ignored
  45 output errors, 350 collisions, 15 late collision
  Total output drops: 15400000

GigabitEthernet1/0/2 is administratively down, line protocol is down 
  Hardware is Gigabit Ethernet, address is 00cc.fc9a.e102
  MTU 1500 bytes, BW 1000000 Kbit
  5 minute input rate 0 bits/sec, 0 packets/sec
  5 minute output rate 0 bits/sec, 0 packets/sec
  0 input errors, 0 CRC
  Total output drops: 0
"""

SAMPLE_SHOW_INT_ERRORS = """
Port        Align-Err     FCS-Err    Xmit-Err     Rcv-Err  UnderSize  OutDiscards 
Gi1/0/1             0           0           0           0          0         1200
Fa0/24              5         120           0          80          0     15400000
"""

SAMPLE_SHOW_CDP = """
-------------------------
Device ID: SwitchC4BFD1
Entry address(es): 
  IP address: 192.168.10.102
Platform: cisco SG220-26P,  Capabilities: Switch IGMP 
Interface: GigabitEthernet1/0/26,  Port ID (outgoing port): gigabitethernet26
-------------------------
Device ID: CMACADLANET1.example.local
Entry address(es): 
  IP address: 10.68.0.252
Platform: cisco WS-C3750G-24TS,  Capabilities: Router Switch IGMP 
Interface: GigabitEthernet1/0/24,  Port ID (outgoing port): GigabitEthernet1/0/24
"""


def test_parse_interfaces_text():
    ifaces = parse_interfaces_text(SAMPLE_SHOW_INTERFACES)
    assert "Gi1/0/1" in ifaces
    assert "Fa0/24" in ifaces
    assert "Gi1/0/2" in ifaces

    gi1 = ifaces["Gi1/0/1"]
    assert gi1["is_up"] is True
    assert gi1["bw_kbps"] == 1000000
    assert gi1["speed"] == "1000Mb/s"
    assert gi1["duplex"] == "full-duplex"
    assert gi1["util_in_pct"] == 87.0
    assert gi1["util_out_pct"] == 25.0
    assert gi1["max_util_pct"] == 87.0

    fa24 = ifaces["Fa0/24"]
    assert fa24["is_up"] is True
    assert fa24["bw_kbps"] == 100000
    assert fa24["util_out_pct"] == 75.0
    assert fa24["crc_errors"] == 120
    assert fa24["late_collisions"] == 15
    assert fa24["drops"] == 15400000

    gi2 = ifaces["Gi1/0/2"]
    assert gi2["is_up"] is False
    assert gi2["admin_status"] == "administratively down"


def test_parse_interface_errors_text():
    errs = parse_interface_errors_text(SAMPLE_SHOW_INT_ERRORS)
    assert "Gi1/0/1" in errs
    assert "Fa0/24" in errs
    assert errs["Fa0/24"]["fcs_err"] == 120
    assert errs["Fa0/24"]["out_discards"] == 15400000


def test_detect_saturation_risks():
    ifaces = parse_interfaces_text(SAMPLE_SHOW_INTERFACES)
    alerts = detect_saturation_risks("SW-TEST", ifaces)
    alert_types = [a["alert_type"] for a in alerts]

    # Gi1/0/1 has 87% util -> link_saturation_critical
    assert "link_saturation_critical" in alert_types
    # Fa0/24 has 75% util -> link_saturation_warning
    assert "link_saturation_warning" in alert_types
    # Fa0/24 has 15.4M drops -> link_buffer_exhaustion
    assert "link_buffer_exhaustion" in alert_types


def test_detect_physical_degradation():
    ifaces = parse_interfaces_text(SAMPLE_SHOW_INTERFACES)
    alerts = detect_physical_degradation("SW-TEST", ifaces)
    alert_types = [a["alert_type"] for a in alerts]

    # Fa0/24 has 120 CRC errors -> link_hardware_degradation
    assert "link_hardware_degradation" in alert_types
    # Fa0/24 has 15 late collisions -> link_duplex_mismatch
    assert "link_duplex_mismatch" in alert_types


def test_detect_config_observability_anomalies():
    device = {"hostname": "CMACADLANNET22", "role": "access"}
    latest_config = {
        "running_config": "hostname CMACADLANNET22\nno cdp run\n",
        "extra_shows": {
            "show_cdp_neighbors": SAMPLE_SHOW_CDP,
        }
    }
    ifaces = parse_interfaces_text(SAMPLE_SHOW_INTERFACES)
    inventory = {"cmacadlanet1", "cmacadlannet22"}

    alerts = detect_config_observability_anomalies(device, latest_config, ifaces, inventory)
    alert_types = [a["alert_type"] for a in alerts]

    # no cdp run -> cdp_disabled_global
    assert "cdp_disabled_global" in alert_types
    # Fa0/24 with 15.4M drops while Gi ports exist -> link_bottleneck_fastethernet
    assert "link_bottleneck_fastethernet" in alert_types
    # SwitchC4BFD1 seen in CDP but not in inventory -> rogue_l2_device_detected
    assert "rogue_l2_device_detected" in alert_types


def test_analyze_device_link_observability():
    device = {"hostname": "CMICEDLANET2", "role": "access"}
    latest_config = {
        "running_config": "hostname CMICEDLANET2\n",
        "extra_shows": {
            "show_interfaces": SAMPLE_SHOW_INTERFACES,
            "show_int_errors": SAMPLE_SHOW_INT_ERRORS,
            "show_cdp_neighbors": SAMPLE_SHOW_CDP,
        }
    }
    inventory = {"cmacadlanet1", "cmicedlanet2"}
    alerts = analyze_device_link_observability(device, latest_config, inventory)
    assert len(alerts) >= 4
    types = {a["alert_type"] for a in alerts}
    assert "link_saturation_critical" in types
    assert "link_hardware_degradation" in types
    assert "rogue_l2_device_detected" in types

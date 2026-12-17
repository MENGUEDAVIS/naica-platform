"""Sorties `show` RECONSTRUITES (synthétiques, non capturées sur le matériel du CFAO) pour les tests d'Infrastructure Assurance.
Les formats suivent la documentation Cisco ; la validation sur sorties réelles est l'objet du runbook cfao-live-validation.md."""

SV_IOS_122 = """Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 12.2(55)SE7, RELEASE SOFTWARE (fc1)
Technical Support: http://www.cisco.com/techsupport
Compiled Mon 28-Jan-13 10:10 by prod_rel_team

ROM: Bootstrap program is C2960 boot loader
BOOTLDR: C2960 Boot Loader (C2960-HBOOT-M) Version 12.2(53r)SEY3, RELEASE SOFTWARE (fc1)

SW01 uptime is 5 years, 3 weeks, 2 days, 1 hour, 4 minutes
System image file is "flash:c2960-lanbasek9-mz.122-55.SE7.bin"

cisco WS-C2960-24TT-L (PowerPC405) processor (revision D0) with 65536K bytes of memory.
Processor board ID FOC1234X0AB
Last reset from power-on

Model number                    : WS-C2960-24TT-L
System serial number            : FOC1234X0AB
Configuration register is 0xF
"""

SV_IOS_152 = """Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4, RELEASE SOFTWARE (fc2)
ROM: Bootstrap program is C2960X boot loader
BOOTLDR: C2960X Boot Loader (C2960X-HBOOT-M) Version 15.2(3r)E, RELEASE SOFTWARE (fc1)
CORE1 uptime is 1 year, 2 weeks
System image file is "flash:/c2960x-universalk9-mz.152-7.E4.bin"
cisco WS-C2960X-48FPD-L (APM86XXX) processor (revision A0) with 524288K bytes of memory.
Processor board ID FCW1948A1BC
Model number                    : WS-C2960X-48FPD-L
System serial number            : FCW1948A1BC
License Level: lanbase
License Type: Permanent
Next reload license Level: lanbase
Configuration register is 0xF
"""

SV_XE_179_STACK = """Cisco IOS XE Software, Version 17.09.04a
Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a, RELEASE SOFTWARE (fc3)
ROM: IOS-XE ROMMON
DS01 uptime is 3 weeks
System image file is "flash:cat9k_iosxe.17.09.04a.SPA.bin"
License Level: network-advantage
License Type: Smart License
cisco C9300-48P (X86) processor with 1392735K/6147K bytes of memory.
Processor board ID FCW2145L0AB

Switch Ports Model                Serial No.   MAC address     Hw Ver.       Sw Ver.
------ ----- -----                ----------   --------------  -------       -------
*    1 41    C9300-48P            FCW2145L0AB  7c21.0d9d.4780  V02           17.9.4a
     2 41    C9300-48P            FCW2145L0CD  7c21.0d9d.5880  V02           17.9.4a
Configuration register is 0x102
"""

SV_XE_03 = """Cisco IOS Software, IOS-XE Software, Catalyst 4500 L3 Switch  Software (cat4500e-UNIVERSALK9-M), Version 03.06.06E RELEASE SOFTWARE (fc1)
ROM: 15.0(1r)SG10
CORE2 uptime is 2 years
System image file is "bootflash:cat4500e-universalk9.SPA.03.06.06.E.152-2.E6.bin"
cisco WS-C4507R+E (MPC8572) processor (revision 10) with 2097152K bytes of memory.
Processor board ID JAE1234ABCD
"""

SV_STACK_OLD = """Cisco IOS Software, C3750E Software (C3750E-UNIVERSALK9-M), Version 12.2(55)SE5, RELEASE SOFTWARE (fc1)
SWST uptime is 4 years
System image file is "flash:c3750e-universalk9-mz.122-55.SE5.bin"
cisco WS-C3750X-48P (PowerPC405) processor (revision A0) with 262144K bytes of memory.
Processor board ID FDO1111A1AA

Switch Ports Model              SW Version            SW Image
------ ----- -----              ----------            ----------
*    1 52    WS-C3750X-48       12.2(55)SE5           C3750E-UNIVERSALK9-M
     2 52    WS-C3750X-48       12.2(55)SE5           C3750E-UNIVERSALK9-M
"""

INV_2960 = """NAME: "1", DESCR: "WS-C2960-24TT-L"
PID: WS-C2960-24TT-L   , VID: V05  , SN: FOC1234X0AB
"""

INV_C9300_STACK = """NAME: "c93xx Stack", DESCR: "Cisco Catalyst 9300 Stack"
PID: C9300-48P         , VID: V02  , SN: FCW2145L0AB

NAME: "Switch 1", DESCR: "Cisco Catalyst 9300 48-port PoE+ switch"
PID: C9300-48P         , VID: V02  , SN: FCW2145L0AB

NAME: "Switch 1 - Power Supply B", DESCR: "Switch 1 - Power Supply B"
PID: PWR-C1-715WAC-P   , VID: V01  , SN: DCC2145A1B2

NAME: "Switch 2", DESCR: "Cisco Catalyst 9300 48-port PoE+ switch"
PID: C9300-48P         , VID: V02  , SN: FCW2145L0CD

NAME: "TenGigabitEthernet1/1/1", DESCR: "SFP-10GBase-SR"
PID: SFP-10G-SR        , VID: V03  , SN: JUR2145ABCD
"""

INV_4507 = """NAME: "Chassis", DESCR: "Cisco Systems, Inc. WS-C4507R+E 7 slot switch "
PID: WS-C4507R+E       , VID: V03 , SN: JAE1234ABCD

NAME: "Linecard(slot 3)", DESCR: "Linecard"
PID: WS-X4748-RJ45V+E  , VID: V05 , SN: JAE5678WXYZ
"""

SHOW_MODULE_4507 = """Chassis Type : WS-C4507R+E

Mod Ports Card Type                              Model              Serial No.
---+-----+--------------------------------------+------------------+-----------
 1    6  Sup 7-E 10GE (SFP+), 1000BaseX (SFP)    WS-X45-SUP7-E      JAE111111AA
 3   48  10/100/1000BaseT POE E Series           WS-X4748-RJ45V+E   JAE5678WXYZ
"""

INV_MALFORMED = """NAME: "1", DESCR: "WS-C2960-24TT-L"
PID: , VID: V05 , SN: FOC1234X0AB

NAME: "garbage
PID WS-X
"""

SHOW_SWITCH = """Switch/Stack Mac Address : 7c21.0d9d.4780 - Local Mac Address
Mac persistency wait time: Indefinite
                                             H/W   Current
Switch#  Role    Mac Address     Priority Version  State
----------------------------------------------------------
*1       Active  7c21.0d9d.4780     15     V02     Ready
 2       Standby 7c21.0d9d.5880     14     V02     Ready
"""

INVALID = "% Invalid input detected at '^' marker.\n"

LACP_NEIGHBOR = """Flags:  S - Device is requesting Slow LACPDUs
        F - Device is requesting Fast LACPDUs
        A - Device is in Active mode       P - Device is in Passive mode

Channel group 1 neighbors

Partner's information:

                  LACP port                        Admin  Oper   Port    Port
Port      Flags   Priority  Dev ID          Age    key    Key    Number  State
Gi1/0/1   SA      32768     0023.04ab.cd00   5s    0x0    0x1    0x102   0x3D
Gi1/0/2   SA      32768     0023.04ab.cd00  12s    0x0    0x1    0x103   0x3D
"""

LACP_NEIGHBOR_DEFAULTED = LACP_NEIGHBOR.replace("0x3D", "0x45").replace("0023.04ab.cd00", "0000.0000.0000")

STANDBY_BRIEF_122 = """                     P indicates configured to preempt.
                     |
Interface   Grp Pri P State   Active          Standby         Virtual IP
Vl9         9   120 P Active  local           10.68.9.3       10.68.9.1
Vl30        30  100   Standby 10.68.30.251    local           10.68.30.253
"""

VRRP_BRIEF = """Interface          Grp Pri Time  Own Pre State   Master addr     Group addr
Vl70                70  100 3609       Y  Master  10.68.70.2      10.68.70.1
"""

VRF_LIST = """  Name                             Default RD            Protocols   Interfaces
  MGMT                             <not set>             ipv4        Gi0/0
  CORP                             65000:10              ipv4,ipv6   Vl10
                                                                      Vl20
"""

OSPF_NBR = """Neighbor ID     Pri   State           Dead Time   Address         Interface
10.0.0.2          1   FULL/DR         00:00:35    10.1.1.2        Vlan10
10.0.0.3          1   FULL/  -        00:00:38    10.1.2.2        GigabitEthernet0/1
"""

BGP_SUMMARY = """BGP router identifier 10.0.0.1, local AS number 65001
Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
192.0.2.1       4        65002    1234    1230       12    0    0 1d02h           5
192.0.2.5       4        65003       0       0        1    0    0 never    Idle
"""

RC_HTTP_ON = "hostname X\nip http server\nip http secure-server\nline vty 0 4\n transport input ssh\n" + "!\n" * 20
RC_HTTP_OFF = "hostname X\nno ip http server\nno ip http secure-server\nline vty 0 4\n transport input ssh\n" + "!\n" * 20
RC_HTTP_ABSENT = "hostname X\nline vty 0 4\n transport input ssh\n" + "!\n" * 30

ADV_WEBUI = {
    "advisoryId": "cisco-sa-test-webui", "advisoryTitle": "Cisco IOS XE Software Web UI Privilege Escalation Vulnerability",
    "cves": ["CVE-2099-0001", "CVE-2099-0002"], "cvssBaseScore": "10.0", "sir": "Critical", "firstPublished": "2099-01-01",
    "publicationUrl": "https://example.invalid/adv", "firstFixed": ["17.9.4a", "17.12.1"], "iosRelease": ["17.9.4", "17.9.4a"],
    "summary": "A vulnerability in the web UI feature of Cisco IOS XE Software could allow an attacker to take control. "
               "This vulnerability affects Cisco devices if they are running a vulnerable release of Cisco IOS XE Software with the HTTP Server feature enabled.",
    "workarounds": "Disable the HTTP Server feature.",
}

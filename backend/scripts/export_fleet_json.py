#!/usr/bin/env python3
"""
Export JSON complet du parc NAICA depuis la base SQLite.
Usage: python scripts/export_fleet_json.py [--output data/export/naica_fleet.json] [--site Beach]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from naica.database import db
from naica.parsers import (
    parse_arp,
    parse_cdp,
    parse_int_desc,
    parse_int_status,
    parse_mac_table,
    parse_stp_mode,
    parse_trunks,
    parse_vlans,
)


def _parse_ip_int_brief(text: str) -> list[dict]:
    rows = []
    for line in (text or "").splitlines():
        m = re.match(
            r"^(\S+)\s+(\d+\.\d+\.\d+\.\d+|unassigned)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)",
            line.strip(),
        )
        if m:
            rows.append({
                "interface": m.group(1),
                "ip": m.group(2),
                "ok": m.group(3),
                "method": m.group(4),
                "status": m.group(5),
                "protocol": m.group(6),
            })
    return rows


def _parse_ip_route(text: str) -> list[dict]:
    rows = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("Codes:") or line.startswith("Gateway"):
            continue
        # S*   0.0.0.0/0 [1/0] via 10.68.30.254
        m = re.match(
            r"^([A-Z\*>\s]+?)\s+(\S+)\s+(?:\[(\d+)/(\d+)\]\s+)?(?:via\s+(\S+))?(?:,\s+(\S+))?",
            line,
        )
        if m:
            rows.append({
                "codes": m.group(1).strip(),
                "prefix": m.group(2),
                "ad_metric": f"{m.group(3)}/{m.group(4)}" if m.group(3) else "",
                "via": m.group(5) or "",
                "interface": m.group(6) or "",
                "raw": line,
            })
        elif line.startswith("ip route") or "via" in line:
            rows.append({"raw": line})
    return rows


def _extract_running_config_flags(running: str) -> dict:
    if not running:
        return {}
    lines = running.splitlines()
    vty_blocks = []
    in_vty = False
    cur_vty: list[str] = []
    vlan_svi = []
    static_routes = []
    hsrp = []
    snmp = []
    aaa = []
    stp_mode = ""

    for raw in lines:
        ln = raw.strip()
        low = ln.lower()
        if low.startswith("line vty"):
            if cur_vty:
                vty_blocks.append(cur_vty)
            cur_vty = [ln]
            in_vty = True
            continue
        if in_vty:
            if ln and not ln[0].isspace() and not low.startswith("line vty"):
                vty_blocks.append(cur_vty)
                cur_vty = []
                in_vty = False
            else:
                cur_vty.append(ln)
                continue
        if re.match(r"^interface Vlan\d+", ln, re.I):
            vlan_svi.append(ln)
        if low.startswith("ip route "):
            static_routes.append(ln)
        if "standby " in low:
            hsrp.append(ln)
        if low.startswith("snmp-server"):
            snmp.append(ln)
        if low.startswith("aaa ") or low == "aaa new-model":
            aaa.append(ln)
        if "spanning-tree mode" in low:
            stp_mode = ln

    if cur_vty:
        vty_blocks.append(cur_vty)

    transport_inputs = []
    for block in vty_blocks:
        for b in block:
            if "transport input" in b.lower():
                transport_inputs.append(b.strip())

    return {
        "ip_routing": any("ip routing" in l.lower() for l in lines),
        "spanning_tree_mode_config": stp_mode,
        "vlan_svi_interfaces": vlan_svi,
        "static_routes_config": static_routes,
        "hsrp_standby": hsrp,
        "snmp_config": snmp,
        "aaa_config": aaa[:20],
        "vty_transport_input": transport_inputs,
        "http_server": any("ip http server" in l.lower() and "no " not in l.lower()[:6] for l in lines),
        "http_secure_server": any("ip http secure-server" in l.lower() for l in lines),
    }


def _parse_etherchannel(text: str) -> list[dict]:
    rows = []
    for line in (text or "").splitlines():
        m = re.match(r"^(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", line.strip())
        if m:
            rows.append({
                "group": m.group(1),
                "port": m.group(2),
                "status": m.group(3),
                "protocol": m.group(4),
                "ports": m.group(5),
            })
    return rows


def build_export(site: str | None = None, include_raw: bool = True) -> dict:
    db.init_db()
    devices = db.list_devices(site=site) if site else db.list_devices()

    fleet = []
    for dev in devices:
        cfg_row = db.get_latest_config(dev["id"])
        score_row = db.get_latest_score(dev["id"])
        findings = db.list_active_findings(device_id=dev["id"])
        cves = db.list_active_cves(device_id=dev["id"], min_cvss=0)

        extra = {}
        if cfg_row and cfg_row.get("extra_shows"):
            try:
                extra = json.loads(cfg_row["extra_shows"])
            except Exception:
                extra = {}

        running = (cfg_row or {}).get("running_config") or ""
        show_trunk = (cfg_row or {}).get("show_trunk") or extra.get("show_trunk", "")
        show_vlan = (cfg_row or {}).get("show_vlan") or extra.get("show_vlan", "")
        show_stp = (cfg_row or {}).get("show_stp") or extra.get("show_stp", "")

        entry = {
            "device": {
                "hostname": dev["hostname"],
                "ip": dev["ip"],
                "site": dev["site"],
                "role": dev.get("role"),
                "model": dev.get("model"),
                "ios_version": dev.get("ios_version"),
                "protocol": dev.get("protocol", "telnet"),
                "is_reachable": bool(dev.get("is_reachable")),
                "requires_jump": bool(dev.get("requires_jump")),
                "jump_host": dev.get("jump_host_hostname"),
                "last_seen": dev.get("last_seen"),
                "note": dev.get("note"),
            },
            "collection": {
                "collected_at": (cfg_row or {}).get("collected_at"),
                "checksum": (cfg_row or {}).get("checksum"),
                "has_config": bool(running),
            },
            "compliance": {
                "score": score_row["score"] if score_row else None,
                "scored_at": score_row["scored_at"] if score_row else None,
                "findings_count": len(findings),
                "findings": [
                    {
                        "rule_id": f["rule_id"],
                        "rule_name": f["rule_name"],
                        "severity": f["severity"],
                        "description": f["description"],
                        "remediation_cmd": f.get("remediation_cmd"),
                    }
                    for f in findings
                ],
                "cves": [
                    {
                        "cve_id": c["cve_id"],
                        "cvss_score": c["cvss_score"],
                        "ios_version": c.get("ios_version"),
                    }
                    for c in cves
                ],
            },
            "parsed": {
                "vlans": parse_vlans(show_vlan),
                "trunks": parse_trunks(show_trunk),
                "stp_mode": parse_stp_mode(show_stp),
                "ip_interfaces": _parse_ip_int_brief(extra.get("show_ip_int_brief", "")),
                "ip_routes": _parse_ip_route(extra.get("show_ip_route", "")),
                "interfaces_status": parse_int_status(extra.get("show_int_status", "")),
                "interfaces_description": parse_int_desc(extra.get("show_int_desc", "")),
                "cdp_neighbors": parse_cdp(extra.get("show_cdp_neighbors", "")),
                "arp_table": parse_arp(extra.get("show_ip_arp", "")),
                "mac_table": parse_mac_table(extra.get("show_mac_table", "")),
                "etherchannel": _parse_etherchannel(extra.get("show_etherchannel", "")),
                "running_config_flags": _extract_running_config_flags(running),
            },
        }

        if include_raw and cfg_row:
            entry["raw_shows"] = {
                "running_config": running,
                "show_version": (cfg_row.get("show_version") or extra.get("show_version", "")),
                "show_trunk": show_trunk,
                "show_vlan": show_vlan,
                "show_stp": show_stp,
                **{k: v for k, v in extra.items() if k != "running_config"},
            }

        fleet.append(entry)

    return {
        "meta": {
            "exported_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "source": "NAICA SQLite",
            "site_filter": site,
            "device_count": len(fleet),
            "with_config": sum(1 for e in fleet if e["collection"]["has_config"]),
        },
        "devices": fleet,
    }


def main():
    ap = argparse.ArgumentParser(description="Export parc NAICA en JSON")
    ap.add_argument("--output", "-o", default=None, help="Fichier de sortie")
    ap.add_argument("--site", default=None, help="Filtrer par agence (ex. Beach)")
    ap.add_argument("--no-raw", action="store_true", help="Exclure les show commands bruts")
    args = ap.parse_args()

    data = build_export(site=args.site, include_raw=not args.no_raw)
    out_dir = ROOT / "data" / "export"
    out_dir.mkdir(parents=True, exist_ok=True)
    if args.output:
        out_path = Path(args.output)
    else:
        stamp = datetime.now().strftime("%Y%m%d_%H%M")
        suffix = f"_{args.site}" if args.site else ""
        out_path = out_dir / f"naica_fleet{suffix}_{stamp}.json"

    out_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    size_mb = out_path.stat().st_size / (1024 * 1024)
    print(f"Export OK: {out_path}")
    print(f"  {data['meta']['device_count']} équipements, {data['meta']['with_config']} avec config")
    print(f"  Taille: {size_mb:.2f} Mo")


if __name__ == "__main__":
    main()
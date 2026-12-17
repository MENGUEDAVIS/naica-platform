"""
NAICA SNMP Poller — pysnmp 7.x asyncio API
Collects interface counters + basic system info every 5 minutes.
"""

import asyncio
import concurrent.futures
import re
import time
from datetime import datetime
from typing import Dict, List, Any, Optional, Tuple

from pysnmp.hlapi.v3arch.asyncio import (
    SnmpEngine, CommunityData, UdpTransportTarget, ContextData,
    ObjectType, ObjectIdentity, get_cmd, walk_cmd
)

from config.loader import get_all_devices
from config import load_settings
from naica.database import db

OIDS = {
    "ifDescr":                  "1.3.6.1.2.1.2.2.1.2",
    "ifOperStatus":             "1.3.6.1.2.1.2.2.1.8",
    "ifHCInOctets":             "1.3.6.1.2.1.31.1.1.1.6",
    "ifHCOutOctets":            "1.3.6.1.2.1.31.1.1.1.10",
    "ifInErrors":               "1.3.6.1.2.1.2.2.1.14",
    "ifOutErrors":              "1.3.6.1.2.1.2.2.1.20",
    "sysDescr":                 "1.3.6.1.2.1.1.1.0",
    "sysUpTime":                "1.3.6.1.2.1.1.3.0",
    "sysName":                  "1.3.6.1.2.1.1.5.0",
    "cpmCPUTotal5min":          "1.3.6.1.4.1.9.9.109.1.1.1.1.8",
    "ciscoMemoryPoolUsed":      "1.3.6.1.4.1.9.9.48.1.1.1.5",
    "ciscoMemoryPoolFree":      "1.3.6.1.4.1.9.9.48.1.1.1.6",
    # HOST-RESOURCES-MIB (Windows & Linux servers)
    "hrProcessorLoad":          "1.3.6.1.2.1.25.3.3.1.2",
    "hrStorageType":            "1.3.6.1.2.1.25.2.3.1.2",
    "hrStorageDescr":           "1.3.6.1.2.1.25.2.3.1.3",
    "hrStorageAllocationUnits": "1.3.6.1.2.1.25.2.3.1.4",
    "hrStorageSize":            "1.3.6.1.2.1.25.2.3.1.5",
    "hrStorageUsed":            "1.3.6.1.2.1.25.2.3.1.6",
}

HR_STORAGE_RAM_SUFFIX = ".25.2.1.2"
HR_STORAGE_FIXED_DISK_SUFFIX = ".25.2.1.4"
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_RAM_WORD_RE = re.compile(r"\bram\b", re.IGNORECASE)
_VIRTUAL_MEM_RE = re.compile(r"\b(virtual|swap|buffer|cache|cached|shared)\b", re.IGNORECASE)


async def _make_target(ip: str, port: int, timeout: int, retries: int) -> UdpTransportTarget:
    return await UdpTransportTarget.create((ip, port), timeout=timeout, retries=retries)


async def _async_get(target_ip: str, community: str, oids: List[str],
                     port: int = 161, timeout: int = 5, retries: int = 2) -> Dict[str, Any]:
    results = {}
    engine = SnmpEngine()
    target = await _make_target(target_ip, port, timeout, retries)

    for oid in oids:
        try:
            # get_cmd est une coroutine en pysnmp 7.x → on await (un seul résultat)
            errorIndication, errorStatus, errorIndex, varBinds = await get_cmd(
                engine,
                CommunityData(community, mpModel=1),
                target,
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
            )
            if not errorIndication and not errorStatus:
                for vb in varBinds:
                    results[str(vb[0])] = str(vb[1])
        except Exception:
            results[oid] = None
    return results


async def _async_walk(target_ip: str, community: str, base_oid: str,
                      port: int = 161, timeout: int = 8, retries: int = 2,
                      max_rows: int = 256) -> List[Tuple[str, str]]:
    results = []
    engine = SnmpEngine()
    target = await _make_target(target_ip, port, timeout, retries)
    count = 0

    try:
        # walk_cmd est un générateur asynchrone (parcours de table via GETNEXT)
        async for errorIndication, errorStatus, errorIndex, varBinds in walk_cmd(
            engine,
            CommunityData(community, mpModel=1),
            target,
            ContextData(),
            ObjectType(ObjectIdentity(base_oid)),
            lexicographicMode=False,
        ):
            if errorIndication or errorStatus:
                break
            for vb in varBinds:
                oid = str(vb[0])
                val = str(vb[1])
                results.append((oid, val))
                count += 1
                if count >= max_rows or not oid.startswith(base_oid):
                    return results
    except Exception as e:
        print(f"[SNMP] Walk error on {target_ip} {base_oid}: {e}")
    return results


def _snmp_get(target_ip, community, oids, port=161, timeout=5, retries=2):
    return asyncio.run(_async_get(target_ip, community, oids, port, timeout, retries))


def _snmp_walk_table(target_ip, community, base_oid, port=161, timeout=8, retries=2, max_rows=256):
    return asyncio.run(_async_walk(target_ip, community, base_oid, port, timeout, retries, max_rows))


def _get_interface_metrics(target_ip: str, community: str) -> List[Dict[str, Any]]:
    descr_rows = _snmp_walk_table(target_ip, community, OIDS["ifDescr"])
    if_map = {oid.rsplit(".", 1)[-1]: val for oid, val in descr_rows}
    if not if_map:
        return []

    status_rows  = _snmp_walk_table(target_ip, community, OIDS["ifOperStatus"])
    in_oct_rows  = _snmp_walk_table(target_ip, community, OIDS["ifHCInOctets"])
    out_oct_rows = _snmp_walk_table(target_ip, community, OIDS["ifHCOutOctets"])
    in_err_rows  = _snmp_walk_table(target_ip, community, OIDS["ifInErrors"])
    out_err_rows = _snmp_walk_table(target_ip, community, OIDS["ifOutErrors"])

    def _idx(oid): return oid.rsplit(".", 1)[-1]
    def _int(v): return int(v) if str(v).isdigit() else 0

    status_map  = {_idx(o): ("up" if v == "1" else "down") for o, v in status_rows}
    in_map      = {_idx(o): _int(v) for o, v in in_oct_rows}
    out_map     = {_idx(o): _int(v) for o, v in out_oct_rows}
    inerr_map   = {_idx(o): _int(v) for o, v in in_err_rows}
    outerr_map  = {_idx(o): _int(v) for o, v in out_err_rows}

    return [
        {
            "interface_name": name,
            "oper_status":    status_map.get(idx, "unknown"),
            "in_octets":      in_map.get(idx, 0),
            "out_octets":     out_map.get(idx, 0),
            "in_errors":      inerr_map.get(idx, 0),
            "out_errors":     outerr_map.get(idx, 0),
        }
        for idx, name in if_map.items()
    ]


def _get_cpu_mem(target_ip: str, community: str) -> Tuple[Optional[float], Optional[float]]:
    cpu = mem = None
    try:
        vals = _snmp_get(target_ip, community, [
            OIDS["cpmCPUTotal5min"],
            OIDS["ciscoMemoryPoolUsed"],
            OIDS["ciscoMemoryPoolFree"],
        ])
        used = free = None
        for k, v in vals.items():
            if "109.1.1.1.1" in k:
                try: cpu = float(v)
                except Exception: pass
            if "48.1.1.1.5" in k:
                try: used = int(v)
                except Exception: pass
            if "48.1.1.1.6" in k:
                try: free = int(v)
                except Exception: pass
        if used is not None and free is not None:
            total = used + free
            mem = round(used * 100.0 / total, 1) if total > 0 else None
    except Exception:
        pass
    return cpu, mem


def _run_coro(coro):
    """Execute a coroutine from synchronous code, safe even if an event loop is already running."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def _normalize_snmp_table(mapping: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Normalize SNMP walk dict keys (full OIDs or raw row indices) to row index strings."""
    if not mapping:
        return {}
    out: Dict[str, Any] = {}
    for k, v in mapping.items():
        key = str(k).strip()
        idx = key.rsplit(".", 1)[-1] if "." in key else key
        out[idx] = v
    return out


def _safe_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return None


def compute_host_cpu_pct(processor_loads: Dict[str, Any]) -> Optional[float]:
    """
    Compute average CPU utilization (0..100%) from a HOST-RESOURCES-MIB hrProcessorLoad walk.
    Accepts a dict mapping OID or core index -> integer/string load value.
    """
    if not processor_loads:
        return None
    loads: List[int] = []
    for val in processor_loads.values():
        parsed = _safe_int(val)
        if parsed is not None and 0 <= parsed <= 100:
            loads.append(parsed)
    if not loads:
        return None
    return round(sum(loads) / len(loads), 1)


def compute_host_storage(
    types: Dict[str, Any],
    descrs: Dict[str, Any],
    units: Dict[str, Any],
    sizes: Dict[str, Any],
    useds: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Parse HOST-RESOURCES-MIB hrStorageTable columns into physical RAM and fixed disk metrics.

    Returns:
        {
            "mem_pct": Optional[float],
            "mem_total_gb": Optional[float],
            "mem_used_gb": Optional[float],
            "disks": [{"mount": str, "total_gb": float, "used_gb": float, "used_pct": float}],
        }
    """
    t_map = _normalize_snmp_table(types)
    d_map = _normalize_snmp_table(descrs)
    u_map = _normalize_snmp_table(units)
    s_map = _normalize_snmp_table(sizes)
    used_map = _normalize_snmp_table(useds)

    indices = sorted(
        set(t_map) | set(d_map) | set(s_map),
        key=lambda x: (0, int(x)) if x.isdigit() else (1, x),
    )

    ram_candidates: List[Tuple[int, int, float, float, float]] = []
    disks: List[Dict[str, Any]] = []
    gib = float(1024 ** 3)

    for idx in indices:
        type_str = str(t_map.get(idx) or "").strip()
        descr_str = str(d_map.get(idx) or "").strip()
        descr_low = descr_str.lower()

        alloc_unit = _safe_int(u_map.get(idx))
        size = _safe_int(s_map.get(idx))
        used = _safe_int(used_map.get(idx))

        if alloc_unit is None or alloc_unit <= 0 or size is None or size <= 0:
            continue

        used_clamped = max(0, used) if used is not None else 0
        total_bytes = size * alloc_unit
        used_bytes = used_clamped * alloc_unit
        total_gb = round(total_bytes / gib, 2)
        used_gb = round(used_bytes / gib, 2)
        used_pct = round(min(100.0, max(0.0, used_clamped * 100.0 / size)), 1)

        is_ram_oid = (
            type_str.endswith(HR_STORAGE_RAM_SUFFIX)
            or "hrstorageram" in type_str.lower()
        )
        is_ram_descr = (
            "physical memory" in descr_low
            or "real memory" in descr_low
            or bool(_RAM_WORD_RE.search(descr_str))
        ) and not bool(_VIRTUAL_MEM_RE.search(descr_str))

        if (is_ram_oid and not _VIRTUAL_MEM_RE.search(descr_str)) or is_ram_descr:
            priority = 2 if ("physical memory" in descr_low or "real memory" in descr_low) else 1
            ram_candidates.append((priority, total_bytes, used_pct, total_gb, used_gb))
            continue

        # Skip virtual memory / swap entries from disk matching
        if _VIRTUAL_MEM_RE.search(descr_str) or type_str.endswith(".25.2.1.3"):
            continue

        is_disk_oid = (
            type_str.endswith(HR_STORAGE_FIXED_DISK_SUFFIX)
            or "hrstoragefixeddisk" in type_str.lower()
        )
        is_disk_descr = bool(_WIN_DRIVE_RE.match(descr_str)) or descr_str.startswith("/")

        if is_disk_oid or is_disk_descr:
            disks.append({
                "mount": descr_str or f"disk-{idx}",
                "total_gb": total_gb,
                "used_gb": used_gb,
                "used_pct": used_pct,
            })

    mem_pct: Optional[float] = None
    mem_total_gb: Optional[float] = None
    mem_used_gb: Optional[float] = None
    if ram_candidates:
        ram_candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
        _, _, mem_pct, mem_total_gb, mem_used_gb = ram_candidates[0]

    return {
        "mem_pct": mem_pct,
        "mem_total_gb": mem_total_gb,
        "mem_used_gb": mem_used_gb,
        "disks": disks,
    }


async def poll_server_host_resources(
    ip: str,
    community: str,
    port: int = 161,
) -> Dict[str, Any]:
    """
    Async HOST-RESOURCES-MIB + IF-MIB poller for Windows and Linux servers.
    Fetches sysDescr, sysUpTime, sysName, hrProcessorLoad, hrStorage*, ifDescr, ifOperStatus.
    """
    try:
        sys_vals = await _async_get(
            ip, community, [OIDS["sysDescr"], OIDS["sysUpTime"], OIDS["sysName"]], port=port
        )
        sys_descr: Optional[str] = None
        sys_name: Optional[str] = None
        uptime_sec: Optional[int] = None
        for k, v in sys_vals.items():
            if v is None:
                continue
            if k.endswith("1.1.1.0") or k == OIDS["sysDescr"]:
                sys_descr = str(v).strip() or None
            elif k.endswith("1.1.3.0") or k == OIDS["sysUpTime"]:
                ticks = _safe_int(v)
                if ticks is not None and ticks >= 0:
                    uptime_sec = ticks // 100
            elif k.endswith("1.1.5.0") or k == OIDS["sysName"]:
                sys_name = str(v).strip() or None

        (
            proc_rows,
            st_type_rows,
            st_descr_rows,
            st_unit_rows,
            st_size_rows,
            st_used_rows,
            if_descr_rows,
            if_status_rows,
        ) = await asyncio.gather(
            _async_walk(ip, community, OIDS["hrProcessorLoad"], port=port),
            _async_walk(ip, community, OIDS["hrStorageType"], port=port),
            _async_walk(ip, community, OIDS["hrStorageDescr"], port=port),
            _async_walk(ip, community, OIDS["hrStorageAllocationUnits"], port=port),
            _async_walk(ip, community, OIDS["hrStorageSize"], port=port),
            _async_walk(ip, community, OIDS["hrStorageUsed"], port=port),
            _async_walk(ip, community, OIDS["ifDescr"], port=port),
            _async_walk(ip, community, OIDS["ifOperStatus"], port=port),
        )

        cpu_pct = compute_host_cpu_pct(dict(proc_rows))
        storage = compute_host_storage(
            dict(st_type_rows),
            dict(st_descr_rows),
            dict(st_unit_rows),
            dict(st_size_rows),
            dict(st_used_rows),
        )

        if_descr_map = {oid.rsplit(".", 1)[-1]: val for oid, val in if_descr_rows}
        if_status_map = {
            oid.rsplit(".", 1)[-1]: ("up" if str(val) == "1" else "down")
            for oid, val in if_status_rows
        }
        interfaces = [
            {
                "name": name,
                "oper_status": if_status_map.get(idx, "unknown"),
            }
            for idx, name in if_descr_map.items()
        ]

        has_data = any([
            sys_descr is not None,
            sys_name is not None,
            uptime_sec is not None,
            cpu_pct is not None,
            storage["mem_pct"] is not None,
            bool(storage["disks"]),
            bool(interfaces),
        ])

        return {
            "ok": has_data,
            "ip": ip,
            "sys_descr": sys_descr,
            "sys_name": sys_name,
            "uptime_sec": uptime_sec,
            "cpu_pct": cpu_pct,
            "mem_pct": storage["mem_pct"],
            "mem_total_gb": storage["mem_total_gb"],
            "mem_used_gb": storage["mem_used_gb"],
            "disks": storage["disks"],
            "interfaces": interfaces,
            "error": None if has_data else "No SNMP response from host",
        }
    except Exception as e:
        return {
            "ok": False,
            "ip": ip,
            "sys_descr": None,
            "sys_name": None,
            "uptime_sec": None,
            "cpu_pct": None,
            "mem_pct": None,
            "mem_total_gb": None,
            "mem_used_gb": None,
            "disks": [],
            "interfaces": [],
            "error": str(e),
        }


def ensure_server_disk_table() -> None:
    """Ensure the server_disk_metrics SQLite table exists."""
    with db.get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS server_disk_metrics (
                device_id INTEGER NOT NULL,
                mount TEXT NOT NULL,
                total_gb REAL,
                used_gb REAL,
                used_pct REAL,
                collected_at TEXT NOT NULL,
                PRIMARY KEY (device_id, mount)
            )
            """
        )


def save_server_disks(device_id: int, disks: List[Dict[str, Any]]) -> int:
    """Persist latest disk utilization snapshot for a server (upsert per device_id + mount)."""
    ensure_server_disk_table()
    if not disks:
        return 0
    collected_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    rows = []
    for d in disks:
        mount = str(d.get("mount") or "").strip()
        if not mount:
            continue
        rows.append((
            int(device_id),
            mount,
            d.get("total_gb"),
            d.get("used_gb"),
            d.get("used_pct"),
            collected_at,
        ))
    if not rows:
        return 0
    with db.get_conn() as conn:
        conn.executemany(
            """
            INSERT INTO server_disk_metrics
                (device_id, mount, total_gb, used_gb, used_pct, collected_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(device_id, mount) DO UPDATE SET
                total_gb = excluded.total_gb,
                used_gb = excluded.used_gb,
                used_pct = excluded.used_pct,
                collected_at = excluded.collected_at
            """,
            rows,
        )
    return len(rows)


def get_all_server_disks() -> Dict[int, List[Dict[str, Any]]]:
    """Return latest persisted disk metrics grouped by device_id."""
    grouped: Dict[int, List[Dict[str, Any]]] = {}
    with db.get_conn() as conn:
        # lecture seule : sans table (aucune mesure enregistrée) le résultat est vide, rien n'est créé
        if not db.table_exists(conn, "server_disk_metrics"):
            return grouped
        rows = conn.execute(
            """
            SELECT device_id, mount, total_gb, used_gb, used_pct, collected_at
            FROM server_disk_metrics
            ORDER BY device_id, mount
            """
        ).fetchall()
    for row in rows:
        dev_id = int(row["device_id"])
        grouped.setdefault(dev_id, []).append({
            "mount": row["mount"],
            "total_gb": row["total_gb"],
            "used_gb": row["used_gb"],
            "used_pct": row["used_pct"],
            "collected_at": row["collected_at"],
        })
    return grouped


def _resolve_default_community(community: Optional[str]) -> str:
    if community:
        return community
    try:
        cfg_comm = load_settings().get("snmp.community")
        if cfg_comm:
            return str(cfg_comm)
    except Exception:
        pass
    return "public"


def probe_server_snmp(
    ip: str,
    community: Optional[str] = None,
    port: int = 161,
) -> Dict[str, Any]:
    """Synchronous wrapper around poll_server_host_resources()."""
    resolved = _resolve_default_community(community)
    return _run_coro(poll_server_host_resources(ip, resolved, port=port))


# Derniers compteurs vus par (device_id, interface) -> (timestamp, in_octets, out_octets).
# Sert au calcul du débit réel (delta d'octets entre deux polls). En mémoire :
# le premier poll après démarrage donne 0 bps, les suivants la vraie valeur.
_last_counters: Dict[Tuple[int, str], Tuple[float, int, int]] = {}


def _compute_bps(dev_id: int, ifname: str, in_oct: int, out_oct: int) -> Tuple[float, float]:
    now = time.time()
    key = (dev_id, ifname)
    prev = _last_counters.get(key)
    _last_counters[key] = (now, in_oct, out_oct)
    if not prev:
        return 0.0, 0.0
    dt = now - prev[0]
    d_in, d_out = in_oct - prev[1], out_oct - prev[2]
    # Compteur repassé en arrière = wrap 32 bits ou reload équipement -> on saute ce point
    if dt <= 0 or d_in < 0 or d_out < 0:
        return 0.0, 0.0
    return round(d_in * 8 / dt, 1), round(d_out * 8 / dt, 1)


def poll_device(device: Dict[str, Any]) -> int:
    if not device.get("snmp_enabled"):
        return 0

    community = device.get("snmp_community") or "public"
    ip = device["ip"]
    port = int(device.get("snmp_port") or 161)
    db_dev = db.get_device_by_hostname(device["hostname"])
    if not db_dev:
        return 0
    dev_id = db_dev["id"]

    inserted = 0
    try:
        if_metrics = _get_interface_metrics(ip, community)
        is_server = str(device.get("role") or "").lower() == "server"

        if is_server:
            host_res = _run_coro(poll_server_host_resources(ip, community, port=port))
            cpu = host_res.get("cpu_pct")
            mem = host_res.get("mem_pct")
            if host_res.get("ok") and host_res.get("disks"):
                save_server_disks(dev_id, host_res["disks"])
        else:
            cpu, mem = _get_cpu_mem(ip, community)
            if cpu is None or mem is None:
                sys_vals = _snmp_get(ip, community, [OIDS["sysDescr"]], port=port)
                if any(v for v in (sys_vals or {}).values()):
                    host_res = _run_coro(poll_server_host_resources(ip, community, port=port))
                    if cpu is None:
                        cpu = host_res.get("cpu_pct")
                    if mem is None:
                        mem = host_res.get("mem_pct")
                    if host_res.get("ok") and host_res.get("disks"):
                        save_server_disks(dev_id, host_res["disks"])

        batch = []
        for m in if_metrics:
            in_bps, out_bps = _compute_bps(
                dev_id, m["interface_name"][:64], m["in_octets"], m["out_octets"]
            )
            batch.append((
                dev_id,
                m["interface_name"][:64],
                in_bps,
                out_bps,
                m["in_errors"],
                m["out_errors"],
                m["oper_status"],
                cpu,
                mem,
            ))

        if cpu is not None or mem is not None:
            batch.append((
                dev_id,
                "System",
                0, 0, 0, 0,
                "up", cpu, mem,
            ))

        if batch:
            inserted = db.insert_snmp_metrics_batch(batch)

        # On ne marque "joignable" que si le SNMP a réellement renvoyé des données.
        # On ne marque JAMAIS "hors ligne" depuis le SNMP : l'accès de référence
        # est Telnet (collecte config). Un SNMP KO n'implique pas un équipement down.
        if inserted > 0:
            db.mark_device_reachable(dev_id)

    except Exception as e:
        print(f"[SNMP] Poll failed for {device.get('hostname')}: {e} (n'affecte pas l'état joignable)")

    return inserted


def poll_all(site: Optional[str] = None) -> int:
    devices = get_all_devices()
    if site:
        devices = [d for d in devices if d.get("site", "").lower() == site.lower()]

    total = 0
    for d in devices:
        if not d.get("snmp_enabled"):
            continue
        total += poll_device(d)
        time.sleep(0.3)
    return total


def cleanup_old_metrics(days: int = 30) -> int:
    return db.cleanup_old_snmp_metrics(retention_days=days)

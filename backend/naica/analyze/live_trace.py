"""
NAICA — Real-Time Live Packet Path Probing (Live Traceroute + Inventory Enrichment).

Exécute une sonde paquet temps réel (traceroute / tracert) soit depuis le serveur NAICA,
soit depuis un équipement réseau inventorié en lecture seule (SSH/Telnet), parse les sauts,
enrichit chaque IP répondante avec l'inventaire NAICA, et compare optionnellement le chemin
mesuré en direct avec le chemin modélisé par le moteur L2/L3/SD-WAN.

Sécurité :
- Validation stricte de la cible (IPv4/IPv6 ou nom d'hôte RFC strict), ZÉRO injection shell.
- Exécution locale toujours avec shell=False (liste d'arguments).
- Sous pytest, les appels réseau réels sont bloqués sauf callback `runner` injecté ou
  variable d'environnement `NAICA_ALLOW_TEST_NETWORK=1`.
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from naica.database import db

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b")
_HOP_START_RE = re.compile(r"^\s*(\d{1,2})\s*:?\s+(.*)$")
_RTT_TOKEN_RE = re.compile(r"(<\s*1|\d+(?:[.,]\d+)?)\s*(?:ms|msec)\b", re.IGNORECASE)

SILENT_HOP_NOTE = (
    "Saut silencieux (ICMP Time Exceeded filtré ou équipement muet — pas forcément en panne)"
)


def validate_target(dst: str) -> str:
    """Valide strictement une destination IPv4/IPv6 ou un nom d'hôte RFC.

    Rejette tout caractère shell, espace, guillemet, option commençant par '-', etc.
    Lève ValueError en cas de cible invalide.
    """
    if not isinstance(dst, str):
        raise ValueError("La destination doit être une chaîne de caractères.")
    target = dst.strip()
    if not target:
        raise ValueError("La destination ne peut pas être vide.")
    if target.startswith("-"):
        raise ValueError("La destination ne peut pas commencer par un tiret ('-').")

    # 1. Adresse IPv4 ou IPv6 valide
    try:
        addr = ipaddress.ip_address(target)
        return str(addr)
    except ValueError:
        pass

    # 2. Nom d'hôte RFC strict
    if not _HOSTNAME_RE.match(target):
        raise ValueError(
            f"Destination invalide '{target}' : seules une adresse IP (v4/v6) ou un nom d'hôte RFC valide sont autorisés."
        )
    if ".." in target or target.endswith("."):
        raise ValueError(f"Nom d'hôte invalide : '{target}'.")
    return target


def clamp_max_hops(max_hops: int) -> int:
    try:
        val = int(max_hops)
    except (TypeError, ValueError):
        val = 15
    return max(1, min(30, val))


def clamp_timeout_ms(timeout_ms: int) -> int:
    try:
        val = int(timeout_ms)
    except (TypeError, ValueError):
        val = 1000
    return max(200, min(3000, val))


def _is_valid_ip(candidate: str) -> bool:
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _extract_ip_from_line(rest: str) -> Optional[str]:
    """Extrait la première adresse IPv4 ou IPv6 valide d'une ligne de saut."""
    for m in _IPV4_RE.finditer(rest):
        cand = m.group(0)
        if _is_valid_ip(cand):
            return cand
    for m in _IPV6_RE.finditer(rest):
        cand = m.group(0)
        if _is_valid_ip(cand):
            return cand
    return None


def _is_header_or_footer(line: str) -> bool:
    low = line.strip().lower()
    if not low:
        return True
    prefixes = (
        "tracing route",
        "détermination de l'itinéraire",
        "determination de l'itineraire",
        "over a maximum",
        "avec un maximum",
        "trace complete",
        "itinéraire déterminé",
        "itineraire determine",
        "traceroute to",
        "type escape sequence",
        "tracing the route",
        "vrf info",
        "resume:",
    )
    return any(low.startswith(p) for p in prefixes)


def parse_traceroute_output(raw_text: str) -> List[Dict[str, Any]]:
    """Parse la sortie brute de tracert (Windows FR/EN), traceroute/tracepath (Linux) ou Cisco IOS/FortiGate.

    Retourne une liste de sauts normalisés :
    {hop_number, ip, rtts_ms, avg_rtt_ms, loss_pct, timed_out, raw_line}
    """
    hops: List[Dict[str, Any]] = []
    if not raw_text:
        return hops

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or _is_header_or_footer(line):
            continue

        m = _HOP_START_RE.match(raw_line)
        if not m:
            continue

        hop_number = int(m.group(1))
        rest = m.group(2).strip()
        if not rest:
            continue

        ip = _extract_ip_from_line(rest)

        # Extraction des RTTs (<1 ms -> 0.5 ms)
        rtts_ms: List[float] = []
        for rtt_m in _RTT_TOKEN_RE.finditer(rest):
            tok = rtt_m.group(1).replace(" ", "").replace(",", ".")
            if tok.startswith("<"):
                rtts_ms.append(0.5)
            else:
                try:
                    rtts_ms.append(round(float(tok), 2))
                except ValueError:
                    pass

        # Comptage des sondes muettes ('*')
        star_count = len(re.findall(r"(?:^|\s)\*(?=\s|$)", rest))
        low_rest = rest.lower()
        explicit_timeout = (
            "request timed out" in low_rest
            or "délai d'attente" in low_rest
            or "delai d'attente" in low_rest
            or "no reply" in low_rest
        )

        timed_out = ip is None and (star_count > 0 or explicit_timeout)
        if ip is None and not timed_out:
            # Ligne qui commence par un chiffre mais ne ressemble pas à un saut (ex: résumé)
            continue

        total_probes = len(rtts_ms) + star_count
        if timed_out:
            loss_pct = 100.0
            avg_rtt_ms: Optional[float] = None
        else:
            if total_probes > 0:
                loss_pct = round((star_count / total_probes) * 100.0, 1)
            else:
                loss_pct = 0.0
            avg_rtt_ms = round(sum(rtts_ms) / len(rtts_ms), 2) if rtts_ms else None

        hops.append(
            {
                "hop_number": hop_number,
                "ip": ip,
                "rtts_ms": rtts_ms,
                "avg_rtt_ms": avg_rtt_ms,
                "loss_pct": loss_pct,
                "timed_out": timed_out,
                "raw_line": line,
            }
        )

    return hops


def _infer_vendor(row: Dict[str, Any]) -> Optional[str]:
    explicit = row.get("vendor")
    if explicit:
        return str(explicit)
    model = (row.get("model") or "").lower()
    role = (row.get("role") or "").lower()
    hostname = (row.get("hostname") or "").lower()
    if "forti" in model or role == "firewall" or hostname.startswith("fg-") or "fortigate" in hostname:
        return "Fortinet"
    if any(k in model for k in ("ws-c", "catalyst", "c9", "c29", "c37", "c38", "cisco", "isr", "asr", "nexus")):
        return "Cisco"
    return None


def _build_inventory_ip_map() -> Dict[str, Dict[str, Any]]:
    """Construit un index IP -> métadonnées équipement depuis `devices` et (si présente) `interfaces`."""
    ip_map: Dict[str, Dict[str, Any]] = {}

    # 1. Table devices (toujours présente)
    try:
        with db.get_conn() as conn:
            rows = conn.execute(
                "SELECT id, hostname, ip, site, role, model FROM devices"
            ).fetchall()
            for r in rows:
                d = dict(r)
                dev_ip = (d.get("ip") or "").strip()
                if dev_ip:
                    ip_map[dev_ip] = {
                        "device_id": d.get("id"),
                        "hostname": d.get("hostname"),
                        "site": d.get("site"),
                        "role": d.get("role"),
                        "vendor": _infer_vendor(d),
                        "model": d.get("model"),
                    }
    except Exception:
        pass

    # 2. Table interfaces optionnelle (connexion séparée pour ne jamais avorter une transaction PG)
    try:
        with db.get_conn() as conn:
            rows = conn.execute(
                """
                SELECT i.ip_address, d.id AS device_id, d.hostname, d.site, d.role, d.model
                FROM interfaces i
                JOIN devices d ON d.id = i.device_id
                WHERE i.ip_address IS NOT NULL AND i.ip_address <> ''
                """
            ).fetchall()
            for r in rows:
                d = dict(r)
                raw_ip = (d.get("ip_address") or "").strip().split("/")[0]
                if raw_ip and raw_ip not in ip_map:
                    ip_map[raw_ip] = {
                        "device_id": d.get("device_id"),
                        "hostname": d.get("hostname"),
                        "site": d.get("site"),
                        "role": d.get("role"),
                        "vendor": _infer_vendor(d),
                        "model": d.get("model"),
                    }
    except Exception:
        # La table interfaces ou la colonne ip_address peut ne pas exister dans ce schéma
        pass

    return ip_map


def enrich_hops_with_inventory(
    hops: List[Dict[str, Any]],
    ip_map: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Enrichit chaque saut parsé avec l'inventaire NAICA et le statut de preuve."""
    inventory = ip_map if ip_map is not None else _build_inventory_ip_map()
    enriched: List[Dict[str, Any]] = []

    for hop in hops:
        ip = hop.get("ip")
        timed_out = bool(hop.get("timed_out"))
        match = inventory.get(ip) if ip else None

        item: Dict[str, Any] = {
            **hop,
            "device_id": match["device_id"] if match else None,
            "hostname": match["hostname"] if match else None,
            "site": match["site"] if match else None,
            "role": match["role"] if match else None,
            "vendor": match["vendor"] if match else None,
            "model": match["model"] if match else None,
            "known_in_naica": match is not None,
            "proof_state": "UNKNOWN" if timed_out else "MEASURED",
            "note": SILENT_HOP_NOTE if timed_out else None,
        }
        enriched.append(item)

    return enriched


def _lookup_source_device(source_device_id: int) -> Dict[str, Any]:
    with db.get_conn() as conn:
        row = conn.execute(
            "SELECT id, hostname, ip, site, role, model, protocol FROM devices WHERE id = ?",
            (int(source_device_id),),
        ).fetchone()
    if not row:
        raise ValueError(f"Équipement source introuvable (id={source_device_id}).")
    return dict(row)


def _decode_bytes(raw: bytes) -> str:
    for enc in ("utf-8", "cp850", "cp1252"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _build_local_command(dst: str, max_hops: int, timeout_ms: int) -> Tuple[List[str], Optional[List[str]]]:
    """Construit la commande locale (principale, fallback optionnel) sans shell."""
    if os.name == "nt":
        return (
            ["tracert", "-d", "-h", str(max_hops), "-w", str(timeout_ms), dst],
            None,
        )
    timeout_sec = str(max(1, timeout_ms // 1000))
    primary = ["traceroute", "-n", "-m", str(max_hops), "-w", timeout_sec, dst]
    fallback = ["tracepath", "-n", "-m", str(max_hops), dst]
    return primary, fallback


def _execute_local_probe(
    dst: str,
    max_hops: int,
    timeout_ms: int,
    runner: Optional[Callable[[List[str]], str]] = None,
) -> Tuple[str, List[str]]:
    primary_cmd, fallback_cmd = _build_local_command(dst, max_hops, timeout_ms)

    if runner is not None:
        return runner(primary_cmd), primary_cmd

    if "PYTEST_CURRENT_TEST" in os.environ and not os.environ.get("NAICA_ALLOW_TEST_NETWORK"):
        raise RuntimeError(
            "Les sondes réseau réelles sont bloquées sous pytest (fournissez un callback runner ou NAICA_ALLOW_TEST_NETWORK=1)."
        )

    sub_timeout = max(15, min(90, int(max_hops * (timeout_ms / 1000.0) * 3) + 10))
    try:
        proc = subprocess.run(
            primary_cmd,
            shell=False,
            capture_output=True,
            timeout=sub_timeout,
            check=False,
        )
        out = _decode_bytes(proc.stdout or b"")
        err = _decode_bytes(proc.stderr or b"")
        return (out if out.strip() else err), primary_cmd
    except FileNotFoundError:
        if fallback_cmd is None:
            raise RuntimeError(f"Commande introuvable sur le serveur NAICA : {primary_cmd[0]}")
        proc = subprocess.run(
            fallback_cmd,
            shell=False,
            capture_output=True,
            timeout=sub_timeout,
            check=False,
        )
        out = _decode_bytes(proc.stdout or b"")
        err = _decode_bytes(proc.stderr or b"")
        return (out if out.strip() else err), fallback_cmd
    except subprocess.TimeoutExpired as exc:
        partial = _decode_bytes(exc.stdout or b"") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        return partial, primary_cmd


def _build_device_command(dev: Dict[str, Any], dst: str) -> str:
    vendor = _infer_vendor(dev)
    if vendor == "Fortinet" or (dev.get("role") or "").lower() == "firewall":
        return f"execute traceroute {dst}"
    return f"traceroute {dst} numeric"


def _execute_device_probe(
    dev: Dict[str, Any],
    dst: str,
    runner: Optional[Callable[[List[str]], str]] = None,
) -> Tuple[str, List[str]]:
    cmd_str = _build_device_command(dev, dst)
    cmd_tokens = cmd_str.split()

    if runner is not None:
        return runner(cmd_tokens), cmd_tokens

    if "PYTEST_CURRENT_TEST" in os.environ and not os.environ.get("NAICA_ALLOW_TEST_NETWORK"):
        raise RuntimeError(
            "Les sondes SSH réelles sont bloquées sous pytest (fournissez un callback runner ou NAICA_ALLOW_TEST_NETWORK=1)."
        )

    from naica.collect.config_collector import ConfigCollector

    coll = ConfigCollector()
    if ConfigCollector.is_readonly_command(cmd_str):
        res = coll.run_show(dev["hostname"], cmd_str)
        if not res.get("ok"):
            raise RuntimeError(res.get("error") or "Échec de l'exécution du traceroute sur l'équipement.")
        return str(res.get("output") or ""), cmd_tokens

    # Cas FortiGate (`execute traceroute <dst>`, lecture seule)
    conn = None
    try:
        conn = coll._connect_with_pivot(dev)
        out = conn.send_command(cmd_str, read_timeout=coll.timeout + 35) or ""
        return str(out), cmd_tokens
    finally:
        if conn:
            coll._disconnect(conn)


def _compare_with_modeled_path(
    src_ip: Optional[str],
    dst: str,
    enriched_hops: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Compare les sauts mesurés en direct avec le chemin modélisé L2/L3/SD-WAN de NAICA."""
    if not src_ip or not _is_valid_ip(src_ip) or not _is_valid_ip(dst):
        return None
    if ipaddress.ip_address(src_ip).version != 4 or ipaddress.ip_address(dst).version != 4:
        return None
    if src_ip == dst:
        return None

    try:
        from naica.analyze.path_trace import trace_path

        modeled = trace_path(src_ip=src_ip, dst_ip=dst)
    except Exception:
        return None

    modeled_hops = modeled.get("hops") or []
    modeled_devices = [
        str(h.get("device_name"))
        for h in modeled_hops
        if h.get("device_name")
    ]
    modeled_set = {d.lower(): d for d in modeled_devices}

    live_known_devices = [
        str(h["hostname"])
        for h in enriched_hops
        if h.get("hostname")
    ]
    live_set = {d.lower(): d for d in live_known_devices}

    matching_devices = [
        live_set[k] for k in live_set if k in modeled_set
    ]
    unexpected_live_hops = [
        h["hostname"] if h.get("hostname") else h["ip"]
        for h in enriched_hops
        if not h.get("timed_out")
        and h.get("ip")
        and (not h.get("hostname") or h["hostname"].lower() not in modeled_set)
    ]
    missing_modeled_devices = [
        modeled_set[k] for k in modeled_set if k not in live_set
    ]

    if not modeled_hops:
        summary = "Aucun chemin modélisé disponible dans NAICA pour cette paire source/destination."
    elif not unexpected_live_hops and not missing_modeled_devices:
        summary = f"Alignement complet : {len(matching_devices)} équipement(s) commun(s) entre la sonde temps réel et le modèle NAICA."
    else:
        summary = (
            f"{len(matching_devices)} équipement(s) concordant(s), "
            f"{len(unexpected_live_hops)} saut(s) temps réel hors modèle, "
            f"{len(missing_modeled_devices)} équipement(s) modélisé(s) non observé(s) en direct."
        )

    return {
        "src_ip_used": src_ip,
        "modeled_status": modeled.get("status"),
        "modeled_hops_count": len(modeled_hops),
        "matching_devices": matching_devices,
        "unexpected_live_hops": unexpected_live_hops,
        "missing_modeled_devices": missing_modeled_devices,
        "summary": summary,
    }


def run_live_trace(
    dst: str,
    *,
    max_hops: int = 15,
    timeout_ms: int = 1000,
    source_device_id: Optional[int] = None,
    compare_with_model: bool = True,
    runner: Optional[Callable[[List[str]], str]] = None,
) -> Dict[str, Any]:
    """Point d'entrée principal de la sonde paquet temps réel NAICA."""
    validated_dst = validate_target(dst)
    clamped_hops = clamp_max_hops(max_hops)
    clamped_timeout = clamp_timeout_ms(timeout_ms)

    warnings: List[str] = []
    source_device: Optional[Dict[str, Any]] = None

    t0 = time.monotonic()
    if source_device_id is not None:
        source_device = _lookup_source_device(source_device_id)
        raw_output, cmd_tokens = _execute_device_probe(source_device, validated_dst, runner=runner)
        probe_origin = {
            "mode": "device",
            "label": f"{source_device['hostname']} ({source_device['ip']})",
            "device_id": source_device["id"],
            "hostname": source_device["hostname"],
            "ip": source_device["ip"],
            "site": source_device.get("site"),
        }
    else:
        raw_output, cmd_tokens = _execute_local_probe(
            validated_dst, clamped_hops, clamped_timeout, runner=runner
        )
        probe_origin = {
            "mode": "local",
            "label": "Serveur NAICA (local)",
            "device_id": None,
            "hostname": None,
            "ip": None,
            "site": None,
        }
    duration_ms = int(round((time.monotonic() - t0) * 1000))

    parsed_hops = parse_traceroute_output(raw_output)
    enriched_hops = enrich_hops_with_inventory(parsed_hops)

    responding_ips = [h["ip"] for h in enriched_hops if h.get("ip")]
    reached = False
    if _is_valid_ip(validated_dst):
        reached = validated_dst in responding_ips
    elif responding_ips:
        # Si destination par nom d'hôte, on considère atteinte si la sortie indique la fin ou si le dernier saut répond
        low_raw = (raw_output or "").lower()
        last_hop = enriched_hops[-1] if enriched_hops else None
        reached = bool(
            (last_hop and not last_hop.get("timed_out"))
            and (
                "trace complete" in low_raw
                or "itinéraire déterminé" in low_raw
                or "itineraire determine" in low_raw
                or len(enriched_hops) < clamped_hops
            )
        )

    if not enriched_hops:
        warnings.append("Aucun saut exploitable n'a pu être extrait de la sortie de la sonde.")

    model_comparison: Optional[Dict[str, Any]] = None
    if compare_with_model:
        src_ip = (
            source_device.get("ip")
            if source_device
            else (responding_ips[0] if responding_ips else None)
        )
        model_comparison = _compare_with_modeled_path(src_ip, validated_dst, enriched_hops)

    return {
        "dst": validated_dst,
        "reached": reached,
        "probe_origin": probe_origin,
        "command": " ".join(cmd_tokens),
        "duration_ms": duration_ms,
        "max_hops": clamped_hops,
        "timeout_ms": clamped_timeout,
        "total_hops": len(enriched_hops),
        "responding_hops": sum(1 for h in enriched_hops if not h["timed_out"]),
        "silent_hops": sum(1 for h in enriched_hops if h["timed_out"]),
        "proof_badge": "Mesuré en direct (paquet sonde)",
        "hops": enriched_hops,
        "model_comparison": model_comparison,
        "raw_output": raw_output,
        "warnings": warnings,
    }

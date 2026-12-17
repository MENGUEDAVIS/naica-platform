"""
Découverte LECTURE SEULE (mode sûr pour la validation en réel au CFAO).

Garanties (testées) :
  - seules des commandes `show` passent `assert_read_only` ; jamais de mode configuration ;
  - ce module n'importe ni n'appelle l'exécuteur d'édition (naica.edit) ;
  - chaque commande est journalisée (équipement, couche, commande, variante, durée, statut, octets) AVANT d'être considérée réussie ;
  - commande non prise en charge -> statut `unsupported` (UNKNOWN en aval), jamais un échec ni une alerte ;
  - échec d'authentification -> enregistré, AUCUN nouvel essai (risque de verrouillage de compte) ;
  - délai par équipement (deadline), concurrence bornée (≤ 4 par défaut, plafond 8), périmètre explicite, arrêt indépendant par session ;
  - mode `dry_inventory` : aucun accès réseau, liste le plan de commandes et le périmètre.
Aucune alerte opérationnelle n'est créée par la découverte (ni dérive de configuration, ni lacune).
"""

import json
import logging
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from naica.assurance import store
from naica.assurance.commands import COMMANDS, LAYERS, CommandSpec, ReadOnlyViolation, assert_read_only
from naica.assurance.identity import command_status
from naica.database import db

log = logging.getLogger("naica.discovery")
MAX_WORKERS_CAP = 8
DEFAULT_WORKERS = 2
DEFAULT_DEVICE_TIMEOUT_S = 240
DEFAULT_COMMAND_TIMEOUT_S = 40

_stops: Dict[str, threading.Event] = {}
_threads: Dict[str, threading.Thread] = {}


class CommandExecutor:
    """Interface d'exécution (injectable en test). Une implémentation NE DOIT envoyer que ce que lui passe le runner."""

    def open(self, device: Dict[str, Any]) -> Any: raise NotImplementedError
    def send(self, conn: Any, command: str, timeout_s: int) -> str: raise NotImplementedError
    def close(self, conn: Any) -> None: raise NotImplementedError
    def auth_method(self, device: Dict[str, Any]) -> Dict[str, Any]: return {}


class NetmikoExecutor(CommandExecutor):
    """Réutilise le chemin de connexion de la collecte (SSH/Telnet, pivot) — lecture seule, jamais d'envoi de configuration."""

    def __init__(self) -> None:
        from naica.collect.config_collector import ConfigCollector
        self._c = ConfigCollector()

    def _cfg(self, device: Dict[str, Any]) -> Dict[str, Any]:
        from config.loader import get_device
        d = get_device(device["hostname"])
        if not d:
            raise RuntimeError("équipement absent de la configuration de collecte")
        return d

    def open(self, device: Dict[str, Any]) -> Any:
        return self._c._connect_with_pivot(self._cfg(device))

    def send(self, conn: Any, command: str, timeout_s: int) -> str:
        return conn.send_command(command, read_timeout=timeout_s) or ""

    def close(self, conn: Any) -> None:
        self._c._disconnect(conn)

    def auth_method(self, device: Dict[str, Any]) -> Dict[str, Any]:
        d = self._cfg(device)
        return {"protocol": (d.get("protocol") or "telnet").lower(), "via_pivot": bool(d.get("requires_jump")),
                "pivot": (d.get("jump_host") or {}).get("hostname") if d.get("jump_host") else None, "username_set": bool((d.get("username") or "").strip())}


# ------------------------------------------------------------------ périmètre

def resolve_scope(devices: List[Dict[str, Any]], scope: Dict[str, Any]) -> List[Dict[str, Any]]:
    """scope : {kind: device|site|role|fleet, value|values}. Un périmètre vide ou inconnu ne sélectionne RIEN (jamais toute la flotte par défaut)."""
    kind = (scope or {}).get("kind")
    vals = scope.get("values") or ([scope["value"]] if scope.get("value") else [])
    if kind == "fleet":
        sel = list(devices)
    elif kind == "device":
        sel = [d for d in devices if d["hostname"] in vals]
    elif kind == "site":
        sel = [d for d in devices if d.get("site") in vals]
    elif kind == "role":
        sel = [d for d in devices if (d.get("role") or "") in vals]
    else:
        return []
    return [d for d in sel if (d.get("role") or "") != "server" and (d.get("protocol") or "telnet").lower() not in ("none", "")]


def plan_for_device(device: Dict[str, Any], layers: Optional[List[int]] = None) -> List[Dict[str, Any]]:
    """Plan statique (mode dry) : toutes les commandes candidates, la pertinence conditionnelle n'étant connue qu'en cours de session."""
    out = []
    for c in COMMANDS:
        if layers is not None and c.layer not in layers:
            continue
        for v in c.variants:
            assert_read_only(v)
        out.append({"key": c.key, "layer": c.layer, "layer_name": LAYERS[c.layer], "variants": c.variants, "conditional": c.when is not None,
                    "optional": c.optional, "purpose": c.purpose})
    return out


# ------------------------------------------------------------------ analyse des sorties (diagnostic)

def parse_diagnostics(outputs: Dict[str, str]) -> Dict[str, Any]:
    """Résultat de chaque parseur : {clé: {status, count, error}}. Une exception de parseur est capturée et rapportée (parser_errors)."""
    from naica import parsers as P
    from naica import parsers_ext as X
    from naica.assurance.identity import parse_inventory, parse_show_version_full

    def run(name: str, fn: Callable[[], Any], count: Callable[[Any], int]) -> Dict[str, Any]:
        try:
            r = fn()
            return {"status": "ok", "count": count(r), "error": None}
        except Exception as e:      # noqa: BLE001 — diagnostic : on rapporte, on ne masque pas
            return {"status": "parser_error", "count": 0, "error": f"{type(e).__name__}: {e}"}

    o = outputs
    res = {
        "show_version": run("version", lambda: parse_show_version_full(o.get("show_version", "")), lambda r: int(bool(r["version_raw"]))),
        "show_inventory": run("inv", lambda: parse_inventory(o.get("show_inventory", "")), len),
        "show_cdp_neighbors": run("cdp", lambda: P.parse_cdp(o.get("show_cdp_neighbors", "")), len),
        "show_lldp_neighbors": run("lldp", lambda: P.parse_lldp(o.get("show_lldp_neighbors", "")), len),
        "show_vlan": run("vlan", lambda: P.parse_vlans(o.get("show_vlan", "")), len),
        "show_trunk": run("trunk", lambda: P.parse_trunks(o.get("show_trunk", "")), len),
        "show_etherchannel": run("ec", lambda: P.parse_etherchannel_summary(o.get("show_etherchannel", "")), len),
        "show_lacp_neighbor": run("lacp", lambda: X.parse_lacp_neighbor(o.get("show_lacp_neighbor")), lambda r: len(r["neighbors"])),
        "show_standby": run("hsrp", lambda: P.parse_standby(o.get("show_standby", "")), len),
        "show_vrrp": run("vrrp", lambda: P.parse_vrrp(o.get("show_vrrp", "")), len),
        "show_ip_arp": run("arp", lambda: P.parse_arp(o.get("show_ip_arp", "")), len),
        "show_mac_table": run("mac", lambda: P.parse_mac_table(o.get("show_mac_table", "")), len),
        "show_ip_route": run("route", lambda: P.parse_ip_route(o.get("show_ip_route", "")) if o.get("show_ip_route") else {"routes": []}, lambda r: len(r.get("routes", []))),
        "show_int_status": run("ints", lambda: P.parse_int_status(o.get("show_int_status", "")), len),
        "show_vrf": run("vrf", lambda: X.parse_vrf_list(o.get("show_vrf")), lambda r: len(r["vrfs"])),
        "show_ospf_neighbor": run("ospf", lambda: X.parse_ospf_neighbors(o.get("show_ospf_neighbor")), lambda r: len(r["neighbors"])),
        "show_bgp_summary": run("bgp", lambda: X.parse_bgp_summary(o.get("show_bgp_summary")), lambda r: len(r["neighbors"])),
    }
    return {k: v for k, v in res.items() if k in o or k == "show_version"}


# ------------------------------------------------------------------ exécution

def new_session_id() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]


def _device_gaps(device: Dict[str, Any], identity: Optional[Dict[str, Any]]) -> List[str]:
    from naica.assurance.knowledge import assurance_gaps
    gaps = assurance_gaps(device.get("site") or "", [device], {device["hostname"]: identity} if identity else {}, {}, {}, {}, [])
    return sorted({g["code"] for g in gaps})


def discover_device(session_id: str, device: Dict[str, Any], executor: CommandExecutor, stop: threading.Event, layers: Optional[List[int]],
                    device_timeout_s: int, command_timeout_s: int, ingest: bool = True) -> Dict[str, Any]:
    t0 = time.time()
    host = device["hostname"]
    report: Dict[str, Any] = {"hostname": host, "site": device.get("site"), "role": device.get("role"), "status": "running", "auth": {}, "commands": [],
                              "attempted": 0, "supported": 0, "unsupported": 0, "empty": 0, "errors": 0, "response_ms_total": 0,
                              "evidence_updated": [], "parser_results": {}, "parser_errors": [], "gaps_before": [], "gaps_after": [],
                              "gaps_resolved": [], "gaps_remaining": []}
    prev_ident = store.get_identity(device["id"]) if device.get("id") else None
    report["gaps_before"] = _device_gaps(device, prev_ident)
    outputs: Dict[str, str] = {}
    conn = None
    try:
        try:
            report["auth"] = executor.auth_method(device)
        except Exception as e:      # noqa: BLE001
            report["auth"] = {"error": str(e)}
        try:
            conn = executor.open(device)
        except Exception as e:      # noqa: BLE001
            kind = "auth_failed" if "uthenticat" in f"{type(e).__name__} {e}" else "error"
            store.log_command(session_id, host, None, "<connect>", 0, store.now(), int((time.time() - t0) * 1000), kind, 0, str(e))
            report.update(status=kind, error=str(e))
            report["commands"].append({"command": "<connect>", "status": kind, "duration_ms": int((time.time() - t0) * 1000), "error": str(e)[:200]})
            return report
        for spec in COMMANDS:
            if stop.is_set():
                report["status"] = "stopped"
                break
            if time.time() - t0 > device_timeout_s:
                report["status"] = "device_timeout"
                break
            if (layers is not None and spec.layer not in layers) or not spec.relevant(outputs):
                continue
            last = ""
            for vi, variant in enumerate(spec.variants):
                try:
                    cmd = assert_read_only(variant)
                except ReadOnlyViolation as e:       # ne se produit pas avec le catalogue ; défense en profondeur
                    store.log_command(session_id, host, spec.layer, variant, vi, store.now(), 0, "skipped", 0, str(e))
                    break
                started = store.now()
                c0 = time.time()
                status, out, err = "ok", "", None
                try:
                    out = executor.send(conn, cmd, command_timeout_s)
                    status = command_status(out)
                except Exception as e:      # noqa: BLE001
                    status, err = ("timeout" if "imeout" in f"{type(e).__name__}{e}" else "error"), str(e)
                ms = int((time.time() - c0) * 1000)
                store.log_command(session_id, host, spec.layer, cmd, vi, started, ms, status, len(out or ""), err)
                log.info("[discovery %s] %s <- %s : %s (%d ms, %d o)", session_id, host, cmd, status, ms, len(out or ""))
                report["attempted"] += 1
                report["response_ms_total"] += ms
                report["commands"].append({"key": spec.key, "layer": spec.layer, "command": cmd, "variant": vi, "status": status, "duration_ms": ms,
                                           "output_bytes": len(out or ""), "error": (err or "")[:200] or None})
                if status in ("ok", "empty"):
                    outputs[spec.key] = out
                    report["supported" if status == "ok" else "empty"] += 1
                    break
                last = out or err or ""
                report["unsupported" if status == "unsupported" else "errors"] += 1
                if status in ("timeout", "error"):
                    break          # on ne multiplie pas les essais sur un équipement lent / en erreur
            else:
                outputs.setdefault(spec.key, last)       # toutes les variantes refusées : texte d'erreur conservé (=> UNKNOWN en aval)
            if spec.key not in outputs and last:
                outputs[spec.key] = last
        if report["status"] == "running":
            report["status"] = "done"
    finally:
        if conn is not None:
            try:
                executor.close(conn)
            except Exception:      # noqa: BLE001
                pass
    report["parser_results"] = parse_diagnostics(outputs)
    report["parser_errors"] = [{"key": k, "error": v["error"]} for k, v in report["parser_results"].items() if v["status"] == "parser_error"]
    if ingest and outputs.get("show_version") and report["status"] in ("done", "device_timeout", "stopped"):
        try:
            report["evidence_updated"] = _ingest(device, outputs, report)
        except Exception as e:      # noqa: BLE001
            report["parser_errors"].append({"key": "ingest", "error": f"{type(e).__name__}: {e}"})
    ident = store.get_identity(device["id"]) if device.get("id") else None
    report["gaps_after"] = _device_gaps(device, ident)
    report["gaps_resolved"] = sorted(set(report["gaps_before"]) - set(report["gaps_after"]))
    report["gaps_remaining"] = report["gaps_after"]
    report["response_ms_avg"] = int(report["response_ms_total"] / report["attempted"]) if report["attempted"] else None
    report["duration_s"] = round(time.time() - t0, 1)
    return report


def _ingest(device: Dict[str, Any], outputs: Dict[str, str], report: Dict[str, Any]) -> List[str]:
    """Écrit les observations dans la base NAICA (jamais sur le réseau) ; n'écrase pas l'inventaire déclaré ; ne crée aucune alerte.
    Retourne les clés de preuve réellement modifiées."""
    from naica.assurance import service
    if not outputs.get("running_config") or command_status(outputs.get("running_config")) in ("unsupported", "empty"):
        # sans running-config on n'insère pas de version de configuration : seule l'identité est mise à jour
        cfg = {"show_version": outputs.get("show_version"), "running_config": "", "extra_shows": json.dumps({k: v for k, v in outputs.items() if k not in ("show_version", "running_config")}),
               "observed_at": store.now()}
        service.refresh_identity(device["id"], cfg)
        return ["identity"]
    prev = db.get_latest_config(device["id"])
    extra = {k: v for k, v in outputs.items() if k not in ("running_config", "show_version", "show_trunk", "show_vlan", "show_stp")}
    cid = db.insert_config(device["id"], outputs["running_config"], outputs.get("show_version", ""), outputs.get("show_trunk", ""),
                           outputs.get("show_vlan", ""), outputs.get("show_stp", ""), extra)
    if cid is None:
        db.refresh_latest_observation(device["id"], outputs.get("show_trunk", ""), outputs.get("show_vlan", ""), outputs.get("show_stp", ""), extra)
    cfg = db.get_latest_config(device["id"])
    service.refresh_identity(device["id"], cfg)
    changed = ["identity", "observation"]
    if cid is not None:
        changed.append("configuration (nouvelle version)")
    return changed


def run_session(session_id: str, devices: List[Dict[str, Any]], executor: CommandExecutor, options: Dict[str, Any]) -> None:
    stop = _stops.setdefault(session_id, threading.Event())
    workers = max(1, min(int(options.get("max_workers", DEFAULT_WORKERS)), MAX_WORKERS_CAP))
    layers = options.get("layers")
    store.update_session(session_id, status="running", started_at=store.now(), progress={"total": len(devices), "done": 0, "current": [], "failed": 0})
    lock = threading.Lock()
    state = {"done": 0, "failed": 0, "current": set()}

    def one(d: Dict[str, Any]) -> None:
        if stop.is_set():
            rep = {"hostname": d["hostname"], "status": "skipped_stopped", "commands": []}
        else:
            with lock:
                state["current"].add(d["hostname"])
            rep = discover_device(session_id, d, executor, stop, layers, int(options.get("device_timeout_s", DEFAULT_DEVICE_TIMEOUT_S)),
                                  int(options.get("command_timeout_s", DEFAULT_COMMAND_TIMEOUT_S)), ingest=options.get("ingest", True))
        store.save_device_report(session_id, d["hostname"], rep)
        with lock:
            state["current"].discard(d["hostname"])
            state["done"] += 1
            if rep["status"] in ("auth_failed", "error", "device_timeout"):
                state["failed"] += 1
            store.update_session(session_id, progress={"total": len(devices), "done": state["done"], "failed": state["failed"],
                                                       "current": sorted(state["current"])})

    try:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            list(ex.map(one, devices))
        status = "stopped" if stop.is_set() else "done"
    except Exception as e:      # noqa: BLE001
        log.exception("session %s failed", session_id)
        status = "failed"
        store.update_session(session_id, progress={"total": len(devices), "done": state["done"], "error": str(e)})
    store.update_session(session_id, status=status, finished_at=store.now())


def start_session(mode: str, scope: Dict[str, Any], options: Optional[Dict[str, Any]] = None, requested_by: Optional[str] = None,
                  executor: Optional[CommandExecutor] = None, background: bool = True) -> Dict[str, Any]:
    """Crée une session. mode : dry_inventory (aucun accès) | read_only (connexions + `show` uniquement)."""
    options = dict(options or {})
    if mode not in ("dry_inventory", "read_only"):
        raise ValueError("mode inconnu (dry_inventory | read_only)")
    devices = resolve_scope(db.list_devices(), scope)
    sid = new_session_id()
    store.create_session(sid, mode, scope, options, requested_by)
    if mode == "dry_inventory":
        plan = {d["hostname"]: plan_for_device(d, options.get("layers")) for d in devices}
        for d in devices:
            store.save_device_report(sid, d["hostname"], {"hostname": d["hostname"], "site": d.get("site"), "status": "planned", "plan": plan[d["hostname"]],
                                                          "commands": [], "attempted": 0})
        store.update_session(sid, status="done", started_at=store.now(), finished_at=store.now(),
                             progress={"total": len(devices), "done": len(devices), "dry": True})
        return {"session_id": sid, "mode": mode, "devices": [d["hostname"] for d in devices], "network_access": False}
    if not devices:
        store.update_session(sid, status="done", started_at=store.now(), finished_at=store.now(), progress={"total": 0, "done": 0})
        return {"session_id": sid, "mode": mode, "devices": [], "network_access": False, "note": "périmètre vide : rien n'a été sélectionné"}
    executor = executor or NetmikoExecutor()
    _stops[sid] = threading.Event()
    if background:
        t = threading.Thread(target=run_session, args=(sid, devices, executor, options), daemon=True, name=f"discovery-{sid}")
        _threads[sid] = t
        t.start()
    else:
        run_session(sid, devices, executor, options)
    return {"session_id": sid, "mode": mode, "devices": [d["hostname"] for d in devices], "network_access": True}


def stop_session(session_id: str) -> bool:
    ev = _stops.get(session_id)
    if ev is None:
        return False
    ev.set()
    store.update_session(session_id, status="stopping")
    return True


def session_report(session_id: str) -> Optional[Dict[str, Any]]:
    s = store.get_session(session_id)
    if not s:
        return None
    reps = store.get_device_reports(session_id)
    cmds = store.list_commands(session_id)
    s["devices"] = reps
    s["command_count"] = len(cmds)
    s["totals"] = {"attempted": sum(r.get("attempted", 0) for r in reps), "supported": sum(r.get("supported", 0) for r in reps),
                   "unsupported": sum(r.get("unsupported", 0) for r in reps),
                   "gaps_resolved": sum(len(r.get("gaps_resolved", [])) for r in reps), "gaps_remaining": sum(len(r.get("gaps_remaining", [])) for r in reps)}
    s["guarantees"] = ["commandes « show » uniquement (garde-fou assert_read_only)", "aucun mode configuration, aucun appel à l'exécuteur d'édition",
                       "aucune écriture SNMP", "journal de chaque commande (durée, statut)", "aucune alerte créée par la découverte"]
    return s

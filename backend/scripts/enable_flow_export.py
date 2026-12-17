#!/usr/bin/env python3
"""
NAICA — Active l'export NetFlow (`ip flow-export`) vers NAICA sur les équipements L3.

POURQUOI
  Alimente la page « Flux / Bande passante » : sans export NetFlow, la table de flux
  reste vide. Ce script configure les routeurs / switches L3 pour qu'ils envoient leurs
  conversations à NAICA (port UDP du collecteur), puis active la capture sur leurs
  interfaces routées (celles portant une `ip address`).

CE QUE FAIT LE SCRIPT (par équipement)
  Global :
     ip flow-export destination <ip-naica> <port>
     ip flow-export version 9
    [ip flow-export source <intf>]        # si --source-intf
  Par interface routée détectée (ou --interfaces) :
     interface <nom>
      ip flow ingress
     [ip flow egress]                     # sauf --ingress-only

SÉCURITÉ
  Réutilise le MODE ÉDITION NAICA (garde-fous + BACKUP running-config avant écriture +
  write memory + re-collecte + audit edit_jobs / logs/edit_audit.log). Écritures
  sérialisées. DRY-RUN par défaut ; --apply pour exécuter.

EXÉCUTER depuis backend/ (ou /app dans le conteneur), sur un hôte ayant accès réseau
aux équipements :
    python scripts/enable_flow_export.py --naica-ip 10.68.0.15                    # simulation
    python scripts/enable_flow_export.py --naica-ip 10.68.0.15 --apply --hosts CMACADLANET1
    python scripts/enable_flow_export.py --naica-ip 10.68.0.15 --apply --site Bonaberi
    python scripts/enable_flow_export.py --naica-ip 10.68.0.15 --apply --interfaces GigabitEthernet0/1
  <ip-naica> = IP de NAICA joignable par les équipements (destination du collecteur).
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
from typing import Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from naica.database import db, init_db
from naica.edit.executor import submit_job

# Rôles réputés L3 (exportateurs NetFlow pertinents). Les access L2 (2960…) n'ont
# généralement pas d'interface routée -> ignorés d'office (aucune interface détectée).
L3_ROLES = ("core", "distribution", "router", "routeur", "wan", "edge")
SKIP_VENDORS = ("fortinet", "forti")


def _l3_interfaces(running_config: str, include_svi: bool = True) -> List[str]:
    """Interfaces routées = bloc `interface X` contenant une `ip address` (hors Loopback,
    hors shutdown). Renvoie les noms EXACTS tels qu'écrits dans la config."""
    out: List[str] = []
    name: Optional[str] = None
    has_ip = shut = False

    def _flush():
        nonlocal name, has_ip, shut
        if name and has_ip and not shut:
            low = name.lower()
            if not low.startswith("loopback") and (include_svi or not low.startswith("vlan")):
                out.append(name)
        name, has_ip, shut = None, False, False

    for raw in (running_config or "").splitlines():
        m = re.match(r"^interface (\S+)", raw)
        if m:
            _flush()
            name = m.group(1)
            continue
        if name:
            s = raw.strip()
            if raw and not raw[0].isspace() and not raw.startswith("!"):
                _flush()  # fin de bloc (ligne non indentée)
                continue
            if re.match(r"ip address \d", s):
                has_ip = True
            elif s == "shutdown":
                shut = True
    _flush()
    return out


def _select(devices: List[Dict], args) -> List[Dict]:
    only = {h.strip() for h in args.hosts.split(",")} if args.hosts else None
    out: List[Dict] = []
    for d in devices:
        if only is not None:
            if d["hostname"] not in only:
                continue
        else:
            if not d.get("is_reachable"):
                continue
            if args.site and (d.get("site") or "").lower() != args.site.lower():
                continue
            if (d.get("role") or "").lower() not in L3_ROLES:
                continue
            if any(k in (d.get("vendor") or "").lower() for k in SKIP_VENDORS):
                continue
        out.append(d)
    if args.limit:
        out = out[: args.limit]
    return out


def _commands_for(d: Dict, args) -> List[str]:
    """Construit la liste de commandes pour un équipement (ou [] si rien à faire)."""
    cfg = db.get_last_config(d["id"])
    rc = (cfg or {}).get("running_config") or ""

    if args.interfaces:
        ifaces = [i.strip() for i in args.interfaces.split(",") if i.strip()]
    else:
        ifaces = _l3_interfaces(rc, include_svi=not args.no_svi)
    if not ifaces:
        return []

    # Idempotence : si l'export vers NAICA est déjà là et qu'une interface a déjà 'ip flow ingress'
    if not args.include_enabled:
        if re.search(rf"(?m)^\s*ip flow-export destination {re.escape(args.naica_ip)}\b", rc) \
                and re.search(r"(?m)^\s*ip flow ingress\b", rc):
            return []

    cmds = [
        f"ip flow-export destination {args.naica_ip} {args.port}",
        f"ip flow-export version {args.version}",
    ]
    if args.source_intf:
        cmds.append(f"ip flow-export source {args.source_intf}")
    for intf in ifaces:
        cmds.append(f"interface {intf}")
        cmds.append(" ip flow ingress")
        if not args.ingress_only:
            cmds.append(" ip flow egress")
    return cmds


def _wait_for_jobs(job_ids: List[int]) -> None:
    pending = set(job_ids)
    ok = fail = 0
    print(f"\nExécution de {len(pending)} job(s) (écritures sérialisées)…")
    while pending:
        time.sleep(3)
        for jid in list(pending):
            j = db.get_edit_job(jid)
            if not j or j["status"] not in ("success", "failed", "refused"):
                continue
            pending.discard(jid)
            if j["status"] == "success":
                ok += 1
                print(f"  [OK]    {j['hostname']} — export NetFlow configuré + write memory")
            else:
                fail += 1
                err = j.get("error") or ""
                print(f"  [ÉCHEC] {j['hostname']} — {j['status']}{' : ' + err if err else ''}")
    print(f"\nTerminé : {ok} OK, {fail} échec(s). Journal : logs/edit_audit.log")
    print("-> La page « Flux / Bande passante » se remplit dès réception des premiers flux.")


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Active l'export NetFlow vers NAICA sur les équipements L3.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--naica-ip", required=True,
                    help="IP de NAICA (destination du collecteur), joignable par les équipements.")
    ap.add_argument("--port", type=int, default=2055, help="Port UDP du collecteur (défaut 2055).")
    ap.add_argument("--version", type=int, default=9, choices=[5, 9], help="Version NetFlow (défaut 9).")
    ap.add_argument("--source-intf", help="Interface source de l'export (ip flow-export source).")
    ap.add_argument("--interfaces", help="Interfaces explicites (séparées par des virgules) au lieu de l'auto-détection.")
    ap.add_argument("--no-svi", action="store_true", help="Exclure les interfaces Vlan (SVI) de l'auto-détection.")
    ap.add_argument("--ingress-only", action="store_true", help="Ne poser que 'ip flow ingress' (pas egress).")
    ap.add_argument("--apply", action="store_true", help="Exécuter réellement (défaut : simulation dry-run).")
    ap.add_argument("--site", help="Limiter à un site.")
    ap.add_argument("--hosts", help="Cibler des hostnames précis, séparés par des virgules.")
    ap.add_argument("--include-enabled", action="store_true", help="Forcer même si l'export est déjà configuré.")
    ap.add_argument("--limit", type=int, default=0, help="Limiter le nombre d'équipements.")
    ap.add_argument("--by", default="script-netflow", help="Auteur consigné dans l'audit.")
    args = ap.parse_args()

    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", args.naica_ip):
        print(f"--naica-ip invalide : {args.naica_ip!r} (attendu une IPv4).")
        return 2

    init_db()
    targets = _select(db.list_devices(), args)
    if not targets:
        print("Aucun équipement L3 cible (rôle core/distribution/router joignable, ou filtre trop restrictif).")
        print("Astuce : ciblez explicitement vos routeurs WAN avec --hosts.")
        return 0

    plan = [(d, _commands_for(d, args)) for d in targets]
    plan = [(d, c) for d, c in plan if c]  # on ne garde que ceux avec des commandes
    if not plan:
        print("Rien à faire : aucune interface routée détectée, ou export déjà configuré partout.")
        print("Astuce : --interfaces pour forcer, --include-enabled pour reconfigurer.")
        return 0

    mode = "APPLY (écriture réelle)" if args.apply else "DRY-RUN (simulation)"
    print(f"== {mode} — destination NetFlow {args.naica_ip}:{args.port} v{args.version} — {len(plan)} équipement(s) ==\n")
    for d, cmds in plan:
        ifaces = [c.split("interface ", 1)[1] for c in cmds if c.startswith("interface ")]
        print(f"  - {d['hostname']:20s} {d.get('site') or '?':12s} {d.get('role') or '?':12s} -> {len(ifaces)} interface(s) : {', '.join(ifaces)}")
    print()

    queued: List[int] = []
    for d, cmds in plan:
        res = submit_job(d["hostname"], cmds, requested_by=args.by,
                         dry_run=not args.apply, save_config=True)
        status, jid = res["status"], res.get("job_id")
        if status == "refused":
            print(f"  [REFUSÉ] {d['hostname']} : {'; '.join(res.get('violations') or [])}")
        elif status == "dry_run_ok":
            print(f"  [DRY-OK] {d['hostname']} (job {jid})")
        elif status == "queued":
            print(f"  [FILE]   {d['hostname']} (job {jid})")
            if jid:
                queued.append(jid)
        else:
            print(f"  [{status}] {d['hostname']} (job {jid})")

    if not args.apply:
        print("\nSimulation terminée — aucune écriture. Relancez avec --apply pour exécuter.")
        print("Pensez à activer le collecteur : flows.enabled=true (Paramètres) — port "
              f"{args.port}/UDP.")
        return 0

    if queued:
        _wait_for_jobs(queued)
    return 0


if __name__ == "__main__":
    sys.exit(main())

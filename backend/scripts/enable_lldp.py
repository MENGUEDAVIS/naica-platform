#!/usr/bin/env python3
"""
NAICA — Activation de LLDP (`lldp run`) sur les switches Cisco IOS du parc.

POURQUOI
  LLDP est désactivé par défaut sur les Catalyst. Résultat : les points d'accès
  (et téléphones / imprimantes LLDP-MED) n'apparaissent pas dans la découverte
  d'endpoints (IPAM). La commande globale `lldp run` les fait remonter dès la
  collecte suivante, avec leur nom et leur type.

CE QUE FAIT LE SCRIPT
  Pour chaque switch cible, pousse la seule commande :  lldp run
  (netmiko l'encadre automatiquement par « conf t … end »), puis « write memory ».
  Idempotent : les équipements ayant déjà `lldp run` sont ignorés par défaut.

SÉCURITÉ
  Réutilise le MODE ÉDITION de NAICA (naica.edit.executor.submit_job) :
    - garde-fous (commandes destructrices refusées) ;
    - BACKUP du running-config en base AVANT toute écriture ;
    - write memory (sauf --no-save) ;
    - re-collecte de l'équipement + diff de dérive ;
    - audit complet dans la table edit_jobs et logs/edit_audit.log.
  Un seul worker : les écritures sont sérialisées (jamais deux en parallèle).
  Par DÉFAUT : DRY-RUN (aucune écriture). Ajouter --apply pour exécuter réellement.

OÙ L'EXÉCUTER
  Sur un hôte ayant accès au réseau des équipements (typiquement le conteneur
  backend en prod), depuis le dossier backend/ :

    python scripts/enable_lldp.py                      # simulation (dry-run)
    python scripts/enable_lldp.py --apply              # exécution réelle + write memory
    python scripts/enable_lldp.py --apply --site Bonaberi
    python scripts/enable_lldp.py --apply --hosts CMASODLANET1,CMASODLANET2
    python scripts/enable_lldp.py --apply --include-enabled   # forcer même si déjà actif
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
from typing import Dict, List, Optional

# Permet « python scripts/enable_lldp.py » depuis backend/ (ou /app dans le conteneur) :
# Python n'ajoute que le dossier du script au sys.path, pas la racine du projet.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from naica.database import db, init_db
from naica.edit.executor import submit_job

# Rôles/vendors non concernés (pas des switches Cisco IOS)
SKIP_ROLES = ("fire", "forti", "pare-feu", "firewall", "server", "serveur")
SKIP_VENDORS = ("fortinet", "forti")

_HAS_LLDP = re.compile(r"(?m)^\s*lldp run\b")


def _is_ios_switchlike(d: Dict) -> bool:
    role = (d.get("role") or "").lower()
    vendor = (d.get("vendor") or "").lower()
    if any(k in role for k in SKIP_ROLES):
        return False
    if any(k in vendor for k in SKIP_VENDORS):
        return False
    return True


def _already_has_lldp(d: Dict) -> bool:
    cfg = db.get_last_config(d["id"])
    if not cfg:
        return False
    return bool(_HAS_LLDP.search(cfg.get("running_config") or ""))


def _select(devices: List[Dict], args) -> List[Dict]:
    only = {h.strip() for h in args.hosts.split(",")} if args.hosts else None
    out: List[Dict] = []
    for d in devices:
        if only is not None:
            if d["hostname"] not in only:
                continue
            # ciblage explicite : on ne filtre ni sur la joignabilité ni sur le rôle
        else:
            if not d.get("is_reachable"):
                continue
            if args.site and (d.get("site") or "").lower() != args.site.lower():
                continue
            if not _is_ios_switchlike(d):
                continue
            if not args.include_enabled and _already_has_lldp(d):
                continue
        out.append(d)
    if args.limit:
        out = out[: args.limit]
    return out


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
                print(f"  [OK]    {j['hostname']} — lldp run + write memory")
            else:
                fail += 1
                err = j.get("error") or ""
                print(f"  [ÉCHEC] {j['hostname']} — {j['status']}{' : ' + err if err else ''}")
    print(f"\nTerminé : {ok} OK, {fail} échec(s). Journal : logs/edit_audit.log")
    print("-> Les AP/téléphones/imprimantes LLDP remonteront à la prochaine collecte.")


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Active LLDP (`lldp run`) sur les switches Cisco IOS du parc.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--apply", action="store_true",
                    help="Exécuter réellement (par défaut : simulation dry-run, aucune écriture).")
    ap.add_argument("--site", help="Limiter à un site (nom exact, insensible à la casse).")
    ap.add_argument("--hosts", help="Cibler des hostnames précis, séparés par des virgules.")
    ap.add_argument("--no-save", action="store_true",
                    help="Ne pas faire 'write memory' (changement en running-config uniquement).")
    ap.add_argument("--include-enabled", action="store_true",
                    help="Inclure aussi les équipements ayant déjà 'lldp run'.")
    ap.add_argument("--limit", type=int, default=0, help="Limiter le nombre d'équipements.")
    ap.add_argument("--by", default="script-lldp", help="Auteur consigné dans l'audit.")
    args = ap.parse_args()

    init_db()
    targets = _select(db.list_devices(), args)

    if not targets:
        print("Aucun équipement cible (déjà activé, injoignable, ou filtre trop restrictif).")
        print("Astuce : --include-enabled pour forcer, ou --hosts pour cibler explicitement.")
        return 0

    mode = "APPLY (écriture réelle)" if args.apply else "DRY-RUN (simulation)"
    print(f"== {mode} — {len(targets)} équipement(s) — write memory: {'non' if args.no_save else 'oui'} ==")
    for d in targets:
        print(f"  - {d['hostname']:20s} {d.get('site') or '?':12s} {d.get('role') or '?'}")
    print()

    save = not args.no_save
    queued: List[int] = []
    for d in targets:
        res = submit_job(d["hostname"], ["lldp run"], requested_by=args.by,
                         dry_run=not args.apply, save_config=save)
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
        return 0

    if queued:
        _wait_for_jobs(queued)
    return 0


if __name__ == "__main__":
    sys.exit(main())

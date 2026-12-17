"""
NAICA — Exécuteur du mode édition.

File de jobs avec un worker dédié (UN seul à la fois : jamais deux écritures
simultanées sur le parc, jamais d'écriture dans une requête HTTP).

Déroulement d'un job :
  1. Validation garde-fous (déjà faite à la soumission, revérifiée ici).
  2. Connexion (directe ou via pivot) + **mode enable obligatoire**.
  3. BACKUP : show running-config inséré en DB avant toute écriture.
  4. Application des commandes (netmiko send_config_set).
  5. Optionnel : write memory (si save_config).
  6. Si `enable secret` en clair a été poussé → mise à jour du coffre.
  7. Re-collecte complète + re-score CIS.
  8. Audit : statut + sortie en DB (edit_jobs) + log fichier.
"""

import json
import queue
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from naica.database import db
from naica.edit.guarded_apply import ERROR_PATTERN, MANUAL, ApplyError, apply_with_revert, supports_auto_revert
from naica.edit.guardrails import check_commands, extract_plaintext_enable_secret
from naica.edit.safety import APPROVAL_CODE, LOCK_CODE, LOCK_MESSAGE, approval_required, live_apply_enabled

_queue: "queue.Queue[int]" = queue.Queue()
_worker_started = False
_worker_lock = threading.Lock()

AUDIT_LOG = Path("logs/edit_audit.log")

_TERMINAL = frozenset({"success", "failed", "refused", "dry_run_ok"})


def _audit(line: str) -> None:
    AUDIT_LOG.parent.mkdir(exist_ok=True)
    with open(AUDIT_LOG, "a", encoding="utf-8") as f:
        f.write(f"{datetime.now().isoformat()} | {line}\n")


def _result(job_id: Optional[int], status: str, *,
            violations: Optional[List[str]] = None,
            error: str = "",
            message: str = "") -> Dict:
    """Réponse API homogène pour le frontend (ok / errors / status / job_id)."""
    errs = list(violations or [])
    if error:
        errs.append(error)
    ok = status in ("dry_run_ok", "queued", "success")
    out: Dict = {
        "job_id": job_id,
        "status": status,
        "ok": ok,
        "violations": violations or [],
        "errors": errs,
        "message": message or _default_message(status),
    }
    return out


def _default_message(status: str) -> str:
    return {
        "dry_run_ok": "Garde-fous OK — aucune commande envoyée (dry-run).",
        "queued": "Job mis en file — application en cours sur l'équipement…",
        "success": "Commandes appliquées avec succès.",
        "refused": "Commandes refusées par les garde-fous.",
        "failed": "Échec d'application sur l'équipement.",
    }.get(status, status)


def submit_job(hostname: str, commands: List[str], requested_by: str,
               dry_run: bool = True, save_config: bool = False,
               change_id: Optional[int] = None, auto_rollback: bool = True) -> Dict:
    """Valide puis met en file un job d'édition. Retourne {job_id, status, ok, errors}."""
    device = db.get_device_by_hostname(hostname)
    device_id = device["id"] if device else None

    commands = [c.rstrip() for c in commands if c.strip()]
    if not commands:
        return _result(None, "refused", violations=["Aucune commande fournie"])

    violations = check_commands(commands, device_id=device_id)
    if violations:
        job_id = db.insert_edit_job(device_id, hostname, requested_by, commands,
                                    dry_run, save_config, status="refused",
                                    error="; ".join(violations))
        _audit(f"REFUSED job={job_id} host={hostname} by={requested_by} violations={violations}")
        return _result(job_id, "refused", violations=violations)

    # GAP-003 — verrou serveur : aucun apply réel tant que le déploiement ne l'a pas ouvert.
    # Placé AVANT toute mise en file ; le dry-run reste possible. Le refus est audité.
    if not dry_run and not live_apply_enabled():
        job_id = db.insert_edit_job(device_id, hostname, requested_by, commands,
                                    False, save_config, status="refused",
                                    error=f"{LOCK_CODE}: {LOCK_MESSAGE}")
        _audit(f"REFUSED-LOCKED job={job_id} host={hostname} by={requested_by} code={LOCK_CODE}")
        res = _result(job_id, "refused", violations=[LOCK_CODE], message=LOCK_MESSAGE)
        res["code"] = LOCK_CODE
        return res

    # Écriture réelle : uniquement les commandes exactes d'une demande APPROUVÉE, pour un équipement qu'elle vise.
    if not dry_run and approval_required():
        from naica.edit.change_manager import execution_refusal
        reason = "aucune demande de changement indiquée" if change_id is None else execution_refusal(change_id, hostname, commands)
        if reason:
            message = f"Application refusée : {reason}. Créez une demande, simulez-la, faites-la approuver puis exécutez-la."
            job_id = db.insert_edit_job(device_id, hostname, requested_by, commands, False, save_config,
                                        status="refused", error=f"{APPROVAL_CODE}: {reason}")
            _audit(f"REFUSED-UNAPPROVED job={job_id} host={hostname} by={requested_by} change={change_id} reason={reason}")
            res = _result(job_id, "refused", violations=[APPROVAL_CODE], message=message)
            res["code"] = APPROVAL_CODE
            return res

    if dry_run:
        job_id = db.insert_edit_job(device_id, hostname, requested_by, commands,
                                    True, save_config, status="dry_run_ok")
        _audit(f"DRY-RUN job={job_id} host={hostname} by={requested_by} cmds={commands}")
        return _result(job_id, "dry_run_ok")

    job_id = db.insert_edit_job(device_id, hostname, requested_by, commands,
                                False, save_config, status="queued")
    db.update_edit_job(job_id, change_id=change_id, rollback_state=None if auto_rollback else MANUAL)
    _audit(f"QUEUED job={job_id} host={hostname} by={requested_by} change={change_id} auto_rollback={auto_rollback} cmds={commands}")
    _ensure_worker()
    _queue.put(job_id)
    return _result(job_id, "queued")


def _ensure_worker() -> None:
    global _worker_started
    with _worker_lock:
        if not _worker_started:
            t = threading.Thread(target=_worker_loop, daemon=True, name="naica-edit-worker")
            t.start()
            _worker_started = True


def _worker_loop() -> None:
    while True:
        job_id = _queue.get()
        try:
            _run_job(job_id)
        except Exception as e:
            db.update_edit_job(job_id, status="failed", error=str(e),
                               finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
            _audit(f"FAILED job={job_id} error={e}")
        finally:
            _queue.task_done()


def _ensure_enable(conn, hostname: str) -> None:
    """Mode privilégié obligatoire pour toute écriture (config t / write)."""
    try:
        if conn.check_enable_mode():
            return
    except Exception:
        pass
    try:
        conn.enable()
    except Exception as e:
        raise RuntimeError(
            f"Impossible d'entrer en mode enable (privilège) sur {hostname}: {e}. "
            f"Vérifiez le mot de passe enable dans le coffre / fiche équipement "
            f"(champ enable). Sans mode enable, aucune configuration ne peut être poussée."
        ) from e
    try:
        if not conn.check_enable_mode():
            raise RuntimeError(
                f"Session toujours hors mode enable sur {hostname} après enable(). "
                f"Le secret enable est probablement incorrect."
            )
    except RuntimeError:
        raise
    except Exception:
        pass


def _update_vault_enable(hostname: str, new_secret: str) -> None:
    """Après un enable secret réussi, aligne le coffre pour les prochaines sessions."""
    try:
        from config.vault import Vault
        v = Vault()
        secrets = v.load_encrypted_vault() or {}
        key = f"{hostname.lower()}_enable"
        secrets[key] = new_secret
        v.save_vault(secrets)
        _audit(f"VAULT-ENABLE-UPDATED host={hostname} key={key}")
    except Exception as e:
        _audit(f"VAULT-ENABLE-WARN host={hostname} error={e}")


def _run_job(job_id: int) -> None:
    try:
        _execute_job(job_id)
    finally:
        job = db.get_edit_job(job_id)
        if job and job.get("change_id") is not None:
            from naica.edit.change_manager import sync_execution_status
            sync_execution_status(job["change_id"])


def _refuse_at_run(job_id: int, hostname: str, code: str, reason: str) -> None:
    db.update_edit_job(job_id, status="refused", error=f"{code}: {reason}",
                       finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    _audit(f"REFUSED-AT-RUN job={job_id} host={hostname} code={code} reason={reason}")


def _execute_job(job_id: int) -> None:
    from naica.collect.config_collector import ConfigCollector
    from config.loader import get_device

    job = db.get_edit_job(job_id)
    if not job or job["status"] != "queued":
        return

    hostname = job["hostname"]
    commands = json.loads(job["commands"])

    # Défense en profondeur : un job « queued » antérieur au verrou (ou injecté en base)
    # ne doit jamais atteindre un équipement tant que le déploiement est verrouillé.
    if not live_apply_enabled():
        db.update_edit_job(job_id, status="refused", error=f"{LOCK_CODE}: {LOCK_MESSAGE}",
                           finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        _audit(f"REFUSED-AT-RUN-LOCKED job={job_id} host={hostname} code={LOCK_CODE}")
        return

    change_id = job.get("change_id")
    if approval_required():
        from naica.edit.change_manager import execution_refusal
        reason = "aucune demande de changement" if change_id is None else execution_refusal(change_id, hostname, commands)
        if reason:
            _refuse_at_run(job_id, hostname, APPROVAL_CODE, reason)
            return
    # Arrêt au premier échec : un équipement précédent a échoué APRÈS la mise en file de ce travail (même exécution).
    if change_id is not None and any(j["status"] == "failed" and j["id"] < job_id and (j.get("finished_at") or "") >= job["created_at"]
                                     for j in db.list_change_jobs(change_id)):
        _refuse_at_run(job_id, hostname, "STOPPED_AFTER_FAILURE", "un équipement précédent de la demande a échoué")
        return

    db.update_edit_job(job_id, status="running",
                       started_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    _audit(f"START job={job_id} host={hostname}")

    violations = check_commands(commands, device_id=job["device_id"])
    if violations:
        db.update_edit_job(job_id, status="refused", error="; ".join(violations),
                           finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        _audit(f"REFUSED-AT-RUN job={job_id} violations={violations}")
        return

    try:
        dev = get_device(hostname)
    except Exception as e:
        db.update_edit_job(job_id, status="failed", error=f"Équipement introuvable: {e}",
                           finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        _audit(f"FAILED job={job_id} host={hostname} error=not-found {e}")
        return

    coll = ConfigCollector()
    conn = None
    output_parts: List[str] = []
    try:
        conn = coll._connect_with_pivot(dev)
        # Contrairement à la collecte (qui tolère un enable raté), l'édition EXIGE le privilège.
        _ensure_enable(conn, hostname)
        output_parts.append("--- Mode enable : OK ---")

        # Backup du running-config AVANT toute écriture
        backup_id = None
        running = conn.send_command("show running-config", read_timeout=coll.timeout + 30) or ""
        if running and "% Invalid" not in running[:100]:
            device_row = db.get_device_by_hostname(hostname)
            if device_row:
                backup_id = db.insert_config(device_id=device_row["id"], running_config=running)
                db.update_edit_job(job_id, backup_config_id=backup_id)
        else:
            raise RuntimeError("Sauvegarde préalable impossible : aucune commande envoyée.")
        output_parts.append(
            f"--- Backup running-config: config_id={backup_id or 'inchangé (checksum identique)'} ---"
        )

        timeout = coll.timeout + 30
        if job.get("rollback_state") == MANUAL:
            out = conn.send_config_set(commands, read_timeout=timeout, cmd_verify=True, exit_config_mode=True,
                                       error_pattern=ERROR_PATTERN)
            output_parts.append((out or "") + "\n--- Retour arrière MANUEL (choisi explicitement) ---")
        else:
            if not supports_auto_revert(conn, timeout):
                raise RuntimeError("Retour arrière automatique indisponible (archive IOS non configurée) : aucune commande "
                                   "envoyée. Configurez `archive` / `path`, ou demandez explicitement le retour manuel.")
            state, out = apply_with_revert(conn, commands, lambda: coll._connect_with_pivot(dev), timeout)
            db.update_edit_job(job_id, rollback_state=state)
            output_parts.append(out + "\n--- Changement confirmé après contrôle (retour arrière automatique désarmé) ---")

        # write memory si demandé
        if job["save_config"]:
            try:
                save_out = conn.save_config()
            except Exception:
                save_out = conn.send_command(
                    "write memory",
                    read_timeout=coll.timeout + 30,
                    expect_string=r"[#>]|\[confirm\]|\[yes/no\]",
                ) or ""
                # Anciens IOS : confirmation éventuelle
                if save_out and ("confirm" in save_out.lower() or "yes/no" in save_out.lower()):
                    save_out += "\n" + (conn.send_command_timing("y") or "")
            output_parts.append(f"--- write memory ---\n{save_out}")

        # Si enable secret clair poussé → coffre pour les prochaines connexions
        new_enable = extract_plaintext_enable_secret(commands)
        if new_enable:
            _update_vault_enable(hostname, new_enable)
            output_parts.append(
                "--- Coffre : secret enable mis à jour pour les prochaines sessions NAICA ---"
            )

        db.update_edit_job(job_id, status="success", output="\n".join(output_parts),
                           finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        _audit(f"SUCCESS job={job_id} host={hostname}")

    except Exception as e:
        if isinstance(e, ApplyError):
            db.update_edit_job(job_id, rollback_state=e.rollback)
            output_parts.append(e.output)
        db.update_edit_job(job_id, status="failed", error=str(e),
                           output="\n".join(output_parts),
                           finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        _audit(f"FAILED job={job_id} host={hostname} error={e}")
        return
    finally:
        if conn:
            try:
                coll._disconnect(conn)
            except Exception:
                pass

    # Re-collecte + re-score (hors session d'édition)
    try:
        coll.collect_device(hostname, force=True)
    except Exception as e:
        _audit(f"POST-COLLECT-WARN job={job_id} host={hostname} error={e}")

    try:
        device_row = db.get_device_by_hostname(hostname)
        if device_row:
            from naica.analyze.cis_engine import run_full_analysis
            res = run_full_analysis(device_id=device_row["id"], enrich_llm=False)
            if res:
                score = res[0].get("score")
                nc = res[0].get("total_findings")
                _audit(f"POST-CIS job={job_id} host={hostname} score={score} nc={nc}")
                # Enrichir la sortie du job avec le nouveau score
                job2 = db.get_edit_job(job_id)
                prev_out = (job2 or {}).get("output") or ""
                db.update_edit_job(
                    job_id,
                    output=f"{prev_out}\n--- Re-score CIS : {score}/100, {nc} NC ---",
                )
    except Exception as e:
        _audit(f"POST-CIS-WARN job={job_id} host={hostname} error={e}")

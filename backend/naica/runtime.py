"""
Runtime opérationnel NAICA (RC2 Phase 1) : worker outbox + évaluation opérationnelle de fond.

MODÈLE DE PROCESSUS CANONIQUE
  Un seul processus backend : `python main.py` (Dockerfile) -> planificateur (thread) + API uvicorn.
  Ce runtime démarre dans l'événement de démarrage de l'application FastAPI, donc quel que soit le point
  d'entrée (`main.py` ou `uvicorn api.server:app`) il est démarré UNE fois :
    - `start()` est idempotent (singleton + verrou de processus) ;
    - plusieurs processus restent sûrs : les événements sont réclamés par compare-and-set
      (`try_claim_event`), les baux périmés sont récupérés (`recover_stale_leases`) et l'évaluation est
      protégée par un bail applicatif (`operational_locks`) ;
    - les tests ne le démarrent jamais (TestClient sans cycle de vie ; garde `PYTEST_CURRENT_TEST`).

  Deux threads démons : `naica-outbox-worker` (poll -> idempotence -> ordre par agrégat -> retry ->
  DLQ) et `naica-operational-eval` (cycle d'évaluation hors ligne). Arrêt propre : `stop()` signale
  l'arrêt, attend la fin du lot en cours (join borné) ; un événement « processing » interrompu est repris
  au prochain démarrage par la récupération de bail.

  Désactivation : NAICA_RUNTIME_ENABLED=0. Intervalles : NAICA_OUTBOX_POLL_SECONDS (2),
  NAICA_OPERATIONAL_EVAL_SECONDS (120).
"""

import os
import threading
import time
from datetime import datetime
from typing import Any, Dict, Optional

_lock = threading.Lock()
_collection_active = threading.Event()


def set_collection_active(active: bool) -> None:
    """Vrai pendant une collecte lancée par l'API ou le planificateur.

    L'évaluation opérationnelle est suspendue pendant ce temps : elle tient une
    longue transaction d'écriture et, ajoutée aux écritures de collecte, bloque
    toutes les routes jusqu'au redémarrage du processus.
    """
    if active:
        _collection_active.set()
    else:
        _collection_active.clear()


def collection_active() -> bool:
    return _collection_active.is_set()


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except ValueError:
        return default


class OperationalRuntime:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._threads: Dict[str, threading.Thread] = {}
        self.started_at: Optional[float] = None
        self.outbox_interval = _env_int("NAICA_OUTBOX_POLL_SECONDS", 2)
        self.eval_interval = _env_int("NAICA_OPERATIONAL_EVAL_SECONDS", 120)
        self.state: Dict[str, Any] = {
            "outbox_last_heartbeat": None, "outbox_last_error": None, "outbox_cycles": 0,
            "eval_last_heartbeat": None, "eval_last_error": None, "eval_cycles": 0,
        }
        self.worker = None

    # ---- cycle de vie
    @property
    def running(self) -> bool:
        return self.started_at is not None and not self._stop.is_set() and any(
            t.is_alive() for t in self._threads.values())

    def start(self) -> bool:
        """Démarre le runtime une seule fois. Retourne False s'il est déjà démarré ou désactivé."""
        if os.environ.get("NAICA_RUNTIME_ENABLED", "1").strip().lower() in ("0", "false", "no", "off"):
            return False
        if "PYTEST_CURRENT_TEST" in os.environ:
            return False
        with _lock:
            if self.running:
                return False
            from naica.events.worker import AssuranceOutboxWorker
            from naica.operational.downstream import register_downstream
            from config.loader import load_settings
            from naica import deploy_policy as dp
            try:
                raw = load_settings().raw()
            except Exception:
                raw = {}
            want_outbox, want_eval = dp.job_enabled("outbox_worker", raw), dp.job_enabled("operational_evaluator", raw)
            if not (want_outbox or want_eval):
                return False        # désactivé par le profil de déploiement : aucun fil, aucun effet
            self._stop.clear()
            self.worker = AssuranceOutboxWorker(worker_id=f"worker-{os.getpid()}", max_retries=3,
                                                lease_timeout_seconds=60, base_backoff_seconds=2.0)
            register_downstream(self.worker)  # notification, ticket auto/lifecycle/livraison
            self.started_at = time.time()
            self._threads = {}
            if want_outbox:
                self._threads["outbox"] = threading.Thread(target=self._outbox_loop, name="naica-outbox-worker", daemon=True)
            if want_eval:
                self._threads["eval"] = threading.Thread(target=self._eval_loop, name="naica-operational-eval", daemon=True)
            for t in self._threads.values():
                t.start()
            return True

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        for t in self._threads.values():
            t.join(timeout=timeout)

    # ---- boucles
    def _outbox_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.worker.poll_and_process(batch_size=200)
                self.state["outbox_cycles"] += 1
                self.state["outbox_last_error"] = None
            except Exception as e:  # noqa: BLE001 — le worker survit, l'erreur est visible dans /health
                self.state["outbox_last_error"] = f"{type(e).__name__}: {e}"
            self.state["outbox_last_heartbeat"] = time.time()
            self._stop.wait(self.outbox_interval)

    def _eval_loop(self) -> None:
        self._stop.wait(5)  # laisse l'API se lier avant le premier cycle
        while not self._stop.is_set():
            if collection_active():
                self.state["eval_last_heartbeat"] = time.time()
                self.state["eval_last_error"] = None
                self._stop.wait(self.eval_interval)
                continue
            try:
                from naica.operational.runner import run_operational_cycle
                res = run_operational_cycle("runtime")
                self.state["eval_cycles"] += 1
                self.state["eval_last_error"] = None if res.get("status") in ("ok", "skipped_locked") else str(res.get("errors"))
            except Exception as e:  # noqa: BLE001
                self.state["eval_last_error"] = f"{type(e).__name__}: {e}"
            self.state["eval_last_heartbeat"] = time.time()
            self._stop.wait(self.eval_interval)

    # ---- santé
    def health(self) -> Dict[str, Any]:
        now = time.time()

        def age(ts):
            return None if ts is None else round(now - ts, 1)

        out_age, eval_age = age(self.state["outbox_last_heartbeat"]), age(self.state["eval_last_heartbeat"])
        enabled = os.environ.get("NAICA_RUNTIME_ENABLED", "1").strip().lower() not in ("0", "false", "no", "off")
        ok = True
        if self.started_at is not None:  # démarré : les battements doivent être récents
            ok = bool(self.running
                      and (out_age is not None and out_age < self.outbox_interval * 10 + 30)
                      and (eval_age is None or eval_age < self.eval_interval * 3 + 60))
        dlq = pending = None
        try:
            from naica.events.worker import get_worker_health_snapshot
            snap = get_worker_health_snapshot()
            dlq, pending = snap.get("dlq_depth"), snap.get("pending_outbox_depth")
        except Exception:
            pass
        return {
            "enabled": enabled, "started": self.started_at is not None, "running": self.running, "ok": ok,
            "started_at": datetime.fromtimestamp(self.started_at).strftime("%Y-%m-%d %H:%M:%S") if self.started_at else None,
            "outbox": {"interval_s": self.outbox_interval, "heartbeat_age_s": out_age,
                       "cycles": self.state["outbox_cycles"], "last_error": self.state["outbox_last_error"],
                       "pending": pending, "dlq_depth": dlq},
            "evaluation": {"interval_s": self.eval_interval, "heartbeat_age_s": eval_age,
                           "cycles": self.state["eval_cycles"], "last_error": self.state["eval_last_error"]},
        }


_runtime = OperationalRuntime()


def get_runtime() -> OperationalRuntime:
    return _runtime

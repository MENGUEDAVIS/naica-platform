"""Application d'un changement avec retour arrière automatique (mécanisme natif Cisco IOS « confirmed change »).

    configure terminal revert timer N   →  commandes (arrêt à la première refusée)
    →  contrôle sur une NOUVELLE session (l'accès d'administration a survécu)
    →  configure confirm                 sinon : configure revert now, et à défaut le minuteur de l'équipement annule seul

Rien n'est enregistré (write memory) tant que le changement n'est pas confirmé. Exige l'archive IOS configurée sur
l'équipement (`archive` + `path`) : sans preuve de ce support, aucune commande n'est envoyée en mode automatique.
Ne dépend pas de netmiko pour être testé : `conn` et `reconnect` sont injectés.
"""
import os
from typing import Any, Callable, List, Tuple

ERROR_PATTERN = r"% ?(Invalid|Incomplete|Ambiguous|Authorization failed|Unknown command)|^(Error|ERROR):"

CONFIRMED, REVERTED, REVERT_PENDING, MANUAL = "confirmed", "reverted", "revert_pending", "manual"


class ApplyError(RuntimeError):
    def __init__(self, message: str, rollback: str, output: str = ""):
        super().__init__(message)
        self.rollback, self.output = rollback, output


def revert_minutes() -> int:
    try:
        return min(max(int(os.environ.get("NAICA_REVERT_TIMER_MINUTES", "5")), 1), 120)
    except ValueError:
        return 5


def supports_auto_revert(conn: Any, timeout: float) -> bool:
    """Preuve positive seulement : `show archive` décrit une archive utilisable."""
    out = (conn.send_command("show archive", read_timeout=timeout) or "").lower()
    return "maximum archive configurations" in out or "next archive file" in out


def _revert_now(conn: Any, timeout: float) -> Tuple[str, str]:
    try:
        try:
            conn.exit_config_mode()
        except Exception:  # noqa: BLE001 - déjà hors mode configuration
            pass
        out = conn.send_command_timing("configure revert now", read_timeout=timeout) or ""
        if "%" in out:
            return REVERT_PENDING, out
        return REVERTED, out
    except Exception as exc:  # noqa: BLE001 - session perdue : le minuteur de l'équipement annulera
        return REVERT_PENDING, str(exc)


def apply_with_revert(conn: Any, commands: List[str], reconnect: Callable[[], Any], timeout: float) -> Tuple[str, str]:
    """Retourne (CONFIRMED, sortie) ; lève ApplyError(rollback=REVERTED | REVERT_PENDING) sinon."""
    minutes = revert_minutes()
    parts: List[str] = []
    try:
        parts.append(conn.send_config_set(
            commands, config_mode_command=f"configure terminal revert timer {minutes}", error_pattern=ERROR_PATTERN,
            read_timeout=timeout, cmd_verify=True, exit_config_mode=True) or "")
    except Exception as exc:  # noqa: BLE001 - commande refusée ou session interrompue : on arrête et on annule
        state, out = _revert_now(conn, timeout)
        raise ApplyError(f"Application interrompue : {exc}", state, "\n".join(parts + [out])) from exc

    check = None
    try:
        check = reconnect()                              # nouvelle session : l'accès d'administration fonctionne encore
        if not (check.send_command("show clock", read_timeout=timeout) or "").strip():
            raise RuntimeError("aucune réponse sur la session de contrôle")
        check.enable()
        confirm = check.send_command_timing("configure confirm", read_timeout=timeout) or ""
        if "%" in confirm:
            raise RuntimeError("confirmation refusée : " + confirm.strip()[:200])
        parts.append(confirm)
    except Exception as exc:  # noqa: BLE001 - contrôle impossible : ne rien confirmer
        state, out = _revert_now(conn, timeout)
        raise ApplyError(f"Contrôle après changement en échec : {exc}", state, "\n".join(parts + [out])) from exc
    finally:
        if check is not None:
            try:
                check.disconnect()
            except Exception:  # noqa: BLE001
                pass
    return CONFIRMED, "\n".join(parts)

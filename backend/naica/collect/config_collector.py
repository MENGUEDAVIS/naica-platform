"""
NAICA Config Collector
Netmiko Telnet (primary) + SSH support, with pivot/jump host chaining.
Collects running-config + key show commands, detects drifts via SHA256 + unified diff.
"""

import hashlib
import difflib
import os
import time
import sys
import re
from datetime import datetime
from typing import Dict, Any, Optional, List, Tuple
from pathlib import Path

from netmiko import ConnectHandler, NetmikoTimeoutException, NetmikoAuthenticationException

from config.loader import get_all_devices, get_device, load_settings
from naica.database import db
from naica.parsers import parse_show_version


# Catalyst IOS 12.2 / 15.0 / 15.2 (bannière SSH-1.99-Cisco-1.25, ex. CM0401PoE*).
# Offre mesurée sur CM0401PoE01 : GEX-sha1 + group14-sha1, host key ssh-rsa, AES-CTR.
# Les IOS plus vieux n'annoncent que des MAC HMAC SHA-1/MD5 (hmac-sha1, hmac-sha1-96,
# hmac-md5, hmac-md5-96) et des chiffrements CBC (aes128-cbc, 3des-cbc), parfois CTR.
# Paramiko 4 met hmac-sha2-* en tête : on les retire, comme les KEX modernes, sinon
# le vieux serveur Cisco choisit (ou parse mal) un algorithme qu'il ne termine pas.
# Paramiko 5 a SUPPRIMÉ les KEX SHA-1 (plus dans _preferred_kex NI _kex_info) :
# disabled_algorithms ne peut que retirer, pas rajouter → « no acceptable kex ».
# Exiger paramiko<5 et replacer les algorithmes Cisco EN TÊTE des listes préférées.
_CISCO_SHA1_KEX = (
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group1-sha1",
)
# hmac-sha1 avant les variantes -96 et MD5 : IOS les annonce toutes, on prend la plus forte.
_CISCO_LEGACY_MACS = (
    "hmac-sha1",
    "hmac-sha1-96",
    "hmac-md5",
    "hmac-md5-96",
)
# CTR d'abord (offre mesurée PoE01), CBC et 3DES restent pour les IOS 12.2 qui n'ont pas CTR.
_CISCO_LEGACY_CIPHERS = (
    "aes128-ctr",
    "aes192-ctr",
    "aes256-ctr",
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "3des-cbc",
)
_CISCO_IOS_SSH_DISABLED = {
    "kex": [
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group14-sha256",
    ],
    "keys": [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "rsa-sha2-512",
        "rsa-sha2-256",
    ],
    "pubkeys": [
        "rsa-sha2-512",
        "rsa-sha2-256",
    ],
    "macs": [
        "hmac-sha2-256",
        "hmac-sha2-512",
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512-etm@openssh.com",
    ],
    # Noms @openssh.com : les parseurs Cisco-1.25 coupent parfois toute la liste.
    "ciphers": [
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
    ],
}

_legacy_ssh_ready = False


def _prepend_known(preferred: tuple, info: dict, front: tuple) -> tuple:
    """Met devant les algorithmes encore implémentés. Idempotent."""
    present = tuple(name for name in front if name in info)
    rest = tuple(name for name in preferred if name not in present)
    return present + rest


def cisco_sha1_kex_available() -> bool:
    """True si ce Paramiko sait encore négocier group14-sha1 (paramiko 4, pas 5)."""
    import paramiko
    return "diffie-hellman-group14-sha1" in getattr(paramiko.Transport, "_kex_info", {})


def cisco_legacy_mac_available() -> bool:
    """True si hmac-sha1 est encore implémenté (MAC des IOS Cisco-1.25)."""
    import paramiko
    return "hmac-sha1" in getattr(paramiko.Transport, "_mac_info", {})


def ensure_cisco_legacy_ssh() -> None:
    """Remet KEX SHA-1, ssh-rsa, HMAC SHA-1/MD5 et CBC en tête. Lève si paramiko 5."""
    global _legacy_ssh_ready
    import paramiko
    if not cisco_sha1_kex_available():
        raise RuntimeError(
            f"Paramiko {paramiko.__version__} ne parle plus SHA-1 "
            f"(diffie-hellman-group14-sha1 absent). Les Catalyst Cisco-1.25 du parc "
            f"exigent paramiko>=4,<5 (voir backend/requirements.txt)."
        )
    t = paramiko.Transport
    if "hmac-sha1" not in t._mac_info:
        raise RuntimeError(
            f"Paramiko {paramiko.__version__} ne parle plus hmac-sha1. "
            f"Les IOS Cisco-1.25 n'annoncent que hmac-sha1 / hmac-md5 "
            f"(et les variantes -96)."
        )
    if "aes128-cbc" not in t._cipher_info and "3des-cbc" not in t._cipher_info:
        raise RuntimeError(
            f"Paramiko {paramiko.__version__} n'a plus ni aes128-cbc ni 3des-cbc. "
            f"Les IOS 12.2 du parc n'ont souvent que ces chiffrements."
        )
    t._preferred_kex = _prepend_known(tuple(t._preferred_kex), t._kex_info, _CISCO_SHA1_KEX)
    t._preferred_macs = _prepend_known(tuple(t._preferred_macs), t._mac_info, _CISCO_LEGACY_MACS)
    t._preferred_ciphers = _prepend_known(
        tuple(t._preferred_ciphers), t._cipher_info, _CISCO_LEGACY_CIPHERS
    )
    keys = tuple(t._preferred_keys)
    if "ssh-rsa" not in keys:
        t._preferred_keys = ("ssh-rsa",) + keys
    elif keys[0] != "ssh-rsa":
        t._preferred_keys = ("ssh-rsa",) + tuple(k for k in keys if k != "ssh-rsa")
    _legacy_ssh_ready = True


def cisco_ios_ssh_extra_params() -> Dict[str, Any]:
    """Paramètres Netmiko/Paramiko pour SSH Cisco IOS ancien (Cisco-1.25).

    Retire les KEX, MAC et chiffrements que ces IOS annoncent mal ou pas du tout
    (hmac-sha2, AES-GCM). hmac-sha1 / hmac-md5, AES-CTR, AES-CBC et 3DES restent.
    """
    return {
        "allow_agent": False,
        "use_keys": False,
        "disable_sha2_fix": True,
        "disabled_algorithms": {k: list(v) for k, v in _CISCO_IOS_SSH_DISABLED.items()},
    }


def _netmiko_connect(**params):
    """ConnectHandler avec KEX, HMAC et chiffrements Cisco-1.25 pour le SSH IOS."""
    if params.get("device_type") == "cisco_ios":
        ensure_cisco_legacy_ssh()
    return ConnectHandler(**params)


def is_ssh_algo_mismatch(exc: Exception) -> bool:
    """True si l'échec est un handshake SSH (KEX / MAC / cipher / host key), avant toute auth."""
    msg = str(exc).lower()
    return (
        "no acceptable kex algorithm" in msg
        or "no acceptable host key" in msg
        or "no acceptable mac" in msg
        or "no matching mac" in msg
        or "no acceptable cipher" in msg
        or "no matching cipher" in msg
        or "incompatible ssh peer" in msg
        or "incompatiblepeer" in type(exc).__name__.lower()
    )


# Plafond dans le processus qui sert aussi l'API. Au-delà, les poignées SSH
# (Paramiko) tiennent le GIL : les routes attendent, puis seul un redémarrage
# du backend les débloque. NAICA_COLLECT_WORKERS relève ce plafond pour un
# script lancé seul.
_API_COLLECT_CAP = 2


def resolve_collect_workers(configured: int, override: Optional[int] = None) -> int:
    configured = max(1, int(configured))
    if override is not None:
        return max(1, min(configured, int(override)))
    env = os.environ.get("NAICA_COLLECT_WORKERS")
    if env:
        try:
            return max(1, min(configured, int(env)))
        except ValueError:
            pass
    return max(1, min(configured, _API_COLLECT_CAP))


class ConfigCollector:
    def __init__(self, settings: Optional[Dict] = None, verbose: bool = False, log_callback: Optional[callable] = None,
                 force_direct: bool = False):
        self.settings = settings or load_settings().raw().get("collection", {})
        self.timeout = self.settings.get("telnet_timeout_seconds", 30)
        self.retries = self.settings.get("retry_attempts", 3)
        self.retry_delay = self.settings.get("retry_delay_seconds", 10)
        self.verbose = verbose
        self.log_callback = log_callback
        # force_direct : ignore les pivots et se connecte directement (utile en présentiel
        # sur le site où tous les équipements sont joignables sans rebond).
        self.force_direct = force_direct
        self.session_log_dir = Path("logs/netmiko_sessions")
        self.session_log_dir.mkdir(parents=True, exist_ok=True)

    def _log(self, msg: str):
        """Print + optional callback for UI live logs."""
        try:
            print(msg)
        except UnicodeEncodeError:
            try:
                enc = sys.stdout.encoding or "ascii"
                print(msg.encode(enc, errors="replace").decode(enc))
            except Exception:
                print(msg.encode("ascii", errors="replace").decode("ascii"))
        if self.log_callback:
            try:
                self.log_callback(msg)
            except Exception:
                pass

    def _get_netmiko_device(self, dev: Dict[str, Any], jump_session=None, enable_session_log: bool = False) -> Dict[str, Any]:
        """Build Netmiko device dict. Use telnet driver for cisco_ios_telnet."""
        protocol = dev.get("protocol", "telnet").lower()
        if protocol == "telnet":
            device_type = "cisco_ios_telnet"
        else:
            device_type = "cisco_ios"

        conn_params = {
            "device_type": device_type,
            "host": dev["ip"],
            # Défaut sûr si vide/None (compte ignoré pour l'auth par mot de passe de ligne)
            "username": dev.get("username") or "admin",
            "password": dev.get("password", ""),
            "secret": dev.get("enable_password", ""),
            "timeout": self.timeout,
            "global_delay_factor": 1.5,   # helpful for slow WAN / old switches
            "session_log": None,
        }

        if "username" in dev and dev["username"]:
            conn_params["username"] = dev["username"]
        if "password" in dev and dev["password"]:
            conn_params["password"] = dev["password"]
        if "enable_password" in dev and dev["enable_password"]:
            conn_params["secret"] = dev["enable_password"]

        if device_type == "cisco_ios":
            conn_params.update(cisco_ios_ssh_extra_params())
            conn_params["conn_timeout"] = 10
            conn_params["auth_timeout"] = 15
            conn_params["banner_timeout"] = 20

        if enable_session_log or self.verbose:
            safe_host = dev["hostname"].replace("/", "_").replace(":", "_")
            log_path = self.session_log_dir / f"{safe_host}_{int(time.time())}.log"
            conn_params["session_log"] = str(log_path)
            if self.verbose:
                print(f"[DEBUG] Session log: {log_path}")

        return conn_params

    def _connect_direct(self, target: Dict[str, Any], enable_session_log: bool = False) -> Any:
        """Une connexion, un seul secret. SSH : login VTY si l'IOS le demande, sinon mot de passe SSH."""
        params = self._get_netmiko_device(target, enable_session_log=enable_session_log)
        self._log(f"[COLLECT] Direct connection to {target['hostname']} ({target['ip']})")
        if params.get("device_type") == "cisco_ios":
            import paramiko
            from naica.collect.ssh_login import open_ssh_vty
            self._log(
                f"[COLLECT] SSH Paramiko {paramiko.__version__} — "
                f"KEX SHA-1 group14={'oui' if cisco_sha1_kex_available() else 'ABSENT'}, "
                f"MAC hmac-sha1={'oui' if cisco_legacy_mac_available() else 'ABSENT'}"
            )
            vty = open_ssh_vty(
                params["host"], params["username"], params["password"],
                params.get("secret") or params["password"],
                params.get("disabled_algorithms"),
            )
            if vty is not None:
                self._log(f"[COLLECT] {target['hostname']} : login VTY (User Name puis secret)")
                return vty
        conn = _netmiko_connect(**params)
        try:
            if not conn.check_enable_mode():
                conn.enable()
        except Exception as e:
            self._log(f"[COLLECT] ⚠ enable mode failed on {target['hostname']}: {e} (continuing in user mode)")
        return conn

    def _connect_with_pivot(self, target: Dict[str, Any], enable_session_log: bool = False) -> Any:
        """
        Handle jump host (pivot).
        Strategy per spec: connect to jump, then from jump session issue `telnet {target_ip}`.
        Un échec d'authentification en direct n'est jamais rejoué via le rebond.
        """
        if self.force_direct or not target.get("requires_jump") or not target.get("jump_host"):
            if self.force_direct and target.get("requires_jump"):
                self._log(f"[COLLECT] Mode direct forcé — pivot ignoré pour {target['hostname']}")
            return self._connect_direct(target, enable_session_log=enable_session_log)

        try:
            conn = self._connect_direct(target, enable_session_log=enable_session_log)
            self._log(
                f"[COLLECT] Connexion directe réussie sur {target['hostname']} ({target['ip']}) — pivot court-circuité"
            )
            return conn
        except NetmikoAuthenticationException:
            raise
        except Exception as exc:
            self._log(
                f"[COLLECT] Direct {target['hostname']} indisponible ({type(exc).__name__}) — essai via le rebond"
            )

        jump = target["jump_host"]
        self._log(f"[COLLECT] === PIVOT === {jump['hostname']} ({jump['ip']})  -->  {target['hostname']} ({target['ip']})")

        jump_params = self._get_netmiko_device(jump, enable_session_log=enable_session_log)
        jump_conn = _netmiko_connect(**jump_params)

        if jump_conn.secret:
            try:
                jump_conn.enable()
            except Exception:
                pass

        target_ip = target["ip"]
        username = target.get("username") or "admin"
        password = target.get("password", "")
        enable = target.get("enable_password", "")

        self._log(f"[PIVOT] Sending 'telnet {target_ip}' from jump host...")

        # Send telnet command and wait for login prompt on target
        out = jump_conn.send_command(
            f"telnet {target_ip}",
            expect_string=r"Username:|login:|Password:|closed|refused|%|>",
            read_timeout=15,
            delay_factor=1.5,
        )

        if self.verbose:
            self._log(f"[PIVOT] At target login prompt: {out}")

        if any(err in out.lower() for err in ["refused", "closed", "unknown", "timed out"]):
            raise ConnectionRefusedError(f"Telnet to {target_ip} from jump host failed: {out.strip()}")

        # Check whether target asked for Username or directly for Password
        if re.search(r"Username:|login:", out, re.I):
            try:
                out = jump_conn.send_command(username, expect_string=r"Password:", read_timeout=10, delay_factor=1.5)
                out = jump_conn.send_command(password, expect_string=r">|#|Bad passwords", read_timeout=10, delay_factor=1.5)
            except Exception as e:
                self._log(f"[PIVOT WARNING] Login sequence issue: {e} - continuing anyway")
        elif re.search(r"Password:", out, re.I):
            try:
                out = jump_conn.send_command(password, expect_string=r">|#|Bad passwords", read_timeout=10, delay_factor=1.5)
            except Exception as e:
                self._log(f"[PIVOT WARNING] Password sequence issue: {e} - continuing anyway")
        else:
            raise ConnectionError(f"Unexpected prompt when connecting to {target_ip} from jump host: {out.strip()}")

        if "Bad passwords" in out:
            raise NetmikoAuthenticationException(f"Bad passwords on {target_ip} via pivot")

        if enable and not jump_conn.find_prompt().endswith("#"):
            if self.verbose:
                self._log("[PIVOT] Entering enable mode...")
            try:
                out_en = jump_conn.send_command("enable", expect_string=r"Password:|#", read_timeout=8)
                if "Password" in out_en:
                    out_en = jump_conn.send_command(enable, expect_string=r"#", read_timeout=8, delay_factor=1.5)
                if "Bad passwords" in out_en or "% Access denied" in out_en:
                    raise NetmikoAuthenticationException(f"Enable password rejected on {target_ip}")
            except NetmikoAuthenticationException:
                raise
            except Exception as e:
                self._log(f"[PIVOT WARNING] enable failed: {e}")

        # Safety check: ensure we didn't remain on jump host
        current_prompt = jump_conn.find_prompt()
        if jump.get("hostname") and jump["hostname"].lower() in current_prompt.lower():
            raise ConnectionError(
                f"Still on jump host {jump['hostname']} after telnet to {target_ip} (prompt: {current_prompt})"
            )

        jump_conn._naica_pivoted = True
        jump_conn._naica_target = target["hostname"]
        return jump_conn

    def _disconnect(self, conn: Any) -> None:
        try:
            if getattr(conn, "_naica_pivoted", False):
                # Send exit twice: one for target, one for jump
                conn.send_command("exit", expect_string=r">|#|login", read_timeout=5)
                conn.send_command("exit", expect_string=r">|#|login", read_timeout=5)
            conn.disconnect()
        except Exception:
            pass

    # Verbes de consultation autorisés dans la console (lecture seule — aucune modif possible)
    READONLY_VERBS = ("show", "dir", "ping", "traceroute", "terminal length")
    _FORBIDDEN_RO_CTRL = re.compile(r"[\x00-\x1f\x7f]")
    _FORBIDDEN_RO_PIPE = re.compile(r"\|\s*(redirect|tee|append|format)\b", re.IGNORECASE)

    @classmethod
    def is_readonly_command(cls, command: str) -> bool:
        if not isinstance(command, str):
            return False
        if cls._FORBIDDEN_RO_CTRL.search(command):
            return False
        c = command.strip()
        if not c or len(c) > 512:
            return False
        if cls._FORBIDDEN_RO_PIPE.search(c):
            return False
        cl = c.lower()
        return any(cl == v or cl.startswith(v + " ") for v in cls.READONLY_VERBS)

    def run_show(self, hostname: str, command: str, protocol: Optional[str] = None) -> Dict[str, Any]:
        """Exécute UNE commande de consultation (show/ping/…) et renvoie sa sortie.
        Lecture seule : refuse toute commande hors verbes autorisés (pas de config).
        `protocol` force ssh/telnet (sinon celui de l'équipement) — utile pour tester
        les deux modes d'accès."""
        if not self.is_readonly_command(command):
            return {"ok": False, "output": "",
                    "error": "Commande refusée : seules les commandes de consultation "
                             "(show, ping, traceroute, dir…) sont autorisées dans la console."}
        dev = get_device(hostname)
        if not dev:
            return {"ok": False, "output": "", "error": "Équipement non trouvé."}
        if protocol:
            dev = {**dev, "protocol": protocol}
        if dev.get("role") == "server" or (dev.get("protocol") or "").lower() in ("none", ""):
            return {"ok": False, "output": "", "error": "Équipement non-Cisco (pas de console Telnet/SSH)."}
        conn = None
        try:
            conn = self._connect_with_pivot(dev)
            out = conn.send_command(command.strip(), read_timeout=self.timeout + 25) or ""
            return {"ok": True, "output": out, "error": ""}
        except Exception as e:
            return {"ok": False, "output": "", "error": f"{e}"}
        finally:
            if conn:
                self._disconnect(conn)

    def _send_resilient(self, conn: Any, variants: List[str]) -> str:
        """
        Try each command variant until one returns valid output.
        Handles IOS syntax differences (e.g. 'mac address-table' vs 'mac-address-table').
        Skips outputs that contain '% Invalid input'.
        """
        last = ""
        for cmd in variants:
            try:
                out = conn.send_command(cmd, read_timeout=self.timeout) or ""
            except Exception as e:
                last = f"ERROR: {e}"
                continue
            if "% Invalid input" in out or "% Incomplete command" in out or "% Ambiguous" in out:
                last = out
                continue
            return out
        return last

    def _collect_shows(self, conn: Any) -> Dict[str, str]:
        """
        Collect a comprehensive set of show commands.
        Each entry is a list of variants tried in order (old IOS compatibility).
        """
        commands = {
            "show_version":       ["show version"],
            "running_config":     ["show running-config", "show running-config full"],
            "startup_config":     ["show startup-config"],
            "show_trunk":         ["show interfaces trunk"],
            "show_vlan":          ["show vlan brief", "show vlan-switch brief"],
            "show_stp":           ["show spanning-tree summary", "show spanning-tree"],
            "show_ip_int_brief":  ["show ip interface brief"],
            "show_int_status":    ["show interfaces status", "show interface status"],
            "show_int_desc":      ["show interfaces description", "show interface description"],
            "show_mac_count":     ["show mac address-table count", "show mac-address-table count"],
            "show_mac_table":     ["show mac address-table", "show mac-address-table"],
            "show_cdp_neighbors": ["show cdp neighbors detail", "show cdp neighbors"],
            "show_lldp_neighbors": ["show lldp neighbors detail"],  # LLDP-MED : type/modèle AP, tél., imprimantes
            "show_etherchannel":  ["show etherchannel summary"],
            "show_ip_ssh":        ["show ip ssh"],   # prérequis SSH (planificateur Telnet→SSH), lecture seule
            # État opérationnel FHRP (lecture seule). `show standby` (détail : pairs + priorités) puis
            # `brief` si la plateforme ne connaît pas la forme détaillée ; idem VRRP. Une sortie vide =
            # aucun groupe configuré ; une erreur « % Invalid » = fonction absente (aucun état supposé).
            "show_standby":       ["show standby", "show standby brief"],
            "show_vrrp":          ["show vrrp", "show vrrp brief"],
            "show_ip_arp":        ["show ip arp"],   # IP↔MAC : rattache serveurs/hôtes aux ports
            "show_ip_route":      ["show ip route"],
            "show_inventory":     ["show inventory"],
            "show_snmp":          ["show snmp"],
            "show_logging":       ["show logging"],
            "show_cpu":           ["show processes cpu sorted", "show processes cpu"],
            "show_users":         ["show users"],
        }
        results = {}
        for key, variants in commands.items():
            results[key] = self._send_resilient(conn, variants)
        # Infrastructure Assurance v4 : commandes complémentaires de LECTURE SEULE, conditionnées à leur pertinence
        # (pile, châssis modulaire, LACP, VRF, OSPF/BGP configurés). Une plate-forme qui ne les connaît pas renvoie
        # « % Invalid input » : stocké tel quel, interprété comme UNKNOWN (jamais une alerte).
        from naica.assurance.commands import COMMANDS, assert_read_only
        for spec in COMMANDS:
            if spec.key in results or not spec.relevant(results):
                continue
            try:
                for v in spec.variants:
                    assert_read_only(v)
                results[spec.key] = self._send_resilient(conn, spec.variants)
            except Exception as e:
                results[spec.key] = f"ERROR: {e}"
        return results

    def collect_device(self, hostname: str, force: bool = False) -> Dict[str, Any]:
        """
        Collect full config + metadata for one device.
        Returns dict with status, device_id, checksum, drifts etc.
        """
        dev = get_device(hostname)
        if dev.get("role") == "server" or (dev.get("protocol") or "").lower() in ("none", ""):
            self._log(f"[COLLECT] {hostname} est un serveur/équipement non-Cisco — collecte Telnet ignorée")
            return {"hostname": hostname, "success": False, "skipped": True,
                    "message": "Serveur non collecté en Telnet (supervision SNMP/agent à brancher)"}
        self._log(f"[COLLECT] Starting {hostname} ({dev.get('ip')}) site={dev.get('site')}")
        if (dev.get("protocol") or "telnet").lower() == "ssh" and not (dev.get("username") or "").strip():
            self._log(
                f"[COLLECT] ⚠ {hostname}: username vide, défaut « admin »."
            )
        # Ne pas marquer « hors ligne » avant la tentative : l'état précédent reste
        # affiché jusqu'à succès/échec confirmé (évite faux négatifs pendant la collecte).
        device_id = db.upsert_device({
            "hostname": dev["hostname"],
            "ip": dev["ip"],
            "site": dev["site"],
            "role": dev.get("role", "access"),
            "protocol": dev.get("protocol", "telnet"),
            "snmp_enabled": bool(dev.get("snmp_enabled", False)),
            "snmp_community": dev.get("snmp_community"),
            "requires_jump": bool(dev.get("requires_jump", False)),
            "jump_host_hostname": dev.get("jump_host", {}).get("hostname") if dev.get("jump_host") else None,
            "note": dev.get("note", ""),
            "last_seen": datetime.now().isoformat(),
        })

        result = {"hostname": hostname, "success": False, "drifts": [], "config_id": None}

        conn = None
        for attempt in range(1, self.retries + 1):
            try:
                conn = self._connect_with_pivot(dev)
                shows = self._collect_shows(conn)

                running = shows.get("running_config", "")
                if not running or "ERROR" in running[:100]:
                    raise RuntimeError("Empty or errored running-config")

                # Update device info from show version if possible
                ver = shows.get("show_version", "")
                parsed = parse_show_version(ver)
                model = parsed["model"]
                ios = parsed["ios_version"]
                serial = parsed["serial"]

                db.upsert_device({
                    "hostname": hostname,
                    "ip": dev["ip"],
                    "site": dev["site"],
                    "role": dev.get("role"),
                    "model": model,
                    "ios_version": ios,
                    "serial": serial,
                    "protocol": dev.get("protocol", "telnet"),
                    "snmp_enabled": bool(dev.get("snmp_enabled")),
                    "is_reachable": True,
                    "last_seen": datetime.now().isoformat(),
                })

                try:    # identité exacte + conflits de preuve (jamais bloquant pour la collecte)
                    from naica.assurance import service as _assurance
                    _assurance.refresh_identity(device_id, {"show_version": ver, "running_config": running,
                                                            "extra_shows": __import__("json").dumps({k: v for k, v in shows.items() if k not in ("running_config", "show_version")}),
                                                            "observed_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})
                except Exception as _e:
                    self._log(f"[COLLECT] identité non mise à jour pour {hostname}: {_e}")

                # Everything beyond the 4 indexed columns goes into extra_shows JSON
                indexed = {"running_config", "show_version", "show_trunk", "show_vlan", "show_stp"}
                extra = {k: v for k, v in shows.items() if k not in indexed}

                # Insert config (idempotent via checksum)
                try:
                    config_id = db.insert_config(
                        device_id=device_id,
                        running_config=running,
                        show_version=ver,
                        show_trunk=shows.get("show_trunk", ""),
                        show_vlan=shows.get("show_vlan", ""),
                        show_stp=shows.get("show_stp", ""),
                        extra_shows=extra,
                    )
                except Exception as save_err:
                    self._log(f"[COLLECT] ⚠ Erreur d'enregistrement config {hostname} (non bloquante): {save_err}")
                    config_id = None

                if config_id is None:
                    # Running-config inchangé : on conserve néanmoins l'état opérationnel observé
                    # (voisins, ARP/MAC, EtherChannel, HSRP/VRRP) et sa date.
                    db.refresh_latest_observation(
                        device_id, show_trunk=shows.get("show_trunk", ""), show_vlan=shows.get("show_vlan", ""),
                        show_stp=shows.get("show_stp", ""), extra_shows=extra)

                if config_id is None and not force:
                    result["success"] = True
                    result["message"] = "No change (checksum match)"
                    result["config_id"] = None
                    result["ios_version"] = ios
                    result["model"] = model
                    db.mark_device_reachable(device_id)
                    self._log(f"[COLLECT] ✓ {hostname} (checksum identique — config inchangée)")
                    break

                # If we got a new config_id, we had a change -> detect drift
                if config_id:
                    prev = db.get_latest_config(device_id)  # may be the just-inserted or previous
                    # Actually fetch the one before the new one
                    prev_config = None
                    with db.get_conn() as c:
                        row = c.execute(
                            "SELECT * FROM configs WHERE device_id=? AND id < ? ORDER BY id DESC LIMIT 1",
                            (device_id, config_id),
                        ).fetchone()
                        if row:
                            prev_config = dict(row)

                    if prev_config:
                        diff_text, sections, severity = self._compute_drift(prev_config["running_config"], running)
                        if diff_text:
                            db.insert_config_diff(
                                device_id=device_id,
                                prev_id=prev_config["id"],
                                curr_id=config_id,
                                diff_text=diff_text,
                                affected_sections=sections,
                                severity=severity,
                            )
                            result["drifts"].append({
                                "sections": sections,
                                "severity": severity,
                                "diff_preview": diff_text[:800],
                            })
                            # Raise alert for security sensitive drifts
                            if severity in ("CRITIQUE", "HAUTE"):
                                db.insert_alert(
                                    device_id=device_id,
                                    alert_type="config_drift",
                                    severity=severity,
                                    title=f"Dérive de configuration sur {hostname}",
                                    description=f"Sections affectées: {', '.join(sections)}",
                                    remediation="Vérifier le diff et valider le changement",
                                )

                result["config_id"] = config_id

                result["success"] = True
                result["ios_version"] = ios
                result["model"] = model
                db.mark_device_reachable(device_id)
                self._log(f"[COLLECT] ✓ {hostname} collected successfully (config_id={config_id})")
                break

            except NetmikoAuthenticationException as e:
                from naica.collect.ping_checker import ping_ip
                ping_res = ping_ip(dev.get("ip", ""), count=1, timeout_ms=800)
                is_online = bool(ping_res.get("up"))
                lat = ping_res.get("latency_ms")
                db.set_device_ping_result(hostname, is_online, lat)
                db.mark_device_unreachable(hostname)
                result["error"] = str(e)
                status_desc = f"en ligne ({lat} ms)" if is_online else "hors ligne (ping échec)"
                self._log(
                    f"[COLLECT] ✗ {hostname} [{status_desc}] authentification refusée — pas de nouvel essai "
                    f"(risque de verrouillage du compte): {e}"
                )
                if is_online:
                    _a_title = f"Authentification refusée : {hostname}"
                    _a_desc = (
                        f"L'équipement {hostname} ({dev.get('ip')}) répond au ping ({lat} ms), "
                        f"mais l'authentification SSH/Telnet a été refusée (compte ou mot de passe invalide) : {e}"
                    )
                else:
                    _a_title = f"Équipement hors ligne : {hostname}"
                    _a_desc = (
                        f"L'équipement {hostname} ({dev.get('ip')}) ne répond pas au ping (hors ligne) "
                        f"et l'accès SSH/Telnet est impossible : {e}"
                    )
                db.insert_alert(
                    device_id=device_id,
                    alert_type="auth_failed" if is_online else "device_down",
                    severity="HAUTE",
                    title=_a_title,
                    description=_a_desc,
                    remediation="Vérifier les identifiants d'accès dans le Vault NAICA ou l'état de l'équipement.",
                )
                break
            except (NetmikoTimeoutException, Exception) as e:
                print(f"[COLLECT] Attempt {attempt}/{self.retries} failed for {hostname}: {e}")
                if is_ssh_algo_mismatch(e):
                    self._log(
                        f"[COLLECT] handshake SSH incompatible (KEX/MAC/cipher/host key) sur {hostname} "
                        f"— profil Cisco-1.25 (hmac-sha1, aes-ctr/cbc) déjà appliqué"
                    )
                if attempt < self.retries:
                    time.sleep(self.retry_delay)
                else:
                    from naica.collect.ping_checker import ping_ip
                    ping_res = ping_ip(dev.get("ip", ""), count=1, timeout_ms=800)
                    is_online = bool(ping_res.get("up"))
                    lat = ping_res.get("latency_ms")
                    db.set_device_ping_result(hostname, is_online, lat)
                    db.mark_device_unreachable(hostname)
                    result["error"] = str(e)
                    status_desc = f"en ligne ({lat} ms)" if is_online else "hors ligne (ping échec)"
                    self._log(f"[COLLECT] ✗ {hostname} failed [{status_desc}]: {e}")
                    if not is_online:
                        _u_title = f"Équipement hors ligne : {hostname}"
                        _u_desc = (
                            f"L'équipement {hostname} ({dev.get('ip')}) ne répond pas au ping (hors ligne). "
                            f"La connexion SSH/Telnet est impossible après {self.retries} tentatives : {e}"
                        )
                    else:
                        _u_title = f"Console d'administration injoignable : {hostname}"
                        _u_desc = (
                            f"L'équipement {hostname} ({dev.get('ip')}) répond au ping ({lat} ms), "
                            f"mais la connexion SSH/Telnet a échoué après {self.retries} tentatives : {e}"
                        )
                    db.insert_alert(
                        device_id=device_id,
                        alert_type="device_down" if not is_online else "console_unreachable",
                        severity="HAUTE" if not is_online else "MOYENNE",
                        title=_u_title,
                        description=_u_desc,
                        remediation="Vérifier l'alimentation électrique, le lien réseau amont ou le service SSH/Telnet.",
                    )
            finally:
                if conn:
                    self._disconnect(conn)

        return result

    def test_connect(self, hostname: str) -> Dict[str, Any]:
        """
        Lightweight test ONLY for connectivity (used for initial testing of Telnet/pivot).
        Connects + runs "show version" only. Does NOT collect full config or write diffs.
        Very useful to validate access before doing heavy collection.
        """
        dev = get_device(hostname)
        self._log(f"\n[TEST-CONNECT] Testing {hostname} ({dev['ip']})  site={dev.get('site')}  requires_jump={dev.get('requires_jump', False)}")

        conn = None
        result = {"hostname": hostname, "success": False, "output": "", "error": None}

        for attempt in range(1, self.retries + 1):
            try:
                conn = self._connect_with_pivot(dev, enable_session_log=self.verbose)

                ver = conn.send_command("show version", read_timeout=self.timeout + 10, delay_factor=2)
                result["output"] = ver
                result["success"] = True

                self._log(f"[TEST-CONNECT] ✓ SUCCESS — {hostname}")
                if self.verbose:
                    self._log("----- show version output (first 1200 chars) -----")
                    self._log(ver[:1200])
                    self._log("--------------------------------------------------")

                parsed = parse_show_version(ver)
                db.upsert_device({
                    "hostname": hostname,
                    "ip": dev["ip"],
                    "site": dev["site"],
                    "role": dev.get("role"),
                    "model": parsed.get("model") or dev.get("model"),
                    "ios_version": parsed.get("ios_version") or dev.get("ios_version"),
                    "serial": parsed.get("serial") or dev.get("serial"),
                    "protocol": dev.get("protocol", "telnet"),
                    "is_reachable": True,
                    "last_seen": datetime.now().isoformat(),
                })
                break

            except NetmikoAuthenticationException as e:
                result["error"] = str(e)
                self._log(
                    f"[TEST-CONNECT] ✗ {hostname} authentification refusée — pas de nouvel essai "
                    f"(risque de verrouillage): {e}"
                )
                db.mark_device_unreachable(hostname)
                break
            except Exception as e:
                self._log(f"[TEST-CONNECT] Attempt {attempt}/{self.retries} FAILED: {e}")
                if attempt < self.retries:
                    time.sleep(self.retry_delay)
                else:
                    result["error"] = str(e)
                    db.mark_device_unreachable(hostname)
            finally:
                if conn:
                    self._disconnect(conn)

        return result

    def _extract_model(self, show_version: str) -> str:
        for line in show_version.splitlines():
            if "Model number" in line or "cisco " in line.lower():
                parts = line.split()
                if len(parts) > 2:
                    return parts[1] if "Model" in line else " ".join(parts[:3])
        return ""

    def _extract_ios(self, show_version: str) -> str:
        for line in show_version.splitlines():
            if "Version" in line and "Cisco IOS" in line or line.strip().startswith("Cisco IOS Software"):
                # e.g. Version 12.2(25)SEE1
                import re
                m = re.search(r"Version\s+([\d.()A-Za-z]+)", line)
                if m:
                    return m.group(1)
        return ""

    def _extract_serial(self, show_version: str) -> str:
        for line in show_version.splitlines():
            if "Serial Number" in line or "Processor board ID" in line:
                parts = line.split(":")
                if len(parts) > 1:
                    return parts[1].strip()
        return ""

    def _compute_drift(self, old_config: str, new_config: str) -> Tuple[str, List[str], str]:
        """Return (unified_diff, affected_sections, severity)."""
        old_lines = old_config.splitlines(keepends=True)
        new_lines = new_config.splitlines(keepends=True)
        diff = "".join(difflib.unified_diff(old_lines, new_lines, fromfile="prev", tofile="curr", n=3))

        # Detect sensitive sections
        sections = []
        severity = "MOYENNE"

        sensitive = {
            "vlan": ["vlan ", "interface Vlan", "name "],
            "vty": ["line vty", "transport input", "access-class", "login local"],
            "snmp": ["snmp-server community", "snmp-server", "access-list.*snmp"],
            "acl": ["access-list ", "ip access-group"],
            "enable": ["enable password", "enable secret"],
            "http": ["ip http server", "ip http secure-server"],
        }

        lowered = diff.lower()
        for sec, markers in sensitive.items():
            if any(m.lower() in lowered for m in markers):
                sections.append(sec)

        if any(s in ("vty", "snmp", "enable", "acl") for s in sections):
            severity = "HAUTE"
        if "vlan" in sections and ("access-class" in lowered or "transport input" in lowered):
            severity = "CRITIQUE"

        if not sections:
            sections = ["other"]

        return diff, sections, severity

    def collect_all(self, site: Optional[str] = None, now: bool = False,
                    max_workers: Optional[int] = None) -> List[Dict[str, Any]]:
        """
        Collect for all (or one site) devices.
        Direct devices run in parallel (thread pool); pivot devices run sequentially
        afterwards to avoid concurrent telnet sessions through the same jump host.
        """
        from concurrent.futures import ThreadPoolExecutor, as_completed

        devices = get_all_devices()
        if site:
            devices = [d for d in devices if d["site"].lower() == site.lower()]

        # Les serveurs / équipements non-Cisco ne sont pas collectés en Telnet/SSH
        skipped = [d for d in devices if d.get("role") == "server"
                   or (d.get("protocol") or "").lower() in ("none", "")]
        if skipped:
            self._log(f"[COLLECT] {len(skipped)} équipement(s) non-Cisco ignoré(s) (serveurs/autres)")
        devices = [d for d in devices if d not in skipped]

        if self.force_direct:
            # Sur site : tout le monde en direct, en parallèle (pas de pivot)
            direct = devices
            pivots = []
        else:
            direct = [d for d in devices if not d.get("requires_jump")]
            pivots = [d for d in devices if d.get("requires_jump")]

        max_workers = resolve_collect_workers(
            int(self.settings.get("max_parallel_workers", 8)), max_workers)
        results: List[Dict[str, Any]] = []

        # --- Parallel: direct devices ---
        if direct:
            self._log(f"[COLLECT] Collecte parallèle de {len(direct)} équipements directs ({max_workers} workers)")
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                futures = {pool.submit(self.collect_device, d["hostname"], now): d for d in direct}
                for fut in as_completed(futures):
                    d = futures[fut]
                    try:
                        results.append(fut.result())
                    except Exception as e:
                        self._log(f"[COLLECT] ✗ {d['hostname']} thread error: {e}")
                        results.append({"hostname": d["hostname"], "success": False, "error": str(e)})

        # --- Sequential: pivot devices ---
        if pivots:
            self._log(f"[COLLECT] Collecte séquentielle de {len(pivots)} équipements via pivot")
            for d in pivots:
                results.append(self.collect_device(d["hostname"], force=now))
                time.sleep(0.5)

        return results

    def collect_site(self, site: str, now: bool = False,
                     max_workers: Optional[int] = None) -> List[Dict[str, Any]]:
        """Collect all devices for one site. Used by the web UI."""
        self._log(f"[COLLECT] Triggered collection for site: {site}")
        return self.collect_all(site=site, now=now, max_workers=max_workers)


def collect_now(site: Optional[str] = None, device: Optional[str] = None, verbose: bool = False,
                log_callback=None, direct: bool = False) -> List[Dict[str, Any]]:
    """CLI entry point. log_callback is for UI live logging.
    direct=True : collecte en direct sans pivot (présentiel sur site)."""
    db.init_db()
    coll = ConfigCollector(verbose=verbose, log_callback=log_callback, force_direct=direct)
    if device:
        return [coll.collect_device(device, force=True)]
    return coll.collect_all(site=site, now=True)


def test_connect_device(hostname: str, verbose: bool = False, log_callback=None) -> Dict[str, Any]:
    """CLI helper for quick connectivity test."""
    db.init_db()
    coll = ConfigCollector(verbose=verbose, log_callback=log_callback)
    return coll.test_connect(hostname)

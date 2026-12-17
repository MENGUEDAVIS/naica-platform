"""Login SSH Cisco : « login as » admin, puis invite VTY, puis le secret du coffre.

Certains IOS acceptent l'authentification SSH « none » et ne demandent le compte
qu'ensuite, sur le terminal : User Name, puis Password. Un mot de passe SSH direct
est alors refusé. Si le switch n'accepte pas « none », l'appelant fait un seul
login par mot de passe. Le secret n'est jamais envoyé deux fois.
"""
from __future__ import annotations

import socket
import time
from typing import Optional

import paramiko
from netmiko import NetmikoAuthenticationException

DEFAULT_USERNAME = "admin"


def last_line(text: str) -> str:
    lines = [ln.strip() for ln in (text or "").replace("\r", "").split("\n") if ln.strip()]
    return lines[-1] if lines else ""


def prompt_kind(text: str) -> str:
    """privileged | user | password | username | auth_fail | unknown."""
    blob = (text or "").lower()
    if any(w in blob for w in (
        "authentication failed", "login invalid", "bad password",
        "% access denied", "% bad passwords", "% login invalid",
    )):
        return "auth_fail"
    last = last_line(text).lower()
    if "pass" in last:
        return "password"
    if "user" in last or "login" in last:
        return "username"
    if last.endswith("#"):
        return "privileged"
    if last.endswith(">"):
        return "user"
    return "unknown"


class VtySession:
    """Session show après login VTY. Même surface que Netmiko pour la découverte."""

    def __init__(self, transport: paramiko.Transport, chan, prompt: str, secret: str) -> None:
        self._transport = transport
        self._chan = chan
        self._prompt = prompt
        self._secret = secret
        self._enable_sent = False

    def find_prompt(self) -> str:
        return self._prompt

    def check_enable_mode(self) -> bool:
        return self._prompt.rstrip().endswith("#")

    def disconnect(self) -> None:
        try:
            self._chan.close()
        except Exception:
            pass
        try:
            self._transport.close()
        except Exception:
            pass

    def enable(self) -> None:
        if self.check_enable_mode():
            return
        if self._enable_sent:
            raise NetmikoAuthenticationException("enable déjà tenté")
        self._enable_sent = True
        out = self._exchange("enable", 10)
        if prompt_kind(out) == "password":
            out = self._exchange(self._secret, 10)
        if prompt_kind(out) == "auth_fail" or not self.check_enable_mode():
            raise NetmikoAuthenticationException("Enable password rejected")

    def send_command(self, command: str, read_timeout: int = 30, expect_string=None, **_kwargs) -> str:
        text = self._exchange(command, read_timeout, expect_string)
        return _strip_command(text, command, self._prompt)

    def _exchange(self, line: str, timeout: float, expect_string=None) -> str:
        self._chan.send(line + "\n")
        text = _read_until(self._chan, timeout, expect_string)
        kind = prompt_kind(text)
        if kind in ("privileged", "user"):
            self._prompt = last_line(text)
        return text


def open_ssh_vty(host: str, username: str, password: str, secret: str = "",
                 disabled_algorithms: Optional[dict] = None, port: int = 22) -> Optional[VtySession]:
    """Session si l'IOS fait le login sur le VTY. None si SSH « none » n'est pas proposé.

    Lève NetmikoAuthenticationException seulement après envoi du secret.
    """
    from naica.collect.config_collector import cisco_ios_ssh_extra_params, ensure_cisco_legacy_ssh

    ensure_cisco_legacy_ssh()
    user = (username or DEFAULT_USERNAME).strip() or DEFAULT_USERNAME
    if not password:
        raise NetmikoAuthenticationException(f"mot de passe absent pour {host}")
    disabled = disabled_algorithms or cisco_ios_ssh_extra_params()["disabled_algorithms"]
    sock = socket.create_connection((host, port), 8)
    transport = paramiko.Transport(sock, disabled_algorithms=disabled)
    try:
        transport.start_client(timeout=20)
        try:
            transport.auth_none(user)
        except (paramiko.BadAuthenticationType, paramiko.AuthenticationException):
            transport.close()
            return None
        if not getattr(transport, "is_authenticated", lambda: False)():
            transport.close()
            return None
        chan = transport.open_session(timeout=8)
        chan.get_pty()
        chan.invoke_shell()
        session = VtySession(transport, chan, "", secret or password)
        _login_vty(session, user, password)
        _quiet_paging(session)
        return session
    except NetmikoAuthenticationException:
        transport.close()
        raise
    except TimeoutError:
        transport.close()
        return None
    except Exception:
        transport.close()
        raise


def _login_vty(session: VtySession, username: str, password: str) -> None:
    secret_sent = False
    user_sent = 0
    buf = ""
    deadline = time.time() + 15
    while time.time() < deadline:
        chunk = _read_until(session._chan, max(1.0, deadline - time.time()))
        buf += chunk
        kind = prompt_kind(buf)
        if kind == "auth_fail":
            raise NetmikoAuthenticationException("Authentication failed")
        if kind == "privileged":
            session._prompt = last_line(buf)
            return
        if kind == "user" and (secret_sent or user_sent):
            session._prompt = last_line(buf)
            if not session.check_enable_mode():
                session.enable()
            return
        if kind == "password":
            if secret_sent:
                raise NetmikoAuthenticationException("Authentication failed")
            secret_sent = True
            session._chan.send(password + "\n")
            buf = ""
            continue
        if kind == "username":
            if user_sent >= 2:
                raise NetmikoAuthenticationException("Authentication failed")
            user_sent += 1
            session._chan.send(username + "\n")
            buf = ""
            continue
        if chunk:
            continue
        time.sleep(0.2)
    if secret_sent:
        raise NetmikoAuthenticationException("Authentication failed")
    raise TimeoutError("invite de login absente")


def _quiet_paging(session: VtySession) -> None:
    for cmd in ("terminal length 0", "terminal width 511"):
        try:
            session._exchange(cmd, 6)
        except Exception:
            return


def _read_until(chan, timeout: float, expect_string=None) -> str:
    chan.settimeout(0.4)
    end = time.time() + timeout
    buf = ""
    while time.time() < end:
        try:
            chunk = chan.recv(4096)
        except socket.timeout:
            if buf and _settled(buf, expect_string):
                break
            continue
        if not chunk:
            break
        buf += chunk.decode("utf-8", "replace")
        if "--More--" in buf or "--more--" in buf:
            chan.send(" ")
            continue
        if _settled(buf, expect_string):
            time.sleep(0.15)
            break
    return buf


def _settled(buf: str, expect_string=None) -> bool:
    if expect_string and expect_string in buf:
        return True
    return prompt_kind(buf) != "unknown"


def _strip_command(text: str, command: str, prompt: str) -> str:
    lines = (text or "").replace("\r", "").split("\n")
    cleaned = []
    for ln in lines:
        stripped = ln.strip()
        if stripped == command.strip() or stripped == prompt.strip():
            continue
        if stripped.endswith("#") or stripped.endswith(">"):
            continue
        cleaned.append(ln)
    return "\n".join(cleaned).strip()

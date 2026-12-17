"""
NAICA — Sensitive Evidence, Configuration, Log & Export Redaction Engine (v1).

Enforces Section 12 & Section 19:
- Redacts passwords, enable secrets, SNMP communities, TACACS+/RADIUS keys,
  OSPF/BGP MD5 keys, IPsec/IKE pre-shared keys, FortiGate psksecret/password fields,
  API tokens, and VAULT references from CLI outputs, API responses, logs, exports,
  and LLM contexts while preserving structural configuration lines for compliance and topology analysis.
"""

import re
from typing import Any, Dict, List, Optional


REDACTED_PLACEHOLDER = "<REDACTED_SECRET>"

# Compiled patterns covering Cisco IOS/IOS-XE/NX-OS, FortiOS, and generic secret tokens
_CONFIG_SECRET_PATTERNS = [
    # Cisco enable secret / password (types 0, 4, 5, 7, 8, 9 or unnumbered)
    (
        re.compile(
            r"(?im)^(\s*(?:enable\s+(?:secret|password))(?:\s+\d+)?\s+)(\S+)(.*)$"
        ),
        rf"\1{REDACTED_PLACEHOLDER}\3",
    ),
    # Cisco username ... secret / password
    (
        re.compile(
            r"(?im)^(\s*username\s+\S+.*?\b(?:secret|password)(?:\s+\d+)?\s+)(\S+)(.*)$"
        ),
        rf"\1{REDACTED_PLACEHOLDER}\3",
    ),
    # Line / console / vty password
    (
        re.compile(
            r"(?im)^(\s*password(?:\s+\d+)?\s+)(\S+)(.*)$"
        ),
        rf"\1{REDACTED_PLACEHOLDER}\3",
    ),
    # SNMP community strings: snmp-server community <COMM> RO/RW ...
    (
        re.compile(
            r"(?im)^(\s*snmp-server\s+community\s+)(\S+)(\s+.*)?$"
        ),
        rf"\1{REDACTED_PLACEHOLDER}\3",
    ),
    # SNMP host trap community: snmp-server host <IP> [vrf <VRF>] [version <1|2c|3>] <COMM>
    (
        re.compile(
            r"(?im)^(\s*snmp-server\s+host\s+\S+(?:\s+vrf\s+\S+)?(?:\s+traps|\s+informs)?(?:\s+version\s+(?:1|2c|3\s+\S+))?\s+)(\S+)(\s+.*)?$"
        ),
        rf"\1{REDACTED_PLACEHOLDER}\3",
    ),
    # TACACS+ / RADIUS server keys
    (
        re.compile(
            r"(?im)^(\s*(?:tacacs-server|radius-server|server-private\s+\S+)\s+.*?key(?:\s+\d+)?\s+)(\S+)(.*)$"
        ),
        rf"\1{REDACTED_PLACEHOLDER}\3",
    ),
    (
        re.compile(
            r"(?im)^(\s*key(?:\s+7|\s+0|\s+6)?\s+)(\S+)(\s*)$"
        ),
        rf"\1{REDACTED_PLACEHOLDER}\3",
    ),
    # OSPF / BGP / HSRP / VRRP authentication keys
    (
        re.compile(
            r"(?im)^(\s*ip\s+ospf\s+(?:message-digest-key\s+\d+\s+md5|authentication-key)(?:\s+\d+)?\s+)(\S+)(.*)$"
        ),
        rf"\1{REDACTED_PLACEHOLDER}\3",
    ),
    (
        re.compile(
            r"(?im)^(\s*standby\s+\d+\s+authentication(?:\s+md5\s+key-string(?:\s+\d+)?|\s+text)?\s+)(\S+)(.*)$"
        ),
        rf"\1{REDACTED_PLACEHOLDER}\3",
    ),
    (
        re.compile(
            r"(?im)^(\s*neighbor\s+\S+\s+password(?:\s+\d+)?\s+)(\S+)(.*)$"
        ),
        rf"\1{REDACTED_PLACEHOLDER}\3",
    ),
    # IPsec / ISAKMP / IKE pre-shared keys & WPA PSKs
    (
        re.compile(
            r"(?im)^(\s*crypto\s+isakmp\s+key(?:\s+\d+)?\s+)(\S+)(\s+address\s+.*)$"
        ),
        rf"\1{REDACTED_PLACEHOLDER}\3",
    ),
    (
        re.compile(
            r"(?im)^(\s*pre-shared-key(?:\s+local|\s+remote|\s+hex|\s+ascii)?\s+)(\S+)(.*)$"
        ),
        rf"\1{REDACTED_PLACEHOLDER}\3",
    ),
    (
        re.compile(
            r"(?im)^(\s*wpa-psk\s+(?:ascii|hex)(?:\s+\d+)?\s+)(\S+)(.*)$"
        ),
        rf"\1{REDACTED_PLACEHOLDER}\3",
    ),
    # FortiOS secrets: set password / set passwd / set psksecret / set private-key
    (
        re.compile(
            r"(?im)^(\s*set\s+(?:password|passwd|psksecret|keylifeseconds-psk|auth-password-l1|auth-password-l2|enc-password)\s+)(.+)$"
        ),
        rf"\1{REDACTED_PLACEHOLDER}",
    ),
    # Generic Bearer / API Key / VAULT tokens in logs or text
    (
        re.compile(r"(?i)(authorization\s*:\s*bearer\s+)(\S+)"),
        rf"\1{REDACTED_PLACEHOLDER}",
    ),
    (
        re.compile(r"(?i)((?:api[_-]?key|access[_-]?token|secret[_-]?key|smtp[_-]?pass|fortigate[_-]?token)\s*[=:]\s*['\"]?)([^'\"\s,}]+)"),
        rf"\1{REDACTED_PLACEHOLDER}",
    ),
    (
        re.compile(r"\bVAULT:[A-Za-z0-9_.-]+"),
        REDACTED_PLACEHOLDER,
    ),
]

_SENSITIVE_DICT_KEYS = {
    "password",
    "password_hash",
    "enable_password",
    "snmp_community",
    "api_key",
    "secret",
    "token",
    "access_token",
    "private_key",
    "psksecret",
    "smtp_pass",
    "fortigate_pass",
    "fortigate_token",
    "ollama_api_key",
    "passhash",
    "apitoken",
}


def redact_sensitive_text(text: Optional[str]) -> str:
    """Redacts credentials, community strings, PSKs, and tokens from raw CLI/config/log text."""
    if not text or not isinstance(text, str):
        return text or ""
    out = text
    for pattern, replacement in _CONFIG_SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def contains_unredacted_secret(text: Optional[str]) -> bool:
    """Returns True if `redact_sensitive_text(text)` would modify `text` (meaning unredacted secrets exist)."""
    if not text or not isinstance(text, str):
        return False
    return redact_sensitive_text(text) != text


def redact_dict_secrets(data: Any) -> Any:
    """Recursively redacts sensitive keys and VAULT references from dicts/lists for safe API/log output."""
    if isinstance(data, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in data.items():
            k_lower = str(k).lower()
            if (
                k_lower in _SENSITIVE_DICT_KEYS
                or k_lower.endswith("_pass")
                or k_lower.endswith("_password")
                or k_lower.endswith("_secret")
                or k_lower.endswith("_token")
                or k_lower.endswith("_api_key")
                or k_lower.endswith("_passhash")
            ):
                cleaned[k] = REDACTED_PLACEHOLDER if v not in (None, "") else ""
            elif isinstance(v, str) and v.startswith("VAULT:"):
                cleaned[k] = REDACTED_PLACEHOLDER
            else:
                cleaned[k] = redact_dict_secrets(v)
        return cleaned
    if isinstance(data, list):
        return [redact_dict_secrets(item) for item in data]
    if isinstance(data, str):
        if data.startswith("VAULT:"):
            return REDACTED_PLACEHOLDER
        return redact_sensitive_text(data)
    return data

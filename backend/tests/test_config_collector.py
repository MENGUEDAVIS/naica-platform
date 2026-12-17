"""Tests du collecteur : profil SSH Cisco-1.25 et absence de retry d'auth."""
from unittest.mock import patch

import pytest
from netmiko import NetmikoAuthenticationException

from naica.collect.config_collector import (
    ConfigCollector,
    cisco_ios_ssh_extra_params,
    cisco_legacy_mac_available,
    cisco_sha1_kex_available,
    ensure_cisco_legacy_ssh,
    is_ssh_algo_mismatch,
    _CISCO_LEGACY_CIPHERS,
    _CISCO_LEGACY_MACS,
    _CISCO_SHA1_KEX,
)
from naica.database import db


def test_cisco_ios_ssh_keeps_group14_sha1():
    extra = cisco_ios_ssh_extra_params()
    disabled = extra["disabled_algorithms"]
    assert extra["allow_agent"] is False
    assert extra["use_keys"] is False
    assert extra["disable_sha2_fix"] is True
    assert "diffie-hellman-group14-sha1" not in disabled["kex"]
    assert "diffie-hellman-group1-sha1" not in disabled["kex"]
    assert "diffie-hellman-group-exchange-sha1" not in disabled["kex"]
    assert "curve25519-sha256@libssh.org" in disabled["kex"]
    assert "rsa-sha2-256" in disabled["keys"]
    assert "rsa-sha2-256" in disabled["pubkeys"]
    for mac in ("hmac-sha1", "hmac-sha1-96", "hmac-md5", "hmac-md5-96"):
        assert mac not in disabled["macs"]
    assert "hmac-sha2-256" in disabled["macs"]
    assert "hmac-sha2-512" in disabled["macs"]
    assert "hmac-sha2-256-etm@openssh.com" in disabled["macs"]
    for cipher in ("aes128-ctr", "aes128-cbc", "aes256-cbc", "3des-cbc"):
        assert cipher not in disabled["ciphers"]
    assert "aes128-gcm@openssh.com" in disabled["ciphers"]
    assert "aes256-gcm@openssh.com" in disabled["ciphers"]


def _offered(preferred, disabled):
    blocked = set(disabled)
    return tuple(name for name in preferred if name not in blocked)


def test_ensure_cisco_legacy_ssh_puts_sha1_kex_first():
    import paramiko
    if not cisco_sha1_kex_available():
        pytest.skip(f"paramiko {paramiko.__version__} sans KEX SHA-1")
    if not cisco_legacy_mac_available():
        pytest.skip(f"paramiko {paramiko.__version__} sans hmac-sha1")
    ensure_cisco_legacy_ssh()
    assert paramiko.Transport._preferred_kex[:3] == _CISCO_SHA1_KEX
    assert paramiko.Transport._preferred_keys[0] == "ssh-rsa"
    assert paramiko.Transport._preferred_macs[:4] == _CISCO_LEGACY_MACS
    assert paramiko.Transport._preferred_ciphers[:7] == _CISCO_LEGACY_CIPHERS
    extra = cisco_ios_ssh_extra_params()
    offered_macs = _offered(
        paramiko.Transport._preferred_macs, extra["disabled_algorithms"]["macs"]
    )
    offered_ciphers = _offered(
        paramiko.Transport._preferred_ciphers, extra["disabled_algorithms"]["ciphers"]
    )
    assert offered_macs == _CISCO_LEGACY_MACS
    assert offered_ciphers == _CISCO_LEGACY_CIPHERS
    assert "hmac-sha2-256" not in offered_macs
    assert "aes128-gcm@openssh.com" not in offered_ciphers


def test_ssh_params_apply_legacy_profile():
    coll = ConfigCollector()
    params = coll._get_netmiko_device(
        {
            "hostname": "CM0401PoE01",
            "ip": "10.68.0.241",
            "protocol": "ssh",
            "username": "nomine",
            "password": "x",
        }
    )
    assert params["device_type"] == "cisco_ios"
    assert params["allow_agent"] is False
    assert params["use_keys"] is False
    assert "curve25519-sha256@libssh.org" in params["disabled_algorithms"]["kex"]
    assert "diffie-hellman-group14-sha1" not in params["disabled_algorithms"]["kex"]
    assert "hmac-sha1" not in params["disabled_algorithms"]["macs"]
    assert "hmac-sha2-256" in params["disabled_algorithms"]["macs"]
    assert "3des-cbc" not in params["disabled_algorithms"]["ciphers"]
    assert "aes128-gcm@openssh.com" in params["disabled_algorithms"]["ciphers"]


def test_telnet_params_have_no_ssh_overrides():
    coll = ConfigCollector()
    params = coll._get_netmiko_device(
        {
            "hostname": "CMACADLANET1",
            "ip": "10.68.0.252",
            "protocol": "telnet",
            "username": "cisco",
            "password": "x",
        }
    )
    assert params["device_type"] == "cisco_ios_telnet"
    assert "disabled_algorithms" not in params
    assert "allow_agent" not in params


def test_is_ssh_algo_mismatch_detects_netmiko_wrapper():
    msg = (
        "A paramiko SSHException occurred during connection creation:\n\n"
        "Incompatible ssh peer (no acceptable kex algorithm)\n"
    )
    assert is_ssh_algo_mismatch(Exception(msg))
    assert is_ssh_algo_mismatch(Exception("Incompatible ssh peer (no acceptable host key)"))
    assert is_ssh_algo_mismatch(Exception("Incompatible ssh peer (no acceptable macs)"))
    assert is_ssh_algo_mismatch(Exception("No matching cipher found"))
    assert not is_ssh_algo_mismatch(Exception("Authentication to device failed."))


@patch("naica.collect.ssh_login.open_ssh_vty", return_value=None)
@patch("naica.collect.config_collector.get_device")
@patch("naica.collect.config_collector.ConnectHandler")
def test_collect_does_not_retry_on_auth_failure(mock_connect, mock_get, _mock_vty):
    mock_get.return_value = {
        "hostname": "FIXTURE_SSH_POE",
        "ip": "10.255.255.1",
        "site": "Test",
        "role": "poe",
        "protocol": "ssh",
        "username": "nomine",
        "password": "x",
        "enable_password": "",
        "snmp_enabled": False,
        "requires_jump": False,
        "jump_host": None,
        "note": "",
    }
    mock_connect.side_effect = NetmikoAuthenticationException("auth failed")
    db.init_db()
    coll = ConfigCollector()
    coll.retries = 3
    coll.retry_delay = 0
    res = coll.collect_device("FIXTURE_SSH_POE")
    assert res["success"] is False
    assert mock_connect.call_count == 1
    assert "authentification" in (res.get("error") or "").lower() or "auth failed" in (res.get("error") or "").lower()


def test_missing_username_defaults_to_admin():
    coll = ConfigCollector()
    params = coll._get_netmiko_device(
        {"hostname": "CM0401PoE02", "ip": "10.68.0.245", "protocol": "ssh", "password": "x"}
    )
    assert params["username"] == "admin"


def test_auth_failure_does_not_fall_through_to_jump():
    coll = ConfigCollector()

    def _refuse(*_a, **_k):
        raise NetmikoAuthenticationException("auth failed")

    coll._connect_direct = _refuse
    target = {
        "hostname": "CMASODLANET6",
        "ip": "10.68.30.245",
        "protocol": "ssh",
        "password": "x",
        "requires_jump": True,
        "jump_host": {"hostname": "CMASODLANET1", "ip": "10.68.30.252", "protocol": "telnet"},
    }
    with pytest.raises(NetmikoAuthenticationException):
        coll._connect_with_pivot(target)

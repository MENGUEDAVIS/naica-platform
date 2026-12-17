"""Invite VTY Cisco : User Name puis Password, sans second envoi du secret."""
import pytest

from naica.collect.ssh_login import prompt_kind


@pytest.mark.parametrize("text,kind", [
    ("\r\nUser Name: ", "username"),
    ("login as: ", "username"),
    ("Password: ", "password"),
    ("CMASODLANET6#", "privileged"),
    ("CM0401PoE02>", "user"),
    ("% Authentication failed", "auth_fail"),
    ("% Bad passwords", "auth_fail"),
    ("\r\n", "unknown"),
])
def test_prompt_kind(text, kind):
    assert prompt_kind(text) == kind

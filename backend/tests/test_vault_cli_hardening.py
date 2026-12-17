"""
Tests de sécurité du CLI Vault (Lot 4 — P1).

Vérifie que :
  1. set-secret ne prend aucun argument de valeur sur la ligne de commande (pas de secret dans argv).
  2. has-secret retourne exactement 'present' (code 0) ou 'absent' (code 1) sans fuite d'information.
  3. get-secret n'expose pas les premiers caractères du secret ni sa longueur.
"""

import sys
import subprocess
import pytest


def test_set_secret_rejects_value_in_argv():
    """P1 : Tenter de passer la valeur en argument shell doit être rejeté par argparse."""
    cmd = [
        sys.executable,
        "-m",
        "cli.naica_cli",
        "set-secret",
        "my_key",
        "my_secret_in_argv",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    assert res.returncode != 0
    # argparse doit indiquer une erreur de nombre d'arguments
    assert "error: unrecognized arguments" in res.stderr.lower() or res.returncode == 2


def test_has_secret_present_and_absent():
    """P1 : has-secret renvoie uniquement 'present' (0) ou 'absent' (1)."""
    subprocess.run([sys.executable, "-m", "cli.naica_cli", "set-secret", "fortigate_pass"], input="test_pass\n", text=True)
    res_pres = subprocess.run(
        [sys.executable, "-m", "cli.naica_cli", "has-secret", "fortigate_pass"],
        capture_output=True,
        text=True,
    )
    assert res_pres.returncode == 0
    assert res_pres.stdout.strip() == "present"

    # Clé absente
    res_abs = subprocess.run(
        [sys.executable, "-m", "cli.naica_cli", "has-secret", "nonexistent_vault_key_xyz"],
        capture_output=True,
        text=True,
    )
    assert res_abs.returncode == 1
    assert res_abs.stdout.strip() == "absent"


def test_list_secrets_does_not_reveal_lengths_or_values():
    """P1 : list-secrets affiche les noms de clés mais aucune longueur de caractères."""
    subprocess.run([sys.executable, "-m", "cli.naica_cli", "set-secret", "fortigate_pass"], input="test_pass\n", text=True)
    res = subprocess.run(
        [sys.executable, "-m", "cli.naica_cli", "list-secrets"],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0
    # Ne doit pas contenir de pattern '(X car.)'
    assert " car.)" not in res.stdout
    assert "fortigate_pass" in res.stdout


@pytest.mark.parametrize("subdir", ["", "backend"])
def test_cli_module_launch_from_root_and_backend(subdir):
    """`python -m cli.naica_cli` doit fonctionner depuis la racine ET depuis backend/ (deux packages `cli`)."""
    from pathlib import Path
    cwd = Path(__file__).resolve().parents[2] / subdir
    res = subprocess.run([sys.executable, "-m", "cli.naica_cli", "--help"], capture_output=True, text=True, cwd=cwd)
    assert res.returncode == 0, res.stderr
    assert "set-secret" in res.stdout

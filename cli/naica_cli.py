"""
NAICA Command Line Interface (CLI) — Gestion sécurisée du coffre-fort (Vault).

Sécurité :
  - Les secrets ne sont JAMAIS passés en arguments de ligne de commande (pas d'historique shell).
  - La saisie se fait via invite masquée getpass().
  - Commande 'has-secret' booléenne (present / absent) sans fuite d'information.
  - Aucun affichage de fragments de clé ni de longueur dans les logs ou terminaux.
"""

import argparse
import getpass
import sys
from pathlib import Path

# Ajouter backend au PYTHONPATH
backend_dir = Path(__file__).resolve().parent.parent / "backend"
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

from config.vault import Vault, init_vault_interactive


def cmd_set_secret(args):
    """Enregistre un secret sans jamais l'exposer dans les arguments de processus ou l'historique."""
    key = args.key.strip()
    if not key:
        print("[-] Nom de clé invalide.")
        sys.exit(1)

    if sys.stdin.isatty():
        val1 = getpass.getpass(f"Valeur pour '{key}': ")
        val2 = getpass.getpass("Confirmation : ")
        if val1 != val2:
            print("[-] Les valeurs saisies ne correspondent pas.")
            sys.exit(1)
        value = val1
    else:
        # Entrée standard redirigée / tube
        value = sys.stdin.readline().rstrip("\r\n")

    if not value:
        print("[-] Secret vide refusé.")
        sys.exit(1)

    vault = Vault()
    secrets = vault.load_encrypted_vault() or {}
    secrets[key] = value
    vault.save_vault(secrets)
    print(f"[OK] Secret '{key}' enregistré avec succès dans le coffre.")


def cmd_has_secret(args):
    """Vérifie la présence d'un secret sans divulguer sa valeur, sa longueur ou ses caractères."""
    vault = Vault()
    secrets = vault.load_encrypted_vault() or {}
    key = args.key.strip()
    if key in secrets and secrets[key]:
        print("present")
        sys.exit(0)
    else:
        print("absent")
        sys.exit(1)


def cmd_get_secret(args):
    """Indique l'état d'un secret sans afficher de fragment ou de mot de passe."""
    vault = Vault()
    secrets = vault.load_encrypted_vault() or {}
    key = args.key.strip()
    if key in secrets and secrets[key]:
        print(f"[OK] Secret '{key}' configuré dans le coffre (état: présent).")
    else:
        print(f"[-] Secret '{key}' introuvable dans le coffre (état: absent).")
        sys.exit(1)


def cmd_list_secrets(args):
    """Liste les clés configurées sans exposer les longueurs ou contenus."""
    vault = Vault()
    secrets = vault.load_encrypted_vault() or {}
    print(f"Total clés dans le coffre : {len(secrets)}")
    for k in sorted(secrets.keys()):
        print(f"  • {k}")


def cmd_delete_secret(args):
    """Supprime une clé du coffre."""
    vault = Vault()
    secrets = vault.load_encrypted_vault() or {}
    key = args.key.strip()
    if key in secrets:
        del secrets[key]
        vault.save_vault(secrets)
        print(f"[OK] Secret '{key}' supprimé du coffre.")
    else:
        print(f"[-] Clé '{key}' introuvable dans le coffre.")
        sys.exit(1)


def cmd_init_vault(args):
    """Initialise de façon interactive le coffre et sa clé."""
    init_vault_interactive()


def main():
    parser = argparse.ArgumentParser(description="NAICA CLI — Gestion sécurisée du coffre et de la maintenance")
    subparsers = parser.add_subparsers(dest="command", help="Commande à exécuter")

    # set-secret (SANS argument de valeur pour éviter la fuite via argv / ps)
    p_set = subparsers.add_parser("set-secret", help="Ajouter ou modifier un secret (saisie masquée)")
    p_set.add_argument("key", help="Nom de la clé (ex: switch_pass, core_pass, glpi_app_token)")
    p_set.set_defaults(func=cmd_set_secret)

    # has-secret (sortie present / absent sans fuite)
    p_has = subparsers.add_parser("has-secret", help="Vérifier la présence d'un secret (sortie present / absent)")
    p_has.add_argument("key", help="Nom de la clé")
    p_has.set_defaults(func=cmd_has_secret)

    # get-secret
    p_get = subparsers.add_parser("get-secret", help="Vérifier l'état de configuration d'une clé")
    p_get.add_argument("key", help="Nom de la clé")
    p_get.set_defaults(func=cmd_get_secret)

    # list-secrets
    p_list = subparsers.add_parser("list-secrets", help="Lister les noms des clés présentes dans le coffre")
    p_list.set_defaults(func=cmd_list_secrets)

    # delete-secret
    p_del = subparsers.add_parser("delete-secret", help="Supprimer un secret du coffre")
    p_del.add_argument("key", help="Nom de la clé à supprimer")
    p_del.set_defaults(func=cmd_delete_secret)

    # init-vault
    p_init = subparsers.add_parser("init-vault", help="Initialisation ou mise à jour interactive du coffre")
    p_init.set_defaults(func=cmd_init_vault)

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        sys.exit(0)

    args.func(args)


if __name__ == "__main__":
    main()

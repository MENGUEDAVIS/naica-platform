import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import requests
from config.loader import load_settings
from config.vault import Vault

s = load_settings().raw().get("opennms", {})
user = s.get("username")
base = s.get("base_url")
api = s.get("api_path")

v = Vault()
secrets = v.load_encrypted_vault()
pwd = secrets.get("opennms_pass", "")

print(f"base_url : {base}")
print(f"api_path : {api}")
print(f"username : {user}")
print(f"opennms_pass dans le vault : {'OUI (' + str(len(pwd)) + ' caracteres)' if pwd else 'NON / VIDE'}")

# Test direct
url = f"{base}/{api.strip('/')}/nodes?limit=1"
try:
    r = requests.get(url, auth=(user, pwd), headers={"Accept": "application/json"}, timeout=10)
    print(f"\nTest GET {url}\n  -> HTTP {r.status_code}")
    if r.status_code == 200:
        print("  AUTH OK")
    elif r.status_code == 401:
        print("  AUTH ECHEC (identifiant ou mot de passe incorrect)")
except Exception as e:
    print("Erreur:", e)

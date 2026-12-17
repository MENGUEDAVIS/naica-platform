import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from config.loader import load_settings
from naica.analyze.cve_engine import _get_token

s = load_settings()
cid = s.get("cisco_psirt.client_id", "")
csec = s.get("cisco_psirt.client_secret", "")
print("client_id:", (cid[:8] + "...") if cid else "VIDE")
print("client_secret:", "configure" if csec else "VIDE")

if cid and csec:
    tok = _get_token(cid, csec)
    print("Token PSIRT:", "OBTENU OK" if tok else "ECHEC (identifiants invalides ou pas de reseau)")
else:
    print("Identifiants PSIRT manquants dans settings.yaml")

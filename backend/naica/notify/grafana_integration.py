"""
NAICA Grafana Integration helpers.
The real data exposure is done by api/server.py (SimpleJSON).
This module can be used to programmatically import the panel JSON or push annotations.
"""

import json
from pathlib import Path
from typing import Dict, Any

from config.loader import load_settings


def get_naica_panels() -> Dict[str, Any]:
    """Load the additional panels JSON."""
    p = Path("grafana/naica_panels.json")
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {"__comment": "Run the project generator or copy from spec"}


def print_import_instructions():
    print("""
Pour ajouter les panneaux NAICA à votre Grafana existant :

1. Allez dans le dashboard Grafana actuel (celui qui a déjà OpenNMS/Zabbix).
2. Cliquez "Add panel" → "Import" (ou éditez le JSON du dashboard).
3. Ajoutez les panels du fichier grafana/naica_panels.json (copier-coller les objets "panels").
4. **Datasource JSON API** :
   - URL : http://<naica-host>:8000   (IMPORTANT : <naica-host> doit être joignable DEPUIS LE SERVEUR GRAFANA, pas depuis votre navigateur !)
   - Access : Server (default)  ← Grafana fait les requêtes côté serveur
   - Si vous testez en dev sur votre machine : utilisez l'IP LAN du poste qui fait tourner NAICA (ex: http://10.68.0.XXX:8000), ou lancez un Grafana local pour tester avec localhost.
   - "localhost" dans Grafana = localhost du serveur Grafana (pas votre laptop).
5. Les métriques commencent par naica.*

Test rapide depuis le serveur Grafana :
  curl -v http://<naica-host>:8000/
  curl -v http://<naica-host>:8000/health

Si Bad Gateway :
- NAICA n'est pas lancé sur <naica-host> (python main.py)
- Firewall bloque le port 8000
- Mauvaise IP (localhost ne marche pas cross-machine)
- NAICA écoute sur 127.0.0.1 au lieu de 0.0.0.0 (dans le code c'est 0.0.0.0 par défaut)

Ou via l'API Grafana pour importer les panels.
""")


if __name__ == "__main__":
    print_import_instructions()

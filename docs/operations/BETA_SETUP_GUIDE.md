# NAICA — Guide de démarrage Bêta Opérateur

Ce guide s'adresse aux opérateurs réseau participant au programme bêta NAICA. Il permet de déployer la plateforme en **moins de 15 minutes**, de brancher vos outils existants (**Zabbix**, **PRTG**, **Ubiquiti UniFi Network v11.1.61**) en **lecture seule**, et de valider la corrélation d'incidents sur votre propre parc.

> **Garantie de sécurité bêta (Lecture seule par défaut)**
> - Les connecteurs **Zabbix**, **PRTG** et **UniFi Network** fonctionnent **strictement en lecture seule** : NAICA n'envoie aucune commande de modification, d'acquittement ou de redémarrage vers vos consoles.
> - Les données collectées sont stockées dans des tables dédiées (`external_inventory_items`, `external_alerts`) et **n'écrasent jamais** les mesures propres à NAICA.
> - Toute écriture de configuration sur équipement réseau est verrouillée par défaut (`NAICA_LIVE_CONFIG_APPLY_ENABLED=false`).

---

## 1. Prérequis & démarrage rapide (Docker Compose)

### Prérequis hôte

- Linux (Debian/Ubuntu/RHEL) ou Windows Server avec **Docker Engine ≥ 24** et **Docker Compose v2**.
- **4 vCPU / 8 Go RAM** recommandés (4 Go minimum pour un petit parc), **20 Go d'espace disque**.
- Connectivité réseau depuis l'hôte Docker vers :
  - votre serveur **Zabbix** (HTTPS/HTTP),
  - votre serveur **PRTG** (HTTPS/HTTP),
  - votre console **UniFi** locale (HTTPS) ou le **Site Manager Cloud** (`https://api.ui.com`, HTTPS sortant 443),
  - vos équipements réseau (ICMP/SNMP/SSH lecture seule si vous utilisez l'inventaire NAICA natif).

### Étape 1 — Préparer le fichier `.env`

À la racine du dépôt NAICA, créez un fichier `.env` (non versionné) avec des mots de passe forts :

```bash
cat <<'EOF' > .env
# --- Compte administrateur initial NAICA (obligatoire au premier démarrage) ---
# Fail-closed : sans ce secret fort, aucun compte admin n'est créé.
NAICA_BOOTSTRAP_ADMIN_PASSWORD=RemplacezParUnMotDePasseFort_2026!

# --- Base de données PostgreSQL 16 ---
NAICA_DB_BACKEND=postgres
NAICA_ALLOW_PROD_POSTGRES=true
NAICA_PG_DB=naica
NAICA_PG_USER=naica
NAICA_PG_PASSWORD=RemplacezParSecretPostgres32CaracteresMin

# --- Grafana (tableaux de bord Prometheus intégrés) ---
GRAFANA_ADMIN_PASSWORD=RemplacezParMotDePasseGrafanaFort!

# --- Ports hôte (valeurs par défaut de docker-compose.yml) ---
NAICA_UI_PORT=8095
NAICA_API_PORT=8005
NAICA_PROM_PORT=9091
NAICA_GRAFANA_PORT=3001
EOF
```

> **Astuce :** vérifiez que `NAICA_BOOTSTRAP_ADMIN_PASSWORD` est bien transmis au service `backend` si vous lancez un premier amorçage propre (ou configurez `ui.password: 'VAULT:bootstrap_admin_password'` dans `backend/config/settings.yaml`).

### Étape 2 — Préparer la configuration initiale

```bash
cp backend/config/settings.example.yaml backend/config/settings.yaml
```

### Étape 3 — Démarrer la pile NAICA

```bash
docker compose up -d --build
docker compose ps
```

Services attendus en état `Up (healthy)` :

| Service | Rôle | URL par défaut |
| :--- | :--- | :--- |
| `naica-frontend` | Interface web NAICA | `http://<serveur>:8095` |
| `naica-backend` | API FastAPI + collecteurs (localhost par défaut) | `http://127.0.0.1:8005` |
| `naica-postgres` | Base PostgreSQL 16 | interne (`127.0.0.1:5435`) |
| `naica-prometheus` | Métriques TSDB | `http://127.0.0.1:9091` |
| `naica-grafana` | Tableaux de bord pré-provisionnés | `http://<serveur>:3001` |

Vérification rapide de santé :

```bash
curl -s http://127.0.0.1:8005/api/health
```

Connectez-vous ensuite sur **`http://<serveur>:8095`** avec `admin` et votre `NAICA_BOOTSTRAP_ADMIN_PASSWORD`.

---

## 2. Configuration des connecteurs (Zabbix, PRTG, UniFi)

> **Bonnes pratiques secrets :** ne stockez jamais vos jetons en clair dans un fichier partagé. Utilisez soit le coffre chiffré NAICA (`VAULT:<clé>`, configuré via la page **Paramètres → Connecteurs externes**), soit des variables d'environnement dédiées dans `.env`. Tous les jetons sont automatiquement masqués (`[REDACTED]`) dans les logs et réponses API.

---

### 2.1 Connecteur Zabbix (JSON-RPC 2.0 — Lecture seule)

NAICA récupère la liste des hôtes (`host.get`) et les problèmes actifs (`problem.get`), mappe les sévérités Zabbix `0..5` vers `INFO..CRITIQUE`, et clôture automatiquement (`RESOLVED`) les problèmes résolus dans Zabbix.

#### A. Créer un jeton API lecture seule dans Zabbix (recommandé, Zabbix 6.4 / 7.x)

1. Dans Zabbix, créez un utilisateur dédié `naica_ro` rattaché à un rôle **lecture seule** sur vos groupes d'hôtes réseau.
2. Allez dans **Users → API tokens → Create API token** (ou dans le profil de `naica_ro`).
3. Copiez le jeton Bearer généré (affiché une seule fois).

#### B. Paramétrer dans NAICA

Option 1 — **Interface web** : ouvrez `/parametres` → onglet **Connecteurs externes** → **Zabbix**, renseignez l'URL et le jeton (stocké automatiquement dans le coffre `VAULT:zabbix_token`).

Option 2 — **`backend/config/settings.yaml`** :

```yaml
connectors:
  zabbix:
    enabled: true
    url: "https://zabbix.mon-domaine.local"   # /api_jsonrpc.php est ajouté automatiquement si absent
    token: "VAULT:zabbix_token"               # Recommandé : Bearer API token
    # Alternative login classique (si Zabbix < 6.4 sans API token) :
    # username: "naica_ro"
    # password: "VAULT:zabbix_password"
    verify_tls: true                          # Passer à false uniquement si certificat interne auto-signé
    timeout_seconds: 15
```

Option 3 — **Variables d'environnement** : `NAICA_ZABBIX_URL`, `NAICA_ZABBIX_TOKEN` (ou `NAICA_ZABBIX_USER` + `NAICA_ZABBIX_PASSWORD`).

#### C. Tester et synchroniser

Depuis `/parametres`, cliquez sur **Tester la connexion** puis **Synchroniser**, ou via API (avec cookie/token admin) :

```bash
curl -X POST http://127.0.0.1:8005/api/v1/connectors/zabbix/test
curl -X POST http://127.0.0.1:8005/api/v1/connectors/zabbix/sync
```

---

### 2.2 Connecteur PRTG Network Monitor (API REST — Lecture seule)

NAICA interroge `GET /api/status.json` pour le test et `GET /api/table.json` pour les capteurs en état **Down (5)** et **Warning (4)**, puis passe automatiquement en `RESOLVED` tout capteur revenu à la normale.

#### A. Créer un jeton API ou un compte lecture seule dans PRTG

- **Méthode recommandée (PRTG ≥ 23.x) — API Key (`apitoken`)** :
  1. Créez un utilisateur lecture seule (`naica_ro`).
  2. Dans **Setup → Account Settings → My Account → API Keys**, générez une nouvelle clé API.
- **Méthode alternative — `username` + `passhash`** :
  1. Dans **Setup → Account Settings → My Account**, cliquez sur **Show Passhash** pour le compte `naica_ro`.

#### B. Paramétrer dans NAICA

Option 1 — **Interface web** : `/parametres` → **Connecteurs externes** → **PRTG**.

Option 2 — **`backend/config/settings.yaml`** :

```yaml
connectors:
  prtg:
    enabled: true
    url: "https://prtg.mon-domaine.local"
    apitoken: "VAULT:prtg_token"              # Recommandé
    # Alternative passhash :
    # username: "naica_ro"
    # passhash: "VAULT:prtg_passhash"
    verify_tls: true
    timeout_seconds: 15
```

Option 3 — **Variables d'environnement** : `NAICA_PRTG_URL`, `NAICA_PRTG_TOKEN` (ou `NAICA_PRTG_USER` + `NAICA_PRTG_PASSHASH`).

#### C. Tester et synchroniser

```bash
curl -X POST http://127.0.0.1:8005/api/v1/connectors/prtg/test
curl -X POST http://127.0.0.1:8005/api/v1/connectors/prtg/sync
```

---

### 2.3 Connecteur Ubiquiti UniFi Network API v11.1.61 + Contournement Syslog

NAICA implémente l'API officielle **UniFi Network Integration API v11.1.61** (`developer.ui.com/network/v11.1.61`) authentifiée par l'en-tête **`X-API-Key`**, en supportant les **deux modes de déploiement officiels**.

#### A. Générer une clé API `X-API-Key`

- **Console locale (UDM Pro / SE / UXG / Cloud Key / UniFi OS Server)** :
  1. Connectez-vous à la console locale UniFi.
  2. Allez dans **Settings → Control Plane → Integrations** (ou **Network → Settings → Control Plane → Integrations**).
  3. Créez une clé API (`naica-ro`) et copiez la valeur générée.
- **Site Manager Cloud Proxy (`api.ui.com`)** :
  1. Connectez-vous sur `https://unifi.ui.com` → **API Keys** → générez une clé `X-API-Key`.
  2. Relevez votre **`console_id`** (identifiant de la console cible visible dans l'URL Site Manager ou via `GET https://api.ui.com/v1/hosts`).

#### B. Paramétrer dans `backend/config/settings.yaml` (ou `.env`)

**Mode 1 — Console locale (recommandé en LAN / VPN d'administration) :**

```yaml
connectors:
  unifi:
    enabled: true
    mode: "local"
    url: "https://192.168.1.1"                # NAICA complète automatiquement /proxy/network/integration/v1
    api_key: "VAULT:unifi_api_key"            # Envoyé via header X-API-Key
    verify_tls: false                         # Les consoles UniFi locales utilisent souvent un certificat auto-signé
    timeout: 10
    max_pages: 20
    include_clients: true                     # Inventaire clients connectés (borné)
    include_stats: true                       # CPU, RAM, uptime, heartbeat, débits uplink (statistics/latest)
    syslog_fallback_enabled: true             # Active le parseur syslog brut tolérant
```

**Mode 2 — Site Manager Cloud Proxy (consoles distantes sans VPN) :**

```yaml
connectors:
  unifi:
    enabled: true
    mode: "cloud"
    url: "https://api.ui.com"
    console_id: "<votre-console-id>"          # Appelle /v1/connector/consoles/{console_id}/proxy/network/integration/v1
    api_key: "VAULT:unifi_api_key"
    verify_tls: true
    timeout: 10
    max_pages: 20
    include_clients: true
    include_stats: true
    syslog_fallback_enabled: true
```

Variables d'environnement équivalentes (prioritaires sur `settings.yaml`) :

```bash
NAICA_UNIFI_MODE=local                        # ou "cloud"
NAICA_UNIFI_URL=https://192.168.1.1           # ou https://api.ui.com
NAICA_UNIFI_CONSOLE_ID=                       # obligatoire en mode cloud
NAICA_UNIFI_API_KEY=<votre-cle-X-API-Key>
```

#### C. Test rapide depuis le conteneur backend

```bash
docker exec -it naica-backend python -c "
from naica.connectors import unifi
print('Test:', unifi.test_connection())
print('Sync:', unifi.sync_unifi(actor='beta-op'))
"
```

#### D. Pourquoi NAICA utilise une stratégie API-first + Syslog brut (contournement du bug CEF Ubiquiti)

> **Constat terrain connu sur UniFi :** l'export SIEM/Syslog au format **CEF** des consoles Ubiquiti UniFi contient fréquemment des **clés CEF non conformes ou malformées** (clés propriétaires `UNIFI*` non standard, espaces non échappés dans les noms de clés, doubles `=`, absence de champs standards `dvc`/`src`). Les collecteurs SIEM stricts rejettent ces lignes ou perdent l'adresse IP source.

Pour garantir une détection fiable sans bricolage côté console, NAICA combine **deux couches complémentaires indépendantes du CEF** :

1. **Couche API-first (`source='unifi'`) — fiable et déterministe** :
   - Interroge directement `/sites`, `/sites/{id}/devices`, `/sites/{id}/devices/{id}/statistics/latest` et `/sites/{id}/clients`.
   - Génère automatiquement des alertes idempotentes dans `external_alerts` :
     - Équipement `OFFLINE` / `DISCONNECTED` / `ADOPTION_FAILED` → **`CRITIQUE`** (switch/gateway) ou **`HAUTE`** (borne Wi-Fi AP).
     - CPU ou RAM **≥ 90 %** → **`HAUTE`** (et **≥ 80 %** → **`MOYENNE`**).
     - **Heartbeat périmé (> 15 min)** → **`HAUTE`**.
   - **Auto-résolution** : dès qu'un équipement revient `ONLINE` avec des métriques normales, l'alerte `source='unifi'` repasse automatiquement à `RESOLVED`.
2. **Couche Syslog brut résilient (`source='unifi_syslog'`) — événements temps réel** :
   - Parse les logs syslog bruts **RFC 3164** et **RFC 5424** envoyés par les équipements UniFi, **y compris si un payload CEF cassé y est embarqué** (sans jamais lever d'erreur de parsing).
   - Extrait l'horodatage, l'hôte, l'IPv4 et classe automatiquement les événements critiques : `wan_failover` (`CRITIQUE`), `ids_ips_alert` (`CRITIQUE`/`HAUTE`), `link_down` (`CRITIQUE` sur uplink/SFP+, `HAUTE` sinon), `ap_disconnected` (`HAUTE`), `rogue_ap` (`HAUTE`), `auth_failure` (`MOYENNE`), `link_up` (`INFO`).
   - Recommandation console UniFi : dans **Settings → System → Integrations / Activity Logging (Syslog)**, activez le **Syslog standard** (RFC 3164/5424) plutôt que de vous reposer sur un parseur CEF strict.

---

## 3. Tester la corrélation d'incidents

NAICA corrèle automatiquement les alertes et inventaires externes avec votre parc mesuré (`devices`) par **adresse IP** puis par **nom d'hôte** (insensible à la casse, FQDN ou nom court).

### Scénario de validation rapide (5 minutes)

1. **Vérifier l'alignement d'au moins 2 équipements** :
   - Assurez-vous qu'un switch, firewall ou gateway présent dans Zabbix / PRTG / UniFi existe aussi dans l'inventaire NAICA avec la même IP de management (ou le même hostname).
2. **Lancer une synchronisation des connecteurs actifs** :
   - Zabbix, PRTG et UniFi.
   - Vérifiez que les compteurs `matched` (équipements corrélés) sont `> 0`.
3. **Consulter les alertes corrélées** :
   - Dans l'interface web : ouvrez **`/alertes`** et vérifiez l'affichage des alertes externes avec le site et l'équipement associés.
   - Via API :
     ```bash
     curl -s "http://127.0.0.1:8005/api/v1/connectors/external-alerts?status=OPEN" | python3 -m json.tool
     ```
     Filtrez par source si besoin (`?source=zabbix`, `?source=prtg`, `?source=unifi`, `?source=unifi_syslog`).
4. **Tester l'Agent d'Investigation lecture seule** :
   - Ouvrez **Assistant IA → Panneau d'investigation** (ou `POST /api/v1/investigate`) et saisissez l'IP ou le nom d'un équipement ayant une alerte active.
   - Vérifiez que le diagnostic remonte dans une vue unifiée :
     - l'état de joignabilité mesuré par NAICA (`MEASURED`),
     - les alertes externes corrélées (Zabbix / PRTG / UniFi),
     - le contexte topologique et l'absence de faux « vert » sur les sources périmées.
5. **Tester l'auto-résolution** :
   - Provoquez un petit test contrôlé (ex. débrancher une borne de test ou acquitter/résoudre un trigger de labo), relancez une synchro et confirmez que l'alerte passe bien en `RESOLVED`.

---

## 4. Envoyer votre retour opérateur bêta

Votre retour terrain est essentiel pour prioriser les ajustements avant la sortie générale. Merci de nous transmettre vos observations (Slack / e-mail / ticket GitHub) en utilisant le canevas ci-dessous.

> **Rappel confidentialité :** avant d'envoyer des extraits de logs ou captures, vérifiez qu'aucune IP publique sensible, mot de passe ou clé API n'apparaît (les logs NAICA expurgent déjà les secrets via `[REDACTED]`).

### Fiche retour bêta (à copier-coller)

```markdown
### Retour Bêta NAICA — [Votre nom / Organisation]
- **Date :** YYYY-MM-DD
- **Déploiement :** Docker Compose (Linux / Windows) — version image / commit
- **Taille du parc testé :** ~X switches, ~Y AP/gateways, ~Z sites

#### 1. Connecteurs testés
- [ ] **Zabbix** (version : ___, auth : Bearer / login) — Sync OK ? Temps : ___ s — Corrélés : X / Y
- [ ] **PRTG** (version : ___, auth : apitoken / passhash) — Sync OK ? Temps : ___ s — Corrélés : X / Y
- [ ] **UniFi Network** (version console : ___, mode : local / cloud) — Sync OK ? Temps : ___ s — Corrélés : X / Y
  - [ ] Contournement API-first testé (alertes offline/CPU/RAM/heartbeat)
  - [ ] Contournement Syslog brut testé (exemples de lignes non reconnues si applicable)

#### 2. Qualité de la corrélation d'incidents
- Les équipements Zabbix/PRTG/UniFi remontent-ils correctement sur les bons sites NAICA ? (Oui / Partiel / Non)
- Exemples de faux positifs ou d'alertes manquantes :
- Clarté des sévérités (`CRITIQUE` / `HAUTE` / `MOYENNE` / `INFO`) :

#### 3. Friction d'installation & points bloquants
- Étapes peu claires dans ce guide :
- Erreurs rencontrées (extraits `docker compose logs backend --tail=50`) :

#### 4. Top 3 des améliorations souhaitées pour la suite
1.
2.
3.
```

# NAICA — Connecteurs externes, fraîcheur multi-sources et console d'administration

Ce guide décrit l'architecture, le paramétrage et les garanties de sécurité des **11 connecteurs externes**, de la fraîcheur multi-sources, de la console d'administration (`/parametres`), ainsi que les points d'entrée de l'**Agent d'Investigation lecture seule** et de la **Sonde Paquet Temps Réel**.

---

## 1. Principes d'architecture et de vérité

1. **Lecture seule vers les outils tiers (NetBox, Zabbix, PRTG, OpenNMS, Wazuh, Elastic SIEM, Splunk)** : NAICA se positionne en couche d'assurance et de corrélation au-dessus de l'existant. Les données synchronisées sont stockées dans des tables dédiées (`external_inventory_items`, `external_alerts`) et **n'écrasent jamais** les faits mesurés par NAICA (`devices`, `interfaces`, `configs`). Seuls **GLPI** (bidirectionnel) et **Export SIEM Syslog/CEF** (sortant) émettent vers un outil tiers.
2. **Stockage chiffré des secrets (Vault)** : aucun jeton API, mot de passe ou `passhash` n'est enregistré en clair dans `settings.yaml` ni renvoyé par `GET /api/v1/settings` ou `GET /api/v1/connectors`. Toutes les clés secrètes sont enregistrées dans le coffre Fernet (`VAULT:<clé>`) et expurgées de tous les journaux et messages d'erreur (`sanitize_text`).
3. **Isolation en environnement de test** : sous `pytest`, tout appel réseau réel vers un outil externe est bloqué par défaut (sauf injection d'un client simulé ou variable `NAICA_ALLOW_TEST_NETWORK=1`).
4. **Contrôle d'accès par rôle et par vue** :
   - Lecture de la configuration, tests de connexion et synchronisations manuelles : **Administrateur uniquement** (`require_admin` + droit sur la vue `parametres`).
   - Consultation des alertes externes corrélées (`/api/v1/connectors/external-alerts`) et des écarts NetBox (`/api/v1/connectors/netbox-diff`) : accessible en lecture aux profils autorisés (`alertes` / `derive` / `parc` / `parametres`).

---

## 2. Les 11 connecteurs disponibles

| Connecteur | Protocole | Sens | Données collectées / émises | Clés Vault |
| :--- | :--- | :--- | :--- | :--- |
| **NetBox** | REST (`/api/status/`, `/api/dcim/*`, `/api/ipam/prefixes/`) | Lecture seule | Sites, équipements, préfixes IPAM ; réconciliation sans écrasement (`netbox-diff`) | `netbox_token` |
| **Zabbix** | JSON-RPC 2.0 (`apiinfo.version`, `host.get`, `problem.get`) | Lecture seule | Hôtes et problèmes actifs (sévérités `0..5` mappées vers `INFO`..`CRITIQUE`), résolution automatique des problèmes disparus | `zabbix_token` ou `zabbix_password` |
| **PRTG** | REST (`/api/status.json`, `/api/table.json`) | Lecture seule | Capteurs `Down` (5) et `Warning` (4), corrélation par IP/nom d'hôte, clôture automatique au retour à la normale | `prtg_token` ou `prtg_passhash` |
| **OpenNMS** | REST v2 / v1 (`/api/v2/alarms`, `/outages`, `/nodes`) | Lecture seule | Alarmes actives, pannes en cours (outages) et nœuds vers `external_alerts` et `external_inventory_items` (`source='opennms'`) | `opennms_pass` |
| **Wazuh** | API Manager REST (JWT via `POST /security/user/authenticate`) | Lecture seule | Inventaire des agents (`external_inventory_items`) et agents déconnectés ou en anomalie (`external_alerts`, `source='wazuh'`) | `wazuh_password` |
| **Elastic SIEM** | REST Elasticsearch (`_search`, `Authorization: ApiKey`) | Lecture seule | Alertes SIEM corrélées aux équipements NAICA dans `external_alerts` (`source='elastic_siem'`) | `elastic_api_key` |
| **Splunk** | REST Splunk (`Authorization: Bearer`) | Lecture seule | Alertes / résultats de recherches corrélés dans `external_alerts` (`source='splunk'`) | `splunk_token` |
| **Export SIEM Syslog/CEF** | Syslog CEF / RFC 5424 (UDP ou TCP) | **Sortant** | Export temps réel des alertes/événements NAICA vers QRadar, FortiSIEM, Graylog ou Microsoft Sentinel | — |
| **GLPI** | REST (`initSession`, `Ticket`, `ITILFollowup`, `killSession`) | **Bidirectionnel** | Création de tickets & suivis (sortant) + synchronisation retour des statuts GLPI `1..6` → `OPEN`/`IN_PROGRESS`/`RESOLVED`/`CLOSED` (entrant) | `glpi_app_token`, `glpi_user_token` |
| **NVD (CVE)** | REST API v2.0 (`services.nvd.nist.gov`) | Lecture seule (public) | Enrichissement CVE + scores CVSS v4.0/v3.1/v3.0, rate-limit `0.7 s` avec clé API ou `6.0 s` sans clé ; job planifiable `watch_nvd` (`daily 05:40`) | `nvd_api_key` (optionnelle) |
| **Annonces opérateurs** | RSS 2.0 / Atom XML (anti-XXE) / JSON Statuspage | Lecture seule | Maintenances programmées et incidents opérateurs importés de façon idempotente dans `operator_maintenances` | — |

### Endpoints API (`/api/v1/connectors`)

- `GET /api/v1/connectors` *(Admin)* : état agrégé des 11 connecteurs (`enabled`, `configured`, `last_run`, compteurs) sans aucun secret.
- `POST /api/v1/connectors/{name}/test` *(Admin)* : test de connexion en direct (`netbox`, `zabbix`, `prtg`, `opennms`, `wazuh`, `elastic_siem`, `splunk`, `syslog_cef`, `glpi`, `nvd`, `operator_feeds`).
- `POST /api/v1/connectors/{name}/sync` *(Admin)* : exécution immédiate de la synchronisation (ou d'un export Syslog/CEF) et journalisation dans `connector_sync_runs`.
- `GET /api/v1/connectors/external-alerts` *(Viewer)* : liste des alertes externes corrélées aux équipements NAICA (`?source=zabbix&status=OPEN`, supporte `zabbix`, `prtg`, `opennms`, `wazuh`, `elastic_siem`, `splunk`).
- `GET /api/v1/connectors/netbox-diff` *(Viewer)* : écarts de réconciliation NetBox ↔ NAICA (`only_in_netbox`, `only_in_naica`, `matched`, `site_mismatches`).
- `POST /api/v1/connectors/ollama/test` *(Admin)* : test de connectivité vers le serveur Ollama configuré et vérification de la présence du modèle.

---

## 3. Fraîcheur multi-sources

NAICA applique le principe **« une mesure périmée redevient Inconnue et n'est jamais affichée en vert »** à l'ensemble des sources de données, et plus uniquement au ping.

| Source | Clé de configuration | Seuil par défaut | Surcharge |
| :--- | :--- | :--- | :--- |
| Ping ICMP | `freshness.ping` | `600 s` (10 min) | Variable `NAICA_REACHABILITY_STALE_HOURS` ou `/parametres` |
| Collecte SNMP | `freshness.snmp` | `1800 s` (30 min) | `/parametres` |
| Configuration SSH | `freshness.config` | `86400 s` (24 h) | `/parametres` |
| API FortiGate | `freshness.fortigate_api` | `3600 s` (1 h) | `/parametres` |
| Veille CVE / Avis | `freshness.watch` | `172800 s` (48 h) | `/parametres` |
| Connecteurs externes | `freshness.connectors` | `3600 s` (1 h) | `/parametres` |

- Endpoint de lecture de la politique active : `GET /api/v1/freshness/policy`.
- Implémentation backend : [`backend/naica/status.py`](../../backend/naica/status.py) (`DEFAULT_FRESHNESS_SECONDS`, `freshness_policy`, `evaluate_freshness`).
- Implémentation frontend : [`frontend/lib/truth.ts`](../../frontend/lib/truth.ts) (`evaluateSourceFreshness`, `freshnessLabel`).

---

## 4. Console d'administration (`/parametres`)

L'écran **Paramètres** réservé aux administrateurs est organisé en **5 onglets** avec barre d'enregistrement persistante :

1. **Connecteurs externes** : configuration, secrets Vault, badges d'état et boutons **Tester la connexion** / **Synchroniser** pour les 11 connecteurs (NetBox, Zabbix, PRTG, OpenNMS, Wazuh, Elastic SIEM, Splunk, Export SIEM Syslog/CEF, GLPI bidirectionnel, NVD et Annonces opérateurs).
2. **Veille & Planification** : interrupteur général `watch.scheduler.enabled` (désactivé par défaut), activation individuelle des sources (`CISA KEV`, `FIRST EPSS`, `Fortinet CSAF`, `NVD`), cadences et planification de collecte.
3. **Fraîcheur des données** : réglage des seuils par source avec rappel de la règle tri-état et réinitialisation aux valeurs par défaut.
4. **Assistant IA** : indicateur **Mode LOCAL / DISTANT**, URL de base, présélections locales (`qwen2.5-coder:7b`, `llama3.1:8b`, `mistral:7b`), clé API Vault et bouton **Tester le modèle**.
5. **Collecte, FortiGate & Notifications** : intervalles de collecte, API FortiGate, SMTP et billetterie.

---

## 5. Agent d'Investigation lecture seule (`/api/v1/investigate`)

L'agent d'investigation ([`backend/naica/investigate/agent.py`](../../backend/naica/investigate/agent.py) et [`tools.py`](../../backend/naica/investigate/tools.py)) exécute un diagnostic déterministe multi-étapes **100 % lecture seule** sur un équipement, une IP ou un site :

- `GET /api/v1/investigate/tools` *(Viewer)* : métadonnées des **6 outils lecture seule** (`resolve_target`, `inspect_device_reachability`, `inspect_site_outage_rca`, `inspect_topology_context`, `inspect_alerts_and_maintenances`, `inspect_drifts_and_exposure`).
- `POST /api/v1/investigate` *(Viewer)* : exécute l'investigation bornée aux vues RBAC autorisées du compte courant (tout outil hors périmètre renvoie `RESTRICTED_BY_RBAC` sans fuite), avec un `proof_state` explicite par étape (`MEASURED | DEDUCED | DECLARED | UNKNOWN`) et une synthèse LLM optionnelle (`use_llm: true`, jamais autoritaire).
- Interface utilisateur : panneau dédié intégré dans la vue **Assistant IA** (`frontend/components/naica/investigation-panel.tsx`).

---

## 6. Sonde Paquet Temps Réel — Live Packet Probe (`/api/v1/topology/live-trace`)

La sonde temps réel ([`backend/naica/analyze/live_trace.py`](../../backend/naica/analyze/live_trace.py), routeur [`backend/api/path_trace_routes.py`](../../backend/api/path_trace_routes.py)) complète le tracé modélisé `GET /api/v1/topology/path-trace` :

- `POST /api/v1/topology/live-trace` *(Viewer, vues `cartographie` / `wan`)* : lance un `traceroute` / `tracert` lecture seule (validation stricte IP/hostname RFC, zéro injection shell) depuis le serveur NAICA ou un équipement réseau inventorié (`source_device_id`, SSH/Telnet lecture seule).
- Enrichit chaque saut avec l'inventaire NAICA (équipement, site, rôle, interface) et compare optionnellement (`compare_with_model: true`) le chemin mesuré en direct avec le chemin modélisé L2/L3/SD-WAN.
- Interface utilisateur : onglet temps réel dans **Tracé de chemin** (`/flux`, `frontend/components/naica/path-trace-view.tsx`).

---

## 7. Schéma de base de données et parité PostgreSQL

- **Migration `0022_connectors_v1`** ([`backend/naica/database/db.py`](../../backend/naica/database/db.py)) ajoute les tables `connector_sync_runs`, `external_inventory_items` et `external_alerts` ainsi que leurs index.
- Le manifeste de schéma [`backend/naica/persistence/schema_manifest.json`](../../backend/naica/persistence/schema_manifest.json) couvre intégralement les migrations `0001` à `0022` (incluant `0020_commissioning_v1`, `0021_change_execution_v1` et `0022_connectors_v1` — 79 tables, 27 clés étrangères, 0 anomalie de compilation DDL PostgreSQL).
- L'exécution des changements approuvés (CAB + retour arrière automatique Cisco IOS) est documentée dans [`docs/operations/change-execution.md`](./change-execution.md) et la bascule PostgreSQL 16 en production dans [`docs/operations/postgres-production-cutover.md`](./postgres-production-cutover.md).

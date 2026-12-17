# NAICA — Documentation Complète de la Plateforme

> **Plateforme** : NAICA v2 (*Network AI, Compliance & Assurance*)  
> **Référence de code** : HEAD `38a09eb`  
> **Périmètre de référence** : Infrastructure réseau multi-sites (référence CFAO Cameroun — 7 sites, switchs Cisco Catalyst IOS/IOS-XE, pare-feux FortiGate FortiOS, serveurs Windows/Linux)  
> **Dernière mise à jour** : 2 décembre 2026

---

## Table des matières

1. [Vision, Positionnement & Principes Fondateurs](#1-vision-positionnement--principes-fondateurs)
2. [Architecture Technique & Stack (PostgreSQL 16)](#2-architecture-technique--stack-postgresql-16)
3. [Modèle d'accès : Rôles, Profils (Personas) & Droits par vue](#3-modèle-daccès--rôles-profils-personas--droits-par-vue)
4. [Catalogue complet des écrans (pôle par pôle, écran par écran)](#4-catalogue-complet-des-écrans-pôle-par-pôle-écran-par-écran)
5. [Matrice d'avancement honnête par module](#5-matrice-davancement-honnête-par-module)
6. [Référence des guides opérationnels](#6-référence-des-guides-opérationnels)

---

## 1. Vision, Positionnement & Principes Fondateurs

### 1.1 Positionnement : couche d'assurance au-dessus de l'existant

**NAICA** est une plateforme souveraine d'**assurance réseau continue**, de **conformité**, de **cybersécurité opérationnelle** et d'**aide à la décision IT / Direction**.

Elle ne remplace pas les outils déjà en place (CMDB/IPAM, superviseurs, SIEM, billetterie) : elle se positionne comme **couche de vérité, de corrélation et d'assurance au-dessus de l'existant**.
- Les faits collectés directement sur le réseau (configurations SSH/Telnet Cisco, API REST FortiGate lecture seule, SNMP, sondes ICMP WAN, Syslog/Traps, NetFlow/IPFIX) constituent la base factuelle (`devices`, `interfaces`, `configs`, projections d'assurance).
- Les données importées depuis les outils tiers (NetBox, Zabbix, PRTG, OpenNMS, Wazuh, Elastic SIEM, Splunk) sont stockées dans des tables dédiées (`external_inventory_items`, `external_alerts`) et **n'écrasent jamais** les mesures directes de NAICA.

La plateforme s'organise autour de **5 questions métier** :
- **Opérer** (*Exploitation*) : que faut-il traiter maintenant, quelle est la cause probable d'une panne, comment tracer un flux ou exécuter un changement protégé ?
- **Connaître** (*Inventaire & topologie*) : quels sites, équipements, serveurs, sous-réseaux, adjacences L3/BGP et configurations existent réellement, et où sont les lacunes de visibilité ?
- **Assurer** (*Assurance*) : l'infrastructure est-elle résiliente, conforme (CIS, sécurité L2, politiques pare-feu), à l'abri des CVE applicables et dans ses marges de capacité/SLA ?
- **Veiller** (*Veille*) : quels bulletins de sécurité externes et maintenances opérateurs impactent concrètement le parc ?
- **Piloter** (*Pilotage*) : quelles décisions, arbitrages budgétaires et renouvellements matériels attendent le Responsable IT et la Direction ?

### 1.2 Les 4 états de preuve et la règle « Inconnu n'est jamais vert »

Chaque fait, indicateur ou étape d'investigation porte un **état de preuve explicite** :

| État de preuve | Code technique | Signification |
| :--- | :--- | :--- |
| **Mesuré** | `MEASURED` | Fait observé directement sur l'équipement ou le réseau (SSH/Telnet, API FortiGate, SNMP, sonde ICMP, traceroute temps réel). |
| **Déduit** | `DEDUCED` | Corrélation logique reproductible à partir de faits mesurés (ex. localisation de cause probable de panne, rattachement hôte→port via ARP/MAC, voisinage déduit de la RIB). |
| **Déclaré** | `DECLARED` | Donnée saisie manuellement ou issue d'un inventaire/annonce externe non encore vérifiée sur le réseau (ex. criticité métier, maintenance opérateur saisie, actif NetBox non collecté). |
| **Inconnu** | `UNKNOWN` | Donnée absente, équipement jamais mesuré ou mesure dépassant son seuil de fraîcheur. |

**Règle d'or — « Inconnu n'est jamais vert »** (`backend/naica/status.py`, `frontend/lib/truth.ts`, `frontend/lib/executive.ts`) :
- NAICA applique une sémantique **tri-état** (`UP` / `DOWN` / `UNKNOWN`).
- Une valeur `NULL`, une absence de mesure, un échec de collecte ou une mesure périmée ne sont **jamais** convertis en état sain (« en ligne », « conforme », « vert »).
- Aucune donnée n'est inventée silencieusement (aucun masque réseau `/24` supposé sans masque L3 observé, aucun budget ni échéance fabriqués dans les vues Direction, aucun flux NetFlow fictif si aucun paquet n'est reçu).

### 1.3 Fraîcheur multi-sources sur 6 sources

Une mesure dont l'âge dépasse le seuil de sa source passe à l'état **périmé** (`stale`) et redevient **Inconnu** pour la preuve de l'état courant. Les seuils par défaut (`DEFAULT_FRESHNESS_SECONDS` dans `backend/naica/status.py`, exposés par `GET /api/v1/freshness/policy`) couvrent **6 sources distinctes** :

| Source | Clé de configuration | Seuil par défaut | Surcharge |
| :--- | :--- | :---: | :--- |
| **Ping ICMP** | `freshness.ping` | `600 s` (10 min) | Variable `NAICA_REACHABILITY_STALE_HOURS` ou `/parametres` |
| **Collecte SNMP** | `freshness.snmp` | `1 800 s` (30 min) | `/parametres` (onglet *Fraîcheur des données*) |
| **Configuration SSH** | `freshness.config` | `86 400 s` (24 h) | `/parametres` |
| **API FortiGate** | `freshness.fortigate_api` | `3 600 s` (1 h) | `/parametres` |
| **Veille CVE / Avis** | `freshness.watch` | `172 800 s` (48 h) | `/parametres` |
| **Connecteurs externes** | `freshness.connectors` | `3 600 s` (1 h) | `/parametres` |

### 1.4 IA non autoritaire & souveraineté des données

- **Jamais source de vérité** : l'Assistant IA (RAG) et la synthèse LLM optionnelle de l'agent d'investigation ne créent ni ne modifient aucun état métier ; toutes les décisions de conformité, de panne et d'assurance reposent sur des moteurs déterministes.
- **Cloisonnement RBAC strict** : l'assistant et l'agent d'investigation ne lisent **que** les vues autorisées au compte courant (`readable_views` dans `backend/naica/access.py`). Un outil d'investigation dont la vue requise est refusée renvoie `RESTRICTED_BY_RBAC` sans aucune fuite de données.
- **Transparence de frontière de données** : l'interface indique explicitement si Ollama tourne en **Mode LOCAL** (données confinées sur l'hôte) ou en **Mode DISTANT**. L'IA peut être désactivée par politique de déploiement (`disabled_by_policy`) sans dégrader l'état `/ready` de la plateforme.

---

## 2. Architecture Technique & Stack (PostgreSQL 16)

### 2.1 Vue d'ensemble de l'architecture

```mermaid
flowchart TB
    subgraph Terrain ["Infrastructure & Outils Existants"]
        Cisco["Switchs Cisco Catalyst\nIOS / IOS-XE\nSSH / Telnet / SNMP / Syslog"]
        FGT["Pare-feux FortiGate\nAPI REST v2 (lecture seule)\nNetFlow v9 / IPFIX / Syslog"]
        SRV["Serveurs Windows & Linux\nICMP / SNMP HOST-RESOURCES-MIB"]
        Ext["Outils tiers (11 connecteurs)\nNetBox, Zabbix, PRTG, OpenNMS,\nWazuh, Elastic SIEM, Splunk,\nSyslog/CEF, GLPI, NVD, Flux opérateurs"]
    end

    subgraph Stack ["Pile Docker Production (docker-compose.prod.yml)"]
        FE["Frontend — Next.js 16.2 / React 19\nTailwind CSS 4 + Shadcn/Radix + Recharts\nPort 3000 (hôte 18095)"]
        BE["Backend — FastAPI / Uvicorn (Python)\nAPI REST /api/v1/* + RBAC + View Grants\nAssuranceOutboxWorker + Collecteurs\nPort 8000 (hôte 18405) + UDP NetFlow/Syslog"]
        PG[("PostgreSQL 16 (postgres:16-alpine)\nnaica-postgres · 79 tables · 27 FK\nMigrations 0001 à 0022")]
        Vault["Coffre Fernet (Vault)\nconfig/vault.yaml.enc + .vault_key"]
        Obs["Observabilité\nPrometheus (19091) + Grafana (13017)"]
        LLM["Ollama (Local ou Distant)\nAssistant RAG + synthèse optionnelle"]
    end

    Cisco --> BE
    FGT --> BE
    SRV --> BE
    Ext <--> BE
    FE <--> BE
    BE <--> PG
    BE --- Vault
    BE --> Obs
    BE <--> LLM
```

### 2.2 Backend (FastAPI & moteurs d'analyse)

- **Serveur HTTP (`backend/api/server.py`)** : FastAPI + Uvicorn, middleware de corrélation (`X-Request-ID`, `X-Correlation-ID`, `X-Response-Time-Ms`), compression `GZipMiddleware` (≥ 1 ko), CORS durci (`NAICA_ALLOWED_ORIGINS`, sans wildcard avec credentials).
- **Routeurs métier** : tous soumis au contrôle d'accès par vue (`Depends(enforce_view_access)`) :
  - `rest.py` (authentification, inventaire, sites, IPAM, WAN, pannes, alertes, incidents, CVE, conformité, FortiGate, veille, rapports, collectes, assistant, utilisateurs, paramètres, fraîcheur),
  - `executive_routes.py` (synthèse DSI, décisions, risques, renouvellement),
  - `assurance_routes.py`, `business_routes.py`, `commissioning_routes.py`, `watch_routes.py`,
  - `change_vault_routes.py` (Config Vault, CAB, exécution protégée & rollback Cisco IOS),
  - `path_trace_routes.py` (tracé modélisé L2/L3/SD-WAN + sonde paquet temps réel `live-trace`),
  - `netflow_intel_routes.py`, `topology_drift_routes.py`, `capacity_sla_routes.py`, `impact_routes.py`,
  - `hygiene_routes.py` (hygiène pare-feu FortiGate + sécurité L2), `realtime_events_routes.py` (Syslog / SNMP Traps), `server_snmp_routes.py`, `inventory_correction_routes.py`, `wifi_routes.py`,
  - `connectors_routes.py` (11 connecteurs externes + test Ollama), `investigate_routes.py` (agent d'investigation lecture seule sur 6 outils).
- **Runtime asynchrone** : `AssuranceOutboxWorker` (file transactionnelle `assurance_outbox` → projections matérialisées `site_assurance_projection`), sondes de santé publiques `/health` (liveness) et `/ready` (readiness : joignabilité DB, état des migrations, projections lisibles, santé du worker, statut du Vault sans divulgation, politique IA).

### 2.3 Persistance PostgreSQL 16 & parité schéma

- **Moteur de production** : **PostgreSQL 16** (`postgres:16-alpine`, conteneur `naica-postgres`, volume persistant `postgres-data`), activé par `NAICA_DB_BACKEND=postgres` et `NAICA_ALLOW_PROD_POSTGRES=true`.
- **Adaptateur de compatibilité (`backend/naica/database/pg_compat.py`)** : surcouche **psycopg v3** exposant `PgConnection`, `PgCursor`, `PgRow` et `translate_sqlite_sql()`. Il permet à l'ensemble des modules historiques NAICA d'exécuter leurs requêtes de façon transparente sur PostgreSQL (normalisation booléens/types, gestion des clés primaires et des séquences `id` à partir du manifeste de schéma).
- **Manifeste & migrations (`backend/naica/persistence/schema_manifest.json`)** :
  - Couvre intégralement les migrations **`0001` à `0022`** définies dans `backend/naica/database/db.py` (incluant `0020_commissioning_v1`, `0021_change_execution_v1` et `0022_connectors_v1`).
  - **79 tables** et **27 clés étrangères** validées sans anomalie de compilation DDL PostgreSQL.
- **Migration SQLite → PostgreSQL** :
  - `backend/scripts/migrate_sqlite_to_postgres.py` : transfert intégral, **réconciliation SHA-256 table par table**, validation des clés étrangères et resynchronisation des séquences `id`.
  - `scripts/prod-migrate-postgres.ps1` : orchestration complète sur serveur Windows Docker Desktop (mode `-DryRun`, vérification espace disque ≥ 3× `naica.db`, refus des mots de passe faibles, conservation intacte de `./data/naica.db` pour retour arrière < 2 min).
  - `scripts/pg-backup.ps1` : sauvegardes quotidiennes compressées (`pg_dump -Fc`) avec rétention glissante.
- **SQLite (mode WAL)** reste utilisé pour le développement local rapide et les suites de tests isolées.

### 2.4 Frontend (Next.js 16 / React 19)

- **Framework** : **Next.js `16.2.6`** (App Router), **React `19.2.3`**, **TypeScript 5** (vérification stricte).
- **UI & Visualisation** : **Tailwind CSS 4**, composants **Shadcn / Radix UI** (`@radix-ui/*`), **Lucide Icons**, **Recharts**, **@tanstack/react-table**, **Zustand**.
- **Tests frontend** : `npm run test:unit` (Node Test Runner sur 10 suites de tests unitaires couvrant vérité/fraîcheur, RBAC, vue DSI, veille, pannes, situations, contexte de page, mise en service).

### 2.5 Sécurité, Coffre Fernet (`Vault`) & Observabilité

- **Coffre chiffré Fernet** : `config/vault.yaml.enc` + clé maître `config/.vault_key` (permissions `0600`, hors Git). Tous les identifiants (équipements, FortiGate, SMTP, Ollama et les 16 secrets des connecteurs externes) sont référencés par pointeur `VAULT:<clé>` dans `config/settings.yaml`, jamais stockés en clair ni renvoyés par l'API, et expurgés des journaux d'erreurs.
- **CLI Vault sécurisée** : `set-secret` lit via `getpass` ou `stdin` (jamais en argument de ligne de commande), `has-secret` confirme la présence d'une clé sans divulguer sa valeur ni sa longueur, `list-secrets` n'affiche que les noms de clés.
- **Authentification & sessions** : suppression totale des mots de passe par défaut (`NAICA_BOOTSTRAP_ADMIN_PASSWORD` ≥ 12 caractères ou clé Vault `bootstrap_admin_password` exigée à l'initialisation ; sinon `BOOTSTRAP_ADMIN_SECRET_MISSING` et aucun compte créé). Cookie de session `naica_session` en `HttpOnly`, `SameSite=Lax`, `Secure` activable (`NAICA_COOKIE_SECURE=1`).
- **Prometheus, Grafana & Docker prod** :
  - `docker-compose.prod.yml` déploie `naica-postgres`, `naica-backend` (avec `cap_add: [NET_RAW]` pour les sondes ICMP non-root), `naica-frontend`, `naica-prometheus` et `naica-grafana`.
  - Le backend expose `/metrics` (Prometheus) et les endpoints SimpleJSON Grafana (`/search`, `/query`).
  - Ports hôte par défaut en production : Frontend `18095` → `3000`, Backend `18405` → `8000`, Prometheus `19091`, Grafana `13017`, NetFlow UDP `2055`/`12055`.

---

## 3. Modèle d'accès : Rôles, Profils (Personas) & Droits par vue

NAICA applique un modèle d'autorisation en **3 couches cumulatives** (`backend/naica/access.py`, miroir UX dans `frontend/lib/access.ts` et `frontend/lib/executive.ts`) :

1. **Couche 1 — Rôle RBAC (plafond d'action)** : `viewer`, `operator` ou `admin`. Il fixe le plafond d'écriture au niveau des dépendances FastAPI (`require_viewer`, `require_operator`, `require_admin`).
2. **Couche 2 — Profil fonctionnel (*Persona*)** : `dsi`, `it_manager`, `network_operator` ou `security_auditor`. Il détermine la page d'accueil dédiée, l'ordre de la navigation latérale et l'ensemble des vues autorisées par défaut.
3. **Couche 3 — Droits fins par compte (`view_grants`)** : surcharge granulaire par vue (`none`, `read`, `write`) sur les **38 vues** de la plateforme.

**Règles de sécurité clés** :
- **Refus par défaut** : dès qu'un compte possède un profil ou un `view_grant`, il passe en mode `restricted: true` ; toute route non rattachée à une vue autorisée est refusée (`403`).
- **Compatibilité historique** : un compte sans profil ni `view_grants` conserve l'accès complet non restreint (plafonné par son rôle RBAC).
- **Anti-auto-verrouillage** : un compte de rôle `admin` conserve systématiquement `utilisateurs: write`.
- **Requêtes POST en lecture seule (`READ_LIKE_POST`)** : poser une question à l'assistant, lancer une investigation guidée, générer un rapport, simuler une panne (`simulator/what-if`) ou lancer une sonde `topology/live-trace` ne requiert que le niveau `read` sur la vue correspondante.
- **Routes partagées (`SHARED`)** : `/health`, `/ready`, `/me` et `/freshness` sont toujours accessibles à tout compte authentifié.
- **Fiche équipement (`/device/[hostname]`)** : si le compte a `parc: write`, la fiche s'ouvre en mode **`actions`** (ping, collecte, console, édition/simulation). S'il ne dispose que de `preuves: read` (cas de `security_auditor`), elle s'ouvre en mode **`preuve`** (pièce consultable strictement en lecture seule, sans aucun bouton d'action).
- **Audit global de l'assistant** : requiert la lecture simultanée des 3 vues `parc`, `conformite` et `vulnerabilites` (`FULL_AUDIT_VIEWS`).

### 3.1 Synthèse des rôles et profils (Personas)

| Rôle / Profil | Type | Page d'accueil (`personaHome`) | Ordre de la barre latérale | Droits par défaut (sur 38 vues) | Parcours utilisateur type |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`admin`** *(sans profil restrictif)* | Rôle RBAC (plafond maximal) | `/` (*À traiter*) | Exploitation → Inventaire → Assurance → Veille → Pilotage + Plateforme + **Administration** | Accès complet (`write` sur toutes les vues ; `utilisateurs` jamais verrouillable). | Déploiement et mise en service (`/mise-en-service`), gestion des comptes et droits (`/utilisateurs`), configuration des 11 connecteurs, secrets Vault, fraîcheur et Ollama (`/parametres`), approbation finale CAB (`/changements`). |
| **`network_operator`** | Profil (*Persona*) — rôle typique `operator` | `/` (*À traiter*) | **Exploitation** → Inventaire & topologie → Assurance → Veille → Pilotage + Plateforme | **20 vues `write`**, **10 vues `read`**, **8 vues `none`** (pas d'accès à `utilisateurs`, `parametres`, `criticite`, `pilotage_it`, `synthese_audit`, `approbation_changements`, `mise_en_service`). | Traite la file quotidienne (`/`), diagnostique les situations et pannes (`/situations`, `/incidents`, `/pannes`), trace les flux (`/flux`), consulte l'inventaire et la topologie L2/L3 (`/sites`, `/parc`, `/ipam`, `/topologie-l3`), archive les configs (`/archives-config`), soumet et simule les changements (`/changements`), lance les collectes (`/collections`). |
| **`security_auditor`** | Profil (*Persona*) — rôle typique `viewer` | `/audit` (*Synthèse audit*) | **Assurance** → Veille → Pilotage → Inventaire & topologie → Exploitation + Plateforme | **0 vue `write`**, **17 vues `read`**, **21 vues `none`** (lecture seule stricte). | Ouvre `/audit` pour l'exposition globale, contrôle la conformité CIS (`/conformite`), les pare-feux FortiGate (`/fortigate`), la sécurité des ports L2 (`/securite-l2`), les CVE (`/vulnerabilites`) et bulletins (`/veille`), inspecte les fiches équipements en mode **preuve** (`preuves: read`) et exporte les rapports (`/rapports`). |
| **`it_manager`** | Profil (*Persona*) — rôle typique `operator` ou `admin` | `/pilotage` (*Pilotage Responsable IT*) | **Pilotage** → Assurance → Exploitation → Inventaire & topologie → Veille + Plateforme | **36 vues `write`** (inclut **`approbation_changements`** et `mise_en_service`), **1 vue `read`** (`parametres`), **1 vue `none`** (`utilisateurs`). | Priorise les actions de l'équipe sur `/pilotage`, approuve les demandes de changement CAB (`/changements`, 4-yeux), suit la capacité/SLA opérateurs (`/capacite`), la résilience (`/resilience`), le cycle de vie (`/cycle-de-vie`) et les rapports (`/rapports`). |
| **`dsi`** | Profil (*Persona*) — rôle typique `viewer` ou `operator` | `/direction` (*Synthèse Direction*) | Navigation courte **Direction** (*Pilotage*, *Décisions*, *Risques*, *Renouvellement*, *Sites*, *Rapports*) + bouton replié *Explorer les données techniques* | **1 vue `write`** (`criticite`), **3 vues `read`** (`direction`, `veille`, `rapports`), **34 vues `none`**. | Consulte les décisions `DECIDE / MONITOR / INFORM` et les trajectoires de risques sur `/direction`, déclare la criticité métier des sites et actifs (`/criticite`), suit la veille exécutif (`/veille`) et télécharge les synthèses (`/rapports`). |
| **`viewer`** *(sans profil)* | Rôle RBAC (plafond lecture seule) | `/` (*À traiter*) | Navigation standard (selon `view_grants` éventuels) | Lecture seule stricte sur toutes les routes `GET` et `READ_LIKE_POST` ; toute mutation `POST/PUT/DELETE` est bloquée (`403`) par le rôle. | Consultation transversale en lecture seule des tableaux de bord, cartographies, alertes, rapports et assistant IA sans possibilité de modifier la base ni de lancer de collecte. |

> **Note** : pour `dsi` et `it_manager`, accéder à `/` redirige automatiquement vers leur page d'accueil dédiée (`/direction` ou `/pilotage`), sauf si le paramètre `/?view=tech` est explicitement passé (ex. depuis la barre latérale).

### 3.2 Matrice complète des droits par défaut (38 vues × 4 profils)

Source de vérité : `VIEWS` et `PROFILE_DEFAULTS` dans [`backend/naica/access.py`](backend/naica/access.py).  
Légende : **W** = Lecture + écriture (`write`), **R** = Lecture seule (`read`), **—** = Aucun accès (`none`).

| Vue (`access.py`) | Libellé | Routes frontend principales | `dsi` | `it_manager` | `network_operator` | `security_auditor` |
| :--- | :--- | :--- | :-: | :-: | :-: | :-: |
| `a_traiter` | À traiter | `/` | — | **W** | **W** | — |
| `vue_ensemble` | Vue d'ensemble | `/` | — | **W** | **W** | — |
| `situations` | Situations | `/situations` | — | **W** | **W** | **R** |
| `incidents` | Incidents | `/incidents`, `/incidents/[id]` | — | **W** | **W** | — |
| `alertes` | Alertes | `/alertes` | — | **W** | **W** | **R** |
| `pannes` | Pannes & isolement | `/pannes` | — | **W** | **W** | — |
| `changements` | Demandes de changement | `/changements` | — | **W** | **W** | — |
| `approbation_changements` | Approbation des changements | `/changements` *(action Approuver)* | — | **W** | — | — |
| `cartographie` | Cartographie | `/sites`, `/sites/[site]` | — | **W** | **W** | — |
| `parc` | Parc / Inventaire | `/parc`, `/device/[hostname]`, `/wifi`, `/flux` | — | **W** | **W** | — |
| `preuves` | Preuves (fiche équipement en lecture) | `/device/[hostname]` *(mode preuve)* | — | **W** | — | **R** |
| `serveurs` | Serveurs | `/serveurs` | — | **W** | **W** | — |
| `ipam` | IPAM / Adressage | `/ipam` | — | **W** | **W** | — |
| `topologie_l3` | Topologie L3 & BGP | `/topologie-l3` | — | **W** | **W** | — |
| `archives_config` | Archive des configurations | `/archives-config` | — | **W** | **W** | — |
| `couverture` | Couverture & validation | `/couverture` | — | **W** | **R** | **R** |
| `synthese_audit` | Synthèse sécurité & conformité | `/audit` | — | **W** | — | **R** |
| `wan` | Météo WAN | `/wan` | — | **W** | **W** | — |
| `capacite` | Capacité | `/capacite` | — | **W** | **W** | — |
| `resilience` | Résilience | `/resilience` | — | **W** | **W** | **R** |
| `conformite` | Conformité | `/conformite`, `/conformite/policy/[id]`, `/standards` | — | **W** | **R** | **R** |
| `fortigate` | FortiGate | `/fortigate` | — | **W** | **R** | **R** |
| `politiques_pare_feu` | Politiques pare-feu | `/fortigate` *(hygiène pare-feu)* | — | **W** | **R** | **R** |
| `securite_l2` | Sécurité des ports (L2) | `/securite-l2` | — | **W** | **R** | **R** |
| `vulnerabilites` | Vulnérabilités | `/vulnerabilites` | — | **W** | **R** | **R** |
| `derive` | Dérive d'inventaire | `/derive` | — | **W** | **W** | — |
| `veille` | Veille externe | `/veille` | **R** | **W** | **R** | **R** |
| `maintenances` | Maintenances opérateurs | `/maintenances` | — | **W** | **W** | **R** |
| `pilotage_it` | Pilotage Responsable IT | `/pilotage` | — | **W** | — | — |
| `direction` | Pilotage DSI | `/direction` | **R** | **W** | **R** | **R** |
| `criticite` | Criticité métier | `/criticite` | **W** | **W** | — | **R** |
| `cycle_de_vie` | Cycle de vie | `/cycle-de-vie` | — | **W** | **R** | **R** |
| `rapports` | Rapports | `/rapports` | **R** | **W** | **R** | **R** |
| `mise_en_service` | Mise en service | `/mise-en-service` | — | **W** | — | — |
| `collectes` | Collectes | `/collections` | — | **W** | **W** | — |
| `assistant` | Assistant IA | `/assistant` + panneau latéral | — | **W** | **W** | — |
| `utilisateurs` | Utilisateurs | `/utilisateurs` | — | — | — | — |
| `parametres` | Paramètres | `/parametres` | — | **R** | — | — |

---

## 4. Catalogue complet des écrans (pôle par pôle, écran par écran)

La navigation principale (`frontend/components/naica/app-sidebar.tsx`) regroupe les écrans de `frontend/app/` en **5 pôles métier** complétés par **Plateforme** et **Administration** (43 routes App Router au total, incluant les fiches détaillées et pages annexes).

### 4.1 Pôle « Opérer » (Exploitation)

| Écran | Route | Description fonctionnelle & capacités réelles |
| :--- | :--- | :--- |
| **À traiter** | `/` | File de travail priorisée (*work queue*) rassemblant ce qui demande une action immédiate (pannes, alertes critiques, situations actives, changements en attente, dérives). Point d'entrée par défaut de l'exploitation. |
| **Situations** | `/situations` | Vue synthétique par site articulant **observations mesurées**, **contexte** (dont maintenances opérateurs), **évaluation** et **action proposée**. |
| **Incidents & pannes** | `/incidents`, `/incidents/[id]` | Corrélation d'incidents par site (site isolé, cœur, accès), chronologie détaillée par incident (`/incidents/[id]`), liaisons avec les tickets GLPI et actions de traitement. |
| **Alertes & Syslog** | `/alertes` | Événements critiques NAICA, acquittement/résolution, récepteur temps réel Syslog / SNMP Traps (démarrage/arrêt, règles d'escalade) et affichage des **alertes externes corrélées** (Zabbix, PRTG, OpenNMS, Wazuh, Elastic SIEM, Splunk via `/api/v1/connectors/external-alerts`). |
| **Demandes de changement** | `/changements` | Workflow CAB à 4 yeux (`DRAFT → DRY_RUN → APPROVED → EXECUTED`) : simulation préalable, séparation auteur/approbateur (`approbation_changements`), **exécution protégée** soumise aux verrous `NAICA_REQUIRE_APPROVED_CHANGE` et `NAICA_LIVE_CONFIG_APPLY_ENABLED`, sauvegarde et contrôle `show archive` préalables, **`configure terminal revert timer N`** avec vérification sur seconde session, `configure confirm` ou retour arrière automatique Cisco IOS (`configure revert now` / expiration du minuteur), et `write memory` explicite (non coché par défaut). |
| **Tracé de chemin & Flux** | `/flux` | Écran unifié en 3 volets : **(1) Sonde temps réel paquet réseau** (`POST /api/v1/topology/live-trace` — `traceroute`/`tracert` strictement lecture seule sans injection shell, depuis le serveur NAICA ou un équipement inventorié via SSH/Telnet, enrichi par l'inventaire NAICA et comparé au modèle), **(2) Modèle topologique L2/L3/SD-WAN** (`GET /api/v1/topology/path-trace` — tracé saut par saut avec preuves et encapsulation), **(3) NetFlow / IPFIX** (Top Talkers, applications, matrice de compatibilité ASIC, statut collecteur UDP 2055 et pack de configuration des exporteurs). |
| **Pannes & isolement** *(annexe RCA)* | `/pannes` | Localisation de la cause probable de panne (RCA), nœuds aval isolés, nœuds non vérifiés (`alive_despite_cut`), points uniques de défaillance et historique d'état par site. |

### 4.2 Pôle « Connaître » (Inventaire & topologie)

| Écran | Route | Description fonctionnelle & capacités réelles |
| :--- | :--- | :--- |
| **Sites** | `/sites`, `/sites/[site]` | Cartographie et état consolidé de chaque site (santé, fraîcheur, confiance, WAN, équipements, topologie locale et liens inter-sites). |
| **Équipements** | `/parc`, `/device/[hostname]`, `/wifi` | Inventaire complet des équipements réseau supervisés. La **fiche équipement** (`/device/[hostname]`) détaille identité, interfaces, VLANs, voisins, conformité, CVE, historique et onglet Édition/Simulation (en mode `actions` pour l'exploitation ou en mode `preuve` strictement lecture seule pour l'audit). La vue `/wifi` couvre l'infrastructure Wi-Fi et le budget PoE. |
| **Serveurs & Multi-NIC** | `/serveurs` | Supervision des serveurs (disponibilité ICMP, SNMP `HOST-RESOURCES-MIB` : CPU, RAM, disques, `sysName`), détection Multi-NIC et workflow de correction d'inventaire (promouvoir, fusionner NICs, archiver). |
| **Adressage IP & DHCP** | `/ipam` | Plan d'adressage consolidé (localisation IP → VLAN, switch, port, MAC par corrélation ARP/MAC/CDP/LLDP/OUI), suivi des scopes et baux DHCP, détection de conflits IP et audit DHCP Snooping. |
| **Topologie L3 & BGP** | `/topologie-l3` | Adjacences BGP/OSPF, domaines VRF/VDOM, rattachement physique port-à-port des next-hops, groupes HSRP/VRRP et matrices de sécurité inter-VLAN. |
| **Archive des configurations** | `/archives-config` | *Config Vault* : historique horodaté des configurations collectées, comparaison *diff* entre versions et export de restauration matérielle. |
| **Couverture & lacunes** | `/couverture` | Transparence totale sur ce que NAICA sait du réseau, ce qu'il ignore (`UNKNOWN`, sources manquantes ou périmées), couverture par module (`/api/v1/module-coverage`) et diagnostic des sessions de découverte en lecture seule. |

### 4.3 Pôle « Assurer » (Assurance)

| Écran | Route | Description fonctionnelle & capacités réelles |
| :--- | :--- | :--- |
| **Synthèse audit** | `/audit` | Page d'accueil dédiée du profil `security_auditor` : vue consolidée de l'exposition sécurité, conformité CIS, politiques pare-feu, durcissement L2 et accès direct aux preuves. |
| **Liaisons WAN** | `/wan` | Météo WAN temps réel (latence, gigue, perte de paquets), liens Underlay opérateurs, tunnels Overlay IPsec / SD-WAN et état de redondance. |
| **Capacité & SLA opérateurs** | `/capacite` | Prévision de saturation à 30/90 jours (ports switch, PoE, scopes DHCP, CPU/RAM), calcul de SLA opérateurs par lien vs cible contractuelle et génération de dossier de réclamation opérateur. |
| **Résilience & SPOF** | `/resilience` | Inventaire des points uniques de défaillance (SPOF) classés par criticité et simulateur **« What-If »** en lecture seule (impact d'une panne de switch ou d'une coupure de lien WAN/SD-WAN). |
| **Conformité CIS** | `/conformite`, `/conformite/policy/[id]`, `/standards` | Évaluation des familles de contrôles CIS, politiques NAICA détaillées par règle (`/conformite/policy/[id]`), preuves associées, traitements et référentiel de durcissement par type d'équipement (`/standards`). |
| **Politiques pare-feu** | `/fortigate` | Analyse d'hygiène des pare-feux FortiGate : règles trop permissives (`ANY→ANY`), règles temporaires, compteurs `hit_count` et détection des règles `0-hit` (jamais déclenchées si mesurées). |
| **Sécurité des ports (L2)** | `/securite-l2` | Audit de durcissement couche 2 sur les switchs : **Port-Security**, **BPDU Guard**, **DHCP Snooping**, **Storm-Control** et **802.1X**, avec identification des ports d'accès exposés. |
| **Vulnérabilités applicables** | `/vulnerabilites` | Croisement des versions OS mesurées avec les avis constructeurs (Cisco PSIRT, Fortinet) et la base NVD, en distinguant les CVE potentiellement vs confirmées applicables. |
| **Dérive** | `/derive` | Écarts entre l'inventaire déclaré, les snapshots précédents et ce que le réseau observe réellement — incluant les écarts de réconciliation **NetBox ↔ NAICA** (`/api/v1/connectors/netbox-diff`) ; toute proposition de correction reste validée par un humain. |

### 4.4 Pôle « Veiller » (Veille)

| Écran | Route | Description fonctionnelle & capacités réelles |
| :--- | :--- | :--- |
| **Bulletins de sécurité** | `/veille` | Ingestion et confrontation au parc des sources externes de veille : **CISA KEV**, **FIRST EPSS**, **Fortinet CSAF** et **NVD API v2.0** (applicabilité, pertinence, santé et fraîcheur d'ingestion). |
| **Maintenances opérateurs** | `/maintenances` | Suivi des maintenances et incidents opérateurs saisis manuellement ou importés de façon idempotente depuis les flux **RSS 2.0 / Atom XML (anti-XXE) / JSON Statuspage** configurés, corrélés aux situations et alertes. |

### 4.5 Pôle « Piloter » (Pilotage)

| Écran | Route | Description fonctionnelle & capacités réelles |
| :--- | :--- | :--- |
| **Pilotage Responsable IT** | `/pilotage` | Page d'accueil dédiée du profil `it_manager` : priorisation opérationnelle « Que traiter en priorité ? » avec descente directe de chaque indicateur jusqu'aux équipements et actions concernés. |
| **Synthèse Direction** | `/direction` | Page d'accueil dédiée du profil `dsi` : vue *decision-first* classant les sujets en **`À décider` (`DECIDE`)**, **`À surveiller` (`MONITOR`)** et **`Pour information` (`INFORM`)**, cartes de risques (disponibilité, cyber, dette technologique, conformité, résilience WAN, qualité de connaissance), priorités 30/90/365 jours, renouvellement et état par site. |
| **Criticité métier** | `/criticite` | Déclaration explicite de l'importance métier des sites et équipements (jamais déduite automatiquement du rôle technique), modifiable par la Direction (`dsi`) et le Responsable IT (`it_manager`). |
| **Renouvellement & cycle de vie** | `/cycle-de-vie` | Suivi EoL/EoS et plan de renouvellement du parc par site et par horizon (urgent, < 12 mois, planifié, à confirmer). |
| **Rapports** | `/rapports` | Génération et téléchargement de synthèses exécutives, analyses IA (si activées), météo des liens WAN et exports documentaires (`.docx`, Markdown, CSV). |

### 4.6 Transverse — Plateforme

| Écran | Route | Description fonctionnelle & capacités réelles |
| :--- | :--- | :--- |
| **Mise en service** | `/mise-en-service` | Parcours guidé d'initialisation d'une instance NAICA : déclaration des sites, opérateurs, identifiants chiffrés dans le Vault, première collecte et contrôle immédiat des lacunes de couverture. |
| **Collectes & planification** | `/collections` | Déclenchement manuel de collectes (avec verrou d'exclusion mutuelle), suivi du journal d'exécution en direct et état de la planification. |
| **Assistant IA & Panneau latéral** | `/assistant` + `AssistantPanel` (tous écrans) | **Page `/assistant`** : historique complet des échanges ancrés sur la base NAICA.<br>**Panneau latéral universel (`AssistantPanel`)** ouvrable depuis n'importe quel écran avec le contexte automatique de la page et du site sélectionné, offrant **2 onglets** :<br>1. **Question rapide** : question RAG bornée aux vues autorisées du compte.<br>2. **Investigation guidée** (`POST /api/v1/investigate`, `GET /api/v1/investigate/tools`) : agent déterministe **100 % lecture seule** exécutant jusqu'à **6 outils RBAC-isolés** avec état de preuve explicite par étape (`resolve_target`, `inspect_device_reachability`, `inspect_site_outage_rca`, `inspect_topology_context`, `inspect_alerts_and_maintenances`, `inspect_drifts_and_exposure`) et synthèse LLM optionnelle (`use_llm`, désactivée par défaut). |
| **Guide d'utilisation** | `/documentation` | Documentation intégrée accessible directement depuis l'interface (toujours visible quel que soit le profil). |

### 4.7 Administration & Authentification

| Écran | Route | Description fonctionnelle & capacités réelles |
| :--- | :--- | :--- |
| **Utilisateurs** | `/utilisateurs` | Gestion des comptes, attribution du rôle RBAC (`viewer` / `operator` / `admin`), du profil fonctionnel (*persona*) et des droits fins par vue (`view_grants`). Réservé au rôle `admin`. |
| **Paramètres & identifiants** | `/parametres` | Console d'administration unifiée en **5 onglets** (avec barre d'enregistrement persistante et stockage des secrets exclusivement dans le Vault Fernet) :<br>1. **Connecteurs externes** — **11 connecteurs** avec test en direct (`POST /api/v1/connectors/{name}/test`) et synchronisation (`POST /api/v1/connectors/{name}/sync`) : **NetBox** (lecture seule + `netbox-diff`), **Zabbix** (JSON-RPC 2.0), **PRTG** (REST), **OpenNMS** (REST v2/v1), **Wazuh** (SIEM/XDR JWT), **Elastic SIEM** (`_search` ApiKey), **Splunk** (REST Bearer), **Export Syslog/CEF** (sortant UDP/TCP RFC 5424/CEF vers QRadar/FortiSIEM/Graylog/Sentinel), **GLPI bidirectionnel** (création tickets/suivis + retour statuts `1..6`), **NVD** (API v2.0 CVE/CVSS), **Annonces opérateurs** (RSS 2.0 / Atom / JSON Statuspage).<br>2. **Veille & Planification** — interrupteur global `watch.scheduler.enabled` (désactivé par défaut), activation et cadence par source (`CISA KEV`, `FIRST EPSS`, `Fortinet CSAF`, `NVD`) et planification de collecte.<br>3. **Fraîcheur des données** — seuils configurables pour les 6 sources (`ping`, `snmp`, `config`, `fortigate_api`, `watch`, `connectors`) avec réinitialisation aux valeurs par défaut.<br>4. **Assistant IA** — indicateur **Mode LOCAL / DISTANT**, URL Ollama, présélections locales (`qwen2.5-coder:7b`, `llama3.1:8b`, `mistral:7b`), clé API Vault et bouton **Tester le modèle** (`POST /api/v1/connectors/ollama/test`).<br>5. **Collecte, FortiGate & Notifications** — intervalles de collecte, paramètres API FortiGate, SMTP et billetterie. |
| **Connexion** | `/login` | Écran d'authentification par session sécurisée (`HttpOnly`). |

---

## 5. Matrice d'avancement honnête par module

Conformément au principe de vérité de NAICA, cette matrice distingue strictement ce qui est **implémenté et vérifié par tests dans le code**, ce qui dépend encore d'une **validation ou d'une couverture terrain réelle**, et ce qui **reste à construire**.

| Domaine / Module | État du code & tests (implémenté et vérifié) | Couverture terrain / conditions réelles | Reste à construire (planifié) |
| :--- | :--- | :--- | :--- |
| **Persistance PostgreSQL 16 & migrations** | Implémenté et vérifié : `pg_compat.py`, `schema_manifest.json` (79 tables, 27 FK, migrations `0001`–`0022`), `migrate_sqlite_to_postgres.py` (SHA-256), kit PowerShell `prod-migrate-postgres.ps1` et `pg-backup.ps1`, pile `docker-compose.prod.yml`. | Bascule effective de production à exécuter en fenêtre de maintenance sur le serveur cible selon `postgres-production-cutover.md`. | — |
| **Accès RBAC, Personas & Droits par vue** | Implémenté et vérifié : 3 couches (`viewer`/`operator`/`admin` + 4 personas + 38 vues `view_grants`), refus par défaut, mode `preuve` sur fiche équipement, isolation RBAC de l'assistant et de l'agent d'investigation, tests backend & frontend. | Comptes nominatifs et affectation finale des profils à maintenir en exploitation. | Architecture **multi-organisation** (*multi-tenant* : isolation complète par locataire/organisation). |
| **Collecte, Inventaire & Topologie L2/L3/WAN** | Implémenté et vérifié : collecteurs Cisco SSH/Telnet, FortiGate API v2 lecture seule, SNMP, ICMP WAN, analyseurs L2 (CDP/LLDP/STP/PoE/Wi-Fi), L3 (BGP/OSPF/VRF/HSRP/inter-VLAN), IPAM/DHCP, dérive, couverture & lacunes. | Couverture terrain incomplète sur certains équipements non joignables (ex. switchs ou pare-feux sans snapshot récent, SNMP `HOST-RESOURCES-MIB` à généraliser sur l'ensemble des serveurs Windows/Linux, champs crypto IPsec / `hit_count` dépendants d'une collecte FortiGate fraîche). | — |
| **Tracé de chemin & NetFlow / IPFIX** | Implémenté et vérifié : modèle topologique L2/L3/SD-WAN (`/api/v1/topology/path-trace`), **sonde temps réel paquet réseau** lecture seule (`/api/v1/topology/live-trace`) avec comparaison au modèle, collecteur NetFlow/IPFIX UDP 2055 et pack de configuration exporteurs. | Déploiement effectif de la configuration d'export NetFlow/IPFIX sur les pare-feux FortiGate et switchs éligibles (Cat 9200L) encore dépendant du terrain. | — |
| **Changements CAB, Config Vault & Exécution Cisco IOS** | Implémenté et vérifié en tests : Config Vault, diff, workflow CAB 4-yeux (`DRAFT → DRY_RUN → APPROVED`), exécution protégée par verrous, prérequis `show archive`, `configure terminal revert timer N`, vérification seconde session, `configure confirm` / rollback auto. | **Validation terrain non effectuée** : aucun switch physique n'a été contacté pendant le développement. Les 5 scénarios de laboratoire décrits dans `docs/operations/change-execution.md` (changement bénin, commande invalide, coupure d'administration, absence d'archive, accès via rebond) **doivent être validés sur un switch de laboratoire avant toute activation en production**. | Extension de l'exécution protégée à d'autres constructeurs/OS si nécessaire. |
| **Connecteurs externes (11) & Console `/parametres`** | Implémenté et vérifié en tests (avec isolation réseau sous `pytest`) : NetBox, Zabbix, PRTG, OpenNMS, Wazuh, Elastic SIEM, Splunk, Export Syslog/CEF, GLPI bidirectionnel, NVD, Annonces opérateurs ; fraîcheur multi-sources sur 6 sources ; console `/parametres` à 5 onglets. | Activation, renseignement des secrets dans le Vault et validation en direct contre les instances réelles de production (SIEM, superviseurs, NetBox, GLPI) à mener lors de la mise en service par site. | — |
| **Assurance Sécurité, Conformité CIS, L2 & Veille** | Implémenté et vérifié : synthèse `/audit`, conformité CIS + `/standards`, hygiène FortiGate, 5 contrôles sécurité L2 (`/securite-l2`), CVE/PSIRT, veille CISA KEV / FIRST EPSS / Fortinet CSAF / NVD, maintenances opérateurs. | Remédiation terrain des écarts détectés (nettoyage règles pare-feu `ANY→ANY`, durcissement ports L2 et DHCP Snooping sur les switchs) à planifier via le processus CAB. | **Veille normative ANSSI / CIS automatisée** (suivi structuré des évolutions de référentiels et ré-évaluation automatique des baselines). |
| **Exploitation, Situations, Résilience, Capacité & Pilotage** | Implémenté et vérifié : file `/`, `/situations`, `/incidents`, `/pannes`, `/alertes` (Syslog/Traps + alertes externes), `/resilience` (SPOF + What-If), `/capacite` (prévisions + SLA opérateurs), `/pilotage` (Responsable IT), `/direction` (DSI), `/mise-en-service`. | Configuration des destinations Syslog sur les équipements terrain (`logging host`) et saisie/abonnement complet aux maintenances opérateurs nécessaires pour maximiser la corrélation temps réel. | **Banc de rejeu déterministe** (*replay harness*) permettant de rejouer des captures complètes d'incidents/collectes pour valider les régressions d'analyse de bout en bout. |
| **Assistant IA & Investigation guidée** | Implémenté et vérifié : `/assistant` + panneau latéral (`Question rapide` + `Investigation guidée` lecture seule sur 6 outils RBAC-isolés), test de connectivité Ollama, transparence LOCAL/DISTANT. | Qualité et latence des synthèses LLM dépendantes du serveur Ollama déployé sur site (l'investigation déterministe fonctionne intégralement sans LLM). | — |

---

## 6. Référence des guides opérationnels

Les procédures d'exploitation, de déploiement et de bascule sont maintenues dans `docs/operations/` :

### Guides principaux

| Guide | Objet |
| :--- | :--- |
| [`docs/operations/connectors-and-admin.md`](docs/operations/connectors-and-admin.md) | Architecture, sécurité Vault, endpoints API des connecteurs externes, politique de fraîcheur multi-sources (6 sources) et console d'administration (`/parametres`). |
| [`docs/operations/change-execution.md`](docs/operations/change-execution.md) | Parcours CAB 4-yeux, exécution protégée Cisco IOS (`configure terminal revert timer`), prérequis `archive`, limites du contrôle et protocole de validation en laboratoire avant production. |
| [`docs/operations/postgres-production-cutover.md`](docs/operations/postgres-production-cutover.md) | Kit et runbook complet de bascule SQLite → PostgreSQL 16 en production (`docker-compose.prod.yml`, `migrate_sqlite_to_postgres.py`, `prod-migrate-postgres.ps1`, `pg-backup.ps1`, procédure de retour arrière). |
| [`docs/operations/deployment.md`](docs/operations/deployment.md) | Architecture runtime, topologie des processus, variables d'environnement, coffre Fernet et durcissement de l'hôte. |

### Runbooks complémentaires

- [`docs/operations/CURRENT_PRODUCTION_STATE.md`](docs/operations/CURRENT_PRODUCTION_STATE.md) — État de durcissement production (ports, bootstrap admin sans mot de passe par défaut, cookies, Vault CLI, pipeline CI/CD).
- [`docs/operations/database-runbook.md`](docs/operations/database-runbook.md) — Exploitation, intégrité et maintenance de la base de données.
- [`docs/operations/live-validation-runbook.md`](docs/operations/live-validation-runbook.md) — Procédure de validation terrain en lecture seule.
- [`docs/operations/outage-localization.md`](docs/operations/outage-localization.md) — Fonctionnement et limites de l'analyse de localisation de panne (RCA).
- [`docs/operations/inventory-drift.md`](docs/operations/inventory-drift.md) — Suivi et traitement des dérives d'inventaire.
- [`docs/operations/retention-policy.md`](docs/operations/retention-policy.md) — Politique de rétention des données et historiques.

# NAICA v2 — Architecture technique

> Document d'architecture technique de référence (aligné sur HEAD décembre 2026). Présente
> l'architecture mise en place, les **choix technologiques**, les **packages cœur** et
> l'**utilité** de chaque composant dans le système d'information (SI) de CFAO Mobility Cameroun.

---

## 1. Problématique et principe directeur

Auditer et superviser un réseau LAN/WAN multi-sites (7 agences, ~76 équipements) **manuellement**
est lent, non reproductible et peu traçable. NAICA automatise le cycle **collecter → analyser →
noter → visualiser → investiguer → décider → corriger**, en continu.

Le principe directeur de la v2 est la **séparation nette entre la présentation et la logique**,
associée à une **vérité réseau déterministe et bornée par preuves** :
- un **frontend** (Next.js 16 / React 19) qui présente l'information en **5 pôles métier** sans
  recalculer la vérité ;
- un **backend** (FastAPI / Python) qui détient la collecte, les moteurs déterministes, les
  connecteurs externes, l'agent d'investigation lecture seule, le contrôle d'accès par vue et
  l'exécution CAB encadrée.

---

## 2. Vue d'ensemble

```
   Navigateur (DSI / Responsable IT / Opérateur / Auditeur Sécurité)
        │  HTTPS
        ▼
 ┌──────────────────────┐   /api (proxy même origine)   ┌──────────────────────────────────┐
 │   FRONTEND            │ ─────────────────────────────▶│   BACKEND (API + moteurs)        │
 │   Next.js 16 / React  │                               │   FastAPI (Python)               │
 │   5 pôles métier      │ ◀──────────── JSON ───────────│   /api/v1/*  +  /metrics         │
 └──────────────────────┘                               └───────────────┬──────────────────┘
                                                                        │
          ┌─────────────────────────┬──────────────────┬────────────────┼───────────────────┐
          ▼                         ▼                  ▼                ▼                   ▼
 ┌──────────────────┐      ┌──────────────┐   ┌────────────────┐  ┌──────────────┐   ┌──────────────┐
 │ PostgreSQL 16    │      │  Prometheus  │   │ Équipements    │  │ 11 Connect.  │   │  Ollama      │
 │ (pg_compat.py)   │      │  (TSDB)      │   │ Cisco/Fortinet │  │ NetBox/SIEM/ │   │  (IA / RAG)  │
 │ + repli SQLite   │      │  + Grafana   │   │ SSH/Tel/SNMP   │  │ GLPI/NVD/... │   │  optionnel   │
 └──────────────────┘      └──────────────┘   └────────────────┘  └──────────────┘   └──────────────┘
```

Cinq conteneurs orchestrés par Docker Compose : **`postgres`** (PostgreSQL 16), **`backend`**, **`frontend`**, **`prometheus`**, **`grafana`**.

---

## 3. Choix technologiques et composants clés

### 3.1 Frontend — Next.js 16 / React 19 / TypeScript / Tailwind

| Techno | Rôle | Pourquoi ce choix |
|---|---|---|
| **Next.js 16 / React 19** | Application web (SPA + rendu serveur) | Routage par fichiers, **proxy `/api` intégré** (zéro CORS), build **standalone** léger. |
| **TypeScript** | Typage statique | Contrat strict entre front et back (`lib/api.ts`, `lib/truth.ts`, `lib/access.ts`). |
| **Tailwind CSS v4 + shadcn/ui** | Style & composants | Design system cohérent, thème clair/sombre par variables OKLCH. |
| **Recharts** | Graphes | Visualisations réactives au thème (scores, sévérités, trafic, SLA WAN). |

**Organisation UX en 5 pôles métier** (`frontend/components/naica/app-sidebar.tsx`) :
1. **Exploitation (ACT)** : À traiter, Situations, Incidents & pannes, Alertes & Syslog, Demandes de changement (CAB), Tracé de chemin (modélisé + sonde paquet temps réel).
2. **Inventaire & topologie (KNOW)** : Sites, Équipements (façade interactive, fiche preuve lecture seule, console/édition), Serveurs & Multi-NIC, Adressage IP & DHCP, Topologie L3 & BGP, Archive des configurations, Couverture & lacunes.
3. **Assurance (ASSURE)** : Synthèse audit, Liaisons WAN, Capacité & SLA opérateurs, Résilience & SPOF, Conformité CIS, Politiques pare-feu, Sécurité des ports (L2), Vulnérabilités applicables, Dérive.
4. **Veille (WATCH)** : Bulletins de sécurité (PSIRT, KEV, EPSS, NVD), Maintenances opérateurs.
5. **Pilotage (DECIDE)** : Pilotage Responsable IT, Synthèse Direction, Criticité métier, Renouvellement & cycle de vie, Rapports.
(+ **Plateforme** : Mise en service, Collectes, Assistant IA & Agent d'investigation, Guide intégré ; **Administration** : Utilisateurs, Paramètres en 5 onglets).

### 3.2 Backend — FastAPI / Python

| Techno | Rôle | Pourquoi ce choix |
|---|---|---|
| **FastAPI** | API REST `/api/v1/*` | Performant (ASGI/Uvicorn), validation Pydantic, OpenAPI généré, injection RBAC (`require_viewer/operator/admin` + contrôle par vue `naica/access.py`). |
| **Python** | Moteur métier & collecte | Écosystème réseau/sécurité (Netmiko, pysnmp, psycopg, cryptography). |
| **Planificateur (`schedule`)** | Tâches récurrentes | Collecte auto, SNMP, veille CVE (`watch/scheduler.py`), sonde WAN, synchronisations connecteurs, rapports. |

### 3.3 Couche de données — PostgreSQL 16 + `pg_compat.py` + `schema_manifest.json`

NAICA utilise une architecture de persistance **hybride** :

| Besoin | Techno | Détails |
|---|---|---|
| **État & référentiel** (inventaire, configs, findings, CVE, alertes, incidents, situations, CAB, connecteurs, sessions, IPAM, RAG) | **PostgreSQL 16** (`postgres:16-alpine`) par défaut en Docker Compose + **repli SQLite WAL** (dev/tests) | Couche de compatibilité unifiée dans `backend/naica/database/pg_compat.py` (`PgConnection`, `PgCursor` sur `psycopg.ClientCursor`, traduction SQL transparente, resynchronisation des séquences `id`). |
| **Migrations versionnées** | `backend/naica/persistence/schema_manifest.json` + `migrate.py` | Couvre intégralement les migrations **`0001` à `0022`** (incluant `0020_commissioning_v1`, `0021_change_execution_v1` et `0022_connectors_v1` — **79 tables**, **27 clés étrangères**, 0 anomalie de compilation DDL PostgreSQL). |
| **Migration & sauvegardes prod** | `backend/scripts/migrate_sqlite_to_postgres.py`, `scripts/prod-migrate-postgres.ps1`, `scripts/pg-backup.ps1` | Migration avec vérification SHA-256 table par table, validation FK et retour arrière SQLite < 2 min (voir `docs/operations/postgres-production-cutover.md`). |
| **Métriques haute cadence** | **Prometheus (TSDB)** + **Grafana** | Le backend expose `/metrics` ; Prometheus conserve les séries temporelles (trafic, CPU/mémoire, latence WAN), Grafana les visualise. |

### 3.4 Nouveaux packages cœur (v2)

#### 1. Connecteurs externes — `backend/naica/connectors/`
Architecture modulaire (`base.py`) avec **isolation réseau sous `pytest`**, résolution Vault (`VAULT:<clé>`), masquage des secrets (`sanitize_text`), journalisation dans `connector_sync_runs` et stockage isolé (`external_inventory_items`, `external_alerts`) sans jamais écraser `devices` :
- `netbox.py` — DCIM/IPAM lecture seule + réconciliation `netbox-diff`
- `zabbix.py` — JSON-RPC 2.0 hôtes & problèmes actifs
- `prtg.py` — API REST capteurs Down/Warning
- `opennms.py` — API REST v2/v1 alarmes, pannes (outages) et nœuds
- `wazuh.py` — API Manager JWT, inventaire agents & agents déconnectés/anomalies
- `siem.py` — **Elastic SIEM** (API `_search` ApiKey), **Splunk** (REST Bearer) et **Export SIEM Syslog CEF / RFC 5424** (UDP/TCP)
- `operator_feeds.py` — Flux RSS 2.0 / Atom (anti-XXE) / JSON Statuspage vers `operator_maintenances`
- Complétés par **GLPI bidirectionnel** (`naica/operational/glpi_client.py`) et **NVD API v2.0** (`naica/watch/service.py`) → **11 connecteurs** pilotés via `/api/v1/connectors/*`.

#### 2. Agent d'investigation lecture seule — `backend/naica/investigate/`
- `tools.py` : registre de **6 outils strictement lecture seule** (`resolve_target`, `inspect_device_reachability`, `inspect_site_outage_rca`, `inspect_topology_context`, `inspect_alerts_and_maintenances`, `inspect_drifts_and_exposure`). Chaque outil contrôle `allowed` (vues RBAC) avant toute requête SQL, renvoie `RESTRICTED_BY_RBAC` si non autorisé, et porte un `proof_state` explicite (`MEASURED | DEDUCED | DECLARED | UNKNOWN`).
- `agent.py` : orchestration déterministe multi-étapes exposée sur `POST /api/v1/investigate` et `GET /api/v1/investigate/tools`, avec synthèse LLM optionnelle (`use_llm`, jamais source de vérité) et panneau dédié dans l'UI (`frontend/components/naica/investigation-panel.tsx`).

#### 3. Sonde paquet temps réel (Live Packet Probe) — `backend/naica/analyze/live_trace.py`
- Exposée sur `POST /api/v1/topology/live-trace` (complète `GET /api/v1/topology/path-trace`).
- Exécute un `traceroute` / `tracert` lecture seule (validation stricte IP/hostname RFC, zéro injection shell) depuis le serveur NAICA ou un équipement réseau inventorié (SSH/Telnet).
- Enrichit chaque saut avec l'inventaire NAICA (hostname, site, rôle, interface) et calcule le **diff avec le chemin modélisé** L2/L3/SD-WAN.

#### 4. Exécution CAB encadrée & rollback — `backend/naica/edit/guarded_apply.py`
- Relie le workflow d'approbation CAB (`change_manager.py`), les garde-fous (`guardrails.py` / `safety.py` — commandes destructrices bloquées, uplinks/trunks protégés) et l'exécuteur à worker unique (`executor.py`).
- Avant toute application : dry-run obligatoire, backup du running-config en base, exécution Netmiko (pivot supporté), **rollback automatique Cisco IOS** en cas d'échec ou de perte de joignabilité, re-collecte et journal d'audit complet (`edit_jobs` + `logs/edit_audit.log`). Voir `docs/operations/change-execution.md`.

### 3.5 Fraîcheur multi-sources — `backend/naica/status.py`

Principe d'honnêteté des preuves : **une mesure périmée redevient `Inconnue` et n'est jamais affichée en vert**.
- Centralisé dans `backend/naica/status.py` (`DEFAULT_FRESHNESS_SECONDS`, `freshness_policy`, `evaluate_freshness`) et reflété côté UI dans `frontend/lib/truth.ts` (`evaluateSourceFreshness`, `freshnessLabel`).
- Couvre **6 sources indépendantes** configurables dans `/parametres` et consultables via `GET /api/v1/freshness/policy` : `ping` (600 s), `snmp` (1800 s), `config` (86400 s), `fortigate_api` (3600 s), `watch` (172800 s), `connectors` (3600 s).

### 3.6 Contrôle d'accès RBAC par vue — `backend/naica/access.py`

Trois couches complémentaires appliquées sur l'ensemble des routeurs API :
1. **Rôle hiérarchique** (`viewer` / `operator` / `admin`) : plafond des droits de modification (`require_viewer`, `require_operator`, `require_admin`).
2. **Profil / Persona** (`dsi`, `it_manager`, `network_operator`, `security_auditor`) : jeu de vues autorisées par défaut (`PROFILE_DEFAULTS`).
3. **Droits granulaires par compte (`view_grants`)** : surcharge par vue (`none` / `read` / `write`) parmi les 38 vues déclarées dans `VIEWS`.

Tout compte doté d'un profil ou d'un `view_grant` est en mode **refus par défaut** (`ROUTE_VIEWS`) sur les routes API non autorisées, y compris dans la recherche, l'assistant IA et l'agent d'investigation.

### 3.7 Sécurité transversale & IA

- **Bootstrap administrateur sécurisé** : aucun mot de passe par défaut (`NAICA_BOOTSTRAP_ADMIN_PASSWORD` ou Vault `bootstrap_admin_password`, ≥ 12 car.).
- **Cookies de session durcis** (`HttpOnly`, `SameSite=Lax`, `Secure` via `NAICA_COOKIE_SECURE=1`) et mots de passe hachés `bcrypt` (repli PBKDF2).
- **Coffre Fernet (`config/.vault_key`)** : CLI `set-secret` masquée (`getpass`/`stdin`), `has-secret` à divulgation zéro, rédaction automatique des secrets (`naica/security/redaction.py`).
- **Ollama + RAG** : local ou distant selon `ollama.base_url`, informatif et non autoritaire ; jamais invoqué pour décider un état ou une applicabilité.

---

## 4. Pipeline de données (flux)

```
Inventaire → Collecte lecture seule (SSH/Telnet + pivot, SNMP, Ping, FortiOS REST, Sonde WAN, Live Packet Probe, 11 Connecteurs)
   → Persistance PostgreSQL 16 (pg_compat.py, migrations 0001–0022) + Prometheus (/metrics)
   → Normalisation (parseurs) → Network Truth : site assemblé, fraîcheur multi-sources (status.py),
     identité d'actif, conflits de preuves, lacunes, couverture, topologie L2/L3/SD-WAN
   → Évaluations de domaine : conformité (ISO/CIS/ANSSI + FortiOS), CVE (PSIRT/KEV/EPSS/NVD), lifecycle, renouvellement
   → Modèle opérationnel : événements (outbox) → alertes (NAICA + externes corrélées) → incidents / RCA → Situations & file « À traiter »
   → Diagnostic : Agent d'investigation lecture seule (6 outils, RBAC par vue) + Live Packet Probe (diff modèle/réel)
   → Aval : GLPI bidirectionnel · Export SIEM Syslog/CEF · Rapports par public · Grafana
   → Exécution : demande CAB → approbation → guarded_apply.py (dry-run, backup, rollback auto, audit) → vérification
   → IA (Ollama, RAG) : explique et synthétise en complément — n'écrit jamais un état
```

---

## 5. Conteneurisation & déploiement

| Service | Rôle | Ports local (`docker-compose.yml`) | Ports prod (`docker-compose.prod.yml`) |
|---|---|---|---|
| `naica-postgres` | PostgreSQL 16 (`postgres:16-alpine`, volume `postgres-data`) | `127.0.0.1:5435` | interne réseau Docker |
| `naica-backend` | FastAPI + collecteurs + planificateur (`cap_add: [NET_RAW]`) | `8005` + `2055/udp` | `18405` + `12055/udp` |
| `naica-frontend` | Next.js 16 standalone (proxy `/api` → `backend:8000`) | `8095` | `18095` |
| `naica-prometheus` | TSDB métriques (`prom/prometheus`) | `9091` | `19091` |
| `naica-grafana` | Tableaux de bord provisionnés | `3001` | `13017` |

---

*Documents liés : [README.md](README.md) · [ROADMAP.md](ROADMAP.md) · [docs/operations/connectors-and-admin.md](docs/operations/connectors-and-admin.md) · [docs/operations/postgres-production-cutover.md](docs/operations/postgres-production-cutover.md) · [docs/operations/CURRENT_PRODUCTION_STATE.md](docs/operations/CURRENT_PRODUCTION_STATE.md)*

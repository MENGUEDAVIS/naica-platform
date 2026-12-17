# NAICA — Feuille de route (décembre 2026)

> Mise à jour alignée sur HEAD (`38a09eb`). Récapitule les jalons **livrés** et les chantiers **restants** vers la cible « Enterprise Network Assurance & Intelligence Platform ».
>
> Architecture détaillée : **[ARCHITECTURE.md](ARCHITECTURE.md)** · État de production : **[docs/operations/CURRENT_PRODUCTION_STATE.md](docs/operations/CURRENT_PRODUCTION_STATE.md)**

---

## 1. Jalons livrés

| Domaine | État | Détails & composants clés |
|---|---|---|
| **Refonte UX en 5 pôles & RBAC par vue** | ✅ Livré | 5 pôles métier (*Exploitation*, *Inventaire & topologie*, *Assurance*, *Veille*, *Pilotage*), parcours de mise en service, Situations & file « À traiter », tableaux de bord Direction / Responsable IT, fiche équipement preuve lecture seule, RBAC 3 couches (`naica/access.py`) appliqué à tous les routeurs API, console `/parametres` en 5 onglets. |
| **Exécution CAB encadrée & rollback automatique** | ✅ Livré | Workflow d'approbation CAB (`change_manager.py`), dry-run obligatoire, garde-fous uplinks/commandes destructrices, backup running-config, exécution encadrée (`naica/edit/guarded_apply.py`), rollback automatique Cisco IOS, audit complet (`0021_change_execution_v1`, `docs/operations/change-execution.md`). |
| **11 connecteurs externes & veille sécurité** | ✅ Livré | **NetBox**, **Zabbix**, **PRTG**, **OpenNMS**, **GLPI bidirectionnel**, **NVD API v2.0**, **Annonces opérateurs** (RSS/Atom/Statuspage), **Wazuh**, **Elastic SIEM**, **Splunk**, **Export SIEM Syslog/CEF** (`naica/connectors/`, `0022_connectors_v1`) + veille CISA KEV / FIRST EPSS / Fortinet CSAF (`naica/watch/`). |
| **Fraîcheur multi-sources (règle tri-état)** | ✅ Livré | Politique centralisée (`naica/status.py`, `GET /api/v1/freshness/policy`, `frontend/lib/truth.ts`) sur 6 sources (`ping`, `snmp`, `config`, `fortigate_api`, `watch`, `connectors`) : une mesure périmée redevient `Inconnue` et n'est jamais affichée en vert. |
| **Agent d'Investigation lecture seule** | ✅ Livré | 6 outils déterministes 100 % lecture seule (`naica/investigate/tools.py`, `agent.py`), isolation stricte par vues RBAC (`RESTRICTED_BY_RBAC`), états de preuve explicites, synthèse LLM optionnelle (`POST /api/v1/investigate`) et panneau UI dédié (`investigation-panel.tsx`). |
| **Sonde Paquet Temps Réel (Live Packet Probe)** | ✅ Livré | `POST /api/v1/topology/live-trace` (`naica/analyze/live_trace.py`) : traceroute ICMP/SSH lecture seule depuis le serveur NAICA ou un équipement réseau, enrichi par l'inventaire NAICA et comparé au chemin modélisé L2/L3/SD-WAN. |
| **PostgreSQL 16 (bascule locale & kit production)** | ✅ Livré | PostgreSQL 16 par défaut sous Docker Compose, couche `naica/database/pg_compat.py` (`psycopg.ClientCursor`), manifeste `schema_manifest.json` (`0001`–`0022`, 79 tables, 27 FK), migration vérifiée SHA-256 (`migrate_sqlite_to_postgres.py`), kit production (`scripts/prod-migrate-postgres.ps1`, `scripts/pg-backup.ps1`, `docs/operations/postgres-production-cutover.md`). |

---

## 2. Chantiers planifiés (restants)

### Priorité 1 — Validation terrain & résilience opérationnelle

| # | Chantier | Objectif | Effort |
|---|---|---|---|
| **R1** | **Essai CAB en conditions réelles sur switch Cisco physique** | Exécuter un changement approuvé de bout en bout (dry-run → approbation CAB → `guarded_apply.py` → backup → vérification → test de rollback automatique) sur un switch physique en fenêtre de maintenance contrôlée et consigner le PV de recette. | S |
| **R2** | **Exécution de la bascule PostgreSQL 16 sur le serveur de production** | Appliquer le runbook `docs/operations/postgres-production-cutover.md` via `scripts/prod-migrate-postgres.ps1` (dry-run puis cutover) et planifier la tâche quotidienne `scripts/pg-backup.ps1`. | S |
| **R3** | **Banc de rejeu (Replay Bench)** | Capturer des scénarios réels anonymisés (collectes, pannes WAN/L2, dérives, alertes externes) et les rejouer de façon déterministe en CI pour garantir la non-régression des moteurs RCA, Situations et Investigation. | M |

### Priorité 2 — Gouvernance & passage à l'échelle

| # | Chantier | Objectif | Effort |
|---|---|---|---|
| **R4** | **Veille normative ANSSI / CIS** | Suivre automatiquement les révisions des benchmarks CIS et guides ANSSI dans `catalog/frameworks.yaml`, détecter les nouveaux contrôles et qualifier leur mesurabilité sur le parc réel. | M |
| **R5** | **Multi-organisation / Multi-tenant (PostgreSQL RLS)** | Introduire un cloisonnement strict par filiale/organisation (`org_id` + politiques Row-Level Security PostgreSQL 16) sur les tables d'inventaire, d'assurance, d'alertes et de RBAC. | L |

### Priorité 3 — Extensions fonctionnelles (long terme)

| # | Chantier | Objectif | Effort |
|---|---|---|---|
| **R6** | **Multi-constructeur étendu** | Parseurs et modèles d'identité additionnels (Aruba, Huawei, Ubiquiti) au-dessus du `netmodel` agnostique. | L |
| **R7** | **Terminal web enregistré & versioning Git des configs** | Console interactive `xterm.js` + WebSocket avec enregistrement de session audité ; dépôt Git interne des configurations pour l'historique long. | M/L |

---

*Hors périmètre maintenu : **NetFlow** (les switches du parc CFAO ne supportent pas l'export de flux ; le collecteur reste présent dans le code sans chantier associé).*

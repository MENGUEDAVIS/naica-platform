# NAICA — Network Assurance & Intelligence Platform (v2, décembre 2026)

**Assurance continue, intelligence réseau et remédiation contrôlée de l'infrastructure CFAO Mobility Cameroun (7 sites, ~76 équipements : switches Cisco, pare-feu FortiGate, serveurs).**

> Architecture technique : **[ARCHITECTURE.md](ARCHITECTURE.md)** · Feuille de route : **[ROADMAP.md](ROADMAP.md)** · Connecteurs & Admin : **[docs/operations/connectors-and-admin.md](docs/operations/connectors-and-admin.md)** · Déploiement & Bascule PostgreSQL : **[docs/operations/deployment.md](docs/operations/deployment.md)** · **[docs/operations/postgres-production-cutover.md](docs/operations/postgres-production-cutover.md)**

---

## Points clés de la plateforme

- **Vérité réseau déterministe & fraîcheur multi-sources** (`naica/status.py`) : toute conclusion provient de moteurs déterministes portant leur preuve (`MEASURED / DEDUCED / DECLARED / UNKNOWN`). Une mesure périmée (ping, SNMP, config, FortiGate API, veille, connecteurs) redevient **`Inconnue`** et n'est jamais affichée en vert.
- **Persistance PostgreSQL 16 + repli SQLite** : PostgreSQL 16 (`postgres:16-alpine`) par défaut sous Docker Compose, avec couche de compatibilité transparente (`naica/database/pg_compat.py`), manifeste de schéma versionné (`0001`–`0022`, 79 tables) et repli SQLite WAL en développement/tests.
- **Navigation métier en 5 pôles** : *Exploitation*, *Inventaire & topologie*, *Assurance*, *Veille*, *Pilotage* (+ *Plateforme* et *Administration* 5 onglets), adaptée au persona et filtrée par RBAC par vue (`naica/access.py`).
- **11 connecteurs externes** : **NetBox**, **Zabbix**, **PRTG**, **OpenNMS**, **GLPI bidirectionnel** (REST + retour de statut), **NVD API v2.0**, **Annonces opérateurs** (RSS/Atom/Statuspage), **Wazuh**, **Elastic SIEM**, **Splunk** et **Export SIEM Syslog/CEF** (UDP/TCP). Lecture seule vers les outils tiers (zéro écrasement de `devices`).
- **Agent d'Investigation lecture seule** (`/api/v1/investigate`) : 6 outils déterministes lecture seule bornés par les vues RBAC autorisées du compte courant, produisant un rapport structuré avec états de preuve et synthèse LLM optionnelle.
- **Sonde Paquet Temps Réel (Live Packet Probe)** (`/api/v1/topology/live-trace`) : `traceroute`/`tracert` lecture seule (depuis le serveur NAICA ou un équipement réseau via SSH/Telnet), enrichi par l'inventaire NAICA et comparé automatiquement au chemin modélisé L2/L3/SD-WAN.
- **Exécution CAB encadrée & rollback automatique** (`naica/edit/guarded_apply.py`) : seul chemin d'écriture vers les équipements — dry-run obligatoire, garde-fous (commandes destructrices refusées, uplinks protégés), approbation CAB, backup du running-config, file d'attente à worker unique, retour arrière automatique Cisco IOS et audit complet.
- **IA optionnelle (Ollama, locale ou distante)** : informative et non autoritaire (`GET /api/v1/ai/status`), secrets et configurations expurgés avant tout appel distant.

---

## Architecture synthétique

```
COLLECTE (lecture seule)        NETWORK TRUTH & PERSISTANCE      ASSURANCE & VEILLE             OPÉRATIONS & DÉCISION
SSH/Telnet + pivot (19 show)    PostgreSQL 16 (+ repli SQLite)   Conformité (12 politiques      Situations & file « À traiter »
SNMP, Ping, FortiOS REST        Parseurs CDP/LLDP/ARP/MAC/VLAN/  ISO/CIS/ANSSI + FortiOS)       Corrélation & RCA pannes
Sonde WAN, Live Packet Probe    trunk/route/FHRP/LACP/BGP        CVE (PSIRT, KEV, EPSS, NVD)    Agent d'investigation (RO)
11 connecteurs externes         Fraîcheur multi-sources          Lifecycle & renouvellement     Tickets GLPI bidirectionnels
(NetBox, Zabbix, PRTG, OpenNMS, Conflits, lacunes, couverture,   Maintenances opérateurs        Export SIEM Syslog/CEF
 Wazuh, Elastic, Splunk, ...)   IPAM, topologie L2/L3/SD-WAN                                    Rapports par public (DSI/IT/Audit)
                                                      ↓
                              EXÉCUTION CAB : dry-run → approbation → garde-fous → backup → apply → rollback auto → audit
                                                      ↓
                              IA (Ollama + RAG) : explique, résume, répond — ne décide jamais
```

---

## Démarrage rapide (Docker Compose — recommandé)

La pile complète embarque **5 conteneurs** : `naica-postgres` (PostgreSQL 16), `naica-backend` (FastAPI), `naica-frontend` (Next.js 16), `naica-prometheus` et `naica-grafana`.

```powershell
# Démarrer la pile complète (PostgreSQL 16 + Backend + Frontend + Prometheus + Grafana)
docker compose up -d

# Reconstruire après modification de code
docker compose up -d --build

# Suivre les journaux / arrêter
docker compose logs -f
docker compose down
```

| Service | URL par défaut (local) | Ports production (`docker-compose.prod.yml`) | Rôle |
|---|---|---|---|
| **Interface web (Next.js 16)** | `http://localhost:8095` | `18095` | UI principale 5 pôles (proxy `/api` même origine) |
| **API REST + `/metrics`** | `http://localhost:8005` | `18405` | API `/api/v1/*`, Swagger, Prometheus exporter |
| **PostgreSQL 16** | `127.0.0.1:5435` | interne (`naica-postgres`) | Base relationnelle principale (volume `postgres-data`) |
| **Prometheus** | `http://localhost:9091` | `19091` | Séries temporelles SNMP / WAN / santé |
| **Grafana** | `http://localhost:3001` | `13017` | Tableaux de bord provisionnés |

> Pour la production Windows + Docker Desktop et la bascule SQLite → PostgreSQL 16, consulter **[docs/operations/deployment.md](docs/operations/deployment.md)** et **[docs/operations/postgres-production-cutover.md](docs/operations/postgres-production-cutover.md)**.

### Développement local (sans Docker, repli SQLite)

```powershell
# Backend
cd backend
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
python scripts\init_naica.py
python main.py

# Frontend (autre terminal)
cd frontend
npm install
npm run dev
```

---

## Interface web — 5 pôles métier

| Pôle | Vues principales |
|---|---|
| **Exploitation (ACT)** | À traiter, Situations, Incidents & pannes, Alertes & Syslog, Demandes de changement (CAB), Tracé de chemin (modélisé + sonde temps réel) |
| **Inventaire & topologie (KNOW)** | Sites, Équipements (façade interactive, console/édition), Serveurs & Multi-NIC, Adressage IP & DHCP, Topologie L3 & BGP, Archive des configurations, Couverture & lacunes |
| **Assurance (ASSURE)** | Synthèse audit, Liaisons WAN, Capacité & SLA opérateurs, Résilience & SPOF, Conformité CIS, Politiques pare-feu, Sécurité des ports (L2), Vulnérabilités applicables, Dérive |
| **Veille (WATCH)** | Bulletins de sécurité (PSIRT, KEV, EPSS, NVD), Maintenances opérateurs |
| **Pilotage (DECIDE)** | Pilotage Responsable IT, Synthèse Direction, Criticité métier, Renouvellement & cycle de vie, Rapports |
| **Plateforme & Admin** | Mise en service, Collectes & planification, Assistant IA & Agent d'investigation, Guide intégré ; Utilisateurs (RBAC + vues), Paramètres (5 onglets) |

---

## Sécurité, RBAC & Vault

- **RBAC à 3 niveaux** (`backend/naica/access.py`) : rôle hiérarchique (`viewer` / `operator` / `admin`) + persona (`dsi`, `it_manager`, `network_operator`, `security_auditor`) + droits granulaires par vue (`none` / `read` / `write`). Refus par défaut sur toutes les routes protégées.
- **Bootstrap sécurisé** : aucun mot de passe par défaut. Le compte administrateur initial n'est créé que si `NAICA_BOOTSTRAP_ADMIN_PASSWORD` ou la clé Vault `bootstrap_admin_password` (≥ 12 caractères) est explicitement fournie.
- **Coffre Fernet (`config/.vault_key`)** : tous les secrets (équipements, SNMP, SMTP, GLPI, connecteurs, API) sont chiffrés et masqués dans les logs.

```powershell
python -m cli.naica_cli vault set-secret --key core_pass   # saisie masquée getpass (ou stdin)
python -m cli.naica_cli vault has-secret --key core_pass   # vérification zéro divulgation
python -m cli.naica_cli vault list-secrets                 # liste des clés uniquement
```

---

## Documentation de référence

| Document | Contenu |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Architecture technique, PostgreSQL 16 + `pg_compat.py`, packages, fraîcheur & RBAC |
| [ROADMAP.md](ROADMAP.md) | Jalons réalisés et chantiers restants |
| [docs/operations/connectors-and-admin.md](docs/operations/connectors-and-admin.md) | Les 11 connecteurs externes, fraîcheur multi-sources, Agent d'investigation, Sonde temps réel |
| [docs/operations/change-execution.md](docs/operations/change-execution.md) | Workflow CAB, exécution encadrée et retour arrière automatique Cisco IOS |
| [docs/operations/deployment.md](docs/operations/deployment.md) | Guide de déploiement Docker et exploitation |
| [docs/operations/postgres-production-cutover.md](docs/operations/postgres-production-cutover.md) | Kit et runbook de bascule PostgreSQL 16 en production (`scripts/prod-migrate-postgres.ps1`) |
| [docs/operations/CURRENT_PRODUCTION_STATE.md](docs/operations/CURRENT_PRODUCTION_STATE.md) | État opérationnel, posture de durcissement et kit PostgreSQL |

---

## Contexte

Projet de stage ingénieur 5e année TMSSR — CFAO Mobility Cameroun — 2026  
Concepteur & auditeur : Jerry Davis Ndjana Mengue

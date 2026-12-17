# NAICA — Guide complet de la barre de navigation Administrateur

> **Référence 100 % vérifiée sur le code source** — Commit `75acca9`  
> **Source d'autorité de la navigation** : `frontend/components/naica/app-sidebar.tsx`  
> **Périmètre** : Compte `admin` (non restreint) — **7 groupes**, **35 onglets** dans l'ordre exact affiché par la barre latérale.

---

## Comment fonctionne la barre latérale (RBAC & personas)

La visibilité des entrées de `AppSidebar` (`frontend/components/naica/app-sidebar.tsx`) combine trois couches contrôlées côté serveur par `backend/naica/access.py` et reflétées côté UI par `frontend/lib/access.ts` et `frontend/lib/executive.ts` :

1. **Rôle (`viewer` < `operator` < `admin`)** : plafond d'écriture appliqué par les dépendances FastAPI (`require_viewer`, `require_operator`, `require_admin`). Le groupe **Administration** n'est rendu dans la barre latérale **que si `getRole() === "admin"`**.
2. **Profil / Persona (`network_operator`, `security_auditor`, `it_manager`, `dsi`)** : réordonne les 5 pôles métier (`orderedGroupsFor()`), fixe la page d'accueil (`personaHome()`) et applique les droits par défaut (`PROFILE_DEFAULTS` sur 38 vues). Pour `dsi`, une navigation courte (« Direction ») masque les 5 pôles derrière le bouton dépliable *« Explorer les données techniques »*.
3. **Droits par vue (`view_grants`)** : surcharges par compte (`none` / `read` / `write`). Un compte **sans profil ni `view_grants`** (compte `admin` historique) est non restreint (`restricted: false`) et voit les **7 groupes et 35 onglets** ci-dessous. En outre, pour tout `admin`, la vue `utilisateurs` est toujours forcée en écriture (protection anti-verrouillage).

---

## Table des matières complète (7 groupes · 35 onglets)

| # | Groupe | Libellé exact (barre latérale) | Route URL | Rôle principal |
|---:|---|---|---|---|
| 1 | **Exploitation** | [À traiter](#1-à-traiter--) | `/` | File d'action immédiate, Infos clés et grille d'exploration |
| 2 | Exploitation | [Situations](#2-situations--situations) | `/situations` | Synthèse corrélée par site (observations, évaluation, action proposée) |
| 3 | Exploitation | [Incidents & pannes](#3-incidents--pannes--incidents) | `/incidents` | Corrélation d'incidents par site, RCA, impact topologique et tickets GLPI |
| 4 | Exploitation | [Alertes & Syslog](#4-alertes--syslog--alertes) | `/alertes` | Gestion du cycle de vie des alertes + collecteur temps réel Syslog/SNMP Traps |
| 5 | Exploitation | [Demandes de changement](#5-demandes-de-changement--changements) | `/changements` | Workflow CAB 4-yeux, simulation Dry-Run, rollback Cisco IOS et exécution protégée |
| 6 | Exploitation | [Tracé de chemin](#6-tracé-de-chemin--flux) | `/flux` | Sonde temps réel, tracé L2/L3 modélisé, débits NetFlow et compatibilité ASIC |
| 7 | **Inventaire & topologie** | [Sites](#7-sites--sites) | `/sites` | Cartographie multi-sites et espace d'assurance détaillé par site |
| 8 | Inventaire & topologie | [Équipements](#8-équipements--parc) | `/parc` | Inventaire complet du parc réseau, faceplate switch, trafic et console |
| 9 | Inventaire & topologie | [Serveurs & Multi-NIC](#9-serveurs--multi-nic--serveurs) | `/serveurs` | Supervision serveurs (ping, SNMP disques/CPU/RAM) et réconciliation Multi-NIC |
| 10 | Inventaire & topologie | [Adressage IP & DHCP](#10-adressage-ip--dhcp--ipam) | `/ipam` | Plan d'adressage IPAM, sous-réseaux, anomalies IP/MAC et suivi DHCP |
| 11 | Inventaire & topologie | [Topologie L3 & BGP](#11-topologie-l3--bgp--topologie-l3) | `/topologie-l3` | Adjacences BGP/OSPF, sécurité inter-VLAN, VRF/VDOM et résolution des next-hops |
| 12 | Inventaire & topologie | [Archive des configurations](#12-archive-des-configurations--archives-config) | `/archives-config` | Coffre de versions de configurations, diff unifié et export de restauration |
| 13 | Inventaire & topologie | [Couverture & lacunes](#13-couverture--lacunes--couverture) | `/couverture` | Couverture de connaissance, lacunes et sessions de découverte lecture seule |
| 14 | **Assurance** | [Synthèse audit](#14-synthèse-audit--audit) | `/audit` | Tableau de bord consolidé sécurité, hygiène pare-feu et durcissement L2 |
| 15 | Assurance | [Liaisons WAN](#15-liaisons-wan--wan) | `/wan` | Météo WAN active, gestion des liens opérateurs et intelligence SD-WAN/IPsec |
| 16 | Assurance | [Capacité & SLA opérateurs](#16-capacité--sla-opérateurs--capacite) | `/capacite` | Prévision capacitaire (ports, PoE, DHCP) et conformité SLA contractuelle |
| 17 | Assurance | [Résilience & SPOF](#17-résilience--spof--resilience) | `/resilience` | Simulation de panne (what-if switch/WAN) et détection des SPOF |
| 18 | Assurance | [Conformité CIS](#18-conformité-cis--conformite) | `/conformite` | Familles de contrôles, politiques NAICA, mappings référentiels et plans de traitement |
| 19 | Assurance | [Politiques pare-feu](#19-politiques-pare-feu--fortigate) | `/fortigate` | Hygiène des règles FortiGate, 0-hit, import manuel et historique des analyses |
| 20 | Assurance | [Sécurité des ports (L2)](#20-sécurité-des-ports-l2--securite-l2) | `/securite-l2` | Audit Port-Security, BPDU Guard, DHCP Snooping, Storm-Control, 802.1X et CLI IOS |
| 21 | Assurance | [Vulnérabilités applicables](#21-vulnérabilités-applicables--vulnerabilites) | `/vulnerabilites` | CVE actives (CVSS ≥ 7) corrélées avec Cisco PSIRT |
| 22 | Assurance | [Dérive](#22-dérive--derive) | `/derive` | Dérive de topologie/câblage L2/L3 et dérive d'inventaire gouvernée par humain |
| 23 | **Veille** | [Bulletins de sécurité](#23-bulletins-de-sécurité--veille) | `/veille` | Veille externe (CISA KEV, FIRST EPSS, Fortinet, NVD) confrontée au parc |
| 24 | Veille | [Maintenances opérateurs](#24-maintenances-opérateurs--maintenances) | `/maintenances` | Registre manuel et audité des maintenances opérateurs annoncées |
| 25 | **Pilotage** | [Pilotage Responsable IT](#25-pilotage-responsable-it--pilotage) | `/pilotage` | 5 indicateurs de priorisation avec drill-down direct sur les équipements |
| 26 | Pilotage | [Synthèse Direction](#26-synthèse-direction--direction) | `/direction` | Pilotage DSI : décisions, risques stratégiques, renouvellement et trajectoires |
| 27 | Pilotage | [Criticité métier](#27-criticité-métier--criticite) | `/criticite` | Déclaration auditée de l'importance métier des sites et équipements |
| 28 | Pilotage | [Renouvellement & cycle de vie](#28-renouvellement--cycle-de-vie--cycle-de-vie) | `/cycle-de-vie` | Plan de renouvellement pondéré sur 100 et tiroir d'intelligence actif complet |
| 29 | Pilotage | [Rapports](#29-rapports--rapports) | `/rapports` | Génération HTML/PDF par public, archives, météo WAN et synthèses IA |
| 30 | **Aide & IA** | [Assistant IA](#30-assistant-ia--assistant) | `/assistant` | Chat RAG ancré sur la base NAICA, audits globaux, panneau latéral et Investigation guidée |
| 31 | Aide & IA | [Guide d'utilisation](#31-guide-dutilisation--documentation) | `/documentation` | Documentation intégrée en 4 parties (46 sections), glossaire (16 termes) et onboarding |
| 32 | **Administration** | [Utilisateurs](#32-utilisateurs--utilisateurs) | `/utilisateurs` | Gestion des comptes, rôles RBAC, personas d'accueil et droits sur 38 vues |
| 33 | Administration | [Paramètres & connecteurs](#33-paramètres--connecteurs--parametres) | `/parametres` | Configuration globale (5 onglets), 11 connecteurs externes et 16 clés Vault Fernet |
| 34 | Administration | [Collectes & planification](#34-collectes--planification--collections) | `/collections` | Déclenchement manuel des collectes, journal temps réel, scan CVE et historique |
| 35 | Administration | [Mise en service](#35-mise-en-service--mise-en-service) | `/mise-en-service` | Checklist de déploiement en 5 étapes et déclaration des sites/opérateurs |

---

# Groupe 1 — Exploitation (6 onglets)

Le groupe **Exploitation** rassemble les écrans quotidiens d'action : file de travail priorisée, situations par site, incidents corrélés, alertes/Syslog, demandes de changement et diagnostic de chemin réseau.

---

## 1. À traiter — `/`

- **Libellé exact dans la barre latérale** : `À traiter` (icône `LayoutDashboard`, vue RBAC `vue_ensemble`)
- **Route URL** : `/` (ou `/?view=tech` pour les personas `dsi` et `it_manager` afin de contourner la redirection d'accueil)
- **Fichiers du code** :
  - Page Next.js : `frontend/app/page.tsx` (`OverviewPage`)
  - Composants React : `WorkQueueContent` (`frontend/components/naica/work-queue.tsx`), `PersonaRedirect` (`frontend/components/naica/executive.tsx`), `KpiCard` (`kpi-card.tsx`), `SituationCard` (`situations.tsx`), `StandardEmptyState` (`empty-state.tsx`), `useSiteFilter` (`site-context.tsx`), helpers `frontend/lib/situations.ts` et `frontend/lib/executive.ts`
  - Routes API appelées :
    - `GET /api/v1/work-queue` (lecture seule)
    - `GET /api/v1/health` (lecture seule)
  - Backend Python : `backend/api/rest.py` (`work_queue`), `backend/api/server.py` (`health`), `backend/naica/situations.py` (`build_work_queue`), `backend/naica/runtime.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Que dois-je traiter en priorité maintenant sur le réseau ? »*
  - Sert de cockpit d'entrée opérationnel dès l'ouverture de la session : regroupe les situations ouvertes, alertes non acquittées, changements en attente, équipements jamais collectés et un accès rapide à tous les pôles de la plateforme.
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `À traiter`, sous-titre `Ce qui demande une action maintenant`.
  - **Redirection par persona (`PersonaRedirect`)** : sur `/` sans `?view=tech`, redirige automatiquement `dsi` vers `/direction` (et `personaHome()` associe `it_manager` → `/pilotage`, `security_auditor` → `/audit`). Dans la barre latérale, le lien `/` est automatiquement réécrit en `/?view=tech` pour `dsi` et `it_manager`.
  - **Bandeau de couverture partielle** (conditionnel si `sources_failed` non vide) : `Données partielles : <sources> indisponible(s).`
  - **Section `Infos clés` (4 cartes KPI cliquables filtrées par `canSee`)** :
    1. `Situations ouvertes` → lien `/situations` (ton `danger` si > 0, filtré par le sélecteur de site global).
    2. `Alertes non acquittées` → lien `/alertes` (ton `danger` si alertes critiques > 0, `warning` si > 0, détail du nombre de critiques et sites).
    3. `Équipements suivis / en ligne` → lien `/parc` (`<online> / <total>` ou `—`, ton `warning` si hors ligne > 0, `success` si 100 % mesurés en ligne ; distingue explicitement `hors ligne` et `non mesuré(s)`).
    4. `Changements en attente` → lien `/changements` (compteur `DRAFT` + `DRY_RUN_OK`, ton `warning` si > 0, hint `À simuler ou approuver`).
  - **File d'action (5 blocs `<Block>` avec compteur et état vide `Rien à traiter.`)** :
    1. `Situations ouvertes (impact puis ancienneté)` : liste des `<SituationCard>` du périmètre/site sélectionné.
    2. `Alertes non acquittées par site` : liens `/alertes?site=<site>` avec nombre total et critiques.
    3. `Demandes de changement à simuler ou approuver` : liens `/changements` avec `#id`, titre et prochaine action (`Simuler (dry-run)` ou `Approuver (double validation)`).
    4. `Équipements jamais collectés` (top 15) : liens `/device/<hostname>` + site pour les équipements sans aucune configuration archivée.
    5. `Actions terrain ouvertes` (top 15) : tâches générées pour les équipements jamais collectés (`Collecter <hostname> (<site>) : aucune configuration jamais collectée`).
  - **Section `Explorer la plateforme` (grille 3 colonnes de 11 cartes `EXPLORE_MODULES`)** :
    - `Situations & incidents` (`/situations`), `Sites & cartographie` (`/sites`), `Équipements du parc` (`/parc`), `Serveurs & Multi-NIC` (`/serveurs`), `Sonde temps réel & flux` (`/flux`), `Liaisons WAN & résilience` (`/wan`), `Conformité CIS & pare-feu` (`/conformite`), `Vulnérabilités & veille` (`/vulnerabilites`), `Cycle de vie & renouvellement` (`/cycle-de-vie`), `Pilotage & rapports` (`/pilotage`), `Paramètres & connecteurs` (`/parametres`, carte `adminOnly: true`).
  - **Actions (lecture vs écriture)** : 100 % lecture seule et navigation.
  - **Règles de vérité & fraîcheur** : si `/api/v1/work-queue` échoue, affiche `StandardEmptyState` (*« Le service n'a pas répondu ; rien n'est affirmé. »*). Les équipements jamais mesurés ne sont jamais comptés en ligne ni sains.

---

## 2. Situations — `/situations`

- **Libellé exact dans la barre latérale** : `Situations` (icône `Siren`, vue RBAC `situations`)
- **Route URL** : `/situations`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/situations/page.tsx` (`SituationsPage`)
  - Composants React : `SituationsContent` et `SituationCard` (`frontend/components/naica/situations.tsx`), `StandardEmptyState` (`empty-state.tsx`), `useSiteFilter` (`site-context.tsx`), helpers `frontend/lib/situations.ts`
  - Routes API appelées : `GET /api/v1/situations` (lecture seule)
  - Backend Python : `backend/api/rest.py` (`situations_list`), `backend/naica/situations.py` (`build_situations`), `backend/naica/operational/queries.py`, `backend/naica/persistence/repositories/outage_tracker.py`, `backend/naica/commissioning.py` (`relevant_maintenances`)
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quelle est la situation consolidée de chaque site en difficulté et quelle est l'action recommandée ? »*
  - Évite de corréler manuellement alertes, incidents, pannes suivies et maintenances opérateurs lors d'une crise multi-sites.
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Situations`, sous-titre `Observations, contexte, évaluation et action proposée par site`.
  - **Bandeau de données partielles** si `sources_failed` non vide.
  - **Filtre** : filtrage automatique par le sélecteur de site global (`SiteContext`).
  - **Cartes `SituationCard` (triées par impact décroissant puis ancienneté)** :
    - En-tête : nom du site + badge d'impact (`Critique`, `Élevé`, `Modéré`, `À qualifier`).
    - Ligne de contexte : ancienneté (`Depuis <since | date inconnue>`) + compteurs `alerte(s) · incident(s) · panne(s) suivie(s)`.
    - Bloc `Observations` (max 8 affichées) : type (`incident`, `panne`, `alerte`), statut de preuve (`evidence`) et libellé.
    - Bloc `Évaluation` (`causeLabel`) : distingue strictement `Cause confirmée : …`, `Cause probable (non confirmée) : …` et `Cause non établie`.
    - Bloc `Veille` : rapprochement avec les maintenances opérateurs (`DECLARED` ou `NOT_EVALUATED`, avec rappel que la saisie est manuelle et ne prouve ni l'absence de maintenance ni la cause).
    - Encart `Action proposée` : recommandation déterministe calculée côté serveur.
  - **Pied de page** : lien direct vers `/incidents` (`Incidents & pannes`).
  - **Actions (lecture vs écriture)** : 100 % lecture seule.
  - **Règles de vérité** : une cause probable n'est jamais promue en cause confirmée ; une maintenance déclarée est explicitement qualifiée de « à rapprocher, ne prouve pas la cause ».

---

## 3. Incidents & pannes — `/incidents`

- **Libellé exact dans la barre latérale** : `Incidents & pannes` (icône `Siren`, vue RBAC `incidents`)
- **Routes URL** : `/incidents` (liste) et `/incidents/[id]` (fiche détaillée)
- **Fichiers du code** :
  - Pages Next.js : `frontend/app/incidents/page.tsx` (`IncidentsPage`), `frontend/app/incidents/[id]/page.tsx` (`IncidentDetailPage`)
  - Composants React : `IncidentsContent` & `EvaluationBanner` (`frontend/components/naica/incidents.tsx`), `IncidentDetail` & `ResolveIncidentModal` (`frontend/components/naica/incident-detail.tsx`), `TicketPanel` (`ticket-panel.tsx`), `ContextualExplainer` (`contextual-explainer.tsx`), `KpiCard`, `Modal`, `HelpHint`, `SeverityBadge`, `Timestamp`
  - Routes API appelées :
    - Lecture : `GET /api/v1/incidents?status=<active|resolved|all>&site=<site>`, `GET /api/v1/incidents/{id}`, `GET /api/v1/incidents/{id}/tickets`
    - Écriture / Action : `POST /api/v1/incidents/{id}/resolve` (`require_operator`), `POST /api/v1/incidents/{id}/explain` (`use_llm: true|false`), `POST /api/v1/incidents/{id}/tickets` (`require_operator`), `POST /api/v1/tickets/{ticket_id}/retry` (`require_operator`)
  - Backend Python : `backend/api/rest.py`, `backend/naica/operational/{queries,runner,service,explain,tickets}.py`, `backend/naica/status.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quels incidents corrélés touchent nos sites (isolement site, cœur, accès), quelle est leur cause racine, quel est leur rayon d'impact et quel ticket GLPI les suit ? »*
  - Sert au diagnostic d'incident de niveau 2/3, à la création/relance de tickets GLPI et à la clôture tracée.
- **Contenu intégral de l'écran** :
  - **Vue liste `/incidents`** (`Incidents` — `Corrélation par site (isolé / cœur / accès)`) :
    - `EvaluationBanner` : signale si le moteur d'évaluation n'a jamais tourné, a échoué ou est périmé (âge en minutes).
    - **4 KPIs** : `Incidents actifs`, `Sites impactés`, `Hors ligne (mesuré)`, `Résolus (historique)`.
    - **Filtres** : sélecteur statut (`Actifs`, `Résolus`, `Tous`), `<select>` site, compteur `N incident(s)`.
    - **Grille de cartes d'incidents** (liens vers `/incidents/{id}`) : badges `site`, `SeverityBadge`, `Corrélation confirmée` vs `Corrélation candidate`, `kind`, statut `OPEN`/`RESOLVED`, bloc cause racine (`confirmée` / `présumée à confirmer` / `en cours d'évaluation`), nb d'alertes liées, `llm_summary` optionnel, `Première détection`.
    - **État vide honnête** : distingue `total === 0` (« joignabilité non évaluable ») et `unknown > 0` (« N jamais mesuré(s) : leur état est inconnu, pas sain »).
  - **Fiche détail `/incidents/[id]`** :
    - En-tête : ID, liens `/sites/<site>` et `/device/<host>`, `SeverityBadge`, état corrélation + `HelpHint`, bouton écriture **`Résoudre l'incident`** (`operator`/`admin` si `OPEN`) et bandeau `Action attendue` (`Clôturer localement`).
    - **`TicketPanel` (GLPI Mail-to-Ticket)** : affiche le destinataire configuré, les tickets existants (référence NAICA, état `Envoyé` / `Envoi simulé` / `Échec d'envoi`), boutons **`Créer un ticket GLPI`** / **`+ Créer un ticket supplémentaire`** et **`Relancer l'envoi`** (si `FAILED`).
    - Métadonnées : Ouverture, Dernière mise à jour, Résolution, Score de priorité (`/100`).
    - **Analyse de Cause Racine & Corrélation** + **`ContextualExplainer`** (`Synthèse & Diagnostic de l'Incident`, mode déterministe par défaut et bouton `Approfondir avec l'IA`).
    - **Périmètre d'Impact Topologique en 3 Tiers** : Tier 1 `Impacts Observés (Panne mesurée)`, Tier 2 `Impacts déduits (isolement topologique)`, Tier 3 `Impacts Potentiels (Dégradation possible)`.
    - **Alertes Opérationnelles Corrélées** (liens `/alertes?search=<alert_id>`) et **Chronologie de Preuves Déterministes (Timeline)**.
    - **Modale `ResolveIncidentModal`** : choix du motif (`manual_resolution`, `fixed`, `condition_cleared`, `false_positive`, `mitigated`) + note d'intervention.

---

## 4. Alertes & Syslog — `/alertes`

- **Libellé exact dans la barre latérale** : `Alertes & Syslog` (icône `Bell`, vue RBAC `alertes`)
- **Route URL** : `/alertes`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/alertes/page.tsx` (`AlertesPage`)
  - Composants React : `AlertsContent` (`frontend/components/naica/alerts.tsx`, incluant `AlertDetailDrawer`, `SuppressModal`, `ResolveModal`), `RealtimeEventsView` (`frontend/components/naica/realtime-events.tsx`), `TicketPanel`, `ContextualExplainer`, `EvaluationBanner`, `DataTable`, `KpiCard`
  - Routes API appelées :
    - Onglet Alertes (lecture) : `GET /api/v1/alerts`, `GET /api/v1/alerts/{id}`, `GET /api/v1/alerts/{id}/tickets`
    - Onglet Alertes (écriture `require_operator`) : `POST /api/v1/alerts/{id}/ack`, `POST /api/v1/alerts/ack-all`, `POST /api/v1/alerts/{id}/suppress`, `POST /api/v1/alerts/{id}/resolve`, `POST /api/v1/alerts/{id}/reopen`, `POST /api/v1/alerts/{id}/explain`, `POST /api/v1/alerts/{id}/tickets`, `POST /api/v1/tickets/{ticket_id}/retry`
    - Onglet Syslog/SNMP (lecture) : `GET /api/v1/events/realtime/summary`, `GET /api/v1/events/realtime?limit=200`
    - Onglet Syslog/SNMP (écriture `require_operator`) : `POST /api/v1/events/realtime/listener/start`, `POST /api/v1/events/realtime/listener/stop`, `POST /api/v1/events/realtime/ingest`
  - Backend Python : `backend/api/rest.py`, `backend/api/realtime_events_routes.py`, `backend/naica/operational/{queries,service,explain,tickets}.py`, `backend/naica/collect/event_receiver.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quelles alertes nécessitent un acquittement, une mise en sourdine ou un ticket, et quels événements Syslog/SNMP Traps arrivent en temps réel ? »*
  - Centralise le triage NOC et la réception temps réel des traps/logs réseau (boucles STP, link flaps, DHCP rogue, attaques auth, tunnels IPsec).
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Alertes`, sous-titre `Événements critiques et acquittement`.
  - **2 sous-onglets** :
    1. **`Alertes`** (défaut) :
       - `EvaluationBanner` + filtres : statut (`Actives`, `Acquittées`, `En sourdine`, `Résolues`, `Toutes`), priorité (`CRITIQUE`, `HAUTE`, `MOYENNE`, `BASSE`), site, recherche texte locale, bouton **`Tout acquitter`** (`operator`/`admin` avec confirmation).
       - Tableau trié par `priority_score` décroissant (7 colonnes : `Priorité`, `Score /100`, `Alerte & Motif`, `Équipement & Site`, `Statut`, `Date`, `Actions` : ouvrir tiroir + `Ack`).
       - **Tiroir latéral `AlertDetailDrawer`** : en-tête (`#id`, statut, `SeverityBadge`, score), bloc `Décision d'Éligibilité & Contexte Opérationnel` (liens site/équipement, `Fraîcheur preuve` + `HelpHint`, occurrences, source), encart mise en sourdine, lien vers l'incident canonique (`/incidents/<id>`), `ContextualExplainer`, `Rayon d'Impact & Dépendances` (tiers `observed`/`inferred`/`possible`), `Preuve Technique & Observation` (JSON brut), `Journal d'Audit Opérationnel` immuable, `TicketPanel`, et **barre d'actions opérateur** (`Acquitter`, `Mettre en sourdine` via `SuppressModal` 5 motifs + durées 2/4/8/24/72 h, `Résoudre` via `ResolveModal` 5 motifs stricts, `Réouvrir`).
    2. **`Journaux Syslog & traps SNMP`** (`RealtimeEventsView`) :
       - En-tête `Collecteur Temps Réel Syslog & SNMP Traps` (badge `UDP 514 / UDP 162`), boutons `Actualiser` et **`Tester une ingestion Syslog`** (`operator`/`admin`).
       - **Bannière écouteur UDP** : statut `ACTIF`/`ARRÊTÉ`, host:port (défaut `0.0.0.0:5140`), `SNMP Trap UDP 162`, dernière erreur, boutons **`Démarrer`** / **`Arrêter`** (tout événement `CRITICAL` escalade automatiquement en alerte).
       - **4 KPIs** : `Total événements` (24 h), `Critiques`, `Flaps / L2` (`STP` + `Link Flap`), `Sécurité / Auth` (`Auth` + `DHCP Rogue`).
       - **Panneau de test d'ingestion** (dépliable, `operator`/`admin`) : 6 présets (`Cisco BPDU Guard`, `Cisco Link Flap`, `DHCP Rogue`, `FortiGate IPsec Down`, `Cisco Login Failed`, `SNMP Trap linkDown`), champs Protocole (`SYSLOG`/`SNMP_TRAP`), IP source, OID, message brut, bouton `Envoyer l'événement`.
       - **Filtres & `DataTable`** (pagination 20, export CSV `naica-realtime-events`) : filtres sévérité + catégorie (`STP_LOOP`, `LINK_FLAP`, `DHCP_ROGUE`, `AUTH_ATTACK`, `ROUTING_BGP_HSRP`, `IPSEC_VPN`, `SYSTEM`) + recherche ; 8 colonnes dont `Message & Corrélation` (badge `Alerte #X créée` et `Indice NOC`).
       - **Catalogue des règles de détection temps réel** (grille 3 colonnes Cisco IOS & FortiGate).

---

## 5. Demandes de changement — `/changements`

- **Libellé exact dans la barre latérale** : `Demandes de changement` (icône `GitPullRequest`, vue RBAC `changements` + droit `approbation_changements`)
- **Route URL** : `/changements`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/changements/page.tsx` (`ChangementsPage`)
  - Composants React : `NetopsVault` monté avec `defaultTab="cab" hideTabs` → `CabChangesTab` (`frontend/components/naica/netops-vault.tsx`)
  - Routes API appelées (préfixe `/api/v1/netops`) :
    - Lecture (`require_viewer`) : `GET /api/v1/netops/changes`, `GET /api/v1/netops/vault/devices`
    - Écriture : `POST /api/v1/netops/changes` (`require_operator`), `POST /api/v1/netops/changes/{id}/dry-run` (`require_operator`), `POST /api/v1/netops/changes/{id}/approve` (`require_change_approver`), `POST /api/v1/netops/changes/{id}/execute` (`require_operator`)
  - Backend Python : `backend/api/change_vault_routes.py`, `backend/naica/edit/change_manager.py`, `backend/naica/edit/guardrails.py`, `backend/naica/edit/executor.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Comment préparer, simuler, faire approuver à 4 yeux et exécuter un changement Cisco CLI avec garantie de retour arrière automatique ? »*
  - Applique une gouvernance CAB stricte avant toute modification réseau : zéro commande destructive, double validation humaine, exécution protégée sans `write memory` automatique.
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Demandes de changement`, sous-titre `Simulation avant exécution, double validation et plan de retour arrière`.
  - **4 KPIs** : `Demandes CAB`, `Brouillons (DRAFT)`, `Simulés` (`En attente de validation 4-yeux`), `Approuvés (double validation)`.
  - **Barre d'actions** : filtre par statut (`DRAFT`, `DRY_RUN_OK`, `APPROVED`, `EXECUTED`, `ROLLED_BACK`, `REJECTED`), bouton `Actualiser`, bouton **`Nouvelle demande de changement`** (`operator`/`admin`).
  - **Formulaire de création (écriture)** : `Titre *`, `Site` (optionnel), `Équipements cibles *` (saisie + raccourcis cliquables `+ <hostname>` sur les 12 premiers équipements du coffre), `Commandes Cisco CLI *`, bouton `Créer en brouillon (DRAFT)`.
  - **Cartes de demandes (`CHG-<id>`)** :
    - En-tête : ID, titre, `StatusPill`, site, auteur, date, approbateur, badges équipements cibles.
    - **Workflow en 3 étapes protégées** :
      1. **Simulation Dry-Run (`Lancer Dry-Run`, `DRAFT` → `DRY_RUN_OK`)** : `_analyze_commands_safety` vérifie l'existence de chaque équipement en base, bloque les commandes destructrices (`write erase`, `erase startup-config`, `reload` sans `in <min>`, `no ip routing`, `delete flash|nvram`, `format`) et tout `shutdown` sur port uplink/trunk (heuristique + `guardrails.check_commands` sur les trunks/CDP réels). Affiche le rapport `VALIDE`/`BLOQUÉ` avec bloquants et warnings.
      2. **Approbation CAB 4-yeux (`Approuver (double validation)`, `DRY_RUN_OK` → `APPROVED`)** : requiert `admin` ou le droit explicite `approbation_changements = write` (`require_change_approver`). Impose `approver != created_by` (sinon `403`). Pour un compte `admin` qui est aussi l'auteur, une case **`Override admin unique`** (`single_admin_override`, strictement vérifiée `role == "admin"` côté backend) permet l'approbation exceptionnelle, tracée dans `approved_by` sous la forme `<user> (single-admin-override)`.
      3. **Exécution protégée (`Exécuter`, `APPROVED` → `EXECUTED` ou `ROLLED_BACK`)** : boîte de confirmation explicite (*« Retour arrière automatique si le contrôle échoue ; rien n'est enregistré par `write memory`. »*), soumet un job par équipement (`dry_run=False`, `save_config=False`, `auto_rollback=True`), sans rejouer les équipements déjà en `success`, et s'interrompt avec HTTP `403` si le verrou de déploiement ou les garde-fous refusent.
    - **Comparaison 2 colonnes** : `Commandes à appliquer` face au **Plan de retour arrière Cisco IOS généré automatiquement** (`_generate_cisco_rollback_plan`) en 3 phases :
      - *Phase 1 (pré-changement)* : `write memory`, `copy running-config flash:naica-pre-change.cfg`, `reload in 10`.
      - *Phase 2 (perte d'accès / anomalie)* : `configure replace flash:naica-pre-change.cfg force` ou expiration du timer `reload in 10`.
      - *Phase 3 (post-validation)* : `reload cancel`, `write memory` + contre-commandes indicatives (`no <cmd>` jusqu'à 30 lignes).

---

## 6. Tracé de chemin — `/flux`

- **Libellé exact dans la barre latérale** : `Tracé de chemin` (icône `Activity`, vue RBAC `parc`)
- **Route URL** : `/flux`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/flux/page.tsx` (`FluxPage`)
  - Composants React : `FluxContent` & `NetFlowView` (`frontend/components/naica/flux.tsx`), `PathTraceView` (`frontend/components/naica/path-trace-view.tsx`), `NetflowIntel` (`frontend/components/naica/netflow-intel.tsx`), `KpiCard`, `DataTable`
  - Routes API appelées (100 % lecture seule réseau — aucune écriture de configuration) :
    - Tracé de chemin : `GET /api/v1/devices`, `POST /api/v1/topology/live-trace`, `GET /api/v1/topology/path-trace?src=<ip>&dst=<ip>`
    - Débits NetFlow : `GET /api/v1/flux?hours=<1|6|24|168>`
    - Compatibilité NetFlow/IPFIX : `GET /api/v1/netflow/collector-status`, `GET /api/v1/netflow/readiness`, `GET /api/v1/netflow/analytics`, `GET /api/v1/netflow/bundle-script`
  - Backend Python : `backend/api/path_trace_routes.py`, `backend/api/rest.py` (`flux`), `backend/api/netflow_intel_routes.py`, `backend/naica/analyze/{live_trace,path_trace,flows,netflow_fortigate}.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quel chemin réel suivent les paquets entre deux IP, ce chemin correspond-il au modèle L2/L3/SD-WAN, et qui consomme la bande passante (NetFlow/IPFIX) ? »*
  - Outil central de diagnostic réseau de bout en bout et d'analyse de trafic.
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Flux / Bande passante`, sous-titre `Analyse NetFlow : qui consomme, quel service, quel site — croisé avec l'IPAM`.
  - **3 sous-onglets** :
    1. **`Tracé de chemin`** (actif par défaut, `PathTraceView`) — **2 modes** :
       - **Mode 1 (défaut) : `Sonde temps réel (paquet réseau)`** : formulaire (`Destination` IP/hôte défaut `10.68.30.254`, `Origine de la sonde` = `Serveur NAICA (local)` ou équipement NAICA en lecture seule SSH/Telnet, `Max sauts` 1–30 défaut 15, checkbox `Comparer automatiquement avec le chemin modélisé NAICA (L2/L3/SD-WAN)`, bouton `Envoyer la sonde`). Affiche le badge `Mesuré en direct (paquet sonde)`, la synthèse (`Destination atteinte`/`non atteinte`, durée ms, sauts répondants/silencieux), la carte de comparaison 3 colonnes (`Concordants`, `Sauts live hors modèle`, `Modélisés non observés`), et la **timeline saut par saut** (IP, badge `MEASURED` ou `UNKNOWN` pour `* * *` avec rappel qu'un saut muet n'est pas forcément en panne, lien `/device/<hostname>` si connu en inventaire, RTT moyen/détaillé, `% Perte`). Validation RFC stricte côté backend (`shell=False`).
       - **Mode 2 : `Modèle topologique (L2/L3)`** : 3 présets (`Bonabéri → Beach`, `Bonabéri Local`, `Yaoundé → Beach SAP`), champs `Adresse IP Source` / `Adresse IP Destination`, bouton `Tracer`. Affiche le stepper saut par saut avec rôle (`VPN_TUNNEL` mis en avant), site, `Entrée → Sortie`, preuve NAICA (`evidence.detail`, `evidence.source`), statut (`UP`/`INFERRED`), encapsulation (`IPsec`, VLAN/LACP) et confiance calculée (%).
    2. **`Analyse des débits NetFlow`** (`NetFlowView`) :
       - Sélecteur période (`1 h`, `6 h`, `24 h`, `7 j`), bouton `Rafraîchir`, bandeau d'activation si collecteur désactivé ou 0 flux.
       - **4 compteurs** (`volume total`, `émetteurs`, `exportateurs`, `conversations`), 2 graphiques à barres horizontales (`Sites qui consomment le plus`, `Applications les plus consommatrices`) et 2 tableaux enrichis IPAM (`Top émetteurs` avec lien `/device/<dev>`, type, switch/port, part % ; `Conversations les plus volumineuses`).
    3. **`Compatibilité NetFlow/IPFIX & Top Talkers`** (`NetflowIntel`) :
       - Bandeau statut collecteur UDP 2055 (`Flux actifs`/`En attente d'exporteurs`, état socket, champ `IP collecteur` défaut `10.68.0.10`, bouton **`Configuration des exportateurs NetFlow (7 FortiGate + Cat 9200L)`** ouvrant le pack CLI avec `Copier tout` et `Télécharger .txt`).
       - **2 sous-vues internes** :
         - `Compatibilité ASIC & configuration des exportateurs` (`readiness`) : 4 KPIs (`ASIC supportés`, `Exporteurs actifs 24 h`, `Partiel / risque CPU`, `Non supportés ASIC L2`), filtres recherche + tier, `DataTable` export CSV (`naica-netflow-readiness`) avec bouton `Config CLI` par équipement.
         - `Top Talkers & consommation applicative` (`analytics`) : sélecteur période, état vide strict (`NO_FLOWS_COLLECTED`, aucune donnée synthétique), sinon 4 KPIs (`Volume total`, `Top Talkers uniques`, `Exporteurs actifs`, `Anomalies / exfiltration`), alertes d'anomalie, ventilation applicative (`HTTP/HTTPS`, `SMB`, `ERP`, `RDP`, `DNS`, `VoIP/SIP`), `DataTable` Top Talkers et Top destinations (`Interne (LAN)` vs `Externe (Internet)`).

---

# Groupe 2 — Inventaire & topologie (7 onglets)

Le groupe **Inventaire & topologie** regroupe la connaissance factuelle de l'infrastructure : cartographie des sites, parc d'équipements, serveurs, plan d'adressage IPAM/DHCP, routage L3/BGP, archive de configurations et mesure de couverture.

---

## 7. Sites — `/sites`

- **Libellé exact dans la barre latérale** : `Sites` (icône `Map`, vue RBAC `cartographie`)
- **Routes URL** : `/sites` (vue multi-sites) et `/sites/[site]` (espace d'assurance complet d'un site)
- **Fichiers du code** :
  - Pages Next.js : `frontend/app/sites/page.tsx`, `frontend/app/sites/[site]/page.tsx`
  - Composants React : `SitesContent` & `SiteCard` (`frontend/components/naica/sites.tsx`), `GlobalArchitectureMap` (`topology/global-architecture-map.tsx`), `SiteDetailContent` (`site-detail.tsx`), `SiteCanvas` (`topology/site-canvas.tsx`), sous-composants `site/{wan,firewall,devices,vlans,routing,gaps}.tsx` et `site/assurance/{AssuranceHeader,SummaryCards,OperationsSection,TreatmentSection,ComplianceSection,VulnerabilitiesSection,LifecycleSection,RenewalSection,EvidenceDrawer}`
  - Routes API appelées :
    - Liste : `GET /api/v1/sites`, `GET /api/v1/topology/multisite/summary`
    - Détail site (lecture) : `GET /api/v1/sites/{site}/topology`, `GET /api/v1/sites/{site}/assurance`, `GET /api/v1/sites/{site}/vlans/{vlan}`
    - Détail site (écriture `require_operator` / actions) : `POST /api/v1/alerts/{id}/{ack|resolve|suppress}`, `POST /api/v1/incidents/{id}/resolve`, `POST /api/v1/compliance/treatments/plan`, `POST /api/v1/compliance/explain`
  - Backend Python : `backend/api/rest.py`, `backend/naica/site_intel.py`, `backend/naica/multisite.py`, `backend/naica/assurance/workspace.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quelle est la santé opérationnelle, la qualité de connaissance et la topologie réelle de chacun de nos sites ? »*
  - Point d'entrée géographique pour inspecter un site de bout en bout (schéma L2/L3, VLANs, alertes, conformité, CVE, cycle de vie).
- **Contenu intégral de l'écran** :
  - **Vue `/sites`** (`Cartographie` — `État des sites du réseau CFAO Mobility`) :
    - Bandeau flotte (`Flotte CFAO Mobility Cameroun`, badges `7 sites interconnectés`, `Dual-WAN Actif / Actif (MTN & Orange)`, `Topologie SD-WAN : Opérationnelle`).
    - **5 tuiles `operational_summary`** : `Incidents Actifs`, `Alertes Critiques`, `Sites Dégradés`, `Alertes Acquittées`, `Constats Non Résolus`.
    - **`GlobalArchitectureMap`** : schéma SVG interactif (7 sites `Bonaberi`, `Beach`, `Bafoussam`, `Yaounde`, `Bertoua`, `Ngaoundere`, `Garoua`), filtre opérateur (`ALL`/`MTN`/`Orange`), zoom/pan/reset, clic → `/sites/{site}`.
    - **Filtre segmenté** : `Tous (N)` / `À traiter (M)`.
    - **Cartes `SiteCard`** : `RoleBadge`, `SiteTwoAxisBadge` (séparant État opérationnel et Connaissance `trust_state`), socles (`firewall`/`core`/`distribution`/`access`), résumé des preuves (`live`/`indirects`/`obsolètes`/`injoignables`, liens confirmés/déduits, fraîcheur, alerte liens de cœur > 48 h), exceptions triées, 4 métriques (`Incidents`, `Conformité`, `Couverture`, `WAN`).
  - **Vue détail `/sites/[site]` (Site Assurance Workspace)** :
    - Bloc d'attention immédiate opérateur (4 indicateurs : `Incidents actifs`, `Alertes actives`, `Traitements bloqués`, `Niveau de confiance`).
    - **3 sous-onglets** :
      1. `1. Schéma & Topologie Réseau` : `SiteCanvas` (drag & drop + zoom), détail de lien + `Inspecter la preuve` (`EvidenceDrawer`), accordéons `WanSection`, `FirewallSection`, `DevicesSection`, `VlanSection` (drill-down par VLAN), `RoutingSection`, table `Trunks`.
      2. `2. Opérations & Incidents` : `OperationsSection` (alertes/incidents/résolus + actions ack/resolve/suppress opérateur), `TreatmentSection`, `Limites de Connaissance & Couverture` (`ImportantGaps`, `MissingEvidence`).
      3. `3. Posture, Conformité & Renouvellement` : `SummaryCards`, `ComplianceSection` (explication IA), `VulnerabilitiesSection`, `LifecycleSection`, `RenewalSection`.
  - **Règles de vérité** : un site jamais mesuré reste `Inconnu`, jamais `Sain` ; le vert *« rien à signaler »* est réservé exclusivement à `trust_state === "AUTHORITATIVE"`.

---

## 8. Équipements — `/parc`

- **Libellé exact dans la barre latérale** : `Équipements` (icône `Server`, vue RBAC `parc`)
- **Routes URL** : `/parc` (inventaire complet) et `/device/[hostname]` (fiche technique équipement)
- **Fichiers du code** :
  - Pages Next.js : `frontend/app/parc/page.tsx`, `frontend/app/device/[hostname]/page.tsx`
  - Composants React : `ParcContent` & `AddDeviceDialog` (`frontend/components/naica/parc.tsx`), `DeviceDetailContent` (`device-detail.tsx`), `SwitchFaceplate` (`switch-faceplate.tsx`), `DeviceMetricsTab` (`device-metrics.tsx`), `DeviceConsole` (`device-console.tsx`)
  - Routes API appelées :
    - Parc : `GET /api/v1/devices`, `POST /api/v1/devices/ping` (`require_operator`), `POST /api/v1/device/{hostname}/ping` (`require_operator`), `POST /api/v1/devices` (`require_operator`), `POST /api/v1/device/{hostname}/check` (`require_operator`), `DELETE /api/v1/device/{hostname}` (`require_admin`)
    - Fiche équipement : `GET /api/v1/device/{hostname}`, `POST /api/v1/collections/trigger` (`require_operator`), `GET /api/v1/device/{hostname}/metrics`, `GET /api/v1/compliance/devices/{hostname}`, `POST /api/v1/device/{hostname}/show` (`require_operator`, whitelist lecture seule), `GET /api/v1/edit/capabilities`, `POST /api/v1/device/{hostname}/exec` (`require_operator`), `GET /api/v1/jobs/{job_id}` (`require_operator`)
  - Backend Python : `backend/api/rest.py`, `backend/naica/collect/ping_checker.py`, `backend/naica/parsers.py`, `backend/naica/edit/{safety,executor}.py`, `backend/config/vault.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quels équipements composent le parc, sont-ils joignables, et comment inspecter leurs ports, trafic, configuration, routage et conformité ? »*
  - Référentiel central d'exploitation et d'administration de l'inventaire réseau.
- **Contenu intégral de l'écran** :
  - **Vue `/parc`** (`Parc / Inventaire` — `Équipements réseau supervisés`) :
    - **5 tuiles KPI de connectivité** : `Total analysé`, `En ligne & Joignables`, `En ligne (injoignables)`, `Hors ligne (ping)`, `Inconnu (jamais mesuré ou périmé)`.
    - **Filtres & groupement** : recherche texte, puces de site, accordéons par famille (`Cœur de réseau`, `Distribution`, `Accès`, `Switches PoE`, `Pare-feu`, `Serveurs`, `Autres`).
    - **Tableaux par famille** : `Équipement` (lien `/device/{hostname}`), `Site`, `IP`, `Modèle / OS`, `État` (`DeviceStatusBadge` + latence/fraîcheur), `Score`, `Actions` (opérateur : Ping ICMP, Modifier ; admin : Supprimer avec confirmation et purge coffre).
    - **Modale `AddDeviceDialog`** (ajout / édition / renommage via `previous_hostname`) : Nom d'hôte, IP, Site, Rôle, Protocole (`ssh`/`telnet`), identifiants (stockés dans le Vault Fernet), communauté SNMP, hôte de rebond, Note, boutons `Enregistrer` et `Enregistrer & vérifier`.
  - **Fiche équipement `/device/[hostname]`** :
    - **6 sous-onglets** :
      1. `Réseau` : **`SwitchFaceplate`** (châssis SVG réaliste RJ45/SFP avec LEDs d'état, contour bleu trunk, cadenas 🔒 uplink protégé, panneau de détail par port au clic), protocoles de gestion, VLANs + STP, voisins CDP & LLDP.
      2. `Routage` : alertes L3/blackhole Null0, OSPF, BGP, route par défaut, table de routage, routes statiques.
      3. `Trafic` (`DeviceMetricsTab`) : graphiques Recharts `LineChart` (`6 h`, `24 h`, `3 j`, `7 j`) — Trafic entrant/sortant global, CPU/Mémoire %, puis un graphe par interface.
      4. `Configuration` : `DiffView` + `running_config`.
      5. `Console / Édition` (`DeviceConsole`, masqué en mode preuve) : mode `Console (lecture)` (`show`, `ping`, `traceroute` uniquement) et mode `Édition (configuration)` (dry-run + apply verrouillé fail-closed via `/api/v1/edit/capabilities`).
      6. `Conformité` : non-conformités, remédiation, analyse IA, `DeviceEvaluations` et CVE/CVSS.
    - **Mode preuve RBAC** : si le compte n'a pas `write` sur `parc` (`deviceSheetMode === "preuve"`), les boutons `Pinger`, `Collecter` et l'onglet `Console / Édition` sont masqués avec bandeau bleu *« Fiche consultée comme preuve, en lecture seule »*.

---

## 9. Serveurs & Multi-NIC — `/serveurs`

- **Libellé exact dans la barre latérale** : `Serveurs & Multi-NIC` (icône `HardDrive`, vue RBAC `serveurs`)
- **Route URL** : `/serveurs`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/serveurs/page.tsx`
  - Composants React : `ServersContent` (`frontend/components/naica/servers.tsx`), `InventoryCorrectionView` (`frontend/components/naica/inventory-correction.tsx`), `KpiCard`, `DeviceStatusBadge`, `DataTable`
  - Routes API appelées :
    - Serveurs : `GET /api/v1/servers`, `GET /api/v1/servers/snmp/disks`, `POST /api/v1/servers/snmp/poll/{device_id}` (`require_operator`), `PUT /api/v1/servers/{hostname}/profile` (`require_admin`)
    - Multi-NIC / Correction : `GET /api/v1/inventory-correction/overview`, `POST /api/v1/inventory-correction/link-nics` (`require_operator`), `POST /api/v1/inventory-correction/promote-server` (`require_operator`), `POST /api/v1/inventory-correction/retire-device` (`require_operator`)
  - Backend Python : `backend/api/rest.py`, `backend/api/server_snmp_routes.py`, `backend/api/inventory_correction_routes.py`, `backend/naica/servers_map.py`, `backend/naica/collect/snmp_poller.py`, `backend/naica/analyze/inventory_correction.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quels serveurs sont supervisés (CPU, RAM, disques SNMP), lesquels disposent de plusieurs cartes réseau (Multi-NIC) et quels hôtes détectés sur le réseau manquent à l'inventaire ? »*
  - Relie l'inventaire réseau L2 (switch/port/MAC) à l'état système des serveurs et nettoie l'inventaire serveur.
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Serveurs`, sous-titre `Supervision des serveurs (CPU, mémoire, disponibilité)`.
  - **2 sous-onglets principaux** :
    1. **`Cartographie des serveurs`** :
       - **5 KPIs** : `Serveurs`, `En ligne (ping)`, `Hors ligne (ping)`, `Accès SSH indisponible`, `Métriques SNMP actives`.
       - Bandeaux d'avertissement (si 0 supervisé, synthèse ARP/MAC, serveurs non enregistrés).
       - **Cartes serveur** : `DeviceStatusBadge`, barres CPU / Mémoire / Disques (`DiskBar` `used_gb/total_gb Go`), attachement réseau (`switch`, `port`, `VLAN`, `MAC`, `vendor`), fiche déclarative (`os`, `os_version`, `kind`, `function`, `owner`), alerte `suspected_gone` ou mention `Retiré le ...`.
       - **Actions écriture** : bouton **`Interroger en SNMP`** (`operator`/`admin`, poll live HOST-RESOURCES-MIB) et **`Compléter / retirer`** (`admin` uniquement via `ServerEditor` : édition fiche déclarative, retrait motivé ou remise en service).
    2. **`Correction d'inventaire & Multi-NIC`** (`InventoryCorrectionView`) :
       - **4 KPIs** : `Serveurs Actifs`, `Serveurs Multi-NIC`, `Détectés Hors Inventaire`, `Serveurs Inactifs / À Nettoyer`.
       - **3 sous-vues** :
         - `Serveurs Multi-Interfaces (Multi-NIC)` : clusters détectés (`MACs consécutives`, `NIC Teaming`, `Association manuelle`), badge `Redondance 2 switches` / `Switch unique`, bouton **`Confirmer l'association Multi-NIC`**, `DataTable` 6 colonnes.
         - `Serveurs Détectés Hors Inventaire` : candidats détectés avec formulaire inline (`Hostname`, `Site`, `Communauté SNMP`, bouton **`Ajouter comme Serveur (+ SNMP)`**).
         - `Serveurs Inactifs / À Nettoyer` : `DataTable` export CSV (`naica-serveurs-inactifs`) avec champ `Motif` et bouton **`Décommissionner`**.

---

## 10. Adressage IP & DHCP — `/ipam`

- **Libellé exact dans la barre latérale** : `Adressage IP & DHCP` (icône `Boxes`, vue RBAC `ipam`)
- **Route URL** : `/ipam`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/ipam/page.tsx`
  - Composants React : `IpamContent` (`frontend/components/naica/ipam.tsx`, incluant `SubnetsView`, `AnomaliesView`), `DhcpTracker` (`frontend/components/naica/dhcp-tracker.tsx`), `KpiCard`, `DataTable`
  - Routes API appelées : `GET /api/v1/ipam`, `GET /api/v1/ipam/dhcp`, `POST /api/v1/ipam/dhcp/rescan`
  - Backend Python : `backend/api/rest.py`, `backend/naica/analyze/ipam.py`, `backend/naica/analyze/dhcp_ip_tracker.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Où est branchée telle IP/MAC (site, switch, port, VLAN), quel est le taux d'occupation des sous-réseaux et des scopes DHCP, et y a-t-il des conflits IP ou serveurs DHCP pirates ? »*
  - Source de vérité IPAM/DHCP déduite des tables ARP, MAC et pare-feux du réseau réel.
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `IPAM / Adressage`, sous-titre `Plan d'adressage — localiser une IP (VLAN, switch, port, MAC)` + lien `Voir la Cartographie des Sites` (`/sites`).
  - **Filtre global par site** (puces avec compteur d'hôtes) + **5 KPIs** (`Adresses recensées`, `Sous-réseaux`, `Occupation Moyenne %`, `VLANs détectés`, `Anomalies IP`).
  - **4 sous-onglets** :
    1. **`Sous-réseaux observés`** : cartes `/24` (CIDR, sites, barre d'occupation `<50 %`/`50-79 %`/`≥80 %`, utilisées/disponibles, VLANs, passerelle), boutons `IP libres (N)` et `Voir les hôtes (N)`.
    2. **`Hôtes & équipements`** : recherche plein texte, filtres par type (`Point d'accès`, `Copieur/Imprimante`, `Téléphone IP`, `Caméra`, `Serveur`, `Poste`, `Pare-feu`, `Réseau`) et par sous-réseau, `DataTable` paginée (25/page, export CSV `naica-ipam-{site}`) à 7 colonnes (`Adresse IP`, `Site`, `Adresse MAC`, `VLAN`, `Équipement · Localisation`, `Type`, `Constructeur`).
    3. **`Anomalies & conflits`** : 4 catégories (`MAC apprises sur plusieurs ports`, `Conflits d'adresses IP`, `Sous-réseaux à cheval sur plusieurs VLAN`, `Sous-réseaux sans passerelle L3 identifiée`) + section `Équipements itinérants observés inter-sites`.
    4. **`Baux DHCP & serveurs non autorisés`** (`DhcpTracker`) :
       - **5 KPIs** (`Scopes DHCP déclarés`, `Baux DHCP dynamiques`, `Conflits d'IP actifs`, `Switchs non protégés`, `Conformité DHCP Snooping %`) + bouton d'action **`Actualiser les baux`** (`POST /api/v1/ipam/dhcp/rescan`).
       - **4 sous-sous-onglets** : `Baux DHCP actifs` (`DataTable` 9 colonnes, export CSV `baux_dhcp_cfao`), `Scopes & plages dynamiques` (`DataTable` 7 colonnes, CSV `scopes_dhcp_fortigate`), `Conflits d'IP & réattributions fréquentes` (collisions ARP + flapping MAC), `Posture switchs & serveurs DHCP non autorisés (rogue)` (passerelles FortiGate légitimes + lien vers `/securite-l2`).

---

## 11. Topologie L3 & BGP — `/topologie-l3`

- **Libellé exact dans la barre latérale** : `Topologie L3 & BGP` (icône `Route`, vue RBAC `topologie_l3`)
- **Route URL** : `/topologie-l3`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/topologie-l3/page.tsx`
  - Composants React : `L3TopologyIntel` (`frontend/components/naica/l3-topology-intel.tsx`), `useSiteFilter` (`site-context.tsx`), `KpiCard`, `DataTable`
  - Routes API appelées : `GET /api/v1/topology/l3-intel` (100 % lecture seule)
  - Backend Python : `backend/api/rest.py` (`topology_l3_intel`), `backend/naica/analyze/l3_topology_intel.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quelles sessions BGP/OSPF sont établies, comment sont cloisonnés les VRF/VDOM, la sécurité inter-VLAN est-elle permissive, et sur quel port physique se résout chaque next-hop ? »*
  - Indispensable pour diagnostiquer le routage inter-sites, le cloisonnement L3 et la segmentation inter-VLAN.
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Topologie L3 & BGP`, sous-titre `Adjacences BGP/OSPF, domaines VRF/VDOM, rattachement physique des next-hops et sécurité inter-VLAN`.
  - **Filtre global de site** (`SiteContext`) + **5 KPIs** (`Adjacences BGP / OSPF`, `Préfixes BGP appris`, `Domaines VRF / VDOM`, `Sites inter-VLAN à risque`, `Next-hops résolus`).
  - **4 sous-onglets** :
    1. **`Adjacences BGP / OSPF`** : recherche + `DataTable` (15/page, CSV `naica_l3_routing_peers`) à 7 colonnes (`Site / Équipement`, `Protocole`, `Voisin (Peer IP)`, `Interface / Tunnel`, `Préfixes appris`, `État session`, `Source`).
    2. **`Matrice de sécurité inter-VLAN`** : cartes par site/pare-feu avec badge posture (`Stricte`, `À revoir`, `Permissive`, `Inconnue (non collecté)`), 4 compteurs (`Accept`, `Deny`, `ANY→ANY`, `Svc=ALL`), `risk_note`, et puces de zones L3 (`interface · cidr`).
    3. **`Cloisonnement VRF / VDOM`** : `DataTable` (15/page, CSV `naica_l3_vrf_vdom`) à 5 colonnes (`Site / Équipement`, `Type`, `Nom VRF / VDOM`, `Interfaces / Sous-réseaux / Routes`, `Interfaces rattachées`).
    4. **`Rattachement physique des next-hops`** : recherche + `DataTable` (15/page, CSV `naica_l3_nexthops`) à 5 colonnes (`Site / Routeur`, `Next-Hop IP`, `Interface de sortie`, `Résolution physique (switch · port · MAC)`, `Résolution` : `Résolu L2` / `Pair WAN / opérateur` / `Non résolu`).
  - **Actions** : 100 % lecture seule + exports CSV.

---

## 12. Archive des configurations — `/archives-config`

- **Libellé exact dans la barre latérale** : `Archive des configurations` (icône `Archive`, vue RBAC `archives_config`)
- **Route URL** : `/archives-config`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/archives-config/page.tsx`
  - Composants React : `NetopsVault` monté avec `defaultTab="vault" hideTabs` → `ConfigVaultTab` (`frontend/components/naica/netops-vault.tsx`), `KpiCard`, `DataTable`, `Timestamp`
  - Routes API appelées (100 % lecture seule, `require_viewer`) :
    - `GET /api/v1/netops/vault/devices`
    - `GET /api/v1/netops/vault/{device_id}/versions`
    - `GET /api/v1/netops/vault/{device_id}/diff?from_id=<id>&to_id=<id>`
    - `GET /api/v1/netops/vault/{device_id}/export[?version_id=<id>]`
  - Backend Python : `backend/api/change_vault_routes.py`, `backend/naica/edit/change_manager.py` (`list_vault_devices`, `list_device_versions`, `diff_device_versions`, `export_restore_config`)
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quels équipements ont une sauvegarde récente, qu'est-ce qui a changé entre deux versions, et comment récupérer rapidement une configuration prête pour un remplacement matériel (RMA) ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Archive des configurations`, sous-titre `Historique des versions, comparaison et export de restauration matériel`.
  - **4 KPIs** : `Équipements inventoriés`, `Équipements sauvegardés` (% du parc), `Versions archivées`, `Sans sauvegarde`.
  - **Filtres & tableau principal** : recherche texte, select `Tous les sites`, bouton `Actualiser`, `DataTable` (15/page, CSV `naica-config-vault`) à 7 colonnes (`Équipement`, `Site`, `Modèle / IOS`, `Versions`, `Dernière archive`, `Empreinte SHA256`, `Actions` : bouton `Explorer`).
  - **Panneau de détail (au clic sur `Explorer`)** :
    - Bouton `Exporter dernière config (remplacement)`.
    - Tableau des versions (`Version v{id}`, `Date de collecte`, `Empreinte SHA256`, `Taille`, `Lignes`, action `Exporter v{id}`).
    - **Comparateur Diff unifié** : sélecteurs `Version source (avant)` / `Version cible (après)` (pré-sélection auto des 2 dernières), bouton `Comparer (Diff unifié)` affichant les lignes colorées `+ajout`/`-suppression`/`@@hunk` et compteurs `+N / -M`.
    - **Bloc Export de restauration** : instructions de restauration + texte complet de la configuration, boutons `Copier` et `Télécharger .cfg`.

---

## 13. Couverture & lacunes — `/couverture`

- **Libellé exact dans la barre latérale** : `Couverture & lacunes` (icône `ShieldCheck`, vue RBAC `couverture`)
- **Route URL** : `/couverture`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/couverture/page.tsx`
  - Composants React : `CouvertureContent` (`frontend/components/naica/couverture.tsx`, incluant `SiteKnowledge` et `ValidationConsole`), `ModuleCoverage` (`module-coverage.tsx`)
  - Routes API appelées :
    - Lecture : `GET /api/v1/module-coverage`, `GET /api/v1/sites`, `GET /api/v1/discovery/coverage?site=<site>`, `GET /api/v1/knowledge-gaps?site=<site>`, `GET /api/v1/discovery/layers?site=<site>`, `GET /api/v1/discovery/sessions`, `GET /api/v1/discovery/sessions/{id}`
    - Écriture / Diagnostic (`require_operator`) : `POST /api/v1/discovery/sessions` (`mode: "dry_inventory" | "read_only"`), `POST /api/v1/discovery/sessions/{id}/stop`
  - Backend Python : `backend/api/commissioning_routes.py`, `backend/api/assurance_routes.py`, `backend/api/rest.py`, `backend/naica/commissioning.py`, `backend/naica/assurance/{service,store,discovery}.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Que sait réellement NAICA du réseau, quelles zones d'ombre limitent l'analyse, et les commandes de découverte lecture seule passent-elles correctement sur un équipement donné ? »*
  - Incarnation directe du principe de vérité NAICA : sépare strictement couverture de connaissance et alertes.
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Couverture & validation`, sous-titre `Ce que NAICA sait du réseau, ce qu'il ignore, et le diagnostic des sessions de découverte lecture seule`.
  - **2 sous-onglets** :
    1. **`Couverture & lacunes`** (lecture seule) :
       - **`ModuleCoverage` (`Avancement par module`)** : tableau 3 colonnes (`Module`, `Code (déclaré)`, `Couverture terrain (mesurée)`) séparant strictement l'avancement code et la réalité terrain.
       - **`SiteKnowledge`** : sélecteur de site, avertissement explicite (*« Quantité de faits observés, pas exactitude »*), score `Couverture de connaissance : X / 100 · N lacunes (M limitent l'analyse) — pas des alertes`, cartes par composante avec barre de progression, tableau `Couches de découverte` (`#`, `Couche`, `Source de preuve`, `Accès requis`, `Statut`, `Lacunes`), et liste détaillée des `Lacunes de connaissance` (`code`, `couche`, `impact`, `message`, `how_to_resolve`).
    2. **`Validation en réel (diagnostic)`** (`ValidationConsole`) :
       - Formulaire : champ `hostname` + 2 boutons (`Plan (sans accès)` = `dry_inventory`, et **`Découverte lecture seule`** = `read_only` avec confirmation, commandes `show` uniquement, journalisées, sans créer d'alerte).
       - Historique des 30 dernières sessions (clic pour ouvrir, bouton **`Arrêter`** si `running`/`queued`).
       - Rapport détaillé par équipement : statut, compteurs (`tentées`, `ok`, `non prises en charge`, `erreurs`, latence moyenne ms, `auth`), `preuves mises à jour`, `lacunes levées`, `restantes`, `erreurs de parseur` et tableau des commandes exécutées (`command`, `status`, `duration_ms`).

---

# Groupe 3 — Assurance (9 onglets)

Le groupe **Assurance** évalue en continu la posture sécurité, la qualité WAN, la capacité, la résilience, la conformité, les vulnérabilités et les dérives.

---

## 14. Synthèse audit — `/audit`

- **Libellé exact dans la barre latérale** : `Synthèse audit` (icône `ShieldCheck`, vue RBAC `synthese_audit`)
- **Route URL** : `/audit`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/audit/page.tsx` (`AuditPage`)
  - Composants React : `SecurityHygiene` (`frontend/components/naica/security-hygiene.tsx`, `defaultTab="fortigate"` + `selectedSite` via `useSiteFilter()`), `KpiCard`, `DataTable`, `SeverityBadge`, `ScorePill`
  - Routes API appelées (100 % lecture seule, `require_viewer`) : `GET /api/v1/security/hygiene/overview[?site=…]`, `GET /api/v1/security/hygiene/unused-policies[?site=…]`
  - Backend Python : `backend/api/hygiene_routes.py`, `backend/naica/analyze/firewall_l2_hygiene.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quelle est la posture sécurité consolidée (pare-feu + durcissement L2 + règles inutilisées) et par quelles actions P1/P2 commencer ? »*
  - Page d'accueil par défaut de la persona `security_auditor`.
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Synthèse sécurité & conformité`, sous-titre `Exposition, règles pare-feu, durcissement L2 et preuves`.
  - **5 cartes de navigation rapide** : `/conformite`, `/vulnerabilites`, `/fortigate`, `/securite-l2`, `/derive`.
  - **4 KPIs (`SecurityHygiene`)** : `Score hygiène FortiGate`, `Actions critiques (P1 / P2)`, `Score durcissement L2`, `Ports d'accès exposés`.
  - **3 sous-onglets** :
    1. `Revue des règles de filtrage` (défaut) : cartes par site FortiGate (`Sain`/`À nettoyer`/`Critique`, `ScorePill`, 6 compteurs `ANY→ANY`, `Temporaires`, `Service ANY`, `Désactivées`, `Sans log`, `Sans UTM`) + `DataTable` `Plan de nettoyage priorisé (P1 → P4)` (filtres P1–P4 + recherche, export CSV `naica-fortigate-cleanup-plan`, bouton `Copier CLI FortiOS`).
    2. `Audit Port-Security & durcissement L2` : matrice L2 des switches Cisco et générateur de script CLI (détaillé en section 20).
    3. `Règles sans correspondance (0 hit)` : bannière NAICA Truth (`NAICA n'invente jamais de règles 0-hit sans preuve directe de l'API monitor FortiOS`, commande CLI + `GET verification_api`), cartes par site avec bouton `Copier CLI désactivation`, et `DataTable` (si `sites_collected > 0`, CSV `naica-fortigate-unused-policies`).
  - **Actions** : 100 % lecture seule + copie CLI + exports CSV.

---

## 15. Liaisons WAN — `/wan`

- **Libellé exact dans la barre latérale** : `Liaisons WAN` (icône `CloudSun`, vue RBAC `wan`)
- **Route URL** : `/wan`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/wan/page.tsx` (`WanPage`)
  - Composants React : `WanContent` (`frontend/components/naica/wan.tsx`, incluant `FortiWanPanel`, `LinksManager`, `SitePanel` avec `LineChart` Recharts), `WanSdwanIntel` (`wan-sdwan-intel.tsx`), `Modal`, `KpiCard`, `DataTable`
  - Routes API appelées :
    - Lecture : `GET /api/v1/wan/weather`, `GET /api/v1/wan/history/all?limit=120`, `GET /api/v1/wan/links`, `GET /api/v1/wan/sdwan-intel`
    - Écriture (`require_operator`) : `POST /api/v1/wan/probe`, `POST /api/v1/wan/links`, `DELETE /api/v1/wan/links/{id}`
  - Backend Python : `backend/api/rest.py`, `backend/naica/analyze/wan_monitor.py`, `backend/naica/analyze/wan_sdwan_intel.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quels liens opérateurs (MTN, Orange, Camtel) sont dégradés ou coupés, la bascule SD-WAN est-elle prête et les tunnels IPsec utilisent-ils une cryptographie robuste ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Météo WAN`, sous-titre `Supervision active des liens inter-sites (latence, gigue, perte)`.
  - **Liens rapides** vers `/capacite`, `/resilience`, `/topologie-l3`.
  - **2 vues** :
    1. **`État des liaisons WAN`** (`weather`, défaut) :
       - Barre de fraîcheur + encart vérité (*« Chaque lien affiche son observation la plus récente et sa source… Une source plus riche ne remplace jamais une observation plus récente »*).
       - Actions opérateur (`operator`/`admin`) : **`Gérer les liens`** (modale `LinksManager` : ajout/édition/suppression de liens `Site`, `Opérateur`, `IP cible PE`, `IP source`) et **`Sonder maintenant`** (`POST /api/v1/wan/probe` + polling automatique).
       - Bloc `Underlay FortiGate (SD-WAN)` (`FortiWanPanel`) : uplinks `UP`/`DOWN` et liens SD-WAN (`latence`, `gigue`, `perte`).
       - Grille `SitePanel` par site : statut `Nominal`/`Dégradé`/`Isolé`, cartes par opérateur (MTN jaune / Orange pointillé), et graphique Recharts `LineChart` (`connectNulls={false}` pour rendre visibles les coupures).
    2. **`Underlay/Overlay & IPsec`** (`WanSdwanIntel`, filtré par `SiteContext`) :
       - **5 KPIs** : `Sites WAN collectés`, `Liens physiques opérateurs`, `Tunnels overlay IPsec`, `Zones SD-WAN redondantes`, `Alertes crypto IPsec`.
       - **3 sous-onglets** : `Sélection de chemin SD-WAN & bascule` (cartes primaire/secours), `Tunnels overlay IPsec & audit crypto` (`DataTable` CSV `naica_ipsec_overlay_audit`, audit P1/P2 `Robuste`/`Acceptable`/`Faible`/`Non collecté`), `Liens physiques opérateurs` (`DataTable` CSV `naica_wan_underlays`).

---

## 16. Capacité & SLA opérateurs — `/capacite`

- **Libellé exact dans la barre latérale** : `Capacité & SLA opérateurs` (icône `Cpu`, vue RBAC `capacite`)
- **Route URL** : `/capacite`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/capacite/page.tsx` (`CapacitePage`)
  - Composants React : `CapacitySla` (`frontend/components/naica/capacity-sla.tsx`), `KpiCard`, `DataTable`
  - Routes API appelées (100 % lecture seule, `require_viewer`) : `GET /api/v1/capacity/overview`, `GET /api/v1/capacity/sla/operators?days={7|30|90}&sla_target_pct=99.5`, `GET /api/v1/capacity/sla/report?days={days}&sla_target_pct=99.5[&operator=…]`
  - Backend Python : `backend/api/capacity_sla_routes.py`, `backend/naica/analyze/capacity_sla.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quels sites risquent une saturation de ports, PoE ou DHCP à 30/90 jours, et nos opérateurs WAN respectent-ils leur SLA contractuel de 99,5 % ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Capacité & SLA opérateurs`, sous-titre `Prévision de saturation (ports, PoE, DHCP) et conformité contractuelle opérateurs`.
  - **2 sous-onglets** + bouton `Actualiser` :
    1. **`Prévision de capacité (ports, PoE, DHCP)`** (défaut) :
       - **4 KPIs** : `Occupation ports d'accès`, `Switchs en tension`, `Sites PoE mesurés`, `Scopes DHCP`.
       - **3 `DataTable` avec export CSV** : `Prévision capacitaire par site (horizon 30 / 90 jours)` (`naica-capacity-sites`), `Occupation des ports d'accès par switch` (`naica-capacity-switch-ports`), `Utilisation des pools DHCP par site & scope` (`naica-capacity-dhcp-scopes`).
    2. **`SLA mensuel opérateurs (MTN / Orange / Camtel)`** :
       - Sélecteur fenêtre (`7j`/`30j`/`90j`), badge `Cible SLA contractuelle : 99.5%`, bouton **`Dossier de réclamation opérateur (Markdown)`** (modale filtrable par opérateur avec prévisualisation et `Copier Markdown`).
       - **4 KPIs** (`Disponibilité globale`, `Violations SLA`, `Liens conformes`, `Indisponibilité estimée`), cartes synthèse par opérateur, et `DataTable` `Conformité SLA par site & opérateur` (`naica-sla-operators`) incluant le badge de fiabilité (`Fiable` ≥ 10 sondes, `Mesurée`, `Limitée` 1–9, `Estimée`, `Inconnue` 0).
  - **Règles de vérité** : les métriques non collectées restent `Non mesuré` / `UNKNOWN`.

---

## 17. Résilience & SPOF — `/resilience`

- **Libellé exact dans la barre latérale** : `Résilience & SPOF` (icône `Radar`, vue RBAC `resilience`)
- **Route URL** : `/resilience`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/resilience/page.tsx` (`ResiliencePage`)
  - Composants React : `ImpactSimulator` (`frontend/components/naica/impact-simulator.tsx`), `KpiCard`, `DataTable`
  - Routes API appelées (100 % simulation en mémoire, lecture seule, `require_viewer`, `READ_LIKE_POST`) :
    - `GET /api/v1/simulator/targets`
    - `GET /api/v1/simulator/spofs`
    - `POST /api/v1/simulator/what-if/device` (`{ hostname }`)
    - `POST /api/v1/simulator/what-if/wan-link` (`{ site, link }`)
  - Backend Python : `backend/api/impact_routes.py`, `backend/naica/analyze/impact_simulator.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Que se passe-t-il si ce switch ou ce lien WAN tombe, et quels points de défaillance uniques (SPOF) menacent nos sites avant même qu'un incident n'arrive ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Résilience`, sous-titre `Simulation d'impact et points de défaillance uniques (SPOF)`.
  - **2 sous-onglets** :
    1. **`Simulation de panne (switch / lien WAN)`** (défaut) :
       - Mode `Panne switch / équipement` (filtre site + choix équipement + bouton `Lancer la simulation`) → bannière périmètre d'impact (`Critique`/`Élevé`/`Modéré`), **5 KPIs** (`Switches aval isolés`, `Hôtes impactés`, `Points d'accès Wi-Fi`, `Serveurs impactés`, `VLANs impactés`), VLANs traversants, recommandations, et jusqu'à 3 `DataTable` (switches aval isolés, endpoints critiques, hôtes directement rattachés).
       - Mode `Coupure lien WAN / tunnel IPsec` (choix site + lien/tunnel) → bannière `Basculement automatique SD-WAN` vs `Site isolé — perte totale de connectivité`, **4 KPIs** (`Résultat bascule`, `Chemins sains restants`, `Zones SD-WAN impactées`, `Préfixes BGP impactés`), `DataTable` comportement des zones SD-WAN et recommandations.
    2. **`Détection des SPOF (points de défaillance uniques)`** (badge rouge `critical`) :
       - **4 KPIs** (`Total SPOF détectés`, `SPOF critiques`, `SPOF élevés`, `Avertissements`), filtres recherche + sévérité, `DataTable` (export CSV `naica-spofs`) : `Sévérité`, `Site`, `Équipement / Entité`, `Type de SPOF`, `Impact potentiel`, `Recommandation`.

---

## 18. Conformité CIS — `/conformite`

- **Libellé exact dans la barre latérale** : `Conformité CIS` (icône `ListChecks`, vue RBAC `conformite`)
- **Routes URL** : `/conformite` (vue globale, supporte `?framework=<id>`) et `/conformite/policy/[id]` (détail d'une politique)
- **Fichiers du code** :
  - Pages Next.js : `frontend/app/conformite/page.tsx`, `frontend/app/conformite/policy/[id]/page.tsx`
  - Composants React : `ConformiteContent` (`frontend/components/naica/conformite.tsx`), `FamilyCards` (`compliance/families.tsx`), `PolicyDetailContent` (`compliance/policy-detail.tsx`), `TreatmentPanel` (`compliance/treatment.tsx`), `CountsBar`/`StateBadge`/`GovernanceBadge` (`compliance/bits.tsx`), `SiteScoresChart` & `SeverityDonut` (`charts.tsx`), `DataTable`
  - Routes API appelées : `GET /api/v1/compliance/score-breakdown`, `GET /api/v1/compliance/families`, `GET /api/v1/findings`, `GET /api/v1/compliance/frameworks/{id}`, `GET /api/v1/compliance/policies/{id}`, `POST /api/v1/compliance/treatments/plan`
  - Backend Python : `backend/api/rest.py`, `backend/naica/compliance/{scoring,store,views,planners}.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Où en est notre conformité par axe (gouverné, technique, architecture, système), comment se mappe-t-elle à CIS IOS / ISO 27001 / ANSSI, et quel plan de traitement préparer pour chaque écart ? »*
- **Contenu intégral de l'écran** :
  - **Vue `/conformite`** (`Conformité` — `Familles de contrôles, politiques NAICA, preuves et traitements`) :
    - `FrameworkPanel` optionnel (`?framework=…`) : vue dédupliquée par référentiel (`ISO 27001:2022`, `CIS IOS`, `ANSSI`).
    - **`ScoreBreakdown` (`État du parc par axe`, 5 cartes KPI)** : `Global (gouverné)`, `Technique`, `Architecture`, `Système`, `Couverture` (`preuves de moins de 7 jours · X exception(s) approuvée(s)`).
    - **`Familles de contrôles` (`FamilyCards`)** : cartes par famille avec `CountsBar` (`PASS`/`FAIL`/`UNKNOWN`/`NOT_APPLICABLE`/`ERROR`), tendance, badges référentiels cliquables, suivi traitements/exceptions et liens vers `/conformite/policy/{id}`.
    - **`Constats détaillés (vue historique)`** : graphiques Recharts `SiteScoresChart` (barres 0–100 %) et `SeverityDonut` (anneau par sévérité), table `Règles les plus enfreintes` et `DataTable` `Constats actifs` (CSV `naica-conformite`, pagination 20).
  - **Sous-page `/conformite/policy/[id]`** : objectif, évaluateur déterministe sans LLM, correspondances référentiels, références externes, `CountsBar`, `Actifs en écart` (bouton `Options de traitement` ouvrant `TreatmentPanel` : 1. Contrôle déterministe & garde-fous avec `LIVE_CONFIG_APPLY_ENABLED = false` + dry-run CLI, 2. Explication IA, 3. Décision humaine & formulaire d'attestations `console_fallback`, `naica_reachability`, `target_vlan`, `new_ip`), exceptions et suivi.
  - **Règles de vérité** : `UNKNOWN` n'est jamais compté conforme ; les preuves > 7 jours sortent du score ; une exception approuvée sort du score gouverné mais jamais du score technique.

---

## 19. Politiques pare-feu — `/fortigate`

- **Libellé exact dans la barre latérale** : `Politiques pare-feu` (icône `Flame`, vue RBAC `fortigate` / `politiques_pare_feu`)
- **Route URL** : `/fortigate`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/fortigate/page.tsx` (`FortigatePage`)
  - Composants React : `FortigateContent` & `ReportView` (`frontend/components/naica/fortigate.tsx`), `SecurityHygiene` (`security-hygiene.tsx`)
  - Routes API appelées :
    - Lecture : `GET /api/v1/security/hygiene/overview`, `GET /api/v1/security/hygiene/unused-policies`, `GET /api/v1/fortigate`, `GET /api/v1/fortigate/history`
    - Écriture (`require_operator`) : `POST /api/v1/fortigate/analyze`, `POST /api/v1/fortigate/analyze-file`, `POST /api/v1/fortigate/fetch` (collecte API `read_only=True` + persistance scan)
  - Backend Python : `backend/api/rest.py`, `backend/api/hygiene_routes.py`, `backend/naica/analyze/fortigate.py`, `backend/naica/collect/fortigate_api.py`, `backend/naica/analyze/firewall_l2_hygiene.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quelles règles FortiGate sont trop permissives (ANY→ANY, temporaires, sans log/UTM, 0-hit), et comment lancer une analyse manuelle ou en direct d'un pare-feu ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `FortiGate`, sous-titre `Analyse des politiques de pare-feu`.
  - **2 sous-onglets** :
    1. **`Hygiène pare-feux & Port-Security L2`** (défaut) : monte `<SecurityHygiene />` (4 KPIs, plan de nettoyage P1–P4 avec CLI FortiOS, audit L2, règles 0-hit).
    2. **`Import manuel & historique des analyses`** (`scan`) :
       - Actions opérateur (`operator`/`admin`) : 3 cartes — `Exports disponibles` (fichiers `forti/` → `analyze-file`), `Lecture en direct (API)` (pare-feux inventoriés → `fetch`), `Coller un export` (`<textarea>` + bouton `Analyser` → `analyze`).
       - `ReportView` (compteurs + constats) et tableau `Historique des analyses` (`Date`, `Site`, `Source`, `Règles`).

---

## 20. Sécurité des ports (L2) — `/securite-l2`

- **Libellé exact dans la barre latérale** : `Sécurité des ports (L2)` (icône `Lock`, vue RBAC `securite_l2`)
- **Route URL** : `/securite-l2`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/securite-l2/page.tsx` (`SecuriteL2Page`)
  - Composants React : `SecurityHygiene` (`frontend/components/naica/security-hygiene.tsx`, monté avec `defaultTab="l2"` et `selectedSite` via `useSiteFilter()`), `KpiCard`, `DataTable`, `ScorePill`
  - Routes API appelées (100 % lecture seule, `require_viewer`) : `GET /api/v1/security/hygiene/overview[?site=…]`, `GET /api/v1/security/hygiene/unused-policies[?site=…]`
  - Backend Python : `backend/api/hygiene_routes.py`, `backend/naica/analyze/firewall_l2_hygiene.py` (`audit_l2_port_security`)
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quels switches d'accès exposent des ports sans Port-Security, BPDU Guard, DHCP Snooping, Storm-Control ou 802.1X, et quel script Cisco IOS appliquer ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Sécurité des ports (L2)`, sous-titre `Port-Security, BPDU Guard, DHCP Snooping, Storm-Control et 802.1X sur les switchs`.
  - Bandeau des 4 KPIs `SecurityHygiene` + sélecteur des 3 onglets démarrant directement sur **`Audit Port-Security & durcissement L2`**.
  - **Table `Matrice de durcissement L2 des switches Cisco`** (`DataTable`, pagination 15, recherche, CSV `naica-l2-port-security-audit`) : `Switch` (`hostname`, `ip`, `site`, `role`), `Score L2`, `Ports exposés` (`exposed / total`), `Contrôles L2 (5)` (`Port-Sec`, `BPDU Guard`, `DHCP Snoop`, `Storm-Ctrl`, `802.1X`, gris neutre si `UNCOLLECTED`), `Remédiation` (bouton `CLI IOS`).
  - **Panneau inférieur `Script de durcissement Cisco IOS — {hostname}`** : score, liste des ports exposés (12 + `+N autres`), bloc `<pre>` CLI Cisco IOS et bouton `Copier la CLI Cisco`.
  - **Actions** : 100 % lecture seule + copie CLI + export CSV.

---

## 21. Vulnérabilités applicables — `/vulnerabilites`

- **Libellé exact dans la barre latérale** : `Vulnérabilités applicables` (icône `ShieldAlert`, vue RBAC `vulnerabilites`)
- **Route URL** : `/vulnerabilites`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/vulnerabilites/page.tsx` (`VulnerabilitesPage`)
  - Composants React : `VulnerabilitesContent` (`frontend/components/naica/vulnerabilites.tsx`), `KpiCard`, `DataTable`, `SeverityBadge`
  - Routes API appelées : `GET /api/v1/cves?min_cvss=7` (100 % lecture seule, `require_viewer`)
  - Backend Python : `backend/api/rest.py` (`cves`), `backend/naica/database.py` (`list_active_cves`)
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quelles vulnérabilités CVE (CVSS ≥ 7) affectent nos équipements selon leur version IOS observée et la base Cisco PSIRT ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Vulnérabilités`, sous-titre `CVE croisées avec la base Cisco PSIRT`.
  - **3 KPIs** : `CVE critiques (CVSS ≥ 9)` (`danger`), `CVE hautes (7 – 9)` (`warning`), `Total actives (CVSS ≥ 7)`.
  - **Tableau `Équipements les plus exposés`** : top 10 équipements par nombre de CVE.
  - **`DataTable` `Vulnérabilités détectées`** (export CSV `naica-cves`, plafonné à 500 items côté API) : `CVE` (lien externe `advisory_url`), `CVSS`, `Sévérité` (`SeverityBadge`), `Équipement` (`hostname · site`), `Version` (`ios_version`).
  - **Actions** : 100 % lecture seule + tri + export CSV.

---

## 22. Dérive — `/derive`

- **Libellé exact dans la barre latérale** : `Dérive` (icône `RefreshCw`, vue RBAC `derive`)
- **Route URL** : `/derive`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/derive/page.tsx` (`DerivePage`)
  - Composants React : `DeriveContent` (`frontend/components/naica/derive.tsx`, incluant `TopologyDriftView` et `InventoryDriftView`), helpers `frontend/lib/outage.ts`
  - Routes API appelées :
    - Topologie : `GET /api/v1/topology/drift`, `POST /api/v1/topology/snapshot` (bouton `Figer Baseline`)
    - Inventaire : `GET /api/v1/inventory/drift`, `POST /api/v1/inventory/drift/{id}/apply` (`require_admin`), `POST /api/v1/inventory/drift/{id}/dismiss` (`require_admin`)
  - Backend Python : `backend/api/topology_drift_routes.py`, `backend/api/rest.py`, `backend/naica/analyze/topology_drift.py`, `backend/naica/inventory_drift.py`, `backend/naica/persistence/repositories/inventory_drift.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Le câblage L2/L3 ou le root STP a-t-il dérivé par rapport à la référence, et quels écarts entre le réseau réel et l'inventaire doivent être appliqués ou écartés ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Dérive d'inventaire`, sous-titre `Écarts entre l'inventaire et ce que le réseau montre — les propositions sont appliquées par un humain` + liens rapides vers `/archives-config` et `/changements`.
  - **2 sous-onglets** :
    1. **`Topologie & Câblage L2/L3`** (défaut) :
       - Bandeau `Score de Stabilité Topologique` (`drift_score %`, badge `CRITICAL`/`WARNING`/OK), boutons `Réévaluer` et **`Figer Baseline`** (confirmation + `POST /api/v1/topology/snapshot`).
       - **4 KPIs** : `Liens Déconnectés`, `Liens Ajoutés`, `Modifications VLAN/Débit`, `Écarts Root STP`.
       - Liste `Alertes de Dérive Détectées (N)` ou état sain `Aucune Dérive de Câblage Détectée`.
    2. **`Dérive d'inventaire`** :
       - Encart gouvernance (traçabilité `handled_by`, `handled_at`).
       - Filtres statut : `À traiter` (`OPEN`, défaut), `Corrigé automatiquement` (`AUTO_APPLIED`), `Appliqué par un humain` (`APPLIED`), `Écarté` (`DISMISSED`), `Tous`.
       - Cartes par constat avec actions réservées à **`admin`** (`canDecideDrift`) : bouton **`Appliquer`** (uniquement pour les types sûrs `update_fields`, `add_device`, `rename_device`, sinon `Traitement manuel requis`) et bouton **`Écarter`**.

---

# Groupe 4 — Veille (2 onglets)

Le groupe **Veille** confronte les signaux externes (bulletins constructeurs/menaces et annonces de maintenance opérateurs) au parc observé.

---

## 23. Bulletins de sécurité — `/veille`

- **Libellé exact dans la barre latérale** : `Bulletins de sécurité` (icône `ShieldAlert`, vue RBAC `veille`)
- **Route URL** : `/veille`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/veille/page.tsx`
  - Composants React : `VeilleContent` (`frontend/components/naica/veille.tsx`, incluant `RowsTable` et `HealthTable`), helpers `frontend/lib/watch.ts`
  - Routes API appelées :
    - Lecture (`require_viewer`) : `GET /api/v1/watch/workspace` (lecture seule du stocké, zéro appel réseau sortant)
    - Écriture (`require_admin`) : `POST /api/v1/watch/sources/{source_id}/enable`, `POST /api/v1/watch/sources/{source_id}/fetch`, `POST /api/v1/watch/evaluate?assess_psirt=true`
  - Backend Python : `backend/api/watch_routes.py`, `backend/naica/watch/{service,parsers,evaluate,assess,versions,schema,scheduler}.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quels bulletins de sécurité externes (CISA KEV, FIRST EPSS, Fortinet CSAF/RSS, NVD, Cisco PSIRT) concernent réellement notre parc et quelle est la santé d'ingestion des sources ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Veille externe`, sous-titre `Bulletins constructeurs et menaces confrontés au parc : applicabilité, pertinence, santé d'ingestion`.
  - **4 KPIs cliquables** (basculent sur le sous-onglet correspondant) : `Pertinents` (`Confirmés ou possibles`), `À revoir` (`Applicabilité à évaluer`), `Non applicables` (`Sans actif observé concerné`), `Sources actives` (`Configuration & ingestion`).
  - **4 sous-onglets** : `Pertinents (n)` | `À revoir (n)` | `Non applicables (n)` | `Sources & Ingestion (x/y)`.
  - **Filtre recherche** (`Filtrer par CVE, titre, équipement…`) sur les 3 onglets de bulletins.
  - **Tableaux** :
    - `RowsTable` (`Pertinents` & `À revoir`) : `Bulletin & CVE` (lien externe + puces CVE), `Publié`, `Score / Menace` (`CVSS`, badge rouge `KEV`, `EPSS %`), `Équipements` (3 premiers + `+n`), `Applicabilité` (`Confirmée` / `Possible — non confirmée` / `Non applicable` / `Inconnue` / `Non évaluée`), `Priorité` (`Critique`/`Élevée`/`Moyenne`/`Faible`/`Aucune`/`Non évaluée`), `Décision` (`À décider` / `À surveiller` + type `Fenêtre de maintenance` / `Atténuer ou accepter le risque` / `Planification du renouvellement`).
    - `Non applicables` : `Bulletin`, `Publié`, `CVSS`, `Constat`.
    - `HealthTable` (`Sources & Ingestion`) : `Source`, `Mode` (`Récupération explicite`, `Import hors ligne`, `Cache existant (Cisco)`, `Enrichissement hors ligne`), `État` (`À jour`, `Périmée`, `Jamais réussie`, `Désactivée`), `Dernier succès`, `Dernier échec`, `7 j (OK / échec)`, `Éléments`, et colonnes `Actions` pour `admin`.
  - **Actions écriture (`admin` uniquement)** : bouton global **`Évaluer l'applicabilité`** (`POST /watch/evaluate?assess_psirt=true`), et par source : **`Activer` / `Désactiver`** et **`Récupérer`** (sources publiques allowlistées : `www.cisa.gov`, `api.first.org`, `filestore.fortinet.com`, `services.nvd.nist.gov`).
  - **Règles de vérité** : état `NO_DATA` explicite (*« Ce n'est pas une absence de risque »*) ; sources désactivées par défaut ; `POSSIBLE` jamais confondu avec `CONFIRMED`.

---

## 24. Maintenances opérateurs — `/maintenances`

- **Libellé exact dans la barre latérale** : `Maintenances opérateurs` (icône `CloudSun`, vue RBAC `maintenances`)
- **Route URL** : `/maintenances`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/maintenances/page.tsx`
  - Composants React : `MaintenancesContent` (`frontend/components/naica/maintenances.tsx`), `StandardEmptyState` (`empty-state.tsx`), `useSiteFilter` (`site-context.tsx`), helpers `frontend/lib/commissioning.ts`
  - Routes API appelées :
    - Lecture : `GET /api/v1/operator-maintenances`
    - Écriture (`require_operator`, vue `maintenances` en WRITE) : `POST /api/v1/operator-maintenances`, `POST /api/v1/operator-maintenances/{id}/cancel`
  - Backend Python : `backend/api/commissioning_routes.py`, `backend/naica/commissioning.py` (table SQLite `operator_maintenances`)
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quelles fenêtres de maintenance ont été annoncées par nos opérateurs télécoms afin de les rapprocher des situations et coupures WAN ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Maintenances opérateurs`, sous-titre `Maintenances annoncées, saisies à la main`.
  - **Filtre global de site** (`SiteContext`) : affiche les maintenances du site sélectionné + celles couvrant tous les sites.
  - **Formulaire `Saisir une maintenance annoncée`** (visible si `operator`/`admin` + `canWrite(access, "maintenances")`) : 6 champs (`Opérateur` avec datalist, `Site`, `Début`, `Fin`, `Description`, `Référence opérateur`), validation `ends_at > starts_at`, bouton **`Enregistrer`**.
  - **Liste des maintenances** : affiche opérateur, site, état calculé (`En cours` / `À venir` / `Passée` / `Annulée`), auteur (`Déclaré par …`), plage horaire, référence, description, et bouton en ligne **`Annuler cette maintenance`** (si `ONGOING`/`UPCOMING` + éditable, avec motif obligatoire ≥ 3 caractères et trace d'audit).
  - **Règles de vérité** : preuve toujours `DECLARED` ; note en tête rappelant que l'absence de saisie ne prouve pas l'absence de maintenance ; une maintenance **ne se supprime jamais**, elle s'annule avec motif.

---

# Groupe 5 — Pilotage (5 onglets)

Le groupe **Pilotage** traduit les faits techniques en arbitrages de gestion, priorités Responsable IT / Direction, criticité métier, renouvellement budgétaire et rapports diffusables.

---

## 25. Pilotage Responsable IT — `/pilotage`

- **Libellé exact dans la barre latérale** : `Pilotage Responsable IT` (icône `Gauge`, vue RBAC `pilotage_it`)
- **Route URL** : `/pilotage`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/pilotage/page.tsx`
  - Composants React : `PilotageItContent` (`frontend/components/naica/pilotage-it.tsx`), `StandardEmptyState` (`empty-state.tsx`), helpers `frontend/lib/situations.ts`
  - Routes API appelées : `GET /api/v1/pilotage-it` (100 % lecture seule)
  - Backend Python : `backend/api/rest.py` (`pilotage_it`), `backend/naica/situations.py` (`build_pilotage_it`), `backend/naica/edit/change_manager.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quels sont les 5 chantiers prioritaires du Responsable IT et quels équipements exacts se cachent derrière chaque chiffre ? »*
  - Page d'accueil par défaut de la persona `it_manager`.
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Pilotage Responsable IT`, sous-titre `Que traiter en priorité ? Chaque indicateur descend jusqu'aux équipements concernés`.
  - **Bandeau ambre** si `sources_failed` non vide.
  - **5 cartes KPI cliquables (`aria-expanded`) avec drill-down direct** :
    1. `Situations ouvertes` (`site`, `impact`, `action`)
    2. `Équipements sous 70 % de conformité mesurée` (top 50 triés par score croissant)
    3. `Équipements sans score (non évalués)` (top 50)
    4. `Équipements avec CVE critique (CVSS ≥ 9)` (top 50 avec jusqu'à 5 CVE)
    5. `Changements en attente d'approbation` (statut `DRY_RUN_OK` : `id`, `title`, `created_by`)
  - **Règle de vérité** : *« Chaque valeur est mesurée ; « non évalué » n'est jamais compté comme conforme. »* (100 % lecture seule).

---

## 26. Synthèse Direction — `/direction`

- **Libellé exact dans la barre latérale** : `Synthèse Direction` (icône `Gauge`, vue RBAC `direction`)
- **Route URL** : `/direction` (ancres `#situation`, `#decisions`, `#watch`, `#priorities`, `#risks`, `#renewal`, `#sites`, `#incidents`, `#cyber`, `#actions`, `#trends`)
- **Fichiers du code** :
  - Page Next.js : `frontend/app/direction/page.tsx`
  - Composants React : `ExecutiveContent` (`frontend/components/naica/executive.tsx`), `WatchSignalsBlock` (`watch-signals.tsx`), `ProofBadge` & `SiteTwoAxisBadge` (`proof-badge.tsx`), helpers `frontend/lib/executive.ts` et `frontend/lib/watch.ts`
  - Routes API appelées : `GET /api/v1/executive/overview` (100 % lecture seule, cache backend 30 s, zéro sonde réseau)
  - Backend Python : `backend/api/executive_routes.py`, `backend/naica/executive/{facts,engine,watch_signals,snapshot,governance,business}.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quelle est la santé globale de l'infrastructure, quelles décisions de direction sont attendues, quels sont nos risques stratégiques et notre trajectoire 30/90/365 jours ? »*
  - Page d'accueil par défaut de la persona `dsi`.
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Pilotage DSI`, sous-titre `Décisions, risques et trajectoires de l'infrastructure`.
  - **11 sections ordonnées (divulgation progressive)** :
    1. `#situation` (`État global de l'infrastructure`) : **8 KPIs cliquables** (`Infrastructure`, `Sites nominaux`, `Incidents majeurs`, `Décisions requises`, `Exposition cyber`, `Dette technologique`, `Liens WAN actifs`, `Conformité`) + fraîcheur (`fraîche < 24 h`/`à rafraîchir`/`inconnue`) + avertissement `data_gaps`.
    2. `#decisions` (`Ce qui nécessite votre attention`) : cartes `DecisionCard` triées (`À décider` → `À surveiller` → `Pour information`), budget/échéance (jamais inventés : `Estimation budgétaire non disponible` / `Échéance non définie`), accordéon `Pourquoi NAICA me montre cela ?` (Faits, Preuves, Règle, Impact, Recommandation, `ProofBadge`), lien `/cycle-de-vie` si lié au renouvellement.
    3. `#watch` (`Signaux externes pertinents`, `WatchSignalsBlock`) : max 5 signaux, badges `Exploitée (CISA KEV)`, lien `/veille`.
    4. `#priorities` (`Priorités 30 / 90 / 365 jours`) : 3 colonnes (`30 jours`, `90 jours`, `12 mois`).
    5. `#risks` (`Risques stratégiques`) : 6 domaines (`Disponibilité`, `Cyber`, `Dette technologique`, `Conformité`, `Résilience WAN`, `Qualité de connaissance`) avec tendance et indicateur `Action de direction requise`.
    6. `#renewal` (`Parc & renouvellement`) : synthèse + accordéon `Voir par site` + lien `/cycle-de-vie`.
    7. `#sites` (`Sites`) : grille de cartes vers `/sites/{site}` avec `SiteTwoAxisBadge`.
    8. `#incidents` (`Incidents majeurs`) : cartes avec lien `Examiner` (`/incidents/{id}`).
    9. `#cyber` (`Exposition cyber`) : décompte ou `Inconnue` + suivi traitement (`non suivi par NAICA` si `NOT_TRACKED`).
    10. `#actions` (`Plans d'action`) : 4 KPIs (`En cours`, `Bloqués`, `En attente de décision`, `Terminés`).
    11. `#trends` (`Tendances`) + lien bas de page `Explorer les données techniques` (`/?view=tech`).

---

## 27. Criticité métier — `/criticite`

- **Libellé exact dans la barre latérale** : `Criticité métier` (icône `ShieldCheck`, vue RBAC `criticite`)
- **Route URL** : `/criticite`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/criticite/page.tsx`
  - Composants React : `CriticiteContent` (`frontend/components/naica/criticite.tsx`), helpers `frontend/lib/watch.ts`
  - Routes API appelées :
    - Lecture (`require_viewer`) : `GET /api/v1/criticality`, `GET /api/v1/criticality/targets`, `GET /api/v1/criticality/{scope}/{key}/audit`
    - Écriture (`require_operator`, vue `criticite` en WRITE) : `PUT /api/v1/criticality/{scope}/{key}` (`{ value, note }`)
  - Backend Python : `backend/api/watch_routes.py` (`build_criticality_router`), `backend/naica/persistence/repositories/criticality.py` (tables `business_criticality` & `business_criticality_audit`)
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quelle est l'importance métier officielle de chaque site ou équipement, indépendamment de son rôle technique ? »*
  - Alimente la priorisation de la veille, du renouvellement et de la synthèse Direction.
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Criticité métier`, sous-titre `Importance métier déclarée des sites et des équipements — jamais déduite du rôle technique`.
  - **Formulaire de déclaration** (visible si `operator`/`admin`) : 4 champs (`Portée` : `Site` | `Équipement`, `Cible` alimentée par `/criticality/targets`, `Criticité` : `Critique`/`Élevée`/`Moyenne`/`Faible`/`Non définie`, `Justification (audit)` max 200 car.) + bouton **`Enregistrer`**.
  - **Tableau `Criticités déclarées (n)`** : `Portée`, `Cible`, `Criticité`, `Justification`, `Par`, `Le`, bouton lecture **`Historique`** ouvrant le journal d'audit détaillé (`old_value → new_value — note`).
  - **Règle de vérité** : défaut toujours `UNKNOWN` (`Non définie`) ; un `asset` prime sur son `site`.

---

## 28. Renouvellement & cycle de vie — `/cycle-de-vie`

- **Libellé exact dans la barre latérale** : `Renouvellement & cycle de vie` (icône `RefreshCw`, vue RBAC `cycle_de_vie`)
- **Route URL** : `/cycle-de-vie`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/cycle-de-vie/page.tsx`
  - Composants React : `CycleDeVieContent` et le tiroir dédié **`EquipmentLifecycleSheet`** (`frontend/components/naica/cycle-de-vie.tsx`), **`AssetIntelligencePanel`** (`frontend/components/naica/asset-intelligence.tsx`), `KpiCard`
  - Routes API appelées (100 % lecture seule) :
    - Vue principale : `GET /api/v1/renewal-plan`
    - Ouverture du tiroir `EquipmentLifecycleSheet` (3 appels parallèles via `Promise.allSettled`) : `GET /api/v1/device/{hostname}`, `GET /api/v1/assets/{hostname}/lifecycle`, `GET /api/v1/assets/{hostname}/identity`
    - Onglets de `AssetIntelligencePanel` (chargés à la demande) : `GET /api/v1/assets/{hostname}/identity`, `GET /api/v1/assets/{hostname}/lifecycle`, `GET /api/v1/assets/{hostname}/vulnerabilities`, `GET /api/v1/assets/{hostname}/upgrade`
  - Backend Python : `backend/api/assurance_routes.py`, `backend/api/rest.py` (`device`), `backend/naica/assurance/{service,renewal,identity,lifecycle_model,providers,vulnerability,upgrade,features,store,conflicts}.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quels équipements doivent être remplacés immédiatement, à 0–6 mois ou à 6–24 mois, sur quelle base factuelle EoS/EoL/CVE, et quelles données manquent encore ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Cycle de vie`, sous-titre `Plan de renouvellement du parc`.
  - **4 KPIs (`KpiCard`)** : `Immédiat` (`danger`), `0–6 mois` (`warning`), `6–24 mois`, `Priorité potentiellement sous-estimée` (`warning`).
  - **Encart méthodologique repliable (`<details>`)** : formule des 10 composantes pondérées sur 100 (`lifecycle_hardware` 25, `vulnerability_exposure` 20, `lifecycle_software` 15, `criticality` 8, `network_role` 8, `redundancy` 6, `failure_history` 6, `capacity` 4, `software_supportability` 4, `replacement_dependency` 4) ; toute composante inconnue ajoute 0 point.
  - **Filtres (4 contrôles)** : recherche texte (`équipement` ou `site`), select `Site`, select `Rôle`, select `Horizon` (`Immédiat`, `0–6 mois`, `6–12 mois`, `12–24 mois`, `À surveiller`).
  - **Tableau principal (7 colonnes, clic sur toute la ligne ou nom ouvre le tiroir)** : `Équipement`, `Site`, `Rôle`, `Score`, `Plage` (`score_range[0]–score_range[1]`), `Horizon` (avec alerte `⚠ sous-estimée`), `Données manquantes` (`Complet` ou `{unk}/{total} inconnues` avec tooltip).
  - **Tiroir latéral dédié `EquipmentLifecycleSheet`** (`max-w-2xl`, `role="dialog"`, fermeture `Escape` / backdrop / croix / `Fermer`) :
    - **En-tête fixe** : hostname, badge EoL calculé (`En fin de vie` / `En fin de support` / `Maintenu` / `Inconnu`), badge `Priorité : {horizon} ({score}/100)`, métadonnées en ligne (IP, Site, Modèle, Rôle).
    - **Section 1 — Informations Cycle de vie** : badge de preuve dominante (`Mesuré`/`Déduit`/`Déclaré`/`Inconnu` + source), 3 tuiles (`Fin de vente (EoS)`, `Fin de support (EoL)`, `Version IOS / OS actuelle`), bloc `Justification et recommandation de remplacement` et avertissement si priorité potentiellement sous-estimée.
    - **Section 2 — État en direct** : 3 tuiles (`Joignabilité ping/console` + latence ms, `Score de conformité` + date `Vu le…`, `Vulnérabilités & constats` dont nb CVE critiques `CVSS ≥ 9`) + bloc `Dernier constat`.
    - **Section 3 — Composantes du score de renouvellement** : détail point par point (`points/weight` ou `inconnu (0/weight)`).
    - **Section 4 — Intelligence d'actif détaillée (`AssetIntelligencePanel`, 4 sous-onglets)** :
      1. `Identité` : PID exact, famille, numéro de série, famille OS, révision matérielle (avec `EvidencePill` + confiance), membres de pile, lacunes (`≠ alertes`), conflits d'identité.
      2. `Cycle de vie` : blocs `Matériel (PID)` et `Logiciel (train)` avec les 4 jalons (`Fin de vente`, `Fin de maintenance logicielle`, `Fin du support de sécurité`, `Dernière date de support`), sources et erreurs fournisseurs éventuelles.
      3. `Vulnérabilités` : répartition par applicabilité (`applicable confirmé`, `possible`, `non applicable`, `inconnu`) et avis PSIRT détaillés (`advisory_id`, CVSS, release affectée/corrigée, raisons).
      4. `Mise à niveau` : `readiness`, mention `conseil uniquement — aucune mise à niveau n'est lancée`, versions (`Installée`, `Première release corrigée`, `Recommandée constructeur`, `Candidat`), justifications, blocages et prérequis (`met`/`unmet`/`inconnu`).
    - **Pied fixe** : bouton `Fermer` et lien **`Ouvrir la fiche technique complète`** (`/device/{hostname}`).

---

## 29. Rapports — `/rapports`

- **Libellé exact dans la barre latérale** : `Rapports` (icône `FileText`, vue RBAC `rapports`)
- **Route URL** : `/rapports`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/rapports/page.tsx`
  - Composants React : `ReportsContent` (`frontend/components/naica/reports.tsx`), `KpiCard`, `SiteScoresChart` (`charts.tsx`), `SeverityBadge`, `Timestamp`
  - Routes API appelées :
    - Lecture : `GET /api/v1/reports`, `GET /api/v1/reports/download/{filename}`
    - Génération (`require_operator`, `READ_LIKE_POST` côté vue) : `POST /api/v1/reports/generate`
  - Backend Python : `backend/api/rest.py`, `backend/naica/reports/{weekly_activity,audiences,scheduled,structured,renderer}.py`, `backend/naica/analyze/line_weather.py` (`get_cached_weather(refresh=False)`), `backend/naica/notify/mail_notifier.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Comment générer et diffuser un rapport HTML ou PDF adapté à chaque public (Opérateur, Responsable IT, Direction, Auditeur, Activité), consulter les archives et suivre la météo WAN ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Rapports`, sous-titre `Synthèses, analyses IA et météo des liens WAN`.
  - **Bloc `Générer un rapport`** :
    - Sélecteur période (`Journalier 24 h`, `Hebdomadaire 7 j`, `Mensuel 30 j`), sélecteur public (`Opérateur`, `Responsable IT`, `Direction`, `Auditeur`, `Activité`).
    - Pour le public `Activité` : cases à cocher `Envoyer par e-mail (destinataires Paramètres)` et `Ouvrir un ticket GLPI`.
    - Boutons d'action **`HTML`** et **`PDF`** (génère, affiche la provenance `data_cutoff` / `failed_sections` / `trends_status` / mode IA ou déterministe, puis télécharge automatiquement).
    - Sous-blocs lecture seule : `Envoi planifié par public (reports.scheduled_audiences)` et `Génération automatique planifiée`.
  - **Bloc `Rapports générés`** : filtre période (`Tous`/`Journalier`/`Hebdo`/`Mensuel`), liste avec format, public, taille, date et bouton **`Télécharger`**.
  - **4 KPIs** : `Score global` (`—` si `avg_score_known === false`), `Équipements` (joignables/hors ligne/console fermée), `CVE critiques`, `Constats critiques`.
  - **Graphique `SiteScoresChart`** (barres conformité par site, moyenne 7 j) + carte **`Météo des liens WAN`** (cache lecture seule + `AI_DISCLAIMER`).
  - **Analyses assistées par IA** (max 8 cartes), **Historique des collectes** (10 dernières) et **Principales non-conformités** (top 10).

---

# Groupe 6 — Aide & IA (2 onglets)

Le groupe **Aide & IA** réunit l'assistant conversationnel ancré sur la base NAICA (accompagné de son panneau latéral d'investigation guidée accessible depuis toutes les pages) et le guide d'utilisation intégré.

---

## 30. Assistant IA — `/assistant` (+ Panneau latéral & Investigation guidée)

- **Libellé exact dans la barre latérale** : `Assistant IA` (icône `MessageSquare`, vue RBAC `assistant`)
- **Route URL** : `/assistant` (plus panneau latéral global `AssistantPanel` monté dans `PageHeader` sur toutes les autres pages si `canSee(access, "/assistant")`)
- **Fichiers du code** :
  - Page Next.js : `frontend/app/assistant/page.tsx`
  - Composants React :
    - `AssistantContent` (`frontend/components/naica/assistant.tsx`) + `MarkdownText` (`markdown-text.tsx`)
    - **`AssistantPanel`** (`frontend/components/naica/assistant-panel.tsx`) — panneau latéral à 2 onglets (`Question rapide` + `Investigation guidée`)
    - **`InvestigationPanel`** (`frontend/components/naica/investigation-panel.tsx`) — investigation déterministe 6 outils
    - **`ContextualExplainer`** (`frontend/components/naica/contextual-explainer.tsx`) — utilisé dans `/alertes` et `/incidents/[id]`
  - Routes API appelées :
    - Assistant & audits : `GET /api/v1/devices` (autocomplétion `@hostname`), `GET /api/v1/assistant/sessions`, `GET /api/v1/assistant/sessions/{id}`, `DELETE /api/v1/assistant/sessions/{id}`, `POST /api/v1/assistant`, `GET /api/v1/assistant/job/{job_id}`, `POST /api/v1/assistant/audit` (`require_full_audit_scope`), `POST /api/v1/assistant/audit/by-type` (`require_full_audit_scope`), `GET /api/v1/assistant/audit/job/{job_id}`, `POST /api/v1/assistant/pdf`
    - Investigation guidée : `POST /api/v1/investigate` (`require_viewer`, `{ target, question, use_llm: false }`), `GET /api/v1/investigate/tools`
  - Backend Python : `backend/api/rest.py`, `backend/api/investigate_routes.py`, `backend/naica/rag/{chat_service,audit,context_builder,device_focus,indexer}.py`, `backend/naica/investigate/{agent,tools}.py`, `backend/naica/reports/renderer.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Comment interroger en langage naturel la base NAICA, lancer un audit global du parc ou mener une investigation structurée lecture seule sur un site/équipement sans quitter l'écran courant ? »*
- **Contenu intégral de l'écran `/assistant`** :
  - **En-tête (`AppShell`)** : Titre `Assistant IA`, sous-titre `Réponses ancrées sur la base NAICA`.
  - **Colonne gauche `Conversations`** : bouton `+` (`Nouvelle conversation`), historique jusqu'à 30 sessions persistées (`naica_chat_session_id`), compteur de messages, bouton `Supprimer` (propriétaire uniquement).
  - **Zone conversationnelle** :
    - Écran vide : 3 suggestions cliquables (*score < 20*, *CVE critiques Bonaberi*, *règles CIS les plus enfreintes*), et si `canRunFullAudit(access)` (lecture sur `parc` + `conformite` + `vulnerabilites`) : boutons **`Analyse globale du parc`** et **`Config standardisée par type`**.
    - Barre de saisie avec autocomplétion `@hostname` (6 suggestions, clavier flèches/Entrée/Tab/Échap).
    - Réponses IA : bandeau `AI_DISCLAIMER` (*« Analyse générée par IA — informative, non autoritaire »*), modèle + `(traitement sur site)` / `(traitement hors site)`, badge d'ancrage (`Réponse déterministe (base NAICA)` | `Ancre base (vérifié)` | `Partiellement ancré` | `Non ancré` | `Généré par IA — ancrage non vérifié`), mention de repli déterministe si IA indisponible, bouton **`PDF`** (`NAICA_audit.pdf`) sur les audits, et liens cliquables `Equipements concernes` (`/device/<hostname>`).
- **Contenu intégral du panneau latéral global `AssistantPanel`** (bouton `Assistant` dans l'en-tête de toutes les pages) :
  - **Onglet 1 — `Question rapide`** : `AssistantContent` en mode compact pré-contextualisé avec la page et le site courants (`pageContext(pathname, selectedSite)`), lien `Historique complet` → `/assistant`.
  - **Onglet 2 — `Investigation guidée` (`InvestigationPanel`)** :
    - Badges `Lecture seule · Traçable` et `6 outils déterministes` ; cible pré-remplie depuis l'URL (`/device/<id>`, `/sites/<id>`) ou le site sélectionné ; champs `Cible` et `Question`, bouton **`Lancer l'investigation`**.
    - **6 outils déterministes lecture seule** (chacun respectant strictement l'isolation RBAC par vue) :
      1. `resolve_target` (*Résolution de la cible*)
      2. `inspect_device_reachability` (*Joignabilité & fraîcheur équipement*, transitions + flapping)
      3. `inspect_site_outage_rca` (*Analyse de panne & isolement du site RCA + SPOF*)
      4. `inspect_topology_context` (*Contexte topologique CDP/LLDP & L3*)
      5. `inspect_alerts_and_maintenances` (*Alertes ouvertes & maintenances opérateurs*)
      6. `inspect_drifts_and_exposure` (*Dérives de configuration, conformité & CVE*)
    - **Rapport restitué** : `Synthèse déterministe` (durée ms, type résolu), accordéon `Étapes d'investigation` (statuts `OK`/`Vide`/`Restreint RBAC`/`Erreur` + badges preuve `Mesuré`/`Déduit`/`Déclaré`/`Inconnu`), `Faits établis`, `Hypothèses (à confirmer)` (confiance élevée/moyenne/faible), `Zones d'inconnu` et `Vérifications recommandées` (avec `command_hint`).

---

## 31. Guide d'utilisation — `/documentation`

- **Libellé exact dans la barre latérale** : `Guide d'utilisation` (icône `BookOpen`, absente de `HREF_VIEW` → toujours visible pour tout utilisateur authentifié)
- **Route URL** : `/documentation`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/documentation/page.tsx`
  - Composants React : `DocumentationContent` (`frontend/components/naica/documentation.tsx`), `Onboarding` (`onboarding.tsx`)
  - Données statiques (aucun appel API) : `frontend/lib/guide.ts`, `frontend/lib/glossary.ts`, `frontend/lib/onboarding.ts`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Comment prendre en main chaque module de NAICA, comprendre un terme métier (SPOF, KEV, CAB, preuve…) ou relancer le parcours d'accueil ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Guide d'utilisation`, sous-titre `Documentation de bout en bout de chaque fonctionnalité de NAICA`.
  - **Barre de recherche temps réel** (`Rechercher dans le guide et le glossaire…`) + bouton **`Revoir l'introduction`** (rouvre la modale `Onboarding` : 4 étapes communes + 1 étape adaptée au rôle `viewer`/`operator`/`admin`).
  - **Sommaire latéral fixe en 4 parties (46 sections au total)** :
    1. `Guide d'utilisation` (`usage`) : 24 sections
    2. `Guide de l'opérateur` (`operator`, badge `Opérateur requis`) : 8 sections
    3. `Guide de l'administrateur` (`admin`, badge `Administrateur requis`) : 11 sections
    4. `Référence` (`reference`) : 3 sections (`Transparence de l'IA`, `Limites de l'intégration GLPI`, `Dépannage`) + **Glossaire** (`#glossaire`, **16 termes** avec ancres `#glossaire-<id>`, définition, encart `Pour vous :` et liens `Voir aussi :`).
  - **Actions** : 100 % lecture seule.

---

# Groupe 7 — Administration (4 onglets)

> **Visibilité stricte** : le groupe **Administration** n'apparaît dans la barre latérale que lorsque `getRole() === "admin"`. Toutes les routes d'écriture associées sont protégées côté API par `Depends(require_admin)` (ou `require_operator` pour le déclenchement des collectes) et journalisées dans le journal d'audit.

---

## 32. Utilisateurs — `/utilisateurs`

- **Libellé exact dans la barre latérale** : `Utilisateurs` (icône `Users`, vue RBAC `utilisateurs`)
- **Route URL** : `/utilisateurs`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/utilisateurs/page.tsx`
  - Composants React : `UsersContent` et `AccessEditor` (`frontend/components/naica/users.tsx`)
  - Routes API appelées (toutes protégées par `Depends(require_admin)` et auditées via `_audit_api_action`) :
    - `GET /api/v1/users` → `{ users, roles, personas, me }`
    - `POST /api/v1/users` → création `{ username, password, role, persona }`
    - `POST /api/v1/users/{username}/role` → modification du rôle + révocation des sessions du compte (`db.delete_user_sessions`)
    - `POST /api/v1/users/{username}/persona` → modification du profil d'accueil UX (n'accorde aucun droit, pas de révocation)
    - `GET /api/v1/users/{username}/access` → `{ own_grants, profile_defaults, effective, views, levels, persona }`
    - `PUT /api/v1/users/{username}/access` → remplacement des `view_grants` (validé contre `access.VIEWS` et `access.LEVELS`)
    - `POST /api/v1/users/{username}/password` → réinitialisation du mot de passe
    - `DELETE /api/v1/users/{username}` → suppression (refusée sur soi-même et sur le dernier administrateur actif) + révocation des sessions
  - Backend Python : `backend/api/rest.py`, `backend/naica/access.py`, `backend/naica/database.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Qui a accès à NAICA, avec quel rôle (lecture / opérateur / admin), quel parcours d'accueil (persona) et quels droits précis sur chacune des 38 vues ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Utilisateurs`, sous-titre `Comptes et rôles (RBAC)`.
  - **Formulaire `Nouvel utilisateur`** (écriture admin) : `Identifiant`, `Mot de passe`, select `Rôle` (`viewer`, `operator`, `admin`), select `Profil d'accueil` (`Profil : navigation complète`, `DSI / Direction`, `Responsable IT`, `Exploitation réseau`, `Audit sécurité`), bouton **`Créer`**.
  - **Tableau des comptes** :
    - Colonnes : `Utilisateur` (mention `(vous)`), `Rôle` (select inline), `Profil d'accueil` (select inline avec info-bulle *« Ce que l'utilisateur voit en premier — n'accorde aucun droit »*), `Dernière connexion`, `Actions`.
    - Boutons d'action par ligne : **`Accès`** (ouvre `AccessEditor`), icône clé **`Réinitialiser le mot de passe`** (`prompt()`), icône corbeille **`Supprimer`** (`confirm()`).
  - **Panneau `AccessEditor` (`Accès de <username>`)** : grille 2 colonnes listant les **38 vues** de la plateforme avec leur niveau effectif et un sélecteur par vue (`Hérité du profil : …` / `Aucun accès` / `Lecture` / `Lecture + écriture`), bouton **`Enregistrer les droits`**.
  - **Règles de sécurité** : impossible de supprimer son propre compte ni le dernier `admin` ; la vue `utilisateurs` reste toujours forcée en écriture pour tout `admin`.

---

## 33. Paramètres & connecteurs — `/parametres`

- **Libellé exact dans la barre latérale** : `Paramètres & connecteurs` (icône `Settings`, vue RBAC `parametres`)
- **Route URL** : `/parametres`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/parametres/page.tsx`
  - Composants React : `SettingsContent`, `ConnectorCard`, `Section`, `Field`, `Toggle` (`frontend/components/naica/settings.tsx`)
  - Routes API appelées (toutes `Depends(require_admin)`) :
    - `GET /api/v1/settings` (renvoie la configuration expurgée via `redact_dict_secrets`)
    - `POST /api/v1/settings` (valide `freshness > 0`, chiffre les secrets dans le Vault Fernet `config/vault.py`, pose les références `VAULT:<clé>`, synchronise `watch_sources.enabled` en base et journalise l'audit)
    - `GET /api/v1/connectors` (statut, `enabled`, `configured`, `last_run`, `counts` des 11 connecteurs)
    - `POST /api/v1/connectors/{name}/test` (test live pour chacun des 11 connecteurs)
    - `POST /api/v1/connectors/{name}/sync` (synchronisation manuelle pour chacun des 11 connecteurs)
    - `POST /api/v1/connectors/ollama/test` (interroge `GET {base_url}/api/tags`, détecte `local`/`remote` et la présence du modèle)
  - Backend Python : `backend/api/rest.py`, `backend/api/connectors_routes.py`, `backend/config/vault.py`, `backend/naica/connectors/{base,netbox,zabbix,prtg,opennms,wazuh,siem,operator_feeds}.py`, `backend/naica/operational/glpi_client.py`, `backend/naica/watch/service.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Comment raccorder NAICA aux outils externes (supervision, SIEM, IPAM, GLPI, veille), régler les seuils de fraîcheur, configurer l'IA Ollama, la collecte, FortiGate, SMTP et stocker tous les secrets de manière chiffrée ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Paramètres`, sous-titre `Configuration de la plateforme`.
  - **Pied de page fixe (sticky footer)** : bouton **`Enregistrer les paramètres`** (sauvegarde atomique de l'ensemble des 5 onglets) + retour succès/erreur.

### Les 5 onglets exacts (`TABS`)

1. **`Connecteurs externes` (`connectors`)** :
   - **Vue grille** : compteur `X / 11 actifs`, 4 catégories, cartes cliquables avec badges d'état (`Actif`, `Configuré`, `Non configuré`, `Erreur`), badge de mode (`Lecture seule`, `Bidirectionnel`, `Export sortant`), résumé, âge de dernière synchro et bouton `Configurer →`.
   - **Vue détail (`ConnectorCard`)** : barre `← Retour aux connecteurs` + sélecteur rapide `Connecteur :`, champs de configuration propres au connecteur, et 2 boutons d'action systématiques : **`Tester la connexion`** (`POST /api/v1/connectors/{id}/test`) et **`Synchroniser`** (`POST /api/v1/connectors/{id}/sync`).

2. **`Veille & Planification` (`watch`)** :
   - **Planificateur de veille sécurité** : toggle `Activer la collecte planifiée de veille` (désactivé par défaut) + 4 sources (`CISA KEV` 24 h, `FIRST EPSS` 24 h, `Fortinet CSAF` 12 h, `NVD (Base CVE API v2.0)` 24 h) avec toggle individuel et `Cadence (heures)` (1–168).
   - **Planification des collectes et rapports** : toggle `Collecte automatique du parc` (`schedule.auto_collect`), champ `Rapport quotidien (heure)` (`schedule.daily_report_time`, défaut `07:00`).
   - **Vulnérabilités (Cisco PSIRT)** : `Score CVSS minimum pour alerte` (`cisco_psirt.min_cvss_score`, 0–10, défaut `7`).

3. **`Fraîcheur des données` (`freshness`)** :
   - Bandeau **Règle de vérité NAICA** : au-delà du seuil, une mesure redevient **Inconnue** et n'est jamais affichée en vert.
   - **6 seuils en secondes (`min=30`, `step=30`)** (`DEFAULT_FRESHNESS_SECONDS` dans `frontend/lib/truth.ts`) :
     1. `ping` — *Joignabilité (Ping)* : défaut `600 s` (10 min)
     2. `snmp` — *Supervision SNMP* : défaut `1800 s` (30 min)
     3. `config` — *Configuration SSH* : défaut `86400 s` (24 h)
     4. `fortigate_api` — *API FortiGate* : défaut `3600 s` (1 h)
     5. `watch` — *Veille vulnérabilités (CVE)* : défaut `172800 s` (48 h)
     6. `connectors` — *Connecteurs externes* : défaut `3600 s` (1 h)
   - Bouton **`Réinitialiser les seuils par défaut`**.

4. **`Assistant IA` (`ai`)** :
   - Section **Assistant IA (Ollama)** : toggle `Activer l'assistant IA`, bandeau dynamique `Mode LOCAL` vs `Mode DISTANT` (`aiProviderMode(base_url)`), `URL de base` (défaut `http://localhost:11434`), `Modèle`, presets cliquables (`qwen2.5-coder:7b`, `llama3.1:8b`, `mistral:7b`), `Clé API` (Vault `ollama_api_key`), bouton **`Tester le modèle`** (`POST /api/v1/connectors/ollama/test`, affiche la liste des modèles disponibles cliquables).

5. **`Collecte, FortiGate & Notifications` (`system`)** :
   - **Collecte réseau** : `Intervalle sauvegarde de configuration (heures)` (`6`), `Intervalle interrogation SNMP (minutes)` (`5`), `Processus de collecte parallèles` (`8`).
   - **FortiGate (API FortiOS)** : toggles `Activer l'interrogation FortiGate`, `Autoriser l'authentification par mot de passe (session web)` ; champs `Port d'administration HTTPS` (`11443`), `Utilisateur (compte lecture)` (`adm-local`), `Mot de passe FortiGate` (Vault `fortigate_pass`), `Jeton d'API FortiOS` (Vault `fortigate_token`).
   - **Billetterie & Effets externes** : toggles `Activer la billetterie (création de tickets)`, `Mode réel (autorise l'envoi effectif vers GLPI)` (`deployment.external_effects.ticketing_live`), `Ticket mensuel automatique` ; select `Canal de livraison` (`mock` / `api_rest` / `smtp`).
   - **Notifications e-mail (SMTP)** : `Serveur SMTP`, `Port SMTP` (`25`), `Adresse d'expédition`, `Mot de passe SMTP` (Vault `smtp_pass`), toggle `Chiffrement TLS (STARTTLS)`, textarea `Destinataires` (une adresse par ligne, alimente `recipients_critical`, `recipients_daily`, `recipients_weekly`).

### Inventaire complet des 11 connecteurs externes (`CONNECTOR_CATEGORIES` & `SUPPORTED_CONNECTORS`)

| Catégorie | ID | Nom UI | Mode | Rôle | Champs configurables (hors Test & Sync) |
|---|---|---|---|---|---|
| **Supervision** (3) | `zabbix` | Zabbix | Lecture seule | Hôtes, déclencheurs actifs et disponibilité | `enabled`, `verify_tls`, `url`, `username`, Vault `zabbix_token`, Vault `zabbix_password` |
| | `prtg` | PRTG | Lecture seule | Sondes et états de capteurs PRTG | `enabled`, `verify_tls`, `url`, `username`, Vault `prtg_token`, Vault `prtg_passhash` |
| | `opennms` | OpenNMS | Lecture seule | Alarmes, pannes actives (outages) et nœuds | `enabled`, `verify_tls`, `base_url`, `api_path` (`/api/v2`), `username`, Vault `opennms_pass` |
| **SIEM & Sécurité** (4) | `wazuh` | Wazuh | Lecture seule | Agents Wazuh et alertes d'agents déconnectés (JWT) | `enabled`, `verify_tls`, `url`, `username`, Vault `wazuh_password` |
| | `elastic_siem` | Elastic SIEM | Lecture seule | Alertes sécurité ouvertes depuis Elasticsearch | `enabled`, `verify_tls`, `url`, `index` (`.alerts-security.alerts-*`), Vault `elastic_api_key` |
| | `splunk` | Splunk | Lecture seule | Alertes déclenchées via API REST (Bearer) | `enabled`, `verify_tls`, `url`, `search_query` (optionnel), Vault `splunk_token` |
| | `syslog_cef` | Export Syslog / CEF | Export sortant | Export des alertes critiques/hautes en ArcSight CEF / RFC 5424 | `enabled`, `host`, `port` (`514`), `protocol` (`udp`/`tcp`), `min_severity` (`CRITIQUE`/`HAUTE`/`MOYENNE`/`BASSE`/`INFO`) |
| **IPAM & Ticketing** (2) | `netbox` | NetBox | Lecture seule | Enrichissement sites, équipements, IP et VLANs | `enabled`, `verify_tls`, `url`, Vault `netbox_token` |
| | `glpi` | GLPI | Bidirectionnel | Ouverture de tickets et synchronisation des statuts GLPI → NAICA | `enabled`, `bidirectional`, `verify_tls`, `auto_ticket_monthly`, `api_url`, `mode` (`api_rest`/`mail`), Vault `glpi_app_token`, Vault `glpi_user_token` |
| **Veille & Opérateurs** (2) | `nvd` | NVD (CVE API v2.0) | Lecture seule | Base nationale de vulnérabilités pour Cisco et Fortinet | `enabled`, `days_back` (1–120, défaut `30`), Vault `nvd_api_key` |
| | `operator_feeds` | Annonces opérateurs | Lecture seule | Flux RSS, Atom et pages d'état d'incidents et maintenances | `enabled`, liste dynamique `feeds[]` (`name`, `operator`, `url`, `format`: `rss`/`atom`/`json`, `enabled`, boutons `Ajouter un flux` / supprimer) |

### Inventaire complet des 16 clés Vault Fernet gérées par `/parametres` (`EMPTY_SECRETS` & `rest.py`)

Toutes les clés ci-dessous sont stockées chiffrées dans le coffre Fernet (`backend/config/vault.py`) et référencées dans la configuration sous la forme `VAULT:<clé>` (jamais renvoyées en clair par `GET /api/v1/settings`) :

| # | Clé Vault | Section / Connecteur cible | Usage |
|---:|---|---|---|
| 1 | `ollama_api_key` | `ollama.api_key` | Clé API pour fournisseur Ollama distant |
| 2 | `fortigate_pass` | `fortigate.password` | Mot de passe de session web FortiGate (lecture) |
| 3 | `fortigate_token` | `fortigate.token` | Jeton d'API REST FortiOS |
| 4 | `smtp_pass` | `notifications.mail` | Mot de passe d'authentification SMTP |
| 5 | `opennms_pass` | `opennms.password` | Mot de passe API OpenNMS |
| 6 | `netbox_token` | `connectors.netbox.token` | Jeton API NetBox |
| 7 | `zabbix_token` | `connectors.zabbix.token` | Jeton API Zabbix |
| 8 | `zabbix_password` | `connectors.zabbix.password` | Mot de passe utilisateur Zabbix |
| 9 | `prtg_token` | `connectors.prtg.token` | Jeton API PRTG |
| 10 | `prtg_passhash` | `connectors.prtg.passhash` | Passhash PRTG |
| 11 | `wazuh_password` | `connectors.wazuh.password` | Mot de passe API JWT Wazuh |
| 12 | `elastic_api_key` | `connectors.elastic_siem.api_key` | Clé API Elasticsearch / Elastic SIEM |
| 13 | `splunk_token` | `connectors.splunk.token` | Jeton Bearer Splunk |
| 14 | `glpi_app_token` | `notifications.glpi.app_token` | App-Token API REST GLPI |
| 15 | `glpi_user_token` | `notifications.glpi.user_token` | User-Token API REST GLPI |
| 16 | `nvd_api_key` | `connectors.nvd.api_key` | Clé API NVD v2.0 |

*(À titre complémentaire, hors `/parametres`, la gestion des équipements sur `/parc` utilise aussi les clés dynamiques `{hostname_lower}_pass`, `{hostname_lower}_enable` et `{hostname_lower}_snmp` dans le même coffre Fernet.)*

---

## 34. Collectes & planification — `/collections`

- **Libellé exact dans la barre latérale** : `Collectes & planification` (icône `DownloadCloud`, vue RBAC `collectes`)
- **Route URL** : `/collections`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/collections/page.tsx`
  - Composants React : `CollectionsContent` (`frontend/components/naica/collections.tsx`)
  - Routes API appelées :
    - Lecture : `GET /api/v1/collections` (historique max 50, liste `sites`, `running`, `log` 200 dernières lignes, `cve_scan`), `GET /api/v1/collections/log` (pollé toutes les 1,5 s tant que `running === true`)
    - Écriture (`require_operator`) : `POST /api/v1/collections/trigger` (`{ site, direct }` ; supporte aussi `device` et `include_fortigate` côté API)
  - Backend Python : `backend/api/rest.py`, `backend/naica/collect/config_collector.py`, `backend/naica/analyze/cis_engine.py`, `backend/naica/analyze/cve_engine.py`, `backend/naica/collect/fortigate_network.py`
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Comment déclencher manuellement une collecte sur tout le parc ou un site précis, suivre son avancement en direct (y compris le scan CIS et CVE) et consulter l'historique des passages ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Collectes`, sous-titre `Déclenchement et journal en direct`.
  - **Carte `Lancer une collecte`** : select site (`Tous les sites` ou site précis), checkbox `Mode direct (sur site, sans pivot)`, bouton **`Lancer`** / `Collecte en cours…` (`operator`/`admin`). Le thread backend enchaîne collecte des configurations → analyse CIS déterministe (`enrich_llm=False`) → scan CVE Cisco PSIRT borné au périmètre collecté.
  - **Carte `Journal de collecte`** (affichée si log non vide ou en cours) : console monospace sombre auto-scrollée + indicateur d'état du scan CVE (`Scan CVE : N nouvelle(s) CVE` ou `Indisponible`). À la fin de la collecte : purge automatique du cache API (`clearApiCache()`), rechargement et toast de confirmation.
  - **Carte `Historique des collectes`** : tableau 2 colonnes (`Date`, `Équipements collectés`).

---

## 35. Mise en service — `/mise-en-service`

- **Libellé exact dans la barre latérale** : `Mise en service` (icône `ListChecks`, vue RBAC `mise_en_service`)
- **Route URL** : `/mise-en-service`
- **Fichiers du code** :
  - Page Next.js : `frontend/app/mise-en-service/page.tsx`
  - Composants React : `CommissioningContent` et `Declare` (`frontend/components/naica/commissioning.tsx`), helpers `frontend/lib/commissioning.ts`
  - Routes API appelées :
    - Lecture : `GET /api/v1/commissioning/status` → `{ steps, done, total, sites, operators }`
    - Écriture (`Depends(require_admin)`, auditées `site_declare` / `operator_declare`) : `POST /api/v1/commissioning/sites` (`{ name, role, note }`), `POST /api/v1/commissioning/operators` (`{ name, link_types, support_contact }`)
  - Backend Python : `backend/api/commissioning_routes.py`, `backend/naica/commissioning.py` (tables `declared_sites`, `declared_operators`), `backend/config/vault.py` (`inspect_vault`)
- **Utilité métier & opérationnelle** :
  - **Question métier** : *« Quelles étapes restent à accomplir pour mettre NAICA pleinement en service sur un nouveau déploiement ou lors de l'ajout d'un site/opérateur ? »*
- **Contenu intégral de l'écran** :
  - **En-tête (`AppShell`)** : Titre `Mise en service`, sous-titre `Sites, opérateurs, identifiants, première collecte et lacunes`.
  - **Compteur d'avancement** : `X étape(s) faite(s) sur 5.`
  - **Liste ordonnée des 5 étapes** (états `Fait` vert / `En partie` ambre / `À faire` gris + bouton `Ouvrir`) :
    1. `Déclarer les sites` → `/mise-en-service#sites` (`DONE` si tous les sites déclarés ont des équipements observés)
    2. `Déclarer les opérateurs` → `/mise-en-service#operateurs` (`DONE` si ≥ 1 opérateur déclaré)
    3. `Enregistrer les identifiants de collecte` → `/parametres` (`DONE` si `inspect_vault().status == "configured_readable"`, contenu jamais affiché)
    4. `Lancer la première collecte` → `/collections` (`DONE` si tous les équipements collectés)
    5. `Traiter les lacunes de connaissance` → `/couverture` (`DONE` si ≥ 1 équipement et 0 jamais collecté)
  - **Formulaires de déclaration (strictement `admin`)** :
    - `#sites` (`Sites`) : `Nom du site` (requis), `Rôle`, `Note`, bouton **`Déclarer`**.
    - `#operateurs` (`Opérateurs`) : `Opérateur` (requis), `Types de liaison`, `Contact support`, bouton **`Déclarer`**.
  - **Listes récapitulatives (2 colonnes)** : `Sites déclarés` et `Opérateurs déclarés` avec attribution explicite `(par <declared_by>)`.
  - **Règle de vérité** : toute donnée saisie ici est marquée **DÉCLARÉE** (`declared_by`, `declared_at`), jamais présentée comme observée sur le réseau.

---

# Note de synthèse sur l'organisation et les passerelles entre onglets

Les **7 groupes** et **35 onglets** de la barre de navigation Administrateur s'articulent autour d'une chaîne opérationnelle continue sans cloisonnement :

1. **Démarrage & gouvernance plateforme (`Administration` → `Inventaire`)** :
   - `/mise-en-service` guide les 5 étapes initiales en renvoyant directement vers `/parametres` (connecteurs + 16 clés Vault + seuils de fraîcheur), `/collections` (première collecte + CIS/CVE) et `/couverture` (résorption des lacunes).
   - `/utilisateurs` pilote le RBAC à 3 couches (rôle, persona, 38 vues) qui gouverne la visibilité et les droits d'écriture de tous les autres écrans.
2. **Détection, corrélation & résolution (`Exploitation` ↔ `Veille`)** :
   - `/` agrège la file d'action immédiate ; `/situations` consolide par site en rapprochant les maintenances saisies sur `/maintenances` ; `/incidents` et `/alertes` (incluant Syslog/SNMP temps réel) permettent le triage, l'explication contextuelle (`ContextualExplainer`) et la billetterie GLPI.
   - `/flux` complète le diagnostic en confrontant la **Sonde temps réel** au **Modèle L2/L3** et aux flux **NetFlow/IPFIX**, tandis que `/changements` encadre toute remédiation CLI via Dry-Run, CAB 4-yeux et rollback Cisco IOS.
3. **Connaissance réseau & hygiène continue (`Inventaire & topologie` ↔ `Assurance`)** :
   - `/sites` et `/parc` fournissent les vues détaillées `/sites/[site]` et `/device/[hostname]` (faceplate, trafic, console) ; `/serveurs`, `/ipam` et `/topologie-l3` relient hôtes, Multi-NIC, DHCP et routage BGP/OSPF ; `/archives-config` et `/derive` suivent respectivement les versions de configuration et les écarts de topologie/inventaire.
   - `/audit` rassemble l'hygiène pare-feu (`/fortigate`) et L2 (`/securite-l2`) avec accès direct vers `/conformite`, `/vulnerabilites` et `/derive` ; `/wan`, `/capacite` et `/resilience` forment le triptyque continuité/SLA/simulation de panne.
4. **Décision & accompagnement (`Pilotage` ↔ `Aide & IA`)** :
   - `/criticite` et `/veille` alimentent la priorisation de `/cycle-de-vie` (et son tiroir `EquipmentLifecycleSheet` connecté à l'intelligence actif), `/pilotage` (Responsable IT), `/direction` (DSI) et `/rapports` (exports HTML/PDF par public).
   - Transversalement, le bouton `Assistant` de l'en-tête (`AssistantPanel`) rend `/assistant` et l'**Investigation guidée** (6 outils déterministes lecture seule) accessibles depuis n'importe quel écran, appuyés par `/documentation` (46 sections + 16 termes de glossaire).

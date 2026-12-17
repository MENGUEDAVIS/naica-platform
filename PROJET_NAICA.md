# PROJET NAICA  
## Enterprise Network Assurance & Intelligence Platform

### Plateforme d’assurance continue, d’intelligence réseau, de veille et d’aide à la décision pour les infrastructures d’entreprise

---

## 1. Résumé exécutif

Les infrastructures réseau d’entreprise sont devenues de plus en plus complexes.

Un même système d’information peut aujourd’hui combiner :

- des équipements de générations différentes ;
- plusieurs constructeurs ;
- des technologies LAN, WAN, SD-WAN, VPN et Wi-Fi ;
- des équipements anciens toujours critiques ;
- plusieurs opérateurs télécoms ;
- des dépendances cloud ;
- des politiques de sécurité ;
- des obligations de conformité ;
- des flux permanents de vulnérabilités, alertes constructeurs et changements technologiques.

Dans cet environnement, le problème n’est plus seulement de savoir si un équipement répond au ping.

L’enjeu est de savoir :

- ce qui existe réellement dans l’infrastructure ;
- dans quel état cela se trouve ;
- quelles informations sont fiables ou incertaines ;
- quels équipements présentent un risque ;
- quelles vulnérabilités concernent réellement l’entreprise ;
- quelles technologies arrivent en fin de vie ;
- quels incidents sont isolés ou corrélés ;
- quelles dépendances externes peuvent expliquer une anomalie ;
- quelles actions doivent être entreprises ;
- et dans quel ordre.

**NAICA** est conçu pour répondre à ce besoin.

NAICA est une plateforme d’**assurance et d’intelligence de l’infrastructure réseau**.

Elle maintient une représentation continuellement enrichie de l’état du réseau, confronte cet état aux exigences techniques, opérationnelles et de sécurité, l’enrichit par des sources de veille externes, puis aide les équipes à transformer cette connaissance en décisions et actions maîtrisées.

NAICA n’a pas vocation à remplacer tous les outils existants.

Il agit comme une **couche d’intelligence et de confiance au-dessus de l’infrastructure et des outils d’exploitation**.

---

# 2. Vision

La vision de NAICA peut être résumée par une question :

**Comment permettre à une organisation de connaître, comprendre, sécuriser, anticiper et gouverner son infrastructure réseau en permanence ?**

Les outils traditionnels répondent souvent à des questions distinctes :

- le NMS indique qu’un équipement est indisponible ;
- la CMDB indique qu’un équipement devrait exister ;
- le scanner de vulnérabilités liste des CVE ;
- le constructeur publie des bulletins de sécurité ;
- le Helpdesk reçoit les incidents ;
- les ingénieurs réseau connaissent les dépendances réelles ;
- la Direction dispose de tableaux de synthèse.

Mais ces informations restent fréquemment dispersées.

NAICA vise à créer le lien entre elles.

Sa finalité est de transformer :

**des données techniques dispersées**

en :

**une connaissance opérationnelle exploitable et explicable.**

---

# 3. Principe directeur

NAICA repose sur un principe fondamental :

> Une information inconnue doit rester inconnue tant qu’une preuve suffisante ne permet pas de conclure.

Ainsi :

- absence de mesure ≠ équipement sain ;
- hostname différent ≠ même équipement ;
- perte de connexion SSH ≠ panne du switch ;
- corrélation ≠ causalité ;
- CVE correspondant à un produit ≠ vulnérabilité nécessairement applicable ;
- maintenance opérateur concomitante ≠ preuve que l’opérateur est responsable ;
- information ancienne ≠ état actuel.

Chaque connaissance importante doit donc pouvoir être accompagnée de :

- sa source ;
- sa date d’observation ;
- sa fraîcheur ;
- son niveau de confiance ;
- son état de preuve ;
- et éventuellement des contradictions connues.

---

# 4. Positionnement cible

NAICA doit évoluer vers une :

## Enterprise Network Assurance & Intelligence Platform

La plateforme repose sur cinq plans fonctionnels.

### Plan 1 — Network Truth

Comprendre ce qui existe réellement.

### Plan 2 — Infrastructure Assurance

Évaluer si l’infrastructure est disponible, conforme, sécurisée et maîtrisée.

### Plan 3 — Intelligence & Veille

Observer l’environnement externe susceptible d’avoir un impact sur le réseau.

### Plan 4 — Operations & Response

Transformer les constats en incidents, traitements et actions opérationnelles.

### Plan 5 — Decision & Governance

Donner aux responsables techniques et aux décideurs une lecture compréhensible de l’état de l’infrastructure et des priorités.

---

# 5. Architecture conceptuelle

```text
                    DIRECTION / DSI / IT MANAGER
                               │
                               ▼
                  DECISION & GOVERNANCE LAYER
                               │
             Risques • CAPEX • Priorités • Tendances
                               │
                               ▼
                  ACTION & RESPONSE LAYER
                               │
      Incident • GLPI • Remédiation • Validation • Rollback
                               │
                               ▼
                 INTELLIGENCE & WATCH LAYER
                               │
   Cyber Threat • Vendors • Lifecycle • Standards • Operators
                               │
                               ▼
                   ASSURANCE ENGINE
                               │
  Compliance • Exposure • Availability • Risk • Correlation
                               │
                               ▼
                    NETWORK TRUTH
                               │
 Assets • Config • Topology • IPAM • WAN • Evidence • History
                               │
                               ▼
 -------------------------------------------------------------
 Cisco • Fortinet • LAN • WAN • SD-WAN • Wi-Fi • Cloud • NMS
 -------------------------------------------------------------
```

---

# 6. Module 1 — Network Truth & Discovery

Le premier rôle de NAICA est de construire une représentation fiable de l’infrastructure.

Le moteur doit pouvoir agréger les informations provenant :

- des équipements réseau ;
- de l’inventaire ;
- de la découverte réseau ;
- des protocoles CDP et LLDP ;
- des tables ARP et MAC ;
- des configurations ;
- des tables de routage ;
- de SNMP ;
- des pare-feu ;
- des systèmes de supervision existants.

Pour chaque équipement, NAICA peut maintenir notamment :

- hostname déclaré ;
- hostname observé ;
- adresse de management ;
- site ;
- rôle ;
- constructeur ;
- modèle ;
- numéro de série ;
- version logicielle ;
- interfaces ;
- VLAN ;
- voisins ;
- uplinks ;
- routes ;
- état de joignabilité ;
- date de dernière observation.

Cette couche constitue progressivement un **jumeau numérique logique du réseau**.

Il ne s’agit pas nécessairement d’un Digital Twin physique au sens industriel, mais d’un modèle opérationnel permettant de comprendre les relations entre les composants de l’infrastructure.

---

# 7. Module 2 — Infrastructure Assurance

Une fois la réalité observée, NAICA doit pouvoir déterminer :

**Est-ce que l’infrastructure fonctionne comme attendu ?**

L’assurance couvre plusieurs dimensions.

### Disponibilité

- équipements accessibles ;
- équipements hors ligne ;
- équipements jamais mesurés ;
- dégradations ;
- indisponibilités partielles.

### Résilience

- redondance ;
- liens WAN ;
- dual-WAN ;
- bascule ;
- perte de redondance ;
- dépendances critiques.

### Qualité des connaissances

- données fraîches ;
- données obsolètes ;
- équipements sans données ;
- conflits d’identité ;
- topologie partielle.

### Assurance par site

Chaque site peut être associé à un niveau de confiance tel que :

- AUTHORITATIVE ;
- PARTIAL ;
- LIMITED ;
- UNKNOWN.

Le niveau ne représente pas simplement la santé du site.

Il représente également **la capacité de la plateforme à affirmer quelque chose de fiable sur ce site**.

---

# 8. Module 3 — Compliance & Security Assurance

NAICA automatise l’analyse des configurations réseau.

Il peut comparer les configurations à des contrôles techniques définis à partir de référentiels ou politiques internes.

Exemples :

- Telnet encore actif ;
- HTTP non sécurisé ;
- versions SNMP obsolètes ;
- communautés faibles ;
- absence de protections sur les accès d’administration ;
- politiques de mots de passe ;
- ports inutilisés ;
- règles de management ;
- défauts d’architecture ;
- configurations interdites par l’entreprise.

La plateforme doit privilégier des contrôles :

- déterministes ;
- testables ;
- explicables ;
- associés à une preuve.

---

# 9. Module 4 — Vulnerability & Exposure Intelligence

NAICA ne doit pas devenir un simple agrégateur de CVE.

Le véritable objectif est de répondre à la question :

> Cette vulnérabilité représente-t-elle réellement un risque pour notre infrastructure ?

Le processus cible est :

```text
Bulletin de sécurité
        +
Inventaire matériel
        +
Version logicielle
        +
Rôle réseau
        +
Exposition
        +
Contexte du site
        ↓
Évaluation de l'applicabilité
        ↓
Priorité opérationnelle
```

Par exemple, une vulnérabilité critique affectant une version logicielle présente sur un switch de cœur n’a pas la même priorité qu’une vulnérabilité théorique concernant un équipement non exposé et prochainement retiré.

---

# 10. Module 5 — Lifecycle & Renewal Intelligence

NAICA doit également devenir un outil de pilotage du cycle de vie technologique.

Il peut surveiller :

- End of Sale ;
- End of Software Maintenance ;
- End of Security Support ;
- End of Support ;
- génération matérielle ;
- versions logicielles recommandées ;
- générations de remplacement.

Ces informations sont croisées avec l’inventaire réel.

NAICA peut alors produire :

- dette technologique par site ;
- équipements à remplacer ;
- équipements à maintenir temporairement ;
- équipements modernes à conserver ;
- estimation des vagues de renouvellement ;
- recommandations de standardisation ;
- projections CAPEX.

L’objectif est de faire passer le renouvellement du parc d’une logique ponctuelle à une logique continue.

---

# 11. Module 6 — Incident Intelligence

NAICA ne doit pas uniquement détecter des événements.

Il doit essayer de comprendre leur relation.

Exemple :

```text
Switch de distribution inaccessible
       ↓
8 switches d'accès deviennent injoignables
       ↓
32 services deviennent indisponibles
```

Un système naïf pourrait créer 41 alertes.

NAICA doit être capable de reconnaître qu’il existe probablement :

**1 incident principal + plusieurs symptômes secondaires.**

Le moteur d’incident peut exploiter :

- topologie ;
- chronologie ;
- rôle des équipements ;
- dépendances ;
- état WAN ;
- répétition des observations ;
- confiance des preuves.

---

# 12. Module 7 — Telecom & WAN Intelligence

Ce module est particulièrement important dans les infrastructures multi-sites.

NAICA peut suivre :

- MTN ;
- Orange ;
- autres fournisseurs ;
- MPLS ;
- Internet ;
- VPN ;
- SD-WAN.

Mesures possibles :

- latence ;
- perte ;
- gigue ;
- disponibilité ;
- changement de chemin ;
- état d’interface ;
- health-check SD-WAN.

L’objectif est de distinguer :

- panne totale du site ;
- perte d’un seul opérateur ;
- dégradation de qualité ;
- failover ;
- chemin inattendu ;
- problème local ;
- problème potentiellement externe.

---

# 13. Module 8 — Cyber Threat Intelligence & Security Watch

Le premier grand module de veille externe doit être orienté cybersécurité.

Sources possibles :

- Cisco PSIRT ;
- Fortinet PSIRT ;
- CISA KEV ;
- CERT ;
- NVD ;
- éditeurs concernés par l’infrastructure.

Le rôle de NAICA n’est pas d’afficher tous les bulletins.

Il doit les contextualiser.

Exemple :

```text
Nouvelle CVE critique
       ↓
Produit concerné
       ↓
Recherche dans l'inventaire NAICA
       ↓
Équipements potentiellement touchés
       ↓
Rôle + site + criticité
       ↓
Priorité de vérification
```

---

# 14. Module 9 — Vendor & Technology Watch

NAICA doit surveiller les fabricants dont dépend l’entreprise.

Exemples :

### Cisco

- nouveaux IOS ;
- PSIRT ;
- bugs ;
- Field Notices ;
- EoL ;
- EoS ;
- changements de licences ;
- recommandations de migration.

### Fortinet

- FortiOS releases ;
- PSIRT ;
- firmware advisories ;
- SD-WAN issues ;
- fin de support.

Les résultats sont ensuite comparés avec la flotte réellement déployée.

---

# 15. Module 10 — Standards & Regulatory Watch

NAICA peut progressivement surveiller :

- nouvelles versions de benchmarks CIS ;
- recommandations ANSSI ;
- référentiels NIST ;
- évolutions ISO 27001/27002 ;
- politiques internes du Groupe.

Une nouvelle recommandation doit pouvoir être transformée en question :

> Sommes-nous capables de mesurer ce contrôle ?

Puis :

> Combien d’équipements sont concernés ?

Enfin :

> Quel est notre niveau actuel de conformité ?

---

# 16. Module 11 — Telecom Operator Watch

Pour une entreprise multi-sites, la veille télécom constitue un cas d’usage particulièrement intéressant.

Sources possibles :

- maintenances opérateurs ;
- incidents annoncés ;
- problèmes régionaux ;
- changements d’infrastructure ;
- état de services publics disponibles ;
- informations NOC lorsque l’accès est possible.

Exemple :

```text
Dégradation MTN observée à Garoua
             +
Maintenance MTN annoncée dans la région
             ↓
Situation corrélée
```

Mais NAICA doit conserver la prudence :

**corrélé ≠ causalité prouvée.**

---

# 17. Module 12 — Situation Intelligence

À terme, NAICA doit dépasser le modèle :

```text
alerte → incident
```

pour introduire :

```text
Situation
```

Une Situation rassemble plusieurs dimensions d’un événement.

Exemple :

## SIT-2027-023 — Dégradation WAN Yaoundé

### Observations

- MTN : perte 42 % ;
- Orange : normal ;
- aucun switch cœur hors ligne ;
- SD-WAN actif.

### Contexte

- site toujours connecté ;
- redondance réduite ;
- trafic transféré.

### Veille

- fenêtre de maintenance MTN annoncée ;
- aucune vulnérabilité FortiGate pertinente détectée ;
- aucune modification réseau récente.

### Évaluation

Impact : moyen.

Confiance : élevée.

Cause probable : externe.

Cause confirmée : non.

### Action proposée

- poursuivre la surveillance ;
- ne pas modifier la configuration locale ;
- escalader vers l’opérateur en cas de persistance.

---

# 18. Module 13 — Response & Remediation

NAICA doit accompagner les équipes dans le traitement.

Le niveau d’automatisation doit rester progressif.

### Niveau 0 — Observe

NAICA collecte.

### Niveau 1 — Detect

NAICA détecte une anomalie.

### Niveau 2 — Explain

NAICA explique l’anomalie.

### Niveau 3 — Recommend

NAICA recommande une action.

### Niveau 4 — Prepare

NAICA prépare :

- commandes ;
- prérequis ;
- impacts ;
- rollback ;
- vérifications.

### Niveau 5 — Approved Execution

Un humain autorise explicitement une action bornée.

### Niveau 6 — Policy-based Automation

Certaines actions répétitives et à faible risque peuvent éventuellement être automatisées sous politique stricte.

L’intelligence artificielle ne doit jamais obtenir directement une capacité arbitraire de modification de l’infrastructure.

---

# 19. Module 14 — ITSM & GLPI

Les incidents qualifiés peuvent être transmis à l’outil ITSM.

Le ticket peut intégrer automatiquement :

- référence de l’incident ;
- site ;
- équipement ;
- fournisseur WAN ;
- priorité ;
- preuves disponibles ;
- chronologie ;
- diagnostics déjà exécutés ;
- premières vérifications recommandées.

L’objectif est de réduire le temps perdu à reconstruire manuellement le contexte avant qu’un technicien puisse commencer à travailler.

---

# 20. Module 15 — Contextual AI

L’IA doit rester une couche d’interaction, et non la source de vérité.

Architecture cible :

```text
Infrastructure
      ↓
Collecteurs
      ↓
Moteurs déterministes
      ↓
Knowledge / Evidence Layer
      ↓
Assistant IA
```

Le LLM peut :

- expliquer ;
- synthétiser ;
- rechercher ;
- comparer ;
- répondre à des questions ;
- aider à préparer une décision.

Il ne doit pas déterminer seul :

- qu’un équipement est down ;
- qu’une vulnérabilité est applicable ;
- qu’une cause racine est confirmée ;
- qu’une configuration doit être appliquée.

---

# 21. Interfaces par profil

NAICA ne doit pas montrer les mêmes informations à tout le monde.

## Ingénieur réseau

Il veut :

- interfaces ;
- VLAN ;
- routes ;
- voisins ;
- versions ;
- configurations ;
- incidents ;
- commandes ;
- preuves.

## Responsable IT

Il veut :

- disponibilité des sites ;
- risques ;
- incidents majeurs ;
- dette technologique ;
- renouvellements ;
- conformité ;
- tendances.

## Direction

Elle doit pouvoir comprendre rapidement :

```text
7 sites

5 correctement assurés
1 à surveiller
1 à connaissance insuffisante

Disponibilité WAN : 98,7 %

37 équipements à renouveler

2 vulnérabilités prioritaires applicables

Conformité : 81 %

1 incident critique

Priorité CAPEX :
renouvellement du cœur réseau Bonabéri
```

---

# 22. Pourquoi NAICA est aussi un projet de télécommunications

NAICA ne concerne pas uniquement la cybersécurité ou l’administration système.

Son cœur est profondément lié aux télécommunications.

Un réseau d’entreprise repose sur :

- la commutation ;
- le routage ;
- les VLAN ;
- les protocoles de redondance ;
- les technologies WAN ;
- les opérateurs ;
- les liens physiques et logiques ;
- le transport des paquets ;
- la qualité de service ;
- les performances des liaisons ;
- l’adressage ;
- les architectures multi-sites.

Pour comprendre un incident, NAICA doit comprendre comment l’information circule.

Pour diagnostiquer un problème WAN, il faut comprendre :

- latence ;
- perte ;
- jitter ;
- routage ;
- bascule ;
- opérateurs ;
- chemins réseau.

Pour corréler une panne, il faut comprendre la topologie.

Pour évaluer la résilience, il faut comprendre les mécanismes de redondance.

NAICA constitue ainsi un excellent exemple de convergence entre :

**Réseaux + Télécommunications + Cybersécurité + Data + Intelligence Artificielle + Cloud + IT Operations.**

---

# 23. Intérêt pédagogique

Le projet est particulièrement intéressant pour des étudiants ou stagiaires car il permet de travailler sur un véritable système complexe.

Les travaux peuvent être divisés en modules.

### Réseaux

- parsing de configurations ;
- topologie ;
- routage ;
- VLAN ;
- STP ;
- HSRP/VRRP ;
- SNMP ;
- IPAM.

### Télécommunications

- dual-WAN ;
- opérateurs ;
- latence ;
- gigue ;
- perte ;
- SLA ;
- disponibilité ;
- qualité de service ;
- SD-WAN.

### Cybersécurité

- CIS ;
- CVE ;
- hardening ;
- configuration ;
- secrets ;
- RBAC ;
- audit.

### Data

- collecte ;
- qualité des données ;
- provenance ;
- séries temporelles ;
- corrélation ;
- scoring.

### Intelligence artificielle

- RAG ;
- grounding ;
- explication ;
- classification ;
- synthèse ;
- agents contrôlés.

### Software Engineering

- APIs ;
- frontend ;
- tests ;
- Docker ;
- CI/CD ;
- événements ;
- bases de données.

---

# 24. Organisation proposée des stagiaires

Les stagiaires peuvent être répartis en équipes.

### Équipe A — Network Truth

Travaille sur :

- inventaire ;
- topologie ;
- IPAM ;
- découverte ;
- protocoles réseau.

### Équipe B — Telecom Assurance

Travaille sur :

- WAN ;
- SLA ;
- opérateurs ;
- disponibilité ;
- SD-WAN ;
- statistiques de qualité.

### Équipe C — Security & Compliance

Travaille sur :

- CIS ;
- règles ;
- CVE ;
- lifecycle ;
- hardening.

### Équipe D — Intelligence & Veille

Travaille sur :

- PSIRT ;
- CISA ;
- veille constructeurs ;
- lifecycle intelligence ;
- normalisation des sources.

### Équipe E — AI & Knowledge

Travaille sur :

- assistant ;
- RAG ;
- explication ;
- recherche ;
- redaction ;
- grounding.

### Équipe F — Platform Engineering

Travaille sur :

- backend ;
- frontend ;
- Docker ;
- observabilité ;
- tests ;
- CI/CD ;
- sécurité applicative.

---

# 25. Feuille de route indicative

## Phase 1 — Network Truth

Consolider la connaissance réelle du réseau.

## Phase 2 — Infrastructure Assurance

Renforcer disponibilité, qualité des preuves et confiance par site.

## Phase 3 — Operations

Industrialiser alertes, incidents, corrélation et ticketing.

## Phase 4 — Intelligence

Introduire les modules de veille :

- cyber ;
- vendor ;
- lifecycle ;
- standards ;
- télécoms.

## Phase 5 — Situational Intelligence

Construire le moteur de Situations.

## Phase 6 — Decision Intelligence

Créer les vues IT Manager et Direction.

## Phase 7 — Controlled Automation

Introduire progressivement les actions pré-approuvées.

---

# 26. Indicateurs de succès

Quelques indicateurs possibles :

- pourcentage d’équipements correctement identifiés ;
- pourcentage de sites avec état AUTHORITATIVE ;
- fraîcheur moyenne des observations ;
- nombre de knowledge gaps ouverts ;
- réduction du bruit d’alertes ;
- temps moyen de qualification d’un incident ;
- temps entre publication d’une vulnérabilité et identification des équipements concernés ;
- couverture des contrôles de conformité ;
- part du parc hors support ;
- disponibilité WAN par site ;
- nombre de tickets automatiquement enrichis ;
- temps moyen entre détection et résolution.

---

# 27. Ambition à long terme

À terme, NAICA doit pouvoir maintenir en permanence la réponse à cinq questions.

### 1. KNOW

**Qu’avons-nous réellement ?**

### 2. ASSURE

**Est-ce dans l’état attendu ?**

### 3. WATCH

**Que se passe-t-il autour de nous qui pourrait nous affecter ?**

### 4. DECIDE

**Que devons-nous traiter en priorité ?**

### 5. ACT

**Quelle action sûre pouvons-nous entreprendre ?**

Le cycle complet devient :

```text
DISCOVER
   ↓
OBSERVE
   ↓
UNDERSTAND
   ↓
ASSURE
   ↓
WATCH
   ↓
CORRELATE
   ↓
ANTICIPATE
   ↓
DECIDE
   ↓
ACT
   ↓
VERIFY
   ↓
LEARN
```

---

# 28. Conclusion

NAICA ne doit pas être considéré comme un simple outil de monitoring.

Sa forme la plus aboutie est celle d’un **système d’intelligence opérationnelle appliqué aux infrastructures réseau**.

Il permet à l’entreprise de passer :

**d’une infrastructure que l’on administre**

à :

**une infrastructure que l’on connaît, mesure, explique, surveille, anticipe et gouverne continuellement.**

Cette ambition place NAICA à l’intersection de plusieurs disciplines :

**Réseaux — Télécommunications — Cybersécurité — Intelligence économique — Data — Intelligence artificielle — IT Operations.**

Et c’est précisément cette convergence qui constitue la valeur du projet.

---

# Annexe A. État d’avancement réel (relevé du 2026-11-11)

Relevé établi par parcours complet du code (`backend/`, `frontend/`, base `naica.db`, CI), module par
module de cette vision. Le détail brique par brique est dans `statut.md` ; les chantiers dans `ROADMAP.md` ;
la liste cochable dans `TODO.md`. Contraintes actées : NetFlow hors périmètre (non supporté par le parc),
IA par Ollama local sur le serveur.

| Module de la vision | Avancement | Ce qui existe dans le code | Ce qui manque |
|---|---|---|---|
| 1. Network Truth & Discovery | ~80 % | CDP, LLDP, ARP, MAC, trunks, VLAN, routes, FHRP, LACP, VRF, OSPF/BGP ; découverte lecture seule à catalogue ; identité d’actif ; conflits de preuves ; lacunes ; IPAM ; cartographie multi-sites | Multi-constructeur au-delà de Cisco/FortiGate ; Wi-Fi |
| 2. Infrastructure Assurance | ~75 % | Niveaux AUTHORITATIVE / PARTIAL / LIMITED / UNKNOWN par site, couverture, fraîcheur, dual-WAN actif/actif, rayon d’impact | Disponibilité calculée par site sur l’historique |
| 3. Compliance & Security | ~65 % | 12 politiques (ISO 27001, CIS, ANSSI), états PASS/FAIL/UNKNOWN avec preuve, exceptions gouvernées, planificateurs Telnet→SSH et VLAN 1 | Contrôles FortiOS ; extension du catalogue |
| 4. Vulnerability & Exposure | ~55 % | Applicabilité par actif (PID, OS, release corrigée, fonction activée) ; états confirmed/possible/not_applicable/unknown | Cisco seulement ; pas de score contextuel rôle + exposition + criticité de site ; pipeline v4 pas encore exécuté sur le parc réel |
| 5. Lifecycle & Renewal | ~65 % | 4 jalons EoX, fournisseurs (API, export, table curée), score de renouvellement transparent, plan, roadmap Cisco par site | Projection CAPEX chiffrée ; vagues de renouvellement ; données lifecycle non encore chargées |
| 6. Incident Intelligence | ~70 % | Corrélation déterministe topologie + chronologie, 1 incident racine + symptômes, timeline de preuves, anti-spam, corrélation aux changements de config | Corrélation inter-sites |
| 7. Telecom & WAN | ~60 % | Sondes SD-WAN FortiGate (latence, gigue, perte), traceroute avec empreinte de chemin, hystérésis, tickets WAN avec fournisseur | SLA et disponibilité par opérateur ; détection de chemin inattendu exploitée en alerte |
| 8. Cyber Threat Intelligence | ~30 % | Cisco PSIRT openVuln | CISA KEV, NVD, CERT, Fortinet PSIRT |
| 9. Vendor & Technology Watch | ~25 % | EoX et PSIRT Cisco | Field Notices, bugs, nouvelles releases, Fortinet |
| 10. Standards & Regulatory Watch | ~15 % | Catalogue de référentiels statique, page Standards | Veille sur l’évolution des référentiels |
| 11. Telecom Operator Watch | 0 % | — | Ingestion maintenances / incidents MTN, Orange |
| 12. Situation Intelligence | 0 % | — | Objet Situation (observations + contexte + veille + évaluation + action) |
| 13. Response & Remediation | Niveau 4 atteint, 5 partiel | Dry-run, garde-fous, backup, worker unique, audit, verrou live, actions transactionnelles | Niveau 6 (politique) volontairement absent |
| 14. ITSM & GLPI | ~75 % | Client REST natif + mail-to-ticket, contexte automatique, déduplication, relance | Retour d’état depuis GLPI |
| 15. Contextual AI | ~65 % | RAG FTS5, ancrage validé, explications d’alerte/incident/conformité, interdiction structurelle d’événements IA | Recherche structurée sur le graphe de preuves |
| 21. Interfaces par profil | ~40 % | 4 publics de rapports ; 25 pages | Vue Direction en 8 lignes ; vue dédiée Responsable IT |

**Lecture globale.** Phases 1 à 3 de la feuille de route (section 25) sont réalisées. La Phase 4
(veille) est amorcée côté Cisco uniquement. Les Phases 5 (Situations) et 7 (automatisation sous
politique) ne sont pas commencées. La Phase 6 (vues décisionnelles) existe sous forme de rapports,
pas d’écrans. Estimation globale : **55 à 60 % de la vision**, avec le socle de preuve et le modèle
opérationnel déjà conformes au principe directeur de la section 3.
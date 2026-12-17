# NAICA CFAO — Architecture du Workspace d'Assurance de Site (v1)

**Auteur** : Ingénierie Plateforme NAICA  
**Périmètre** : CFAO Mobility Cameroon (7 sites : Bonaberi, Yaounde, Beach, Bafoussam, Garoua, Bertoua, Ngaoundere)  
**Session de référence** : `20261014-114946-cd350d`  
**Statut** : Document d'architecture de référence (Site Assurance Workspace v1)

---

## 1. Mission & Vision

Le Workspace d'Assurance de Site unifié (`/sites/{site}`) fournit aux opérateurs réseau et aux responsables de conformité une réponse factuelle, immédiate et vérifiable aux questions cardinales d'exploitation :

1. **Que savons-nous de ce site ?** (Topologie canonique, nœuds, liens, VLANs, sous-réseaux, passerelles, FHRP, routage, pare-feux).
2. **Quel est le degré de confiance de cette connaissance ?** (État de confiance `AUTHORITATIVE`, `PARTIAL`, `LIMITED`, `UNKNOWN`, score gouvernant de couverture, fraîcheur des observations).
3. **Qu'est-ce qui est actuellement non conforme ?** (Moteur v3 de conformité technique, corrélation par rôle réseau cœur vs accès, dégradation automatique des preuves obsolètes en `UNKNOWN`).
4. **Qu'est-ce qui est vulnérable ?** (Applicabilité stricte des avis PSIRT : distinction absolue entre exposition *confirmée* et version *possible*, sans alarmes critiques indues).
5. **Qu'est-ce qui est obsolète ou en fin de support ?** (Jalons matériels et logiciels calculés dynamiquement à l'affichage contre la date du jour, préservation des statuts non datés en `unknown`).
6. **Que remplacer en priorité ?** (Plan de renouvellement transparent à composantes visibles : le rôle topologique contribue à la priorité de renouvellement mais ne la détermine jamais seul).
7. **Quels sont les incidents et alertes opérationnels en cours ?** (Section Opérations & Intelligence d'Incidents intégrée : alertes dédoublonnées, incidents corrélés, chronologie de preuves, sans duplication des constats techniques).
8. **Que peut-on traiter sans risque opérationnel ?** (Garde-fous stricts : blocage de la soumission si un prérequis est inconnu, un paramètre ouvert, un PID non confirmé ou une preuve live obsolète).
9. **Qu'est-ce qui requiert encore une vérification humaine ?** (Tiroir d'évidences exhaustif affichant commande source, horodatage, session, indice de confiance et extrait brut).

---

## 2. Invariants Intangibles de Vérité

```
   ┌─────────────────────────────────────────────────────────────┐
   │                   DIMENSIONS D'ASSURANCE                    │
   ├──────────────────────────────┬──────────────────────────────┤
   │       ÉTAT DE PREUVE         │     FRAÎCHEUR TEMPORELLE     │
   ├──────────────────────────────┼──────────────────────────────┤
   │  • confirmed                 │  • fresh (live ≤ 48h)        │
   │  • inferred                  │  • stale (obsolète > 48h)    │
   │  • declared                  │                              │
   │  • unknown                   │                              │
   └──────────────────────────────┴──────────────────────────────┘
```

1. **Découplage Preuve / Fraîcheur** : Un fait ne perd pas son caractère prouvé parce qu'il vieillit. Un lien validé par CDP bilatéral il y a 3 jours reste `state = confirmed`, mais porte le drapeau `stale = true`. Il n'est jamais rétrogradé arbitrairement en `inferred`.
2. **Dégradation Sécuritaire des PASS Obsolètes** : Une évaluation de conformité ne peut pas afficher un état sain sur des données périmées. Si la configuration examinée date de plus de 48h, tout résultat initialement `PASS` devient automatiquement `UNKNOWN` avec le motif *"Observation > 48h : preuve requise obsolète, conformité non attestable"*. Un constat `FAIL` reste `FAIL` mais est explicitement étiqueté comme reposant sur des données anciennes.
3. **Non-Invention d'Âge ou de Jalons** : Si un équipement n'a pas de jalon officiel daté dans l'export constructeur ou la table curée, son statut reste `unknown`. Aucune date de fin de vie n'est déduite de l'ancienneté d'un numéro de version logicielle (ex. Cisco IOS 12.2).
4. **Ségrégation des Lacunes de Connaissance** : Les objets `KnowledgeGap` (ex. technologie WAN non collectée, VLAN sans équipement observateur) représentent des limites d'analyse documentées. Ils ne sont **jamais** convertis en fausses alertes opérationnelles ou alarmes de conformité.
5. **Gouvernance Flotte Non-Autoritaire** :
   $$\text{MULTI\_SITE\_MAP\_AUTHORITATIVE} = \text{False}$$
   Tant que des sites critiques comme Beach présentent des évidences partielles (commutateurs cœurs muets lors de la session actuelle, 5 liens de cœur obsolètes), la flotte dans son ensemble n'est pas qualifiée d'autoritaire.

---

## 3. Architecture du Moteur d'Assurance (`workspace.py`)

Le moteur d'agrégation `backend/naica/assurance/workspace.py` expose l'API unifiée :
$$\text{GET } /api/v1/sites/\{site\}/assurance$$

```mermaid
flowchart TD
    API["GET /api/v1/sites/{site}/assurance"] --> CACHE{"Cache Mémoïsé (45s) ?"}
    CACHE -- "Oui (Hit)" --> RESP["Réponse JSON (< 30 KB gzip, < 100 ms)"]
    CACHE -- "Non / Fresh" --> ENGINE["Moteur d'Assurance Unifié"]
    
    ENGINE --> TRUTH["Vérité Réseau (Topologie, VLANs, FHRP, WAN)"]
    ENGINE --> PROV["Provenance Multi-Sessions & Compteurs Réconciliés"]
    ENGINE --> COMP["Conformité v3 (Rôle Topo & Dégradation Stale)"]
    ENGINE --> VULN["Vulnérabilités PSIRT (Strict Possible vs Confirmed)"]
    ENGINE --> LIFE["Cycle de Vie Dynamique (EoX à l'affichage)"]
    ENGINE --> RENEW["Plan de Renouvellement (Pondéré Cœur > Accès)"]
    ENGINE --> TREAT["Préparation aux Traitements (Gating & Bloqueurs)"]
    
    TRUTH --> ASSEMBLE["Synthèse Multidimensionnelle"]
    PROV --> ASSEMBLE
    COMP --> ASSEMBLE
    VULN --> ASSEMBLE
    LIFE --> ASSEMBLE
    RENEW --> ASSEMBLE
    TREAT --> ASSEMBLE
    
    ASSEMBLE --> RESP
```

---

## 4. Gating de Sécurité des Traitements (Anti-Régression)

Pour toute option de remédiation générée (ex. bascule Telnet vers SSH via `NAICA-MGMT-001`, migration du VLAN 1 natif via `NAICA-MGMT-005`), le flag de soumission `submittable` applique un verrouillage quadruplé :

```python
is_submittable = (
    opt.ready
    and not has_unmet_or_unknown_prereqs
    and not has_open_parameters
    and not identity_unconfirmed
    and not live_stale_or_unreachable
    and opt.automation_level != "advisory"
)
```

| Règle de Verrouillage | Cause de Blocage | Comportement NAICA |
| :--- | :--- | :--- |
| **Prérequis Inconnu ou Non Satisfait** | Un prérequis technique (ex. secours console disponible, AAA configuré) est à l'état `unknown` ou `unmet`. | `submittable = False`, notification explicite dans `submission_blockers`. |
| **Paramètre Ouvert `<PARAM>`** | Une commande contient une variable non instanciée (ex. `<NEW_MGMT_VLAN>`). | `submittable = False`, rejet par les garde-fous d'édition. |
| **Identité Équipement Non Confirmée** | L'état du PID exact n'est pas `confirmed` par `show inventory`. | `submittable = False`, risque de commandes incompatibles avec la plateforme. |
| **Preuve Live Obsolète (> 48h)** | L'équipement n'a pas été collecté lors de la session actuelle (ex. `CMASODLANET1` à Beach). | `submittable = False`, interdiction d'appliquer un changement sur un état non vérifié en direct. |

---

## 5. Tiroir d'Évidences (Evidence Drawer)

Chaque élément d'assurance exposé dans l'interface (lien réseau, constat de conformité, vulnérabilité, jalon de cycle de vie, option de traitement) est relié à une preuve matérielle traçable inspectable dans le tiroir latéral :

- **Équipement cible & Rôle réseau** (ex. `CMACAYDENET8`, `access`)
- **Horodatage d'observation** (ex. `2026-10-14 11:53:48`)
- **Session de découverte** (ex. `20261014-114946-cd350d`)
- **Indicateur de fraîcheur** (`Fraîche (Live)` ou `Obsolète (> 48h)`)
- **Indice de confiance déterministe** (ex. `90%`)
- **Commande source ou API** (ex. `show version`, `show running-config`, `show standby brief`, `FortiGate REST API`)
- **Lignes extraites et extrait brut sécurisé** (lignes pertinentes contextualisées).

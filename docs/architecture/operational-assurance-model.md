# NAICA CFAO — Architecture du Modèle d'Assurance Opérationnelle & Intelligence d'Incidents (v1)

**Auteur** : Ingénierie Plateforme NAICA  
**Périmètre** : Flotte CFAO Mobility Cameroon (7 sites : Bonaberi, Yaounde, Beach, Bafoussam, Garoua, Bertoua, Ngaoundere)  
**Base de validation** : `cfao/live-validation-fixes`  
**Statut** : Document d'Architecture de Référence (Operational Assurance & Incident Intelligence v1)

---

## 1. Mission & Chaîne de Vérité Opérationnelle

Le modèle d'Assurance Opérationnelle et d'Intelligence d'Incidents de NAICA introduit une chaîne de traitement causale, stricte et déterministe reliant l'observation réseau à la remédiation et sa clôture :

$$\text{Observation} \longrightarrow \text{Événement} \longrightarrow \text{Constat (Finding)} \longrightarrow \text{Alerte} \longrightarrow \text{Incident} \longrightarrow \text{Traitement} \longrightarrow \text{Vérification} \longrightarrow \text{Clôture}$$

### Les Invariants de Séparation Ontologique
Ces huit entités constituent des objets de domaine formellement disjoints. En aucun cas le système n'admet d'équivalence :
$$\text{Constat (Finding)} \ne \text{Alerte (Alert)}$$
$$\text{Alerte (Alert)} \ne \text{Incident (Incident)}$$

- Un **Constat (Finding)** est un fait analytique déterministe (ex. non-conformité CIS, CVE potentielle, anomalie de MTU, lacune de connaissance). Un constat peut subsister dans le référentiel d'assurance sans jamais devenir une alerte.
- Une **Alerte (Alert)** est un constat ou un événement qualifié requérant l'attention humaine immédiate de l'opérateur en fonction du contexte de production.
- Un **Incident (Incident)** est un problème opérationnel corrélé regroupant un ensemble d'alertes partageant une cause racine commune avec périmètre d'impact, chronologie de preuves, propriétaire et cycle de résolution.

---

## 2. Définitions Précises des Objets de Domaine

| Objet | Définition Formelle | Exemples Concrets CFAO |
|---|---|---|
| **Observation** | Fait brut ou normalisé issu d'une sonde ou d'une commande CLI/API. | État `oper_status` d'une interface, sortie `show standby`, route BGP, métrique ping ICMP. |
| **Événement (Event)** | Transition d'état significative et datée ($S_{t-1} \ne S_t$). | `link up -> down`, `PASS -> FAIL`, `fresh -> stale`, `CVE possible -> confirmed`. |
| **Constat (Finding)** | Résultat d'évaluation déterministe d'un moteur de conformité ou de sécurité. | Échec mot de passe VTY, port en access sur mauvais VLAN, lacune d'information WAN. |
| **Alerte (Alert)** | Constat répondant aux critères d'éligibilité opérationnelle immédiate. | Commutateur cœur injoignable, rupture de lien de distribution, faille critique confirmée. |
| **Incident (Incident)** | Regroupement synthétique sous cause commune avec impact et chronologie. | Isolement du site Beach, coupure du commutateur cœur avec cascade des accès. |
| **Traitement (Treatment)** | Action de remédiation formalisée avec garde-fous stricts. | Script de correction sous gating de sécurité (bloqué si preuve > 48h). |
| **Vérification (Verification)** | Re-collecte live attestant formellement du rétablissement de l'état nominal. | Sonde ping validée, nouvelle collecte de running-config confirmant le paramètre. |
| **Clôture (Closure)** | Archivage audité de l'alerte ou de l'incident avec motif technique précis. | `fixed`, `no_longer_observed`, `evidence_missing`, `accepted_exception`. |

---

## 3. Éligibilité Déterministe à l'Alerte : « Ne pas alerter sur chaque FAIL »

Un constat technique dégradé ne justifie pas systématiquement une alarme opérateur. Le moteur d'éligibilité (`backend/naica/operational/eligibility.py`) applique des garde-fous stricts :

1. **Lacune de Connaissance (`KnowledgeGap`)** : Les lacunes de cartographie (ex. commutateurs non découverts à Ngaoundéré, protocole WAN non documenté) représentent des limites d'inventaire documentées. Elles ne sont **jamais** converties en alertes opérationnelles ou pannes fictives.
2. **Fonctionnalité Non Supportée** : Une commande retournant `unsupported` (ex. `show vrrp` sur switch Catalyst L2) conserve le statut `unsupported / not_applicable` et ne produit aucune fausse alerte de panne VRRP.
3. **Dégradation Préventive `PASS -> UNKNOWN`** : Lorsqu'une preuve de conformité dépasse 48h d'ancienneté, le passage en `UNKNOWN` traduit la prudence analytique, mais ne génère **jamais** d'alerte critique.
4. **Exceptions Acceptées** : Une dérogation formellement approuvée préserve le constat technique `FAIL` dans le tiroir d'assurance, mais place l'alerte opérationnelle au statut `SUPPRESSED` jusqu'à expiration.
5. **Vulnérabilités Non Confirmées** : Une CVE présente dans l'OS sans preuve d'activation du service vulnérable reste à l'état `possible` (veille) et ne déclenche pas d'alerte critique.

---

## 4. Persistance des Événements : Transitions vs Répétitions

Pour éviter l'engorgement des bases par des instantanés périodiques redondants, NAICA applique la règle d'invariance d'événement :
$$\text{Persister les transitions d'état, pas les instantanés identiques.}$$

```
Exemple Port Gi1/0/24 :
10:00 UP
10:02 DOWN  ──► Produit 1 Événement de transition (UP -> DOWN) à 10:02
10:03 DOWN  ──► Incrémente observation_count, 0 événement créé
10:04 DOWN  ──► Incrémente observation_count, 0 événement créé
```

La table `operational_entity_states` mémorise le dernier état connu par clé d'entité (`entity_key`), garantissant l'insertion d'une ligne dans `operational_events` uniquement lors d'un basculement effectif.

---

## 5. Dédoublonnage par Empreinte Stable (Fingerprint)

Chaque alerte candidate dispose d'une empreinte cryptographique stable calculée sur ses paramètres structurants :
$$\text{fingerprint} = \text{SHA-256}(\text{site} \,\|\, \text{device} \,\|\, \text{finding\_type} \,\|\, \text{target})[0:24]$$

Lorsqu'une évaluation ultérieure détecte la persistance du même problème :
- Aucun enregistrement d'alerte supplémentaire n'est créé.
- `last_seen` est rafraîchi à l'horodatage courant.
- `occurrence_count` est incrémenté.
- La fraîcheur de la preuve (`evidence_freshness`) et les composantes de score sont recalculées.

---

## 6. Cycle de Vie des Alertes et Motifs de Résolution

```mermaid
stateDiagram-v2
    [*] --> OPEN: Éligibilité validée
    OPEN --> ACKNOWLEDGED: Prise en charge humaine (avec note)
    OPEN --> SUPPRESSED: Exception ou fenêtre de maintenance
    ACKNOWLEDGED --> RESOLVED: Rétablissement ou clôture justifiée
    SUPPRESSED --> OPEN: Fin de dérogation sans correction
    RESOLVED --> REOPENED: Réapparition du constat lors d'une collecte
    REOPENED --> RESOLVED: Nouveau rétablissement
```

### Distinction Obligatoire des Motifs de Résolution
Le système refuse la clôture silencieuse lorsqu'une preuve cesse d'être observée. Il exige la qualification du motif :
- `fixed` : Correction technique formellement vérifiée par une preuve fraîche.
- `no_longer_observed` : L'objet a disparu des collectes récentes sans preuve formelle de correctif.
- `evidence_missing` : Données momentanément indisponibles ou équipement non scruté.
- `accepted_exception` : Dérogation de gouvernance approuvée par le responsable.

---

## 7. Priorité Opérationnelle à 8 Composantes Visibles

La sévérité d'une alerte opérationnelle n'est jamais copiée aveuglément de la politique source ou du CVSS constructeur. Elle résulte d'une pondération transparente sans boîte noire :

$$\text{Score (0..100)} = P_{\text{src}} (25) + P_{\text{conf}} (10) + P_{\text{trust}} (10) + P_{\text{role}} (20) + P_{\text{red}} (12) + P_{\text{blast}} (13) + P_{\text{pers}} (5) + P_{\text{exploit}} (5)$$

1. **Sévérité Source** ($P_{\text{src}}$) : Criticité initiale de la règle ou du CVE (jusqu'à 25 pts).
2. **Confiance de Preuve** ($P_{\text{conf}}$) : Certitude factuelle live vs indirecte (jusqu'à 10 pts).
3. **Confiance du Site** ($P_{\text{trust}}$) : `AUTHORITATIVE` (10 pts), `PARTIAL` (7 pts), `LIMITED` (4 pts), `UNKNOWN` (2 pts).
4. **Rôle Réseau Topologique** ($P_{\text{role}}$) : Cœur/Firewall (18-20 pts), Distribution (14 pts), Accès/PoE (6 pts).
5. **Redondance Observée** ($P_{\text{red}}$) : Point de défaillance unique (12 pts) vs architecture redondée FHRP/Stack (3 pts).
6. **Rayon d'Impact Estimé** ($P_{\text{blast}}$) : Site complet (13 pts), segment multi-équipements (9 pts), port local (4 pts).
7. **Persistance Temporelle** ($P_{\text{pers}}$) : Panne confirmée continue (5 pts) vs anomalie transitoire (2.5 pts).
8. **Exploitabilité Prouvée** ($P_{\text{exploit}}$) : Fonction activée en production (5 pts) vs composant inactif (0 pt).

La sévérité source originale (`source_severity`) demeure rigoureusement archivée et consultable.

---

## 8. Estimation du Rayon d'Impact Topologique (Blast Radius)

Le moteur `blast_radius.py` s'appuie sur le graphe Network Truth et sépare trois dimensions d'impact :
1. **Impact Constaté (`observed_impact`)** : Équipements et interfaces physiquement déclarés hors service.
2. **Impact Inféré (`inferred_impact`)** : Commutateurs d'accès et segments subordonnés dépendant de la liaison montante défaillante.
3. **Impact Potentiel (`possible_impact`)** : VLANs, passerelles virtuelles et populations d'utilisateurs potentiellement privées de service.

### Règle d'Incertitude pour Beach et Ngaoundéré
Le système ne revendique jamais un rayon d'impact certain sur une topologie incomplète.
- **Beach** : La présence de 5 liaisons de cœur obsolètes dégrade automatiquement l'indice de certitude du rayon d'impact à $0.45$.
- **Ngaoundéré** : La cartographie limitée au pare-feu attribue un indice de confiance de $0.30$, stipulant explicitement que l'infrastructure aval est non observée.

---

## 9. Corrélation Temporelle des Modifications de Configuration

Lorsqu'une alerte survient, le moteur examine l'historique des modifications de running-config (`config_diffs` et `config_observations`) dans une fenêtre de 2 heures précédant l'événement :
- En cas de concordance temporelle : `possible_recent_change_correlation = True`.
- En aucun cas le système n'affirme sans preuve matérielle : `root_cause = configuration change`.

---

## 10. Corrélation Déterministe d'Incidents & Chronologie de Preuves

Le moteur regroupe déterministement les alertes d'un même site :
- **Isolement Total de Site (`site_isolation`)** : Lorsque l'ensemble des équipements d'un site devient muet.
- **Défaillance de Tête (`core_down`)** : Lorsqu'un commutateur cœur ou de distribution tombe, entraînant en cascade la perte de joignabilité de ses commutateurs d'accès avals.
- **Incident Localisé (`access_down`)** : Alerte circonscrite à un commutateur d'accès.

Chaque incident construit automatiquement sa **Chronologie de Preuves (Timeline)** ordonnée par horodatage croissant :
```
09:12:00 | icmp_probe     | ping_timeout        | reachable -> unreachable (CORE-SW1)
09:13:00 | cdp_monitor    | neighbor_lost       | Neighbor CMASODLANET1 dropped on Gi1/0/24
09:14:00 | access_monitor | cascade_unreachable | Access switches CMASODLANET10, 11 unreachable
09:15:00 | wan_probe      | probe_degraded      | WAN probe degraded on primary link
```

### Limites Strictes des Modèles LLM
L'intelligence artificielle générative (LLM) est strictement confinée au rôle de synthèse explicative et d'aide au diagnostic (`llm_summary`).
**Le LLM ne décide JAMAIS :**
- de l'éligibilité d'une alerte ;
- du score ou de la sévérité d'une alerte ;
- du rattachement ou de l'appartenance d'une alerte à un incident ;
- de la résolution ou de la clôture d'un problème.

---

## 11. Traçabilité et Journal d'Audit Humain (Audit Trail)

Toute intervention humaine (acquittement, suppression temporaire, résolution, réouverture) fait l'objet d'un enregistrement immuable dans `operational_audit_log` :
- `actor` : Nom d'utilisateur de l'opérateur (authentifié par JWT).
- `action` : `acknowledge`, `suppress`, `resolve`, `reopen`.
- `previous_state` & `new_state`.
- `reason` & `note` explicative.
- `timestamp` précis.

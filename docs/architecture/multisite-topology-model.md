# NAICA CFAO — Architecture du Modèle Topologique Multi-Sites

**Auteur** : Ingénierie Plateforme NAICA  
**Périmètre** : CFAO Mobility Cameroon (7 sites : Bonaberi, Yaounde, Beach, Bafoussam, Garoua, Bertoua, Ngaoundere)  
**Session de référence** : `20261014-114946-cd350d`  
**Statut** : Document de référence architectural (Multi-Site Evidence-Aware Cartography)

---

## 1. Principes Fondateurs

La cartographie multi-sites de NAICA repose sur un principe cardinal : **la vérité du réseau découle exclusivement des preuves collectées, jamais d'hypothèses structurelles ou d'embellissements visuels**.

1. **Aucun lien fictif** : Ne jamais tracer un câble physique entre deux sites ou entre deux équipements uniquement pour "fermer" un graphe ou satisfaire une esthétique de topologie.
2. **Préservation de l'incertitude** : Une relation inconnue ou un fait obsolète (> 48h) doit être explicitement qualifié comme tel, sans être écrasé ou dégradé arbitrairement.
3. **Découplage des dimensions de statut** :
   - *Défaut topologique* (ex. rupture physique, asymétrie de port)
   - *Lacune de connaissance* (ex. équipement non interrogé, commande non supportée)
   - *Alerte opérationnelle* (ex. incident de sécurité, panne d'alimentation)
   Les lacunes attendues (ex. technologie WAN non collectée) ne doivent pas polluer la carte avec des alarmes rouges infondées.
4. **Verrou d'autorité globale** :
   $$\text{MULTI\_SITE\_MAP\_AUTHORITATIVE} = \text{False}$$
   Tant qu'un seul site critique de la flotte présente des évidences partielles ou limitées (ex. Beach avec ses commutateurs cœurs muets et 5 liens obsolètes), la cartographie flotte globale ne prétend pas à la vérité autoritaire.

---

## 2. Taxonomie de Confiance par Site (Site Trust States)

Chaque site est qualifié selon un état de confiance multidimensionnel évaluant la fraîcheur, l'exhaustivité structurelle et la qualité des preuves :

| État de Confiance | Définition Sémantique | Critères Déterminants | Statut Flotte CFAO |
| :--- | :--- | :--- | :--- |
| **`AUTHORITATIVE`** | Découverte live actuelle, structure validée, preuves fraîches vérifiées des deux extrémités. | `stale_links == 0`, `governing_coverage >= 70%`, cœurs et distributions en ligne et confirmés. | **Bonaberi**, **Yaounde** |
| **`PARTIAL`** | Topologie exploitable mais reposant sur des évidences obsolètes (> 48h), des écarts de sous-réseaux ou des anomalies d'inventaire. | Présence de liens cœurs `stale=True`, sous-réseaux non résolus pour plusieurs VLANs, ou typographies d'inventaire non réconciliées. | **Beach**, **Bafoussam**, **Garoua**, **Bertoua** |
| **`LIMITED`** | Seul un petit sous-ensemble de l'infrastructure attendue est connu (ex. pare-feu isolé). | `switches == 0`, score gouvernant faible (< 35%), infrastructure attendue non résolue. | **Ngaoundere** |
| **`UNKNOWN`** | Données insuffisantes pour reconstruire le site. | Aucun équipement ou fait topologique collecté. | *(Aucun dans la flotte actuelle)* |

---

## 3. Représentation WAN Conservatrice & Modèle de Conteneur Entreprise

### 3.1 Refus des Hallucinations Physiques Inter-Sites
Dans de nombreuses solutions de cartographie, les liaisons entre sites distants sont arbitrairement dessinées comme des câbles directs reliant les pare-feux des différents sites (ex. `FGT-DOUALA ↔ FGT-YAOUNDE`).  
**NAICA interdit formellement cette approche.** À défaut de preuves issues du routage inter-sites (BGP, IPsec / GRE) ou d'une modélisation opérateur documentée, les sites sont représentés comme des conteneurs indépendants sous le conteneur d'entreprise :

```mermaid
graph TD
    ENTERPRISE["CFAO Mobility Cameroon (Conteneur d'Entreprise)"]
    
    ENTERPRISE --> SITE_BON["Bonaberi (AUTHORITATIVE)"]
    ENTERPRISE --> SITE_YDE["Yaounde (AUTHORITATIVE)"]
    ENTERPRISE --> SITE_BCH["Beach (PARTIAL - 5 stale links)"]
    ENTERPRISE --> SITE_BFX["Bafoussam (PARTIAL - VLAN 9 sans subnet)"]
    ENTERPRISE --> SITE_GAR["Garoua (PARTIAL - Typo inventaire)"]
    ENTERPRISE --> SITE_BER["Bertoua (PARTIAL - 8 VLANs sans subnet)"]
    ENTERPRISE --> SITE_NGD["Ngaoundere (LIMITED - Pare-feu isolé)"]
```

### 3.2 Technologie WAN : "unknown" par Défaut
Pour chaque site, les faits WAN collectés exposent :
- `operator` : Nom de l'opérateur (déclaré ou mesuré via les interfaces de passerelle)
- `interface` : Interface locale de sortie (ex. `wan1`, `wan2`, `port1`)
- `gateway` : IP de la passerelle de saut suivant
- `state` : État mesuré (`ok`, `degraded`, `down`, `unknown`)
- `technology` : **Reste strictement `unknown`** sauf preuve de configuration explicite. Il est interdit d'inférer "MPLS", "Fibre optique" ou "4G" sur la seule base du nom de l'opérateur ou de l'adresse IP.

---

## 4. Normalisation des Alias & Élimination des Câbles Physiques Dédoublés

### 4.1 Problématique Observée à Yaoundé
À Yaoundé, le commutateur physique inventorié sous l'identifiant 106 et le nom `CMASOYDENET2` porte dans sa `running_config` le hostname réel configuré `CMACAYDENET9`, et possède deux adresses IP d'interface (`Vlan1`: `10.68.22.253`, `Vlan2`: `10.68.48.251`).
Lors de la découverte CDP :
- `CMASOYDENET2` annonçait voir `CMACAYDENET8` sur son port `Gi0/2`.
- `CMACAYDENET8` voyait `CMACAYDENET9` sur son port `Gi1/0/24`.

Dans le modèle non normalisé, cela créait deux artefacts :
1. Deux demi-liens séparés avec confiance faible (0.8) :
   - `CMACAYDENET8:Gi1/0/24 ↔ CMACAYDENET9:Gi0/2`
   - `CMASOYDENET2:Gi0/2 ↔ CMACAYDENET8:Gi1/0/24`
2. Un nœud fantôme hors-inventaire `CMACAYDENET9` (`known=False`).

### 4.2 Solution d'Indexation et de Fusion
Dans `backend/naica/topology.py`, la fonction `derive_graph` indexe désormais :
1. Les hostnames d'inventaire ET les hostnames observés (`running_config` via `db.get_device_aliases()`).
2. Toutes les adresses IP d'interface configurées (`show_ip_int_brief`, ARP local).

```python
# Résolution canonique unifiée
by_short[device_id_short(inv_name).lower()] = d
if obs_name and device_id_short(obs_name).lower() != device_id_short(inv_name).lower():
    by_short[device_id_short(obs_name).lower()] = d
```

**Résultat :**
- L'observation de `CMACAYDENET8` se résout sur l'équipement canonique `CMASOYDENET2`.
- Les deux extrémités produisent la même clé canonique de lien :  
  `("CMACAYDENET8", "Gi1/0/24") ↔ ("CMASOYDENET2", "Gi0/2")`
- Les deux observations fusionnent en **un seul lien logique confirmé** avec confiance maximale (`0.95`, vu des deux extrémités).
- Les métadonnées d'identité d'origine sont préservées sans renommage destructeur :
  ```json
  "metadata": {
    "remote_inventory_name": "CMASOYDENET2",
    "remote_observed_hostname": "CMACAYDENET9",
    "remote_canonical_device_id": 106
  }
  ```

---

## 5. Sémantique de Fraîcheur des Preuves

Pour éviter toute ambiguïté lors de l'exploitation, NAICA distingue rigoureusement la qualité de la preuve (confirmée vs inférée) et sa fraîcheur temporelle :

$$\text{Total Liens} = \text{Fresh Confirmed} + \text{Stale Confirmed} + \text{Fresh Inferred} + \text{Stale Inferred}$$

- **`fresh_confirmed_links`** : Voisinages CDP/LLDP vus récemment ($\le 48\text{ h}$).
- **`stale_confirmed_links`** : Voisinages CDP/LLDP vus historiquement ($> 48\text{ h}$).  
  *Un lien confirmé obsolète reste `state = "confirmed"`, mais reçoit `stale = True`. Il n'est pas rétrogradé en "inferred" car sa preuve d'origine était physique et bidirectionnelle.*
- **`inferred_links`** : Relations déduites d'heuristiques L2/L3 (table MAC, correspondance de sous-réseau pare-feu).

### Remplacement de la Terminologie "Unresolved Links"
La métrique ambiguë `unresolved_links = 0` est scindée en deux dimensions précises :
- **`topology_unresolved_links`** : Nombre de ports physiques dont l'extrémité opposée reste structurellement inconnue dans le graphe.
- **`live_unresolved_or_stale_links`** : Nombre de liens connectés mais dont la preuve active repose sur une observation obsolète dans la session live.

---

## 6. Sémantique de Couverture de Connaissance (Coverage Formula)

Pour éviter qu'un site n'affiche 100% de couverture simplement parce que ses dénominateurs sont nuls (comme c'était le cas pour Ngaoundéré avant correction), la formule distingue :

1. **`applicable_coverage`** : Couverture calculée uniquement sur les composantes applicables (dont le dénominateur est $> 0$).
2. **`known_scope_coverage`** : Couverture pondérée sur l'ensemble du périmètre standard attendu d'un site d'entreprise (8 couches de faits).
3. **`unresolved_expected_infrastructure`** : Liste explicite des couches d'infrastructure attendues mais non résolues (ex. `config_freshness`, `neighbor_discovery`, `interface_knowledge`, `vlan_subnet_mapping`).
4. **`governing_score`** :
   $$\text{governing\_score} = \begin{cases} 
   \min(\text{applicable}, \text{known\_scope}) & \text{si des couches attendues sont non résolues} \\
   \text{applicable} & \text{si le périmètre est complet}
   \end{cases}$$

---

## 7. Performance & Discipline de Payload

Pour garantir un affichage fluide de la vue multi-sites sans saturer le réseau ni le navigateur :
- **Endpoints dédiés et légers** :
  - `GET /api/v1/topology/multisite/summary` : 10.29 KB brut (1.68 KB compressé gzip, latence < 20 ms après mémoïsation).
  - `GET /api/v1/topology/multisite` : 9.11 KB brut (1.63 KB compressé gzip).
- **Drill-down à la demande** : Les tables complètes d'adresses MAC, les tables de routage détaillées et les configurations brutes ne sont jamais injectées dans la vue de synthèse flotte. Elles restent accessibles exclusivement via `GET /api/v1/sites/{site}/topology` et `GET /api/v1/sites/{site}/vlans/{vlan}`.

---

## 8. Découplage de la Présence Équipements & Provenance Multi-Sessions

### 8.1 Les 6 Compteurs Explicites de Présence
Pour bannir toute ambiguïté entre l'inventaire déclaré, les interrogations directes et les voisinages passifs :
1. **`known_devices`** : Nombre total d'équipements déclarés dans l'inventaire pour ce site (`devices`).
2. **`modelled_devices`** : Nombre total de nœuds représentés dans le modèle topologique canonique du site.
3. **`live_collected_devices`** : Équipements interrogés avec succès lors de la session de découverte récente ($\le 48\text{ h}$) via SSH direct ou API snapshot. *Un équipement ne compte jamais comme collecté live simplement parce qu'un voisin l'observe via CDP/LLDP.*
4. **`indirectly_observed_devices`** : Nœuds présents dans le modèle uniquement par observation passive de voisins (points d'accès Wi-Fi vus par LLDP, commutateurs non gérés vus par CDP, équipements hors ligne détectés par voisinage).
5. **`stale_only_devices`** : Équipements présents dans le modèle dont la configuration archivée est obsolète ($> 48\text{ h}$) et non rafraîchie en session live.
6. **`unreachable_devices`** : Équipements déclarés à l'inventaire mais injoignables lors de la session de découverte live.

**Invariant fondamental vérifié par les tests :**
$$\text{modelled\_devices} = \text{live\_collected\_devices} + \text{indirectly\_observed\_devices} + \text{stale\_only\_devices}$$

### 8.2 Traçabilité de Provenance Multi-Sessions
La flotte CFAO n'a pas été découverte au cours d'une session unique :
- **Bonaberi** : Collecté lors de la session `20261014-104757-82b940` (dernière collecte à 10:56:46).
- **Yaoundé, Beach, Bafoussam, Garoua, Bertoua, Ngaoundère** : Collectés lors de la session de flotte `20261014-114946-cd350d`.

Chaque relation topologique (`TopoLink`) conserve sa traçabilité :
- `source_session_id` : Identifiant de la session ayant capturé l'observation la plus récente.
- `source_device` : Équipement(s) ayant émis la preuve.
- `source_observation_at` : Horodatage précis de la capture show/API.
- `provenance` : Tableau de références `[{device, session_id, observed_at}, ...]` préservant les deux extrémités lorsque celles-ci proviennent de sessions distinctes.

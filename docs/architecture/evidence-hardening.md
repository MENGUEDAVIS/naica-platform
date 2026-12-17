# Durcissement des preuves (Evidence Hardening)

Principe : **l'état de la preuve** (`confirmed | inferred | declared | unknown`) décrit sa *nature* ; **la confiance** (0..1) en mesure la *force*. Les deux sont indépendants. Une inférence à 0,99 reste `inferred`. Aucune promotion automatique par seuil.
Garde-fou structurel existant (`netmodel/evidence.py`) : `confirmed` n'est accordé qu'à une source d'observation ; v4 ajoute les sources `show_version|inventory|module|switch|license|lacp|vrf|ospf|bgp`, `fortigate_lldp|arp|interface_mac`, `dhcp_*` (observées) et `mac_subnet_fusion`, `naica_heuristic`, `advisory_text_rule` (plafonnées à `inferred`), `ipam` (déclarée).

## 1. Relations aujourd'hui `inferred` — revue

| Relation | Preuve actuelle | Pourquoi pas `confirmed` | Preuve supplémentaire | Commande / API | Réaliste ? |
|---|---|---|---|---|---|
| **Pare-feu ↔ commutateur** | MAC de l'interface FortiGate sur un port de la table MAC + sous-réseau commun | une MAC apprise peut venir d'un commutateur en aval ; un sous-réseau commun n'est pas un câble | voisin **LLDP** (côté FortiGate et/ou côté Cisco) | FortiGate `GET monitor/network/lldp/neighbors` (nécessite `lldp-reception` sur l'interface) ; Cisco `show lldp neighbors detail` ; SNMP LLDP-MIB `lldpRemTable` (lecture) | Oui si LLDP activable (changement de config à autoriser *hors NAICA*) ; sinon reste `inferred` |
| **VLAN ↔ FortiGate** | `vlanid` de la sous-interface = n° du VLAN, MAC communes ARP FortiGate / table MAC du VLAN → `confirmed` déjà accordé quand des MAC sont communes ; sinon `inferred` (`vlan_id_match`) | un n° de VLAN identique n'est pas une preuve de domaine L2 unique | ARP FortiGate ∩ MAC du VLAN (déjà), ou LLDP | `GET monitor/network/arp`, `show mac address-table vlan N` | Oui dès qu'un hôte du VLAN a parlé à la passerelle |
| **Passerelle SVI sans FHRP** | IP de l'interface VLAN | l'adresse réellement utilisée par les hôtes n'est pas observable | scope DHCP (routeur par défaut) ; passerelle ARP des hôtes | FortiGate `cmdb system.dhcp/server`, Windows DHCP (futur, lecture), IPAM | Corroboration seulement : reste `inferred` (adresses statiques) |
| **Opérateur WAN** | alias/préfixe IP (`probe_guess`) ou lien déclaré | l'alias n'est pas un contrat | déclaration `wan_links` datée ; ASN/whois (hors périmètre) | inventaire | Déclaré → `declared`, jamais `confirmed` |
| **Rattachement terminal** | MAC sur le port d'accès « portant le moins de MAC » + ARP | heuristique de port d'accès | table MAC d'un port sans voisin CDP/LLDP et sans trunk | `show mac address-table`, `show interfaces trunk`, 802.1X (non collecté) | Reste `inferred` |
| **Chemin de sortie d'un sous-réseau** | routes par défaut collectées, pas de simulation | pas de simulation de routage, PBR/VRF ignorés | `show ip route`, PBR (`show ip policy`), SD-WAN rules | idem | Reste `inferred` par conception |
| **Port-channel « attendu »** | CDP/LLDP sur les membres | un partenaire CDP n'est pas l'ID système LACP | `show lacp neighbor` (ID système partenaire) | `show lacp neighbor [detail]` | v4 : *opérationnel* observé ; correspondance avec le voisin attendu non vérifiable sans `show lacp sys-id` du pair |

## 2. Règles de fusion pare-feu ↔ commutateur (`assurance/fusion.py`)

Signaux : `lldp` (adjacence), `mac_on_port`, `subnet`, `arp` (L3 seulement), `declared`.

| Combinaison | État | Confiance indicative |
|---|---|---|
| LLDP cohérent **et** (MAC sur le port **ou** sous-réseau commun) | **confirmed** (adjacence directe) | 0,95 |
| LLDP vu des **deux** côtés | **confirmed** | 0,95 |
| LLDP d'un seul côté, sans corroboration | inferred | 0,7 |
| MAC **+** sous-réseau, sans LLDP | **inferred** | 0,85 |
| MAC seule | inferred | 0,7 |
| sous-réseau seul | inferred | 0,6 |
| MAC sur un port dont le voisin n'est pas le pare-feu | inferred | 0,5 (« probablement derrière ce voisin ») |
| lien déclaré seul | declared | 0,8 |

Une corrélation MAC n'est jamais étiquetée « câblage confirmé ». Un lien existant n'est amélioré que par une preuve d'adjacence ; test : `test_mac_plus_subnet_without_lldp_stays_inferred_even_at_high_confidence`.

## 3. Contradictions (jamais d'écrasement silencieux)

`evidence_conflicts` conserve `previous` + `new` (valeur, état, source, horodatage) pour : PID, série, modèle déclaré vs observé, rôle de site, nom de VLAN, passerelle, lien, opérateur WAN, rôle FHRP actif. Statuts `open → acknowledged | resolved` ; une valeur absente ou seulement `inferred` n'est pas « contredite ». Un conflit ouvert devient la lacune `EVIDENCE_CONFLICT` (≠ alerte).

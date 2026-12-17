# Modèle de couverture de découverte et lacunes de connaissance

## 1. Ce que mesure la couverture

`GET /api/v1/discovery/coverage?site=` — **Network Knowledge Coverage** : part des faits attendus qui ont été *observés*. Ce n'est **pas** une mesure d'exactitude (`accuracy_claim: false`) : un site couvert à 100 % peut être mal décrit. Chaque composante est un ratio numérateur/dénominateur explicite ; sans dénominateur elle est **exclue** (`not_applicable`), jamais comptée comme réussie. Score = 100 × Σ(poids × ratio) / Σ(poids applicables).

17 composantes (couche de découverte entre parenthèses) : inventaire déclaré (0), identité d'équipement — PID exact confirmé + OS normalisé (2), collecte fraîche ≤ 48 h (2), interfaces (3), CDP/LLDP (4), liens L2 (4), port-channels à état opérationnel observé (5), VLAN (5), sous-réseaux (6), passerelles (6), FHRP (6), interfaces pare-feu (8), routage (7), métadonnées WAN (8), rattachement des terminaux — table MAC lue (9), identité exploitable pour le cycle de vie (10), applicabilité des avis tranchée (10).

## 2. Lacunes (`KnowledgeGap`)

Objet de première classe : `code`, `scope`, `subject`, `layer`, `impact (info|limits_analysis)`, `how_to_resolve`, `is_alert=false`. Registre `knowledge_gaps` (`first_seen`, `last_seen`, `resolved_at` — une lacune levée est **datée, pas supprimée**).
Une lacune n'envoie aucune notification et ne crée aucune ligne `alerts` (test). Elle peut influencer : la couverture, la confiance des recommandations, la disponibilité d'un traitement (« réunir les preuves d'abord »), la confiance du plan de renouvellement (`priority_may_be_underestimated`).

Codes : `DEVICE_IDENTITY_INCOMPLETE`, `PRODUCT_PID_UNKNOWN`, `PRODUCT_PID_NOT_CONFIRMED`, `SERIAL_UNKNOWN`, `INVENTORY_COMMAND_UNSUPPORTED`, `IDENTITY_CONFLICT`, `LIFECYCLE_SOURCE_MISSING`, `VULN_APPLICABILITY_UNKNOWN`, `UNKNOWN_GATEWAY`, `VLAN_WITHOUT_SUBNET`, `UNRESOLVED_FIREWALL_LINK`, `STALE_CONFIG`, `NO_CDP_LLDP`, `UNKNOWN_WAN_TECHNOLOGY`, `FHRP_STATE_UNKNOWN`, `VRF_NOT_COLLECTED`, `PORT_CHANNEL_*`, `DHCP_ROUTER_MISMATCH`, `EVIDENCE_CONFLICT`, … (table `LEGACY_MAP` pour les lacunes historiques de `netmodel/site.py`).

## 3. Stratégie de découverte en couches

`GET /api/v1/discovery/layers?site=` expose, par couche : source de preuve, accès requis, dernière collecte, statut, lacunes.

| # | Couche | Source de preuve | Accès requis |
|---|---|---|---|
| 0 | Inventaire déclaré | config.yaml / UI | — |
| 1 | Joignabilité | ping, TCP 22/23 | réseau |
| 2 | Identité | `show version/inventory/module/switch/license summary` | SSH/Telnet lecture |
| 3 | Interfaces | `show interfaces status/description`, `ip interface brief` | idem |
| 4 | Voisins | `show cdp/lldp neighbors detail` | idem |
| 5 | VLAN / L2 | `show vlan/trunk/etherchannel/lacp/mac` | idem |
| 6 | Sous-réseaux / L3 | running-config, ARP, `standby/vrrp`, `show vrf`, scopes DHCP | idem + jeton API FortiGate |
| 7 | Routage | `show ip route`, voisins OSPF/BGP | idem |
| 8 | Pare-feu / WAN | API FortiGate (GET) | jeton API lecture |
| 9 | Terminaux | table MAC + ARP + LLDP-MED | idem |
| 10 | Cycle de vie / vulnérabilités | API PSIRT/EoX (optionnelle), tables curées, exports | identifiants Cisco (optionnels) |

## 4. Découverte lecture seule

Voir `docs/runbooks/cfao-live-validation.md`. Garde-fou `assert_read_only` (seuls les `show`), aucune importation de l'exécuteur d'édition (test de source), journal de chaque commande (durée, statut, octets), `unsupported` ≠ erreur, échec d'authentification = **un seul essai**, délai par équipement, concurrence bornée (2 par défaut, plafond 8), périmètre explicite (équipement / site / rôle / flotte ; un périmètre vide ne sélectionne rien), arrêt par session, mode `dry_inventory` sans aucun accès.

# NAICA — Modèle « Network Truth » (v2)

Branche `cfao/network-truth-v2`. Complète l'inventaire `docs/audits/network-truth-v2-inventory.md`.
Code : `backend/naica/netmodel/` (modèle + raisonnement), `backend/naica/parsers.py`, `backend/naica/collect/fortigate_*.py`.

## 1. Principe

Un seul modèle de domaine, alimenté par Cisco (CLI) **et** FortiGate (API), consommé par la page Site aujourd'hui
et par la conformité, l'incident-correlation et le reporting demain. Chaque relation porte une **évidence** ; rien n'est
affiché comme certain parce que deux équipements ont des rôles compatibles. Ce qui manque est un **knowledge_gap**, jamais une alerte.

```
collecte (show / API GET)  →  parseurs (parsers.py, netmodel/firewall.py)  →  faits normalisés
        →  netmodel/{l2,fhrp,vlans,firewall_links,routing,wan}.py  →  netmodel/site.py (assemble_site, fonction pure)
        →  site_intel.py (chargement SQL par site)  →  /api/v1/sites/{site}/topology  +  /vlans/{vlan}
```

## 2. Objets du modèle (`netmodel/types.py`)

| Objet | Rôle | Évidence typique |
|---|---|---|
| Site | nom, rôle (HQ/agence) | declared (settings) / inferred (note d'inventaire) / unknown |
| Device | équipement d'inventaire ou voisin hors inventaire | declared (inventory) |
| Interface | SVI, port routé, interface FortiGate | confirmed (running-config / API) |
| L2Link | un lien physique = une paire de ports | confirmed (CDP/LLDP) · inferred (MAC/ARP) · declared (manual) |
| PortChannel | bundle, membres + états, protocole, distant | confirmed (show etherchannel) · declared (config seule) |
| L3Adjacency | deux interfaces L3 sur le même sous-réseau | inferred (subnet_match) · confirmed (ARP + MAC concordants) |
| VLAN | id, noms (+ cohérence), équipements, ports | confirmed (show vlan) |
| Subnet | CIDR, VLAN, propriétaires | confirmed (interface L3) ; lien VLAN↔FortiGate : inferred |
| Gateway | VIP HSRP/VRRP, SVI ou interface pare-feu | voir §5 |
| FHRPState | état d'UN équipement pour UN groupe à un instant | confirmed (show standby/vrrp) · inferred si > 24 h |
| Route | connectée / statique / défaut / dynamique, next-hops | confirmed (show ip route / API) · declared (config seule) |
| FirewallInterface | alias, rôle, VLAN id, parent, IP/masque, lien physique, MAC | confirmed (fortigate_api) |
| WANLink | opérateur, technologie (toujours null), passerelle, sonde, mesures | séparé en `declared` / `observed` |
| Endpoint | MAC (+ IP, VLAN, port d'accès) | inferred (MAC/ARP) |
| KnowledgeGap | ce qui manque (scope, kind, impact) | — |

## 3. Règles d'évidence (`netmodel/evidence.py`)

`{state, source, observed_at, confidence, detail}` — state ∈ `confirmed | inferred | declared | unknown`.

Garde-fou structurel (testé) : `confirmed` n'est accordé qu'aux **sources d'observation**
(`cdp, lldp, running-config, show_trunk, show_vlan, show_etherchannel, show_standby, show_vrrp, show_ip_route, arp, mac, fortigate_api`).
`inventory`/`manual` sont plafonnés à `declared` ; `mac_arp, subnet_match, vlan_id_match, probe_guess` à `inferred` ; sans source → `unknown`.
Un test parcourt tout le payload d'un site et échoue si un `confirmed` repose sur une autre source.

Convention : ce que **le running-config dit de l'équipement lui-même** (IP d'une SVI, VIP configurée) est `confirmed` *en tant que configuration* ;
tout fait **opérationnel ou relationnel** (qui est actif, un bundle fonctionne, A est câblé à B) exige une sortie `show`/API, sinon `declared`/`inferred`.

### Confiance (valeurs actuelles)
- Lien CDP/LLDP : 0,95 vu des deux côtés, 0,8 d'un seul. MAC/ARP (serveur, pare-feu) : 0,6 (1 MAC sur le port) / 0,4 (port dense).
- Bundle : 0,9 (deux extrémités) / 0,8. FHRP : 0,95 (≥ 2 observateurs concordants), 0,9 (auto-déclaré), 0,8 (désigné par un pair), 0,5 si obsolète.
- Adjacence L3 : 0,6 (même sous-réseau) → 0,75 (ARP d'un côté) → 0,95/0,97 (ARP + MAC identiques).
- VLAN↔sous-interface FortiGate : 0,6 `inferred` ; 0,9 `confirmed` si l'ARP du pare-feu et la table MAC du VLAN partagent une MAC.
- Obsolescence : FHRP > 24 h, mesure WAN > 1 h → rétrogradé en `inferred` (« dernier état connu »).

## 4. Faits pris en charge

- **EtherChannel** (`show etherchannel summary`, IOS 12.2/15.x/XE) : groupe, Po, couche, état, membres (bundled/down/suspended/waiting/…), protocole
  **uniquement** d'après la colonne « Protocol » (`-` = statique ; colonne absente = inconnu). Liens parallèles préservés ; trunk résolu via le Po.
  Membres vers plusieurs voisins → `multi_chassis`. `channel-group` du running-config seul → `declared`, état inconnu.
- **HSRP/VRRP** : `show standby [brief]`, `show vrrp [brief]` (VRRPv2/v3) ; config : VIP, priorité, preempt, `address-family`. Actif = auto-déclaré ou désigné par un pair ;
  deux identités ≠ `conflict` ; sans sortie : `configured_only`, actif inconnu (la priorité configurée n'est **jamais** utilisée).
- **Routes** : IOS « is subnetted » (masque hérité de la ligne parente), ECMP/continuations, routes statiques de la config (repli `declared`), table FortiGate.
- **FortiGate** (GET uniquement) : `cmdb+monitor system/interface` (+VLAN, agrégats, alias, rôle, IP/masque, lien, MAC), `monitor router/ipv4`, `cmdb system/sdwan`
  (membres, passerelles, health-checks), `ha-peer` + `cmdb ha`, `monitor network/arp`, `system/status`. Dernier instantané par pare-feu (`fortigate_snapshots`) ;
  un échec complet conserve le dernier bon instantané.
- **VLAN ↔ sous-réseau ↔ passerelle** : voir `netmodel/vlans.py` (désaccords de nom/sous-réseau/VIP représentés ; passerelle possible sur le FortiGate ; double passerelle signalée).
- **Sortie d'un sous-réseau** : chaîne de routes par défaut collectées, `non vérifiée`.
- **WAN** : `declared` (wan_links) et `observed` (SD-WAN) séparés ; opérateur « déduit » (alias ISP1/ISP2, préfixes IP) marqué `inferred`.
- **Network Knowledge Coverage** : 8 composantes pondérées (config fraîche ≤ 48 h 20 · voisins CDP/LLDP 15 · rôles 10 · interfaces 10 · pare-feu 15 · VLAN→sous-réseau 15 · passerelle 10 · état FHRP 5),
  score = Σ(poids×ratio)/Σ(poids applicables). Une composante sans objet est exclue, jamais comptée à 100 %. Ce n'est **pas** une mesure d'exactitude.

## 5. Faits NON pris en charge (volontairement)

Technologie WAN (MPLS, fibre, FH, 4G) · état de port-channel LACP côté partenaire (`show lacp neighbor`) · OSPF/BGP (voisinages, LSDB) et vérification formelle de chemin ·
ACL/NAT/politiques dans la sortie d'un sous-réseau · IPv6 · VRF/multi-VDOM FortiGate (VDOM `root` supposé) · routeur de rôle inconnu sans table de routage lisible ·
adresses secondaires FHRP · liens L2 entre commutateurs non Cisco · endpoints derrière un hyperviseur/hub (le port le moins chargé est une heuristique).

## 6. Lacunes restantes / points à tester sur données CFAO réelles

1. Format exact de `show etherchannel summary`, `show standby`, `show vrrp` sur les IOS 12.2(25)SEE du parc (fixtures reconstruites de la documentation Cisco, non captures réelles).
2. Champs FortiOS réels : `primary` vs `master` (ha-peer), `mask` entier/pointé, VDOM, présence de `mac` dans `monitor/system/interface` selon la version.
3. Droits du jeton API FortiGate (profil lecture seule) sur `cmdb/system/{interface,sdwan,ha}` et `monitor/router/ipv4`, `monitor/network/arp`.
4. Effet du nouveau rafraîchissement `observed_at` sur la durée de collecte (2 commandes de plus par équipement) et sur `configs` (UPDATE de la dernière ligne).
5. Conservation : `configs.observed_at` n'existe que pour les collectes futures ; les lignes existantes retombent sur `collected_at`.
6. `UNIQUE(device_id, checksum)` (schema.sql d'origine) peut refuser le retour à une config antérieure : hors périmètre, à vérifier.

## 7. Correspondance PostgreSQL (future)

| Objet | Table | Clés / notes |
|---|---|---|
| Site | `site(id, name, role, role_evidence jsonb)` | |
| Device | `device(id, site_id, hostname, kind, mgmt_ip, managed, inventory_role)` | `UNIQUE(hostname)` |
| Interface (Cisco + FortiGate) | `interface(id, device_id, name, kind, vlan_id, parent_id, admin, oper, mac)` | une table pour les deux constructeurs |
| IP d'interface | `interface_address(interface_id, ip, prefixlen, secondary)` | remplace ip/cidr dénormalisés |
| L2Link | `l2_link(id, a_interface_id, b_interface_id, kind, bundle_id)` | une ligne par paire de ports |
| PortChannel | `port_channel(id, device_id, name, group_no, protocol, layer, state)` + `port_channel_member(pc_id, interface_id, state)` | |
| L3Adjacency | `l3_adjacency(id, a_interface_id, b_interface_id, subnet_id)` | |
| VLAN / Subnet | `vlan(site_id, vid, name)`, `vlan_name_observation(device_id, vid, name)`, `subnet(id, cidr)`, `subnet_vlan(subnet_id, site_id, vid, evidence_id)` | conflits = plusieurs lignes |
| Gateway / FHRP | `gateway(id, subnet_id, ip, type)`, `fhrp_group(id, protocol, interface_name, group_no, vip)`, `fhrp_observation(group_id, device_id, state, priority, observed_at)` | l'observation est un fait daté |
| Route | `route(device_id, prefix, kind, protocol, distance, metric, observed_at)` + `route_next_hop(route_id, ip, interface_id)` | |
| WANLink | `wan_link_declared(site_id, operator, target, source_ip)` + `wan_measurement(site_id, interface_id, observed_at, …)` | `technology` NULL tant que non sourcé |
| Endpoint | `endpoint(mac, ip, vlan, device_id, port, last_seen)` | |
| Evidence | `evidence(id, state, source, observed_at, confidence, detail)` + FK `evidence_id` sur chaque relation | contrainte CHECK (state='confirmed' ⇒ source ∈ sources d'observation) |
| KnowledgeGap | `knowledge_gap(id, site_id, scope, kind, subject, impact, first_seen, last_seen, resolved_at)` | historisable ; jamais relié à `alerts` |
| Snapshot FortiGate | remplacé par les tables ci-dessus (+ `observed_at`) | `fortigate_snapshots` SQLite = tampon transitoire |

## 7bis. Performance (flotte synthétique : 12 sites, 264 équipements, `scripts/bench_api.py`)

`GET /api/v1/sites/Site00/topology` (site de 22 équipements : 20 SVI+HSRP sur 2 L3, un FortiGate, EtherChannel), médiane de 9 passes :

| | avant (`2a585c3`, même flotte enrichie) | après |
|---|---|---|
| temps médian | 12,7 ms | ≈ 18–21 ms |
| charge utile | 46 Ko | ≈ 109 Ko |
| requêtes SQL / connexions | 29 / 6 | 54 / 11 (constant, pas de N+1) |

Le site porte ~4× plus de faits (FHRP, adjacences, pare-feu, WAN séparé, lacunes). Mesures prises : `list_latest_configs(site)` (un site, pas la flotte), running-config des **seuls** équipements L3
(une requête), parsing mémoïsé par `config_id`/`observed_at`, un seul passage sur les tables WAN, détail volumineux déplacé vers `/sites/{site}/vlans/{vlan}` (≈ 53 Ko, 19 ms), aucune configuration brute dans la réponse.
Autres endpoints inchangés (`/topology` 11 ms, `/sites` 8 ms, `/ipam` 54–60 ms). Pistes non faites : compression gzip de l'API (charge ~10× plus petite), cache par signature d'entrées.

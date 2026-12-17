# Asset / Vulnerability / Lifecycle Intelligence — première version de production (Cisco)

Implémentation de `asset-lifecycle-intelligence.md` (qui reste la conception). Code : `backend/naica/assurance/`.

## 1. Identité d'actif (`identity.py`)

`show version`, `show inventory`, `show module`, `show switch`, `show license summary` → `AssetIdentity` (`ProductIdentity`, `HardwareComponent[]`, `SoftwareRelease`, membres de pile, séries, conflits, lacunes). Chaque champ porte `{value, state, source, observed_at, confidence, detail}`.

| Fait | État | Source |
|---|---|---|
| PID du châssis lu dans `show inventory` | **confirmed** (0,95) | show_inventory |
| modèle de `show version` (« Model number », ligne *processor*) | **inferred** (0,7 / 0,55) | show_version |
| modèle saisi dans l'inventaire | **declared** (0,5) | inventory |
| rien / plateforme ambiguë | **unknown** | — |
| famille déduite d'un PID | suit l'état du PID | — |
| famille déduite du nom d'image (`C2960X-…`) | inferred (0,45), **jamais un PID** | show_version |

Aucun âge matériel n'est dérivé de la version logicielle. Un PID contradictoire entre sources est signalé (`IDENTITY_CONFLICT`), jamais écrasé. Versions normalisées : IOS `15.2(7)E4a` (train `15.2E`), IOS-XE `17.09.04a` → `17.9.4a` (train `17.9`), IOS-XE 3.x `03.06.06E` (train `3.6E`) ; comparaison valable **uniquement dans un même train** (`compare_release`), sinon `None`.
Fixtures de test *reconstruites* : IOS 12.2, 15.x, IOS-XE 17.x, IOS-XE 03.x, pile (avec/sans colonne série), châssis modulaire, inventaire absent/malformé/non pris en charge.

## 2. Cycle de vie (`lifecycle_model.py`, `providers.py`)

Quatre jalons **indépendants** : `end_of_sale`, `end_of_software_maintenance`, `end_of_security_support`, `last_date_of_support`, chacun `{date, state, source, retrieved_at, confidence, source_url}` + `alternatives` (désaccords conservés). Aucun « EOL global » n'est stocké : `presentation()` calcule `unknown | in_sale | supported | approaching_end_of_support | end_of_sale | end_of_maintenance | end_of_security_support | end_of_support` + fiabilité (`high|medium|low|none`) + jalons inconnus.
* Seule une fin de vente future ⇒ `in_sale` (jamais `supported`). Aucun jalon ⇒ `unknown`. Jalon inféré seul ⇒ fiabilité `low`.
* Heuristiques (ex-« tout 12.x = EOL », « 15.2(7)+ supporté », âge = année du logiciel) : **supprimées**. Restent trois *hints* `inferred`, confiance 0,25, `not_a_date: true`, sans effet sur le statut.

Fournisseurs (`LifecycleProvider`, `VulnerabilityProvider`, `UpgradeAdvisoryProvider`) : `covers(vendor, os_family)`, type de source, TTL, limite de débit, erreurs (`ProviderResult.error`), jamais d'exception vers l'appelant. Priorité : API officielle (`cisco_eox`, désactivée sans accès) > export client (`customer_export`, table `lifecycle_entries`, provenance par ligne) > table curée (`cisco_curated`, 17 trains IOS-XE migrés, matériel vide) > repli > inconnu. Une date de **famille** appliquée à un produit précis est `inferred`.
**Stale-while-revalidate** (`cached_call`) : valeur fraîche servie ; périmée + échec ⇒ dernière valeur valide servie `stale` avec l'erreur (jamais effacée) ; limite de débit ⇒ même comportement ; option de revalidation en tâche de fond.
Import : `POST /api/v1/sources/lifecycle-import` (admin) — CSV/JSON converti en lignes `{scope_kind, key, jalons, source_label, source_url, retrieved_at, confidence}`.

## 3. Avis et applicabilité Cisco (`vulnerability.py`, `features.py`)

`CiscoPSIRTProvider` : catalogue `OSType/{ios|iosxe}` choisi par la **famille issue de `show version`** ; famille inconnue ⇒ aucune requête. Un **avis** est conservé en entier (`AdvisoryRecord` : CVE multiples, CVSS, sévérité constructeur, `first_fixed`, releases affectées, plateformes, fonctions exigées, contournement, URL). Table `psirt_advisories`, résultat par équipement dans `advisory_applicability` (rien n'est supprimé, y compris `not_applicable`).

`vendor_says_release_affected` (fait de catalogue) est **distinct** de `state` (exposition de CET équipement) :
* `not_applicable` : autre famille d'OS · release ≥ première release corrigée de la **même branche** · plateforme exclue pour un PID **confirmé** · fonction exigée observée **désactivée** (exigence curée, ou texte avec phrase d'activation explicite — sinon seulement `possible`, par prudence) ;
* `confirmed` : release listée **et** fonction(s) exigée(s) activée(s) (ou avis curé indépendant de la configuration) **et** PID confirmé ;
* `possible` : release listée, exposition non tranchée (fonction inconnue, pas d'exigence identifiée, PID non confirmé) ;
* `unknown` : famille d'OS ou version non établie.
PID manquant ⇒ plafond `possible` + confiance −0,2. Détection de fonctions (HTTP/HTTPS, SNMP, Smart Install, SSH, Telnet, DHCP, IKE/IPsec, SIP) : l'absence d'une ligne n'est « désactivée » que si le défaut est « off » sur toutes les versions ; sinon `unknown`.
`cve_engine.analyze_device_cves` utilise ce pipeline ; `cve_findings` (lu par `/cves`) ne reçoit que `confirmed/possible` ; l'alerte CRITIQUE exige une exposition **confirmée**.

## 4. Mise à niveau (`upgrade.py`) — conseil uniquement

Champs distincts : installée · releases affectées · **première release corrigée** (par avis, dans la branche) · **recommandée par le constructeur** (table curée, sinon `null`) · **candidat**. « La dernière version » n'est jamais une recommandation. Candidat = plus haute des premières releases corrigées *de la branche installée*. Prérequis : compatibilité matérielle, chemin de montée, licence, ROMMON (tous `unknown` par défaut), train, pile/HA, espace flash/retour arrière. Statuts : `not_needed | candidate_prerequisites_unknown | candidate_identified (approval_required) | blocked | train_change_required | no_fix_available | insufficient_evidence`. Un train hors support de sécurité ⇒ pas de candidat dans la branche. Aucune commande n'est produite ; redémarrage requis déclaré.

## 5. Renouvellement (`renewal.py`)

10 composantes visibles (poids 100) : cycle de vie matériel 25, logiciel 15, exposition aux vulnérabilités 20, criticité déclarée 8, rôle réseau 8, redondance 6, pannes 90 j 6, capacité 4, supportabilité du correctif 4, dépendances de remplacement 4. **Inconnu = 0 point**, listé, borne haute `score_range`, `priority_may_be_underestimated` si une composante matérielle manque. Jalon inféré = demi-poids. Horizon = max(urgence des jalons confirmés, urgence du score) ∈ `immediate · 0-6 months · 6-12 months · 12-24 months · monitor`. `/api/v1/lifecycle` historique conservé (déprécié, sans heuristique).

## 6. API (ajouts ; l'existant est conservé)

`GET /assets/{id|hostname}/identity|lifecycle|vulnerabilities[?applicability=&detail=]|upgrade` · `POST /assets/{…}/vulnerabilities/refresh` (operator) · `GET /renewal-plan[?site=&view=summary]` · `GET /sources` · `POST /sources/lifecycle-import` (admin) · `GET /discovery/coverage` · `GET /discovery/layers` · `GET /knowledge-gaps` · `GET|POST /evidence-conflicts` · `POST /discovery/sessions` (operator) · `GET /discovery/sessions[/{id}[?format=markdown]]` · `POST /discovery/sessions/{id}/stop` · `GET /discovery/sessions/{id}/commands`.
UI : *Cycle de vie* (plan de renouvellement + panneau Identité / Jalons / Avis / Mise à niveau), *Couverture & validation* (couverture, lacunes, couches, console de sessions).

## 7. Migrations (toutes additives, `naica/assurance/schema.py`)

`ALTER configs ADD content_checksum` · `config_observations` · `asset_identity` · `evidence_conflicts` · `assurance_cache` · `lifecycle_entries` · `psirt_advisories` · `advisory_applicability` · `ALTER cve_findings ADD applicability, advisory_id` · `knowledge_gaps` · `discovery_sessions/commands/device_reports`. Aucune réécriture ni suppression.

## 8. Versions de configuration et observations

Constat : `UNIQUE(device_id, checksum)` + « checksum identique à la dernière » ⇒ **A → B → A faisait échouer l'insertion** (`IntegrityError`, reproduit). Correction compatible : la 3ᵉ ligne est une **vraie nouvelle version** (id supérieur, diff B→A, `collected_at` = date du retour) ; sa colonne héritée `checksum` reçoit le suffixe `~rN`, le hachage réel est `content_checksum` (`COALESCE(content_checksum, checksum)` partout). Chaque collecte écrit une ligne `config_observations(kind = new | unchanged | reverted)`. Les anciennes lignes restent valides.
**Modèle cible (PostgreSQL, différé)** : `configuration_blob(content_hash PK, text)` + `configuration_observation(device_id, content_hash, observed_at, kind)` ; la « version courante » est la dernière observation, plus de contrainte d'unicité par appareil.

## 9. Performance (script `backend/scripts/measure_payloads.py`, 4 équipements, caches chauds)

| Endpoint | avant ms / octets / gzip / SQL | après ms / octets / gzip / SQL |
|---|---|---|
| `/sites/{s}/topology` | 15,5 / 30 586 / 5 169 / 54 | 16,6 / 34 231 / 5 722 / 54 |
| `/sites/{s}/vlans/30` | 12,1 / 6 245 / 980 / 54 | 13,4 / 6 245 / 981 / 54 |
| `/lifecycle` (hérité) | 9,8 / 2 615 / 622 / 35 | 9,2 / 3 197 / 666 / 35 |
| `/cves` | 4,3 / 73 / 85 / 5 | 4,8 / 73 / 85 / 5 |
| `/renewal-plan` | — | 16,7 / 14 521 / 1 483 / 88 (vue `summary` : 2 166 o) |
| `/assets/{h}/identity` | — | 5,8 / 1 828 / 636 / 15 |

Topologie +12 % brut (fusion pare-feu↔commutateur, DHCP, contextes de routage, LACP) ; **gzip activé** (`GZipMiddleware`, ≥ 1 ko) ⇒ ≈ 83 % de réduction. Aucune route ne renvoie de running-config, de table de routage ni de table MAC complète. Limite connue : `/renewal-plan` fait ~22 requêtes SQL par équipement (à regrouper si le parc dépasse quelques centaines d'équipements). `/discovery/coverage` est mémoïsé 45 s.

## 10. Intégration conformité et traitements

Trois politiques **internes NAICA** (`NAICA-LIFE-001/002/003`, famille *lifecycle*), **sans aucun mapping ISO/CIS** : logiciel dans le support de sécurité, matériel dans le support, aucun avis applicable confirmé. Un cycle de vie ou une applicabilité manquants ⇒ `UNKNOWN` (lacune), jamais `FAIL`. Planificateur `planners/lifecycle.py` : *Réunir les preuves d'abord · Durcir · Mettre à niveau · Remplacer · Accepter temporairement*. Avis applicable + release corrigée dans la branche ⇒ candidat de mise à niveau ; applicable + aucun correctif supporté + matériel hors support ⇒ candidat de remplacement ; cycle de vie inconnu ⇒ preuves d'abord. Mise à niveau/remplacement : aucune commande, aucun workflow automatique.

## 11. LACP, VRF, OSPF/BGP, DHCP

* LACP (`parsers_ext.py`) : port local, groupe, ID système partenaire, port partenaire, état décodé (sync/collecting/distributing/defaulted…) ; port-channel **configuré** ≠ **opérationnel** (`operational_expected_partner | operational_partner_unverified | operational_split_partners | not_operational | configured_only | unknown | not_lacp`). Commande non prise en charge ⇒ `unknown`.
* VRF : `show vrf|show ip vrf`, `vrf forwarding` ; `RoutingContext` (`global|vrf|vdom`, prêt pour les VDOM FortiGate) ; réseau identifié par `(contexte, cidr)` ; les interfaces en VRF n'alimentent pas la vue VLAN/sous-réseau globale (pas de fusion de CIDR identiques).
* OSPF/BGP : voisins, état, interface locale, adresse distante, routes apprises (comptées, jamais stockées une à une) ; collectés seulement si `router ospf|bgp` est configuré ; non configuré ⇒ `not_applicable`, commande non prise en charge ⇒ `unknown`, jamais une alerte.
* DHCP (`dhcp.py`) : `DhcpScope` (scope, subnet, default_router, dns, lease_range, source, observed_at) ; fournisseurs FortiGate (API), IPAM/manuel, Windows (squelette désactivé) ; le routeur DHCP **corrobore** (`inferred`) la passerelle, il ne la confirme pas.

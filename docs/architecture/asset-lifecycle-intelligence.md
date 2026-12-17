# NAICA — Asset, Vulnerability & Lifecycle Intelligence (préparation d'architecture)

> **Mise à jour v4** : la première version de production est décrite dans `asset-intelligence-implementation.md` (code : `backend/naica/assurance/`). Ce document reste la conception de référence ; les heuristiques mentionnées en §4 (« tout 12.x = EOL »…) ont été supprimées.

**Conception** (passe précédente : aucun code de production). Constats sur l'existant : `docs/audits/compliance-engine-audit.md` §5.

## 1. Principes

1. Une date constructeur n'est **jamais** déduite de l'âge d'un produit. Une information approximative (famille, train) est `inferred`, avec source et confiance.
2. Sources autorisées par ordre : API officielle / flux structuré du constructeur → export fourni par le client (contrat, portail) → table maintenue à la main **avec provenance par entrée** → inconnu. Pas de scraping de pages comme architecture principale ; un repli contrôlé (page publique parsée) est permis, marqué `inferred`, mis en quarantaine et daté.
3. « La dernière version » n'est jamais « la version recommandée ».
4. NAICA n'est pas un outil de gestion de postes : les outils d'entreprise restent la source de vérité (patchs, endpoints) ; NAICA apporte assurance, cycle de vie et corrélation avec le risque d'infrastructure.

## 2. Modèle de données normalisé

```
AssetIdentity     asset_id, hostname, site, role, criticality(declared), vendor, serial(s), identity_evidence[]
ProductIdentity   vendor, pid (SKU), product_family, form_factor, identity_source(show inventory|snmp entPhysical|API|inventory), confidence
SoftwareRelease   vendor, os_family(ios|iosxe|nxos|fortios|windows-server…), version(normalisée+brute), train, build, release_type(ED|MD|LTS…), identity_source
LifecycleRecord   subject(product|release), provider, dates{end_of_sale, end_of_sw_maintenance, end_of_security_support, last_date_of_support} — chacune {date|null, state: confirmed|inferred|unknown, source, retrieved_at, confidence}
VulnerabilityRecord  advisory_id, cve_ids[], cvss, affected{os_family, version_ranges, products?, required_features?}, fixed_releases[], workaround, source, published_at, retrieved_at, applicability{state, reasons[]}
UpgradeRecommendation  asset_id, installed, vulnerable_to[], fixed_in[], vendor_recommended(nullable), candidate, hardware_compat{state,evidence}, licensing{state,evidence}, operational_risk, validation[], basis
ReplacementRecommendation asset_id, trigger(lifecycle|vulnerability|capacity|failure), score_components{}, priority, horizon, rationale[]
SourceEvidence    source_id, provider, kind(api|feed|file|manual|fallback), uri, retrieved_at, version/etag, checksum, license_note
```
Le `LifecycleRecord` **distingue** les quatre jalons (fin de vente, fin de maintenance logicielle, fin du support de sécurité, dernière date de support) et un état `unknown` par jalon ; le « statut » global (eol/eos_soon/supported) est calculé à l'affichage à partir des jalons confirmés,
jamais stocké comme fait. `applicability` d'une vulnérabilité sépare « version affectée » (fait vendeur) de « fonction/plateforme requise présente » (fait d'équipement) : `confirmed | possible | not_applicable | unknown`.

## 3. Modèle de fournisseurs

```python
class LifecycleProvider:      def lifecycle(product: ProductIdentity, release: SoftwareRelease) -> list[LifecycleRecord]
class VulnerabilityProvider:  def advisories(release, product=None, features=None) -> list[VulnerabilityRecord]
class UpgradeAdvisoryProvider: def advise(asset, release, vulns) -> UpgradeRecommendation  # sources vendeur ou règles NAICA, base explicitée
```
Un fournisseur déclare ses capacités (`covers(vendor, os_family)`), sa fraîcheur, ses limites de débit et ne lève jamais : il renvoie `[]` + `SourceEvidence(status=error)`. Cisco, Fortinet, Microsoft et tout futur constructeur s'ajoutent sans toucher au modèle ;
un registre résout `(vendor, os_family) → providers` et fusionne par priorité de source (§4).

## 4. Règles de source et de confiance

| Source | État max | Confiance | Note |
|---|---|---|---|
| API / flux officiel, date explicite pour le produit/la release exacts | confirmed | 0,9–1,0 | |
| Export client (portail, contrat) pour le PID exact | confirmed | 0,85 | `retrieved_at` obligatoire |
| Table manuelle avec URL de bulletin + date de relevé par entrée | confirmed | 0,8 | l'actuel `_IOS_XE_EOL` n'a pas de provenance par entrée |
| Date de la **famille / du train** appliquée à un produit précis | inferred | 0,5–0,7 | affichée « famille » |
| Statut déduit de l'année du logiciel ou de l'âge | **interdit** comme date ; au mieux signal « à vérifier » | ≤ 0,3 | cas actuels : tout `12.x` ⇒ eol, âge = année du logiciel |
Conflit entre sources : on garde les deux, la plus fiable gagne l'affichage, le désaccord est une lacune de connaissance (pas une alerte).

## 4bis. Cisco PSIRT aujourd'hui : fiabilité du mappage « PID + famille d'OS + version → avis »

Constat : requête par **version seule** (`OSType/{ios|iosxe}?version=`), famille déduite du *format* de version, PID jamais utilisé, `min_cvss ≥ 7` appliqué à l'import, pas de « fixed release » conservée.
Risques de faux positifs : (a) avis qui exigent une **fonction activée** (HTTP/HTTPS server, SNMP, Smart Install, Web UI…) alors qu'elle est désactivée ; (b) avis propres à une **plateforme** (ex. Catalyst 9000, ISR) renvoyés pour une version partagée ; (c) trains IOS-XE anciens (`03.06.06E`) classés `ios` par la regex ;
(d) versions IOS « rebuild »/suffixes (`15.2(7)E4a`) ; (e) CVE multiples par avis comptées individuellement. Risque de faux négatifs : version mal parsée ⇒ aucune requête ; équipement sans `show version` ⇒ ignoré silencieusement.
Conclusion : fiable pour **« cette version est listée comme affectée »**, **non fiable** pour « cet équipement est exploitable ». Il faut le PID, la famille d'OS déterminée par `show version` (pas par la forme), et la fonction requise croisée avec la configuration
(données déjà présentes : l'évaluateur `http_server_disabled` sait si HTTP est actif) pour passer l'applicabilité de `possible` à `confirmed`/`not_applicable`.

## 5. Recommandations de mise à niveau

Champs distincts : release **installée** ; releases **vulnérables** ; releases **corrigées** (source avis) ; release **recommandée par le constructeur** si publiée (sinon `null` — jamais « dernière ») ; **compatibilité matérielle** (PID × release : matrice constructeur, sinon `unknown`) ;
**licence** (niveau de licence/Smart licensing, `unknown` par défaut) ; **risque opérationnel** (chemin de montée de version, redémarrage, stack/VSS, fenêtre) ; **validation** (préchecks, post-checks, rollback image). Le candidat = plus petite release corrigée **compatible** et dans le train supporté ; il est présenté comme *candidat*, jamais comme décision.
Sortie `advisory`/`approval_required` seulement ; le mode édition interdit déjà `boot system` / `archive download` : aucune mise à niveau automatique.

## 6. Planificateur de remplacement (indice de priorité)

Composantes explicites, pondérées et affichées : **cycle de vie** (jalons confirmés d'abord, horizon de support) · **exposition vulnérabilité** (applicabilité confirmée/possible, CVSS, exploitabilité si fournie, correctif disponible ou non sur ce matériel) · **criticité** (déclarée, pas codée en dur) ·
**rôle réseau** (Network Truth : cœur, passerelle FHRP, lien WAN) · **redondance** (HSRP/VRRP observé, double liaison) · **historique de pannes** (incidents/alertes) · **capacité** (utilisation interfaces/CPU SNMP) · **horizon de support**.
Règle : un composant `unknown` n'ajoute pas de points mais lève un drapeau « priorité sous-estimée » ; aucun composant n'est déduit de l'âge. Remplace l'indice actuel de `lifecycle.py` (obsolescence 45 / vuln 25 / non-conformité 15 / criticité 15) dont la composante obsolescence repose sur des inférences de famille.

## 7. Cache et mise à jour

Persistance par `(provider, clé)` : `payload, retrieved_at, etag/checksum, ttl, status`. TTL : jalons de cycle de vie 7 j, avis 24 h (inchangé), identité d'actif à chaque collecte. Stale-while-revalidate : une source en erreur n'efface pas la dernière valeur, la marque `stale` (comme les instantanés FortiGate de Network Truth).
Backoff/limites de débit par fournisseur ; tout import écrit un `SourceEvidence` auditable.

## 8. Chemin de preuve de concept — Cisco

1. Parser `show inventory` (PID, SN, châssis/stack/modules) et `show version` (famille d'OS, version, image) → `ProductIdentity` + `SoftwareRelease` (collecte déjà en place ; seul le parseur manque).
2. `CiscoPSIRTProvider` : requête par famille d'OS réelle, conserve `firstFixed`, plateformes et fonctions listées par l'avis ; applicabilité croisée avec la configuration (HTTP, SNMP…).
3. `CiscoLifecycleProvider` : API EoX si l'accès existe (le compte actuel reçoit 403 « Developer Inactive » : dépendance contractuelle à lever), sinon table versionnée **avec URL de bulletin et `retrieved_at` par ligne** (migration de `_IOS_XE_EOL`) ; trains inconnus ⇒ `unknown`, plus de « tout 12.x = eol ».
4. Remplacer l'âge « estimé par le logiciel » par `in_service_since` renseigné ou `unknown`.

## 9. Fortinet

`FortiGuardProvider` : PSIRT FortiGuard (flux RSS/JSON officiel) par `os_family=fortios` et version ; identité par `monitor/system/status` (version, série, modèle — **déjà lue** par le client Network Truth) ; HA via `ha-peer` (redondance = composante du planificateur) ;
cycle de vie : calendrier « Product Life Cycle » Fortinet (document structuré ou export client). Recommandation de montée : matrice « upgrade path » officielle par modèle (jamais « dernière 7.x »).

## 10. Microsoft / Windows Server

Objet `ServerAsset` : édition (Standard/Datacenter), version (2016/2019/2022…), **build** (ex. 20348.xxxx), état de patch (dernier cumulatif installé, date), cycle de vie (Microsoft Lifecycle : fin de support mainstream / extended, ESU), état des mises à jour de sécurité, **redémarrage en attente**, rôle (AD, hyperviseur, fichier…), criticité.
Intégration **sans agent NAICA** : lecture seule depuis les outils déjà autoritaires (WSUS/SCCM-Intune/Defender/CMDB/GLPI déjà présent au CFAO via export ou API) ; NAICA stocke un instantané daté `SourceEvidence(kind=api|file)` et n'écrit jamais sur les serveurs.
`LifecycleProvider` Microsoft : API/flux « product lifecycle » officiel par produit + version ; état de patch `unknown` si l'outil source ne répond pas. Corrélation infrastructure : serveur critique en fin de support derrière un lien/cœur sans redondance ⇒ priorité de renouvellement accrue (composantes §6).
Hors périmètre : déploiement de patchs, inventaire logiciel poste, conformité endpoint.

## 11. API / UI proposées

`GET /api/v1/assets/{id}/lifecycle` (jalons + sources + confiance) · `GET /api/v1/assets/{id}/vulnerabilities?applicability=` · `GET /api/v1/assets/{id}/upgrade` · `GET /api/v1/renewal-plan` (composantes affichées) · `GET /api/v1/sources` (fraîcheur, erreurs).
UI : colonne « jalons » avec chaque date et sa pastille `confirmé / inféré / inconnu` ; avis avec applicabilité et raison ; recommandation de montée avec release corrigée, compatibilité et licence **à l'état inconnu quand elle l'est** ; plan de renouvellement avec la décomposition et les composantes inconnues.
Compatibilité : `/lifecycle` actuel conservé tant que le nouveau plan n'est pas validé ; ses statuts « famille » sont relabellisés `inferred` en premier.

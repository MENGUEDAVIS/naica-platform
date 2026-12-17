# NAICA — Compliance Knowledge Model (v3)

Branche `cfao/compliance-intelligence-v3`. Précédé de `docs/audits/compliance-engine-audit.md`. Code : `backend/naica/compliance/`.

## 1. Quatre notions, jamais interchangeables

| Notion | Objet | Exemple | Où |
|---|---|---|---|
| Contrôle de référentiel faisant autorité | `Control` / `FrameworkMapping` | ISO/IEC 27001:2022 A.8.24 | `catalog/frameworks.yaml`, `policies.yaml` |
| Guide de mise en œuvre | `Reference(kind=implementation_guidance)` | publications ANSSI | `policies.yaml` |
| Recommandation constructeur | `Reference(kind=vendor_recommendation)` | guide de durcissement Cisco | `policies.yaml` |
| Politique NAICA exécutable | `Policy` (évaluateur nommé) | `NAICA-MGMT-001` | `policies.yaml` + `evaluators.py` |

Une politique mappe à 0, 1 ou n contrôles (`framework_mappings[]`). Le **résultat technique** est calculé une seule fois par
(équipement, politique) ; les vues par référentiel regroupent, elles n'additionnent pas (voir §6).

## 2. Données légalement sûres

Aucun texte ISO/CIS n'est stocké. Pour chaque contrôle : identifiant, titre court, **interprétation rédigée par NAICA** (≤ 400 car., contrôlé au chargement),
URL officielle, type de source, date de relevé, `verified` (faux tant qu'un relecteur n'a pas recoupé avec la copie sous licence). Le champ
`licensed_content_ref` (pointeur vers un dépôt sous licence) est prévu mais optionnel : un contenu sous licence pourra être branché plus tard sans changer le modèle.
Un mapping par thème (CIS, ANSSI) porte `control_id: null` + `topic` et ne peut **jamais** être `verified` : NAICA n'affirme pas de numéro de section qu'elle ne peut pas démontrer.

## 3. Catalogue de politiques (versionné, validé)

Champs : `id, title, description, security_objective, rationale, severity, family, framework_mappings[], applicability{vendors,platforms,roles,capabilities},
evidence_requirements[], evaluator, evaluator_version, remediation_strategy, references[], version, status, legacy_ids[]`.
Pas de DSL de code : le catalogue référence des **évaluateurs nommés de confiance** (`evaluators.py`) ; le chargement échoue si l'évaluateur est inconnu, si sa version ne correspond pas
au code, si un contrôle ISO n'existe pas, si une référence n'est pas en https, ou si un texte dépasse la limite. 9 politiques sont migrées ; 6 règles restent *legacy* (voir §9).

## 4. États d'évaluation

`PASS · FAIL · UNKNOWN · NOT_APPLICABLE · ERROR`. Pipeline : **applicabilité** (fournisseur, plateforme, rôle, capacité — indéterminable ⇒ UNKNOWN, certain ⇒ NOT_APPLICABLE) →
**preuves requises** (absente ⇒ UNKNOWN) → **évaluateur** (exception ⇒ ERROR, jamais FAIL) → **fraîcheur** (un PASS sur une preuve plus vieille que `max_age_hours` redevient UNKNOWN ; un FAIL ancien reste FAIL, marqué `stale`).
Chaque évaluation expose : preuves examinées (type, date de collecte, extraits ≤ 6 lignes), raison, `evaluator_version`, `policy_version`. Les évaluateurs corrigent les faux positifs/négatifs relevés à l'audit
(ex. `transport input ssh telnet` ⇒ FAIL ; VLAN 1 jugé sur la liste réelle des VLAN autorisés, défaut « tous » compris ; gestion jugée sur l'IP d'inventaire).

## 5. Persistance

`policy_evaluations` (courant par équipement × politique, `state_since`) · `policy_evaluation_history` (une ligne par **changement d'état**, base de la tendance et du « depuis la dernière évaluation »)
· `compliance_exceptions` · `compliance_treatments`. Contrairement à `findings` (supprimé/réinséré à chaque analyse), l'historique n'est jamais réécrit.

## 6. Vues par référentiel (`views.py`, `/api/v1/compliance/frameworks[/{id}]`)

« Quelles politiques mappent à CIS / ANSSI / ISO ? » « Lesquelles sont internes ? » (`internal_only`). Une politique mappée à plusieurs contrôles est **listée** sous chacun mais ses résultats ne sont comptés
qu'une fois dans `evaluation_counts` (test : le nombre de FAIL ISO = nombre d'évaluations réelles, pas multiplié par le nombre de contrôles).

## 7. Gouvernance (exceptions)

`policy_id, scope(device|site|role), justification, compensating_controls[], owner, approved_by, approved_at, expires_at, status`. Exigences : justification, ≥ 1 mesure compensatoire, expiration future ≤ 365 j, approbation par une
personne **différente** du propriétaire (rôle admin). `technical_status = FAIL` reste inchangé ; `governance_status ∈ {NONE, ACCEPTED_EXCEPTION, EXCEPTION_EXPIRED}`. Seul un FAIL peut être couvert.
Le score technique n'est pas modifié ; l'historique non plus.

## 8. LLM

Hors du chemin de décision (l'import de tout module LLM dans `engine`/`evaluators` est interdit par test). `narrative.py` : faits structurés + listes fermées (références, URL, équipements autorisés) ;
sortie validée phrase par phrase — citation normative, URL ou équipement absent des faits ⇒ phrase supprimée et signalée (`flags`) ; l'état rendu est recopié des faits ; repli déterministe si LLM absent, en erreur ou rejeté.
Le `llm_analyzer` historique (risques « supplémentaires » libres) n'est pas dans ce périmètre : il reste advisory et ne produit aucun PASS/FAIL.

## 9. Compatibilité

- `RULES`, `RULE_FUNCS`, `check_*`, table `findings`, `/findings`, `/baselines`, score et rapports restent. Pour les politiques migrées, `analyze_device_config` appelle le nouveau moteur et **projette les FAIL**
  en findings historiques (même `rule_id`) ; UNKNOWN/NOT_APPLICABLE/ERROR ne créent ni finding ni pénalité (changement assumé : un cas indéterminable n'est plus compté comme écart).
- Effet mesuré : la fixture « mixte » baisse de ≈ 42 à 27 car `transport input telnet ssh` est enfin détecté (test mis à jour et commenté).
- Migrées : CIS-1.5.2→NAICA-MGMT-001, CIS-1.5.3→-002, CIS-3.2.1→-003, CIS-1.3.1→-004, CIS-1.1.2→NAICA-AUTH-001, CIS-2.1.1→NAICA-L2-001, ANSSI-R12→NAICA-L2-002, ANSSI-R15→NAICA-MGMT-005, ISO-A.8.14→NAICA-L2-003.
- Restées *legacy* : CIS-1.5.1 (AAA vs login local), CIS-PORTFAST-TRUNK, CIS-BPDUGUARD, CIS-PWD-ENC, CIS-CDP-ACCESS (**conflit avec la découverte CDP de Network Truth** — à reconsidérer, pas à migrer tel quel),
  ANSSI-VLAN-PRUNE (candidat à la dépréciation : redondant avec L2-002, pruning ≠ contrôle de sécurité).
- `/findings` : le champ `detail` (toujours vide) lit désormais `description`.

## 10. Reste à faire / validation humaine

Vérifier les mappings `proposed` / `unverified` avec les copies sous licence (ISO 27001:2022, CIS Cisco IOS Benchmark applicable, guides ANSSI identifiés) ; compléter les familles Monitoring & Logging et Lifecycle (aucune politique active : l'UI le dit) ;
migrer les 6 règles legacy après revue ; brancher le catalogue FortiGate ; PostgreSQL : `policy`, `framework`, `control`, `policy_control_mapping`, `policy_evaluation(+history)`, `exception`, `treatment` se transposent 1:1.

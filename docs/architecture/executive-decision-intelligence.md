# Decision Intelligence — profil DSI / Direction

## Audit initial (état avant chantier)

| Rubrique | Constat |
|---|---|
| CURRENT_EXECUTIVE_CAPABILITIES | Aucune vue de direction. Accueil `/` = supervision technique ; le plan de renouvellement (`/cycle-de-vie`) est par équipement. |
| AVAILABLE_DATA_SOURCES | `site_assurance_projection`, `incident_projection` (OPEN), `renewal_plan` (moteur `assurance.renewal`), `cve_findings` + applicabilité, `knowledge_gaps`, `wan_probes` (dernier état par lien), `policy_evaluations` / `compliance_scores`, `operational_tickets`. |
| MISSING_DATA | Budget / coût, impact métier et financier, échéances, propriétaire/progression/blocage des plans d'action, historique des projections (seuls `compliance_scores` et `wan_probes` ont un historique), disponibilité WAN calculée, criticité déclarée des équipements, veille externe (PSIRT/KEV). |
| REUSABLE_COMPONENTS | Projections d'événements, `service.renewal_plan`, `store.list_gaps`, `wan_monitor._latest_probe_rows`, `AppShell`, `useApiGet`, `truth.ts` (règle « inconnu n'est jamais vert »). |
| RBAC_IMPACT | Rôles `viewer/operator/admin` inchangés. Ajout d'une **persona** (UX) indépendante : aucune dépendance `require_*` ne la lit. |
| DATABASE_IMPACT | Une colonne : `users.persona TEXT NULL` (migration idempotente). Aucune nouvelle table de vérité. |

## Architecture

```
Moteurs existants → projections/tables → facts.gather_facts (lecture seule)
   → engine.build_overview (règles pures, déterministes, sans LLM)
   → GET /api/v1/executive/{overview,decisions,decisions/{id},risks,renewal,sites}  (cache 30 s)
   → /direction (une seule requête)
```

* `backend/naica/executive/engine.py` — règles : état exécutif d'un site (distinct du `trust_state`), candidats de décision R1–R5 + WAN,
  risques (6 domaines), priorités 30/90/365, cyber exécutif, plans d'action, tendances. Pur : testé sans base.
* `backend/naica/executive/facts.py` — collecte. N'appelle jamais `latest_weather()` (qui peut lancer une sonde WAN) ni aucun réseau.
  Une source en panne → `data_gaps`, états `UNKNOWN`.
* Persona : `users.persona` ; `/auth/login` et `/auth/me` renvoient `persona` + `home` ; `POST /users/{u}/persona` (admin).
  `dsi` / `it_manager` → `/direction` ; sinon `/`. Redirection uniquement depuis `/` (liens profonds respectés).

## Règles clés

* `UNKNOWN` est un état valide ; une absence de donnée ne devient jamais `LOW` / `STABLE`.
* Un site au `trust_state` LIMITED/UNKNOWN sans signal défavorable → `UNKNOWN` ; PARTIAL → `WATCH` au mieux ; un signal défavorable connu n'est jamais masqué.
* CVE critique sans applicabilité **confirmée** ⇒ jamais une urgence exécutive.
* Budget, échéance, impact métier : `null` + état `UNAVAILABLE` (jamais inventés).
* Tendance : `NOT_ENOUGH_HISTORY` sauf conformité avec ≥ 7 jours d'historique.
* « Liens WAN actifs » est le dernier état observé, **pas** une disponibilité calculée.

## Limites connues / à venir

Budget et chiffrage, impact métier/financier, tendances historiques (projections non historisées), suivi des plans d'action
(propriétaire, progression, blocage), export PDF « DSI Review » (la structure `review_export` est prête), veille (Cisco/Fortinet PSIRT,
CISA KEV, lifecycle constructeur, maintenances opérateur : `watch_sources` réservé).

---

# Executive decision intelligence — R4 governance hardening

The executive engine is a deterministic consumer of stored evidence. Its output is a policy interpretation, not a new observation. Missing budgets, owners, deadlines and business impact remain unavailable; a technical role never declares business criticality.

## Internal rule contract

Each generated decision now includes `governance_rule`: rule_id, description, source, configurable_parameters, rationale and evidence. Source is `internal_governance_policy`. `executive/governance.py` registers the eight existing decision families (structural renewal, fleet renewal wave, confirmed critical cyber, access cyber, incident, knowledge, WAN isolation and WAN degradation). This adds explainability without changing their existing default triggers.

The historical fleet renewal threshold remains **10**. It is configurable through `executive_governance.renewal_wave_threshold`, must be a positive integer, and is passed explicitly to the pure engine. Nine qualifying assets do not require the wave decision at the default; ten do. This is a local CAPEX governance boundary, not a vendor recommendation or universal standard. An unavailable or invalid settings policy is reported through `data_gaps`; the historical default applies. New metadata exposes the active parameter on each renewal-wave item.

This registry covers decision candidate rules, not every threshold in site-state synthesis, CVSS, trend windows or renewal scoring. Those remaining thresholds are audited in the method matrix and remain unchanged. No scoring calibration or business-rule rewrite is implied.

## Decision contract and remaining gaps

WHAT: title/summary. SO WHAT: operational_impact and why. NOW WHAT: recommendation/expected_decision. WHO: owner (currently unavailable if not sourced). WHEN: deadline/horizon with unavailable state when no date exists. DECISION REQUIRED: decision_required/class. CONFIDENCE: evidence_state/confidence/freshness/source_refs. Unknown WHO/WHEN must not become invented assignments/dates.

Business criticality is currently exposed as UNKNOWN in the new rule metadata. The existing renewal `criticality` input is declared and independent of `network_role`; its storage/write integration remains a separate step. A real business-criticality model still needs asset/site/service declarations, audit and conflict/precedence rules before it can change priorities. No role-to-CRITICAL inference was introduced.

Future normalized decision types: BUDGET, MAINTENANCE_WINDOW, RISK_ACCEPTANCE, ESCALATION, RENEWAL, INVESTIGATION, POLICY, NO_EXECUTIVE_ACTION. Mapping and UI reorganization into four blocks remain pending; no new dashboard widgets were added in this increment.

## Provenance

`assurance/provenance.py` is an additive validated evidence contract. Existing schemas are not silently rewritten. In particular legacy `confirmed` is ambiguous and does not become OBSERVED without explicit source semantics. EXTERNAL vendor facts remain EXTERNAL; CORRELATED causality remains separate from direct observation. Confidence does not alter provenance, and expired evidence retains its original value with STALE freshness.

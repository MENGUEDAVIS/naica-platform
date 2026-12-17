// Veille externe : règles de vue (honnêteté NO_DATA/UNKNOWN, plafond Direction, criticité) — `npm run test:unit`.
import test from "node:test";
import assert from "node:assert/strict";
import {
  watchBlockView, applicabilityLabel, priorityLabel, businessImpactLabel, confidenceLabel, dominantApplicability, freshnessLabel, freshnessTone,
  ingestionSummary, criticalityLabel, canEditCriticality, criticalityFormError, sourceModeLabel, MAX_DIRECTION_SIGNALS,
  type ExecutiveWatch, type WatchSignal, type IngestionHealth,
} from "../lib/watch.ts";

const sig = (id: string, over: Partial<WatchSignal> = {}): WatchSignal => ({
  id, title: "t" + id, category: "VULNERABILITY", classification: "MONITOR", executive_summary: "s", affected_assets: 1, confirmed_assets: 0, possible_assets: 1,
  highest_technical_priority: "HIGH", executive_priority: "HIGH", business_impact: "UNKNOWN", decision_required: false, decision_type: null,
  recommended_action: "a", deadline: null, confidence: { min: 0.6, max: 0.6, label: "MEDIUM" },
  freshness: { published_at: "2026-11-10", updated_at: null, watch_last_success: null }, source_refs: [], cve_ids: [], kev: false, ...over,
});
const watch = (signals: WatchSignal[], total = signals.length): ExecutiveWatch =>
  ({ state: signals.length ? "OK" : "NO_DATA", signals, counts: { DECIDE: 0, MONITOR: signals.length, INFORM: 0 }, total, shown: signals.length });

test("backend sans bloc veille : indisponible, jamais « tout va bien »", () => {
  const v = watchBlockView(undefined);
  assert.equal(v.status, "unavailable");
  assert.match(v.message ?? "", /indisponible/);
  assert.equal(v.signals.length, 0);
});

test("veille non initialisée : message explicite qui nie l'absence de risque", () => {
  const v = watchBlockView({ state: "NO_DATA", reason: "WATCH_NOT_INITIALISED", signals: [], counts: { DECIDE: 0, MONITOR: 0, INFORM: 0 }, total: 0, shown: 0 });
  assert.equal(v.status, "no_data");
  assert.match(v.message ?? "", /pas une absence de risque/);
});

test("aucun signal (veille active) : formulé avec ses limites, pas comme une garantie", () => {
  const v = watchBlockView(watch([]));
  assert.equal(v.status, "no_data");
  assert.match(v.message ?? "", /sources activées et l'inventaire connu/);
});

test("Direction : 5 signaux au maximum, le reste est compté, la légende couvre l'ensemble", () => {
  const many = Array.from({ length: 9 }, (_, i) => sig(String(i)));
  const v = watchBlockView({ ...watch(many), counts: { DECIDE: 1, MONITOR: 7, INFORM: 1 } });
  assert.equal(v.signals.length, MAX_DIRECTION_SIGNALS);
  assert.equal(v.hidden, 4);
  assert.equal(v.caption, "1 à décider · 7 à surveiller · 1 pour information");
});

test("applicabilité : possible n'est jamais affichée comme confirmée ; inconnu/non évalué restent distincts", () => {
  assert.equal(applicabilityLabel("CONFIRMED"), "Confirmée");
  assert.equal(applicabilityLabel("POSSIBLE"), "Possible — non confirmée");
  assert.notEqual(applicabilityLabel("UNKNOWN"), applicabilityLabel("NOT_EVALUATED"));
  assert.equal(applicabilityLabel("n'importe quoi"), "Inconnue");
  assert.equal(applicabilityLabel(undefined), "Inconnue");
});

test("priorité non évaluée n'est pas « faible » ni « aucune »", () => {
  assert.equal(priorityLabel("UNASSESSED"), "Non évaluée");
  assert.notEqual(priorityLabel("UNASSESSED"), priorityLabel("LOW"));
  assert.notEqual(priorityLabel("UNASSESSED"), priorityLabel("NONE"));
  assert.equal(priorityLabel(null), "Non évaluée");
});

test("impact métier non déclaré = « Non défini », jamais déduit", () => {
  assert.equal(businessImpactLabel("UNKNOWN"), "Non défini");
  assert.equal(businessImpactLabel(undefined), "Non défini");
  assert.equal(businessImpactLabel("CRITICAL"), "Critique");
  assert.equal(businessImpactLabel("MIXED"), "Variable selon les équipements");
  assert.equal(confidenceLabel({ min: null, max: null, label: "UNKNOWN" }), "Confiance inconnue");
});

test("applicabilité dominante d'une ligne : le plus fort état présent l'emporte", () => {
  assert.equal(dominantApplicability({ POSSIBLE: 2, NOT_APPLICABLE: 5 }), "POSSIBLE");
  assert.equal(dominantApplicability({ CONFIRMED: 1, POSSIBLE: 9 }), "CONFIRMED");
  assert.equal(dominantApplicability({}), "NOT_EVALUATED");
});

const health = (over: Partial<IngestionHealth>): IngestionHealth => ({
  source: "cisa_kev", mode: "EXPLICIT_FETCH", enabled: true, freshness: "FRESH", ttl_hours: 24, last_success: "2026-11-16 05:10:00",
  last_failure: null, last_error: null, runs_ok_7d: 7, runs_failed_7d: 0, items: 1781, ...over,
});

test("santé d'ingestion : désactivée ≠ périmée ≠ jamais réussie ≠ à jour", () => {
  assert.equal(freshnessLabel(health({ freshness: "DISABLED", enabled: false })), "Désactivée");
  assert.match(freshnessLabel(health({ freshness: "STALE" })), /Périmée/);
  assert.equal(freshnessLabel(health({ freshness: "NEVER_SUCCEEDED" })), "Jamais réussie");
  assert.equal(freshnessTone("FRESH"), "good");
  assert.equal(freshnessTone("STALE"), "warn");
  assert.equal(freshnessTone("DISABLED"), "unknown");
});

test("résumé d'ingestion : rien d'activé est dit, pas masqué", () => {
  assert.match(ingestionSummary([health({ enabled: false, freshness: "DISABLED" })]), /n'acquiert rien/);
  assert.match(ingestionSummary([health({}), health({ source: "x", freshness: "STALE" })]), /1 périmée/);
  assert.match(ingestionSummary(undefined), /Aucune source/);
  assert.equal(sourceModeLabel("STORED_CACHE_IMPORT"), "Cache existant (Cisco)");
});

test("criticité : défaut « Non définie », écriture réservée opérateur/admin, validation du formulaire", () => {
  assert.equal(criticalityLabel("UNKNOWN"), "Non définie");
  assert.equal(criticalityLabel(undefined), "Non définie");
  assert.equal(criticalityLabel("HIGH"), "Élevée");
  assert.equal(canEditCriticality("viewer"), false);
  assert.equal(canEditCriticality(null), false);
  assert.equal(canEditCriticality("operator"), true);
  assert.equal(canEditCriticality("admin"), true);
  assert.match(criticalityFormError("  ", "HIGH") ?? "", /site ou un équipement/);
  assert.match(criticalityFormError("S1", "URGENT") ?? "", /invalide/);
  assert.equal(criticalityFormError("S1", "UNKNOWN"), null);
});

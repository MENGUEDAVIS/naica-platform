// Règles de vue DSI (decision-first, progressive disclosure, états inconnus/vide/erreur) — `npm run test:unit`.
import test from "node:test";
import assert from "node:assert/strict";
import {
  buildExecutiveView, stateTone, stateLabel, trendLabel, executiveActionLabel, budgetLabel, deadlineLabel, kpiDisplay,
  personaHome, shouldRedirectHome, navFor, normalizePersona, DSI_NAV, DSI_HIDDEN_FROM_MAIN_NAV, NO_ACTION_LABEL,
  NOT_ENOUGH_HISTORY, DECISION_CLASS_LABEL,
  type ExecutiveOverview, type DecisionItem,
} from "../lib/executive.ts";

const dec = (over: Partial<DecisionItem>): DecisionItem => ({
  id: "x", category: "renewal", title: "t", executive_summary: null, decision_class: "INFORM", decision_required: false, executive_action: NO_ACTION_LABEL,
  severity: "INFO", operational_impact: null, business_impact: null, business_impact_state: "UNAVAILABLE", recommendation: null, expected_decision: null,
  technical_action: null, deadline: null, deadline_state: "UNAVAILABLE", horizon: null, budget_estimate: null, budget_label: "Budget estimate unavailable",
  domain: null, site: null, affected_assets_count: 0, confidence: "medium", evidence_state: "confirmed", freshness: "fresh", source_refs: [],
  related_incidents: [], related_renewal_plan: null, owner: null, status: "open",
  why: { facts: [], evidence: [], rule: null, impact: null, recommendation: null }, ...over,
});

const overview = (decisions: DecisionItem[], sites = [{ site: "A" }] as unknown[]): ExecutiveOverview =>
  ({ decisions, sites, state: "WATCH" } as unknown as ExecutiveOverview);

test("DSI voit une vue decision-first : DECIDE, puis MONITOR, puis INFORM", () => {
  const v = buildExecutiveView(overview([dec({ id: "a", decision_class: "INFORM" }), dec({ id: "b", decision_class: "DECIDE", decision_required: true }), dec({ id: "c", decision_class: "MONITOR" })]));
  assert.equal(v.status, "ready");
  assert.deepEqual(v.decide.map((d) => d.id), ["b"]);
  assert.deepEqual(v.monitor.map((d) => d.id), ["c"]);
  assert.deepEqual(v.inform.map((d) => d.id), ["a"]);
  assert.equal(v.sections[0], "situation");
  assert.ok(v.sections.indexOf("attention") < v.sections.indexOf("sites"));
});

test("les détails techniques sont masqués par défaut ; la descente reste possible", () => {
  const v = buildExecutiveView(overview([dec({})]));
  assert.equal(v.technicalDetailsOpenByDefault, false);
  for (const hidden of ["/ipam", "/vulnerabilites", "/parc"]) {
    assert.ok(DSI_HIDDEN_FROM_MAIN_NAV.includes(hidden));
    assert.ok(!DSI_NAV.some((n) => n.href === hidden));
  }
  const nav = navFor("dsi");
  assert.ok(nav && nav.technicalEntry?.href === "/");          // drill-down : accès aux vues techniques complètes
  assert.ok(nav!.main.length <= 8);
});

test("persona : seule la navigation change, jamais les droits ; null = navigation historique", () => {
  assert.equal(navFor(null), null);
  assert.equal(navFor("network_operator"), null);
  assert.equal(personaHome("dsi"), "/direction");
  assert.equal(personaHome("it_manager"), "/pilotage");
  assert.equal(personaHome("security_auditor"), "/audit");
  assert.equal(personaHome("network_operator"), "/");
  assert.equal(personaHome("inconnue"), "/");
  assert.equal(normalizePersona("root"), null);
  assert.equal(shouldRedirectHome("dsi", "/"), true);
  assert.equal(shouldRedirectHome("security_auditor", "/"), true);
  assert.equal(shouldRedirectHome("dsi", "/", "?view=tech"), false);   // drill-down vers la vue technique
  assert.equal(shouldRedirectHome("it_manager", "/", "?view=tech"), false);
  assert.equal(shouldRedirectHome("dsi", "/incidents"), false);        // lien profond respecté
  assert.equal(shouldRedirectHome("network_operator", "/"), false);
  assert.equal(shouldRedirectHome(null, "/"), false);
});

test("un état inconnu s'affiche explicitement et n'est jamais vert", () => {
  for (const s of ["UNKNOWN", null, undefined, "", "n'importe quoi"]) {
    assert.equal(stateTone(s as string), "unknown");
    assert.equal(stateLabel(s as string), "Inconnu");
  }
  assert.equal(stateTone("STABLE"), "good");
  assert.notEqual(stateTone("WATCH"), "good");
  assert.equal(kpiDisplay({ value: null, link: "" }), "Inconnu");
  assert.equal(kpiDisplay(undefined), "Inconnu");
  assert.equal(kpiDisplay({ value: 81, link: "" }, " %"), "81 %");
});

test("état vide et état d'erreur sont rendus explicitement", () => {
  assert.equal(buildExecutiveView(null).status, "empty");
  assert.equal(buildExecutiveView(null, { loading: true }).status, "loading");
  const err = buildExecutiveView(null, { error: "503" });
  assert.equal(err.status, "error");
  assert.equal(err.message, "503");
  assert.equal(buildExecutiveView(overview([], [])).status, "empty");
  // une erreur de rafraîchissement n'écrase pas une synthèse déjà chargée
  assert.equal(buildExecutiveView(overview([dec({})]), { error: "timeout" }).status, "ready");
});

test("aucune action de direction ⇒ libellé explicite en français ; aucun chiffre inventé", () => {
  assert.equal(NO_ACTION_LABEL, "Aucune décision attendue de la Direction");
  assert.equal(NOT_ENOUGH_HISTORY, "Historique insuffisant");
  assert.deepEqual(DECISION_CLASS_LABEL, { DECIDE: "À décider", MONITOR: "À surveiller", INFORM: "Pour information" });
  assert.equal(executiveActionLabel(dec({})), NO_ACTION_LABEL);
  assert.equal(executiveActionLabel(dec({ decision_required: true, expected_decision: "Validation budgétaire" })), "Validation budgétaire");
  assert.equal(budgetLabel(dec({})), "Estimation budgétaire non disponible");
  assert.equal(budgetLabel(dec({ budget_label: "" })), "Estimation budgétaire non disponible");
  assert.equal(deadlineLabel(dec({})), "Échéance non définie");
  assert.equal(trendLabel({ direction: null, state: "NOT_ENOUGH_HISTORY" }), "Historique insuffisant");
  assert.equal(trendLabel({ direction: "improving", state: "OK" }), "En amélioration");
  assert.equal(trendLabel("improving"), "En amélioration");
  assert.equal(trendLabel("stable"), "Stable");
  assert.equal(trendLabel("worsening"), "En dégradation");
  assert.equal(trendLabel(null), "Historique insuffisant");
  assert.equal(trendLabel(undefined), "Historique insuffisant");
});

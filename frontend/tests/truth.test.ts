// Tests des règles de vérité produit — `npm run test:unit` (node --test, aucune dépendance).
import test from "node:test";
import assert from "node:assert/strict";
import {
  isLiveApplyLocked,
  reachabilityView,
  directApplyNeedsChange,
  formatAge,
  groundingView,
  aiProviderMode,
  ticketOutcome,
  ticketRequestErrorMessage,
  ticketDeliveryLabel,
  canPerformAction,
  correlationStateView,
  rootCauseStatement,
  trustStateDetails,
  freshnessView,
  DEFAULT_FRESHNESS_SECONDS,
  evaluateSourceFreshness,
  freshnessLabel,
} from "../lib/truth.ts";

test("GAP-003: capacité inconnue ou verrouillée => apply verrouillé (fail-closed)", () => {
  assert.equal(isLiveApplyLocked(null), true);
  assert.equal(isLiveApplyLocked(undefined), true);
  const locked = { live_config_apply_enabled: false, locked: true, dry_run_available: true, phase_b_requires_explicit_approval: true };
  assert.equal(isLiveApplyLocked(locked), true);
  // incohérence (enabled mais locked) => reste verrouillé
  assert.equal(isLiveApplyLocked({ ...locked, live_config_apply_enabled: true, locked: true }), true);
  assert.equal(isLiveApplyLocked({ ...locked, live_config_apply_enabled: true, locked: false }), false);
});

test("GAP-001: inconnu n'est jamais vert", () => {
  for (const s of ["unknown", null, undefined, "unmanaged", "n'importe quoi"]) {
    assert.equal(reachabilityView(s as string).tone, "unknown");
  }
  assert.equal(reachabilityView("online_reachable", "fresh").tone, "good");
  assert.notEqual(reachabilityView("online_reachable", "stale").tone, "good");
  assert.notEqual(reachabilityView("online_reachable", undefined).tone, "good");
  assert.notEqual(reachabilityView("online_reachable", "unknown").tone, "good");
  assert.equal(reachabilityView("offline").tone, "bad");
  assert.equal(reachabilityView("unknown", "stale").label, "Inconnu · mesure périmée"); // périmé ≠ jamais mesuré
  assert.equal(reachabilityView("offline", "stale").label, "Hors ligne · mesure périmée");
  assert.notEqual(reachabilityView("online_console_unknown", "fresh").tone, "good");
});

test("GAP-001: âge sans horodatage = jamais mesuré", () => {
  assert.equal(formatAge(null), "jamais mesuré");
  assert.equal(formatAge(undefined), "jamais mesuré");
  assert.match(formatAge(3 * 3600), /3 h/);
});

test("GAP-005: seul GROUNDED affiche « Ancre base »; défaut = non vérifié", () => {
  assert.match(groundingView("GROUNDED").badge, /Ancre base/);
  for (const s of [undefined, null, "GROUNDING_NOT_VERIFIED", "UNGROUNDED", "PARTIALLY_GROUNDED", "DETERMINISTIC", "x"]) {
    assert.doesNotMatch(groundingView(s as string).badge, /Ancre base/);
  }
  assert.equal(groundingView("DETERMINISTIC").ai, false);
  assert.equal(groundingView(undefined).ai, true);
});

test("Frontière de données IA: ollama.com est distant, localhost/LAN local, illisible = distant", () => {
  assert.equal(aiProviderMode("https://ollama.com"), "remote");
  assert.equal(aiProviderMode("http://localhost:11434"), "local");
  assert.equal(aiProviderMode("http://host.docker.internal:11434"), "local");
  assert.equal(aiProviderMode("http://192.168.1.20:11434"), "local");
  assert.equal(aiProviderMode("http://8.8.8.8:11434"), "remote");
  assert.equal(aiProviderMode(""), "local");
  assert.equal(aiProviderMode("http://[invalid"), "remote");
});

test("Billetterie: un échec de livraison n'est jamais présenté comme un succès", () => {
  const failed = ticketOutcome({ ok: false, created_new: true, delivery_state: "FAILED", failure_reason: "SMTP non configuré", ticket: { id: "tck-1" } });
  assert.equal(failed.tone, "error");
  assert.match(failed.text, /ÉCHOUÉE/);
  assert.doesNotMatch(failed.text, /remis|transmis au collecteur/i);
  assert.equal(ticketOutcome({ created_new: true, delivery_state: "SENT", ticket: { id: "tck-2", delivery_mode: "smtp" } }).tone, "success");
  assert.equal(ticketOutcome({ created_new: true, delivery_state: "SENT", ticket: { id: "tck-2", delivery_mode: "mock" } }).tone, "info");
  assert.equal(ticketOutcome({ created_new: false, delivery_state: "SENT", ticket: { id: "tck-3" } }).tone, "info");
  assert.equal(ticketOutcome({ created_new: true, delivery_state: "PENDING" }).tone, "info");
  assert.equal(ticketOutcome({ created_new: true, delivery_state: undefined }).tone, "error");
});

test("Billetterie: erreurs lisibles, jamais d'adresse codée en dur", () => {
  assert.match(ticketRequestErrorMessage("API /x → 403"), /opérateur/);
  assert.match(ticketRequestErrorMessage("API /x → 422"), /destinataire/);
  assert.match(ticketDeliveryLabel("SENT", "mock"), /simulée/);
  assert.doesNotMatch(ticketRequestErrorMessage("API /x → 422"), /@/);
});

test("RBAC: visibilité et gating des actions opérateur vs viewer", () => {
  // Viewer : lecture seule stricte sur toutes les actions
  assert.equal(canPerformAction("viewer", "ack_alert"), false);
  assert.equal(canPerformAction("viewer", "resolve_alert"), false);
  assert.equal(canPerformAction("viewer", "suppress_alert"), false);
  assert.equal(canPerformAction("viewer", "reopen_alert"), false);
  assert.equal(canPerformAction("viewer", "create_ticket"), false);
  assert.equal(canPerformAction("viewer", "retry_ticket"), false);
  assert.equal(canPerformAction("viewer", "resolve_incident"), false);
  assert.equal(canPerformAction("viewer", "manage_admin"), false);
  assert.equal(canPerformAction(null, "create_ticket"), false);
  assert.equal(canPerformAction(undefined, "ack_alert"), false);

  // Opérateur : actions opérationnelles permises, admin refusé
  assert.equal(canPerformAction("operator", "ack_alert"), true);
  assert.equal(canPerformAction("operator", "resolve_alert"), true);
  assert.equal(canPerformAction("operator", "suppress_alert"), true);
  assert.equal(canPerformAction("operator", "reopen_alert"), true);
  assert.equal(canPerformAction("operator", "create_ticket"), true);
  assert.equal(canPerformAction("operator", "retry_ticket"), true);
  assert.equal(canPerformAction("operator", "resolve_incident"), true);
  assert.equal(canPerformAction("operator", "manage_admin"), false);

  // Admin : toutes actions
  assert.equal(canPerformAction("admin", "manage_admin"), true);
  assert.equal(canPerformAction("admin", "create_ticket"), true);

  // Traitements : l'application en direct est TOUJOURS verrouillée (fail-closed)
  assert.equal(canPerformAction("viewer", "apply_treatment"), false);
  assert.equal(canPerformAction("operator", "apply_treatment"), false);
  assert.equal(canPerformAction("admin", "apply_treatment"), false);
  // Export / revue humaine autorisée pour opérateur et admin
  assert.equal(canPerformAction("viewer", "export_treatment"), false);
  assert.equal(canPerformAction("operator", "export_treatment"), true);
  assert.equal(canPerformAction("admin", "export_treatment"), true);
});

test("Corrélation d'incident: distinction CONFIRMED vs CANDIDATE vs POSSIBLE", () => {
  const conf = correlationStateView("confirmed", 0.95);
  assert.equal(conf.isConfirmed, true);
  assert.equal(conf.tone, "confirmed");
  assert.match(conf.label, /confirmée \(95%\)/);

  const cand = correlationStateView("candidate", 0.6);
  assert.equal(cand.isConfirmed, false);
  assert.equal(cand.tone, "candidate");
  assert.match(cand.label, /candidate \(60%\)/);

  const poss = correlationStateView("possible", null);
  assert.equal(poss.isConfirmed, false);
  assert.equal(poss.tone, "possible");

  const unk = correlationStateView("unknown");
  assert.equal(unk.isConfirmed, false);
  assert.equal(unk.tone, "unknown");

  // Cause racine candidate jamais affirmée comme fait avéré
  const stmtCand = rootCauseStatement("candidate", "CMASODLANET1", null);
  assert.equal(stmtCand.isConfirmed, false);
  assert.match(stmtCand.text, /non confirmée/);
  assert.doesNotMatch(stmtCand.text, /^Cause racine confirmée/);

  const stmtConf = rootCauseStatement("confirmed", "CMASODLANET1", "FGT-BEACH");
  assert.equal(stmtConf.isConfirmed, true);
  assert.match(stmtConf.text, /^Cause racine confirmée/);
});

test("Confiance de site & Avertissement LIMITED knowledge", () => {
  const auth = trustStateDetails("AUTHORITATIVE");
  assert.equal(auth.tone, "good");
  assert.equal(auth.caveatAlerts, false);
  assert.match(auth.label, /Autoritaire/);

  const lim = trustStateDetails("LIMITED");
  assert.equal(lim.tone, "warn");
  assert.equal(lim.caveatAlerts, true);
  assert.match(lim.alertWarningMessage ?? "", /n'implique PAS une infrastructure saine/);

  const unk = trustStateDetails("UNKNOWN");
  assert.equal(unk.tone, "unknown");
  assert.equal(unk.caveatAlerts, true);
  assert.match(unk.alertWarningMessage ?? "", /n'implique PAS une infrastructure saine/);

  const part = trustStateDetails("PARTIAL");
  assert.equal(part.tone, "warn");
  assert.equal(part.caveatAlerts, false);
});

test("Neutralité de l'inconnu et fraîcheur des données", () => {
  const f = freshnessView("fresh");
  assert.equal(f.tone, "good");

  const s = freshnessView("stale");
  assert.equal(s.tone, "warn");

  const u = freshnessView("unknown");
  assert.equal(u.tone, "neutral");
  assert.notEqual(u.tone, "good");

  const none = freshnessView(null);
  assert.equal(none.tone, "neutral");
  assert.notEqual(none.tone, "good");
});

test("Billetterie: ticket existant affiché sans duplication et distinctions FAILED/SENT", () => {
  const existing = ticketOutcome({ created_new: false, delivery_state: "SENT", ticket: { id: "tck-existing-1" } });
  assert.equal(existing.tone, "info");
  assert.match(existing.text, /existe déjà/);
  assert.match(existing.text, /tck-existing-1/);

  const failed = ticketOutcome({ created_new: true, delivery_state: "FAILED", failure_reason: "Connexion refusée", ticket: { id: "tck-fail-1" } });
  assert.equal(failed.tone, "error");
  assert.match(failed.text, /ÉCHOUÉE/);
  assert.match(failed.text, /Connexion refusée/);
});

test("écriture : sans preuve du contraire, une demande approuvée est exigée", () => {
  assert.equal(directApplyNeedsChange(null), true);
  assert.equal(directApplyNeedsChange({ live_config_apply_enabled: true, locked: false, dry_run_available: true, phase_b_requires_explicit_approval: true }), true);
  assert.equal(directApplyNeedsChange({ live_config_apply_enabled: true, locked: false, dry_run_available: true, phase_b_requires_explicit_approval: true, approved_change_required: false }), false);
});

test("Fraîcheur par source: seuils par défaut et frontières frais/périmé/inconnu pour les 6 sources", () => {
  assert.deepEqual(DEFAULT_FRESHNESS_SECONDS, {
    ping: 600,
    snmp: 1800,
    config: 86400,
    fortigate_api: 3600,
    watch: 172800,
    connectors: 3600,
  });

  const now = Date.parse("2026-06-01T12:00:00Z");
  const sources = Object.entries(DEFAULT_FRESHNESS_SECONDS) as Array<[keyof typeof DEFAULT_FRESHNESS_SECONDS, number]>;

  for (const [source, thresholdSec] of sources) {
    // Nettement dans le seuil => fresh
    const recentIso = new Date(now - (thresholdSec - 10) * 1000).toISOString();
    assert.equal(evaluateSourceFreshness(source, recentIso, now), "fresh", `${source} récent doit être fresh`);

    // Exactement sur le seuil => fresh
    const boundaryIso = new Date(now - thresholdSec * 1000).toISOString();
    assert.equal(evaluateSourceFreshness(source, boundaryIso, now), "fresh", `${source} sur le seuil doit être fresh`);

    // Au-delà du seuil (1 s de plus) => stale
    const staleIso = new Date(now - (thresholdSec + 1) * 1000).toISOString();
    assert.equal(evaluateSourceFreshness(source, staleIso, now), "stale", `${source} au-delà du seuil doit être stale`);
  }

  // Entrées absentes ou invalides => unknown (jamais fresh)
  assert.equal(evaluateSourceFreshness("ping", null, now), "unknown");
  assert.equal(evaluateSourceFreshness("snmp", undefined, now), "unknown");
  assert.equal(evaluateSourceFreshness("config", "", now), "unknown");
  assert.equal(evaluateSourceFreshness("watch", "date-invalide", now), "unknown");
  assert.equal(evaluateSourceFreshness("source_inconnue", new Date(now - 5000).toISOString(), now), "unknown");

  // Support Date, timestamp numérique et seuils personnalisés
  assert.equal(evaluateSourceFreshness("ping", new Date(now - 100_000), now), "fresh");
  assert.equal(evaluateSourceFreshness("ping", now - 700_000, now), "stale");
  assert.equal(evaluateSourceFreshness("ping", now - 700_000, now, { ping: 900 }), "fresh");
  assert.equal(evaluateSourceFreshness("ping", now - 200_000, now, { ping: 120 }), "stale");

  // Libellés français
  assert.equal(freshnessLabel("fresh"), "Données fraîches");
  assert.equal(freshnessLabel("stale"), "Données périmées");
  assert.equal(freshnessLabel("unknown"), "Fraîcheur inconnue");
  assert.equal(freshnessLabel(null), "Fraîcheur inconnue");
  assert.equal(freshnessLabel(undefined), "Fraîcheur inconnue");
});

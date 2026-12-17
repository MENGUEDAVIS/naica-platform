// Contrôles légers du guide intégré, du glossaire et de l'introduction — `npm run test:unit` (node --test).
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { SECTIONS, PART_LABELS, sectionText, sectionsByPart } from "../lib/guide.ts";
import { GLOSSARY, glossaryEntry, glossaryHref, searchGlossary } from "../lib/glossary.ts";
import { onboardingSteps, onboardingStorageKey, shouldShowOnboarding, normalizeRole } from "../lib/onboarding.ts";
import { AI_DISCLAIMER } from "../lib/truth.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const ids = new Set(SECTIONS.map((s) => s.id));
const allGuideText = SECTIONS.map(sectionText).join("\n");

test("le guide couvre toutes les pages et notions demandées", () => {
  const required = [
    "vue-ensemble", "parc", "sites", "assurance-site", "wan", "alertes", "incidents", "conformite",
    "vulnerabilites", "cycle-de-vie", "traitements", "tickets", "rapports", "ia-transparence",
    "collectes", "parametres", "prise-en-main", "glpi-limites",
  ];
  for (const id of required) assert.ok(ids.has(id), `section manquante : ${id}`);
  assert.equal(ids.size, SECTIONS.length, "identifiants de section dupliqués");
  for (const s of SECTIONS) {
    assert.ok(s.blocks.length > 0, `section vide : ${s.id}`);
    assert.ok(PART_LABELS[s.part], `partie inconnue : ${s.id}`);
  }
  // Les rôles sont décrits
  for (const r of ["Lecteur (viewer)", "Opérateur (operator)", "Administrateur (admin)"]) assert.ok(allGuideText.includes(r), r);
});

test("guide de l'opérateur : les procédures sont présentes (neuf cas dans huit sections) et réservées à l'opérateur", () => {
  const ops = ["op-alerte", "op-ack-suppress", "op-incident", "op-ticket", "op-wan-fournisseur", "op-preuve", "op-ia", "op-traitement"];
  for (const id of ops) {
    assert.ok(ids.has(id), id);
    assert.equal(SECTIONS.find((s) => s.id === id)?.minRole, "operator", id);
  }
  assert.equal(sectionsByPart("operator").length, ops.length);
  const t = sectionsByPart("operator").map(sectionText).join(" ");
  for (const k of ["LIMITED", "obsolète", "Approfondir avec l'IA", "Relancer l'envoi", "bloqueur", "Acquitter", "sourdine"]) {
    assert.ok(t.includes(k), `procédure opérateur sans « ${k} »`);
  }
});

test("guide de l'administrateur : tous les sujets demandés, réservés à l'administrateur", () => {
  const adm = ["adm-config", "adm-users", "adm-ia", "adm-mail", "adm-glpi", "adm-wan", "adm-maintenance", "adm-rapports", "adm-backup", "adm-live-lock"];
  for (const id of adm) {
    assert.ok(ids.has(id), id);
    assert.equal(SECTIONS.find((s) => s.id === id)?.minRole, "admin", id);
  }
  const t = sectionsByPart("admin").map(sectionText).join(" ");
  for (const k of ["SMTP", "Teams", "NAICA_GLPI_TICKET_EMAIL", "MTN", "Orange", "auto_create", "down_confirm_observations",
    "scheduled_audiences", "create_rc_backup", "NAICA_LIVE_CONFIG_APPLY_ENABLED", "CONFIG_ERROR"]) {
    assert.ok(t.includes(k), `guide admin sans « ${k} »`);
  }
});

test("limites GLPI : collecteur courriel vrai, API et synchronisation de clôture fausses", () => {
  const g = sectionText(SECTIONS.find((s) => s.id === "glpi-limites")!);
  assert.match(g, /GLPI_EMAIL_COLLECTOR[^|]*true/);
  assert.match(g, /GLPI_API_INTEGRATION[^|]*false/);
  assert.match(g, /GLPI_EXTERNAL_CLOSURE_SYNC[^|]*false/);
  assert.ok(g.includes("Résolu localement") && g.includes("Helpdesk"));
});

test("transparence de l'IA : non autoritaire, local/distant, repli, ancrage non vérifié", () => {
  const t = sectionText(SECTIONS.find((s) => s.id === "ia-transparence")!);
  for (const k of ["Consultative", "LOCAL", "distant", "Repli", "GROUNDING_NOT_VERIFIED", AI_DISCLAIMER]) {
    assert.ok(t.toLowerCase().includes(k.toLowerCase()), `section IA sans « ${k} »`);
  }
});

test("glossaire : les quinze termes demandés, liens internes valides", () => {
  const required = ["evidence", "fresh", "stale", "unknown", "trust", "coverage", "finding", "alert", "incident",
    "candidate", "treatment", "ticket", "knowledge-gap", "confirmed-cve", "possible-cve"];
  for (const id of required) assert.ok(glossaryEntry(id), `terme manquant : ${id}`);
  assert.equal(new Set(GLOSSARY.map((g) => g.id)).size, GLOSSARY.length);
  for (const g of GLOSSARY) {
    assert.ok(g.definition.length > 30 && g.why.length > 15, g.id);
    for (const s of g.see ?? []) assert.ok(glossaryEntry(s), `${g.id} → ${s} inexistant`);
    assert.equal(glossaryHref(g.id), `/documentation#glossaire-${g.id}`);
  }
  assert.ok(searchGlossary("48").length >= 2);
  // l'inconnu n'est jamais vert, un site LIMITED ne prouve rien
  assert.match(glossaryEntry("unknown")!.definition, /jamais en vert/);
  assert.match(glossaryEntry("trust")!.why, /n'implique PAS/);
  assert.match(glossaryEntry("possible-cve")!.definition, /pas un risque confirmé/);
  for (const level of ["Autoritaire", "Partielle", "LIMITED", "UNKNOWN"]) assert.ok(glossaryEntry("trust")!.definition.includes(level));
});

test("introduction : courte, spécifique au rôle, renvoie vers le guide", () => {
  for (const role of ["viewer", "operator", "admin"]) {
    const steps = onboardingSteps(role);
    assert.ok(steps.length >= 4 && steps.length <= 5, `${role} : ${steps.length} écrans`);
    const text = steps.map((s) => s.points.join(" ")).join(" ");
    for (const k of ["ne fait pas", "LIMITED", "Alerte ≠ incident", "obsolète", "Inconnu", "Traitement", "Ticket", "IA", "Guide d'utilisation"]) {
      assert.ok(text.includes(k) || steps.map((s) => s.title).join(" ").includes(k), `${role} : « ${k} » absent`);
    }
  }
  const roleText = (r: string) => onboardingSteps(r).find((s) => s.id === "role")!.points.join(" ");
  assert.match(roleText("viewer"), /lecteur|Générer un rapport demande le rôle opérateur/);
  assert.match(roleText("operator"), /acquitter/i);
  assert.match(roleText("admin"), /utilisateurs/);
  assert.notEqual(roleText("viewer"), roleText("operator"));
  assert.notEqual(roleText("operator"), roleText("admin"));
  assert.equal(normalizeRole(null), "viewer");
  assert.equal(normalizeRole("ADMIN"), "admin");
  assert.equal(normalizeRole("root"), "viewer"); // rôle inconnu => le moins de droits annoncés
  assert.equal(shouldShowOnboarding(null), true);
  assert.equal(shouldShowOnboarding("done"), false);
  assert.notEqual(onboardingStorageKey("Alice"), onboardingStorageKey("bob"));
});

function walk(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(dir)) {
    if (e === "node_modules" || e === ".next" || e.startsWith(".")) continue;
    const p = join(dir, e);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(ts|tsx|md)$/.test(e)) out.push(p);
  }
  return out;
}

test("aucune adresse de production ni affirmation obsolète dans le code et les textes de l'interface", () => {
  const forbidden: [RegExp, string][] = [
    [/@cfao\.com\b/i, "adresse de production @cfao.com"],
    [/helpdeskcm/i, "ancien destinataire Helpdesk codé en dur"],
    [/100\s*%\s*local/i, "« 100 % local » (l'IA peut être distante)"],
    [/\(local CFAO\)/, "« local CFAO » (le mode local n'est pas propre à CFAO)"],
    [/(clôture|fermeture)\s+automatique\s+(du|des|de)\s+ticket/i, "clôture automatique de ticket GLPI"],
    [/pings?\s+(PE|continus?)\s+(sont|est)\s+affich/i, "ancien affichage WAN par ping"],
  ];
  const files = [...walk(join(ROOT, "app")), ...walk(join(ROOT, "components")), ...walk(join(ROOT, "lib"))];
  for (const f of files) {
    const txt = readFileSync(f, "utf8");
    for (const [re, why] of forbidden) assert.ok(!re.test(txt), `${f} : ${why}`);
  }
});

test("le guide ne promet aucune clôture GLPI automatique ni IA décisionnaire", () => {
  assert.ok(!/GLPI[^.]*(clos|clôtur)[^.]*automatiquement/i.test(allGuideText));
  assert.ok(allGuideText.includes("ne peut pas clôturer un ticket GLPI"));
  assert.ok(!/l'IA (décide|approuve|applique)/i.test(allGuideText));
});

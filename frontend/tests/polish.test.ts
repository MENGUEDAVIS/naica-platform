// Règles du polissage produit : erreurs, états vides, session, navigation, clavier — `npm run test:unit`.
import test from "node:test";
import assert from "node:assert/strict";
import { ApiError, classifyError, kindOfStatus, deliveryFailureHint, aiUnavailableNotice, partialDataNotice } from "../lib/errors.ts";
import { emptyStateCopy, type EmptyKind } from "../lib/states.ts";
import { formatTimestamp, scoreBand, severityLabel } from "../lib/format.ts";
import { breadcrumbsFor, parentHref, shouldUseHistoryBack, documentTitle } from "../lib/navigation.ts";
import { nextFocusIndex, listNavigation } from "../lib/focus.ts";
import { safeReturnTo, sessionExpiredMessage } from "../lib/session.ts";
import { correlationStateView, freshnessView, reachabilityView, trustStateDetails } from "../lib/truth.ts";

/* ------------------------------ erreurs ------------------------------ */

test("403 : accès refusé, sans action de nouvelle tentative ni mention du serveur", () => {
  const v = classifyError(new ApiError("/api/v1/users", 403));
  assert.equal(v.kind, "forbidden");
  assert.match(v.title, /Accès refusé/);
  assert.equal(v.action, "none");
  assert.doesNotMatch(v.message, /FastAPI|8000/);
});

test("401 : session expirée, action = se reconnecter", () => {
  const v = classifyError("Error: API /api/v1/overview → 401");
  assert.equal(v.kind, "unauthorized");
  assert.equal(v.action, "login");
  assert.match(v.message, /Reconnectez-vous/);
});

test("404 / 422 / 409 / 5xx / réseau / délai sont distingués", () => {
  assert.equal(classifyError(new ApiError("/x", 404)).kind, "not_found");
  assert.equal(classifyError("API /x → 422").kind, "config_missing");
  assert.equal(classifyError("API /x → 409").kind, "config_missing");
  assert.equal(classifyError(new ApiError("/x", 503)).kind, "unavailable");
  assert.equal(classifyError(new ApiError("/x", 500)).kind, "server");
  assert.equal(classifyError(new ApiError("/x", 0)).kind, "unavailable"); // pas de réponse HTTP
  assert.equal(classifyError(new ApiError("/x", 0, "timeout")).kind, "timeout");
  assert.equal(classifyError(new TypeError("Failed to fetch")).kind, "unavailable");
  assert.equal(classifyError("AbortError: signal is aborted").kind, "timeout");
  assert.equal(kindOfStatus(504), "timeout");
  assert.equal(classifyError(new Error("quelque chose")).kind, "unknown");
});

test("aucun message utilisateur ne renvoie vers « FastAPI » ou « port 8000 »", () => {
  for (const st of [0, 401, 403, 404, 408, 409, 422, 500, 502, 503, 504]) {
    const v = classifyError(new ApiError("/x", st));
    assert.doesNotMatch(`${v.title} ${v.message}`, /FastAPI|port 8000|8000/, `statut ${st}`);
    assert.ok(v.title.length > 5 && v.message.length > 20);
  }
});

test("le détail technique reste disponible (pour les administrateurs) mais n'est pas dans le message", () => {
  const v = classifyError(new ApiError("/api/v1/secret", 500));
  assert.match(v.technical, /\/api\/v1\/secret/);
  assert.doesNotMatch(v.message, /\/api\/v1/);
});

test("échec d'envoi : conséquence et action selon le motif ; IA indisponible = repli, données partielles = déclarées", () => {
  assert.match(deliveryFailureHint("Aucun destinataire valide"), /Rien n'a été envoyé/);
  assert.match(deliveryFailureHint("535 authentication failed"), /refusé/);
  assert.match(deliveryFailureHint("connection timed out"), /pas répondu à temps/);
  assert.match(deliveryFailureHint(null), /Motif non enregistré/);
  assert.match(aiUnavailableNotice("délai"), /explication déterministe reste valable/);
  assert.equal(partialDataNotice([]), null);
  assert.match(partialDataNotice(["WAN", "tickets"])!, /2 section\(s\).*ne signifie pas « sain »/);
});

/* ------------------------------ états vides ------------------------------ */

test("jamais « sain » : aucun état vide ne l'affirme", () => {
  const kinds: EmptyKind[] = ["none", "no_data", "insufficient_knowledge", "not_applicable", "none_yet", "filtered"];
  for (const k of kinds) {
    for (const limited of [false, true]) {
      const c = emptyStateCopy(k, { subject: "incident actif", limitedKnowledge: limited });
      // seule mention admise de « saine » : la mise en garde « n'implique pas une infrastructure saine »
      const text = `${c.title} ${c.message}`.replace("n'implique pas une infrastructure saine", "");
      assert.doesNotMatch(text, /saine?|tout va bien|OK|conforme|aucun problème/i, `${k}/${limited}`);
    }
  }
  const none = emptyStateCopy("none", { subject: "incident actif", limitedKnowledge: true });
  assert.match(none.message, /n'implique pas une infrastructure saine/);
  assert.match(emptyStateCopy("no_data", { subject: "la conformité" }).title, /Aucune donnée collectée/);
  assert.match(emptyStateCopy("insufficient_knowledge", { subject: "les CVE" }).message, /pas un résultat favorable/);
  assert.match(emptyStateCopy("none", { subject: "alerte", feminine: true }).title, /^Aucune alerte/);
  assert.match(emptyStateCopy("none_yet", { subject: "rapport généré", hint: "Générez-en un." }).message, /Générez-en un/);
});

test("« aucune donnée » ne dit jamais « aucun(e) <objet> » : l'absence de mesure n'est pas l'absence de problème", () => {
  const c = emptyStateCopy("no_data", { subject: "les incidents" });
  assert.doesNotMatch(c.title, /^Aucun(e)? (incident|alerte)/);
  assert.match(c.message, /impossible de conclure/);
});

/* ------------------------------ inconnu / candidate / confirmé ------------------------------ */

test("l'inconnu n'est jamais vert ; candidate ≠ confirmée", () => {
  assert.notEqual(reachabilityView("unknown").tone, "good");
  assert.notEqual(reachabilityView("online_reachable", "stale").tone, "good");
  assert.equal(freshnessView(undefined).status, "unknown");
  assert.notEqual(freshnessView("mystery").tone, "good");
  assert.equal(trustStateDetails("UNKNOWN").caveatAlerts, true);
  assert.equal(trustStateDetails("LIMITED").caveatAlerts, true);
  assert.equal(correlationStateView("candidate", 0.8).isConfirmed, false);
  assert.equal(correlationStateView("confirmed", 0.9).isConfirmed, true);
  assert.equal(scoreBand(null).tone, "unknown");
  assert.equal(scoreBand(undefined).label, "score inconnu");
  assert.equal(scoreBand(0).tone, "bad"); // 0 est une valeur mesurée, pas un inconnu
});

/* ------------------------------ formats ------------------------------ */

test("gravité : un seul vocabulaire français", () => {
  assert.equal(severityLabel("CRITICAL"), "CRITIQUE");
  assert.equal(severityLabel("high"), "HAUTE");
  assert.equal(severityLabel("MEDIUM"), "MOYENNE");
  assert.equal(severityLabel("LOW"), "BASSE");
  assert.equal(severityLabel("MOYENNE"), "MOYENNE");
  assert.equal(severityLabel(""), "Non qualifiée");
  assert.equal(severityLabel(null), "Non qualifiée");
});

test("horodatage : AAAA-MM-JJ HH:MM, absent = « — », jamais inventé", () => {
  assert.equal(formatTimestamp("2026-10-19 08:03:12"), "2026-10-19 08:03");
  assert.equal(formatTimestamp("2026-10-19T08:03:12.123456"), "2026-10-19 08:03");
  assert.equal(formatTimestamp("2026-10-19"), "2026-10-19");
  assert.equal(formatTimestamp(null), "—");
  assert.equal(formatTimestamp(undefined), "—");
  assert.equal(formatTimestamp(""), "—");
  assert.equal(formatTimestamp("pas une date"), "pas une date");
  // avec fuseau : converti en heure locale (format identique)
  assert.match(formatTimestamp("2026-10-19T08:03:12Z"), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$/);
});

/* ------------------------------ navigation ------------------------------ */

test("fil d'Ariane et retour", () => {
  assert.deepEqual(breadcrumbsFor("/"), []);
  assert.deepEqual(breadcrumbsFor("/alertes").map((c) => c.label), ["Accueil", "Alertes"]);
  const site = breadcrumbsFor("/sites/Beach");
  assert.deepEqual(site.map((c) => c.label), ["Accueil", "Sites", "Beach"]);
  assert.equal(site[2].href, undefined); // page courante non cliquable
  assert.equal(parentHref("/sites/Beach"), "/sites");
  assert.equal(parentHref("/incidents/INC-1"), "/incidents");
  assert.equal(parentHref("/device/SW%2001"), "/parc");
  assert.equal(breadcrumbsFor("/device/SW%2001")[2].label, "SW 01");
  assert.equal(parentHref("/conformite/policy/NAICA-MGMT-001"), "/conformite");
  assert.equal(parentHref("/alertes"), "/");
  assert.equal(breadcrumbsFor("/incidents/").length, 2); // barre finale tolérée
});

test("retour : historique seulement s'il vient de NAICA, sinon parent logique (lien profond)", () => {
  assert.equal(shouldUseHistoryBack("http://x/alertes", "http://x", 3), true);
  assert.equal(shouldUseHistoryBack("", "http://x", 3), false); // lien collé / favori
  assert.equal(shouldUseHistoryBack("http://autre/", "http://x", 3), false);
  assert.equal(shouldUseHistoryBack("http://x/a", "http://x", 1), false);
  assert.equal(documentTitle("Alertes", "Opérations"), "Alertes — Opérations · NAICA");
  assert.equal(documentTitle("Alertes"), "Alertes · NAICA");
});

/* ------------------------------ clavier ------------------------------ */

test("piège à focus : Tab et Maj+Tab bouclent dans la fenêtre", () => {
  assert.equal(nextFocusIndex(3, 2, false), 0); // dernier → premier
  assert.equal(nextFocusIndex(3, 0, true), 2); // premier → dernier (Maj+Tab)
  assert.equal(nextFocusIndex(3, 1, false), 2);
  assert.equal(nextFocusIndex(3, 1, true), 0);
  assert.equal(nextFocusIndex(3, -1, false), 0); // focus hors liste
  assert.equal(nextFocusIndex(3, -1, true), 2);
  assert.equal(nextFocusIndex(0, 0, false), -1);
});

test("palette : flèches, Début/Fin, Entrée", () => {
  assert.deepEqual(listNavigation("ArrowDown", 0, 3), { active: 1, activate: false });
  assert.deepEqual(listNavigation("ArrowDown", 2, 3), { active: 2, activate: false }); // pas de débordement
  assert.deepEqual(listNavigation("ArrowUp", 0, 3), { active: 0, activate: false });
  assert.deepEqual(listNavigation("End", 0, 3), { active: 2, activate: false });
  assert.deepEqual(listNavigation("Enter", 1, 3), { active: 1, activate: true });
  assert.deepEqual(listNavigation("Enter", 0, 0), { active: 0, activate: false }); // liste vide : rien à ouvrir
  assert.deepEqual(listNavigation("a", 1, 3), { active: 1, activate: false });
});

/* ------------------------------ session ------------------------------ */

test("retour après reconnexion : uniquement des chemins internes (pas de redirection ouverte)", () => {
  assert.equal(safeReturnTo("/alertes?search=ALT-1"), "/alertes?search=ALT-1");
  assert.equal(safeReturnTo("/sites/Beach"), "/sites/Beach");
  for (const bad of ["https://evil.example/", "//evil.example", "/\\evil", "javascript:alert(1)", "evil", "", null, undefined, "/login", "/login?x=1", "/a\nb", "/a\\b"]) {
    assert.equal(safeReturnTo(bad as string | null | undefined), "/", String(bad));
  }
  assert.match(sessionExpiredMessage("1")!, /session a expiré/);
  assert.equal(sessionExpiredMessage(null), null);
  assert.equal(sessionExpiredMessage("0"), null);
});

/* ------------------------------ code source : pas de message d'infrastructure aux utilisateurs ------------------------------ */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

function walkSrc(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(dir)) {
    if (e === "node_modules" || e === ".next" || e.startsWith(".")) continue;
    const p = join(dir, e);
    if (statSync(p).isDirectory()) walkSrc(p, out);
    else if (/\.(ts|tsx)$/.test(e)) out.push(p);
  }
  return out;
}

test("aucun écran ne renvoie l'utilisateur vers « FastAPI, port 8000 » et aucun compteur n'est inventé", () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), "..");
  const files = [...walkSrc(join(root, "app")), ...walkSrc(join(root, "components")), ...walkSrc(join(root, "lib"))];
  for (const f of files) {
    const txt = readFileSync(f, "utf8");
    assert.doesNotMatch(txt, /serveur NAICA \(FastAPI|FastAPI, port 8000|port 8000\) est op/i, f);
  }
  const overview = readFileSync(join(root, "components/naica/overview.tsx"), "utf8");
  assert.doesNotMatch(overview, /\? 16 : 0|\?\? 85|critical_findings > 0 \? 3/, "valeurs de substitution du centre d'action");
});

test("fiche de site : « opérations nominales » n'existe plus ; le vert exige une confiance autoritaire", () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), "..");
  const src = readFileSync(join(root, "components/naica/site-detail.tsx"), "utf8");
  assert.doesNotMatch(src, /Opérations Nominales/);
  assert.match(src, /calmButUncertain/);
  assert.match(src, /trustLevel !== "AUTHORITATIVE"/);
  assert.match(src, /état non évalué \(données d'assurance non chargées\)/);
});

test("navigation unique : plus de pôles fusionnés, libellés alignés sur le menu", () => {
  assert.equal(breadcrumbsFor("/wan")[1].label, "Liaisons WAN");
  assert.equal(breadcrumbsFor("/parc")[1].label, "Équipements");
});

import test from "node:test";
import assert from "node:assert/strict";
import { canEditServer, decommissionError, networkTraceLabel, canApplyAction, canDecideDrift, driftKindLabel, outageStateLabel, sortFlapping } from "../lib/outage.ts";

test("seul un administrateur décide d'une proposition de dérive", () => {
  assert.equal(canDecideDrift("admin"), true);
  assert.equal(canDecideDrift("operator"), false);
  assert.equal(canDecideDrift(null), false);
});
test("actions appliquables", () => {
  assert.equal(canApplyAction("rename_device"), true);
  assert.equal(canApplyAction("manual"), false);
  assert.equal(canApplyAction(undefined), false);
});
test("libellés", () => {
  assert.equal(driftKindLabel("HOSTNAME_MISMATCH"), "Nom différent de celui observé");
  assert.equal(driftKindLabel("X"), "X");
  assert.equal(outageStateLabel("UNLOCALIZED").tone, "warn");
});
test("flapping trié", () => {
  assert.deepEqual(sortFlapping([{ transitions: 2 }, { transitions: 9 }]).map((r) => r.transitions), [9, 2]);
});

test("fiche serveur", () => {
  assert.equal(canEditServer("admin"), true);
  assert.equal(canEditServer("operator"), false);
  assert.ok(decommissionError("  ab "));
  assert.equal(decommissionError("éteint le 10/11"), null);
  assert.match(networkTraceLabel("ping_only"), /Ping seul/);
});

test("pannes : la cause et l'état viennent des champs réels du moteur", async () => {
  const { rootCauseLabel } = await import("../lib/outage.ts");
  assert.equal(rootCauseLabel({ root_candidates: [{ id: "SW-DIST-02" }], confidence: "HIGH" }), "SW-DIST-02 (confiance élevée)");
  assert.equal(rootCauseLabel({}), "non localisée");
  assert.equal(outageStateLabel("OUTAGE").label, "Panne localisée");
  assert.equal(outageStateLabel("SITE_ISOLATED").tone, "bad");
  assert.equal(outageStateLabel("NO_OUTAGE").tone, "ok");
});

import test from "node:test";
import assert from "node:assert/strict";
import { causeLabel, filterBySite, sourcesFailedMessage } from "../lib/situations.ts";

test("cause : jamais confirmée par défaut", () => {
  assert.equal(causeLabel({ cause_confirmee: null, cause_candidate: "uplink", etat: "candidate" }), "Cause probable (non confirmée) : uplink");
  assert.equal(causeLabel({ cause_confirmee: "alim", cause_candidate: null, etat: "confirmée" }), "Cause confirmée : alim");
  assert.equal(causeLabel({ cause_confirmee: null, cause_candidate: null, etat: "non établie" }), "Cause non établie");
});
test("filtre site global et sources en échec", () => {
  const items = [{ site: "A" }, { site: "B" }];
  assert.equal(filterBySite(items, "A").length, 1);
  assert.equal(filterBySite(items, null).length, 2);
  assert.equal(sourcesFailedMessage([]), null);
  assert.match(sourcesFailedMessage(["pannes"]) as string, /pannes/);
});

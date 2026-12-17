import test from "node:test";
import assert from "node:assert/strict";
import { canSee, canWrite, levelOf, type Access } from "../lib/access.ts";

const dsi: Access = { restricted: true, views: { direction: "read", veille: "read", criticite: "write", rapports: "read" } };

test("compte non restreint : tout est visible et modifiable", () => {
  assert.equal(canSee(null, "/ipam"), true);
  assert.equal(canSee({ restricted: false, views: {} }, "/parc"), true);
  assert.equal(levelOf(null, "ipam"), "write");
});
test("DSI : voit le pilotage, pas l'IPAM", () => {
  assert.equal(canSee(dsi, "/direction"), true);
  assert.equal(canSee(dsi, "/direction#decisions"), true);
  assert.equal(canSee(dsi, "/ipam"), false);
  assert.equal(canSee(dsi, "/utilisateurs"), false);
});
test("droits d'écriture distincts de la lecture", () => {
  assert.equal(canWrite(dsi, "criticite"), true);
  assert.equal(canWrite(dsi, "rapports"), false);
});
test("page sans vue connue toujours visible", () => {
  assert.equal(canSee(dsi, "/documentation"), true);
});

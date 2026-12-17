import test from "node:test";
import assert from "node:assert/strict";
import { fieldCoverageLabel, maintenanceError } from "../lib/commissioning.ts";

test("saisie d'une maintenance", () => {
  const ok = { operator: "MTN", starts_at: "2026-12-01T10:00", ends_at: "2026-12-01T12:00", description: "Fibre" };
  assert.equal(maintenanceError(ok), null);
  assert.match(maintenanceError({ ...ok, ends_at: ok.starts_at }) as string, /fin/);
  assert.match(maintenanceError({ ...ok, operator: " " }) as string, /opérateur/);
});

test("couverture : jamais de pourcentage inventé", () => {
  assert.equal(fieldCoverageLabel({ covered: 3, total: 4, field_pct: 75, unit: "équipements notés" }), "75 % (3/4 équipements notés)");
  assert.equal(fieldCoverageLabel({ covered: null, total: null, field_pct: null, unit: "non mesurable" }), "Non mesurable — non mesurable");
});

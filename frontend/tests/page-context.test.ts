import test from "node:test";
import assert from "node:assert/strict";
import { pageContext } from "../lib/page-context.ts";
import { canRunFullAudit, deviceSheetMode } from "../lib/access.ts";

test("contexte de page : équipement, site, filtre global, sinon aucun", () => {
  assert.deepEqual(pageContext("/device/SW%2001", "Beach"), { label: "Équipement SW 01", prefix: "@SW 01 " });
  assert.equal(pageContext("/sites/Garoua", null)?.prefix, "Site Garoua : ");
  assert.equal(pageContext("/incidents/INC-1", null)?.label, "Incident INC-1");
  assert.equal(pageContext("/parc", "Beach")?.label, "Site Beach");
  assert.equal(pageContext("/parc", null), null);
});

test("fiche en lecture seule pour l'audit ; audit global réservé à qui lit tout", () => {
  const auditor = { restricted: true, views: { preuves: "read", conformite: "read", vulnerabilites: "read" } } as const;
  assert.equal(deviceSheetMode(auditor), "preuve");
  assert.equal(deviceSheetMode(null), "actions");
  assert.equal(canRunFullAudit(auditor), false);
  assert.equal(canRunFullAudit(null), true);
});

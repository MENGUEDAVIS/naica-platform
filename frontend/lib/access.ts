/** Accès par vue (règles pures, testées). L'API reste l'autorité : ici on ne fait que masquer ce qui serait refusé (403). */

export type Level = "none" | "read" | "write";
export interface Access { restricted: boolean; views: Record<string, Level> }

export const HREF_VIEW: Record<string, string> = {
  "/": "vue_ensemble", "/direction": "direction", "/parc": "parc", "/serveurs": "serveurs", "/ipam": "ipam", "/wifi": "parc", "/flux": "wan", "/sites": "cartographie",
  "/wan": "wan", "/pannes": "pannes", "/derive": "derive", "/alertes": "alertes", "/incidents": "incidents",
  "/vulnerabilites": "vulnerabilites", "/conformite": "conformite", "/standards": "conformite", "/fortigate": "fortigate",
  "/cycle-de-vie": "cycle_de_vie", "/veille": "veille", "/criticite": "criticite", "/couverture": "couverture",
  "/rapports": "rapports", "/collections": "collectes", "/assistant": "assistant", "/utilisateurs": "utilisateurs", "/parametres": "parametres",
  "/audit": "synthese_audit", "/securite-l2": "securite_l2", "/politiques-pare-feu": "politiques_pare_feu",
  "/changements": "changements", "/archives-config": "archives_config", "/resilience": "resilience",
  "/capacite": "capacite", "/topologie-l3": "topologie_l3",
  "/situations": "situations", "/pilotage": "pilotage_it",
  "/mise-en-service": "mise_en_service", "/maintenances": "maintenances",
};

export function levelOf(access: Access | null, view: string): Level {
  if (!access || !access.restricted) return "write";          // compte sans profil ni droit propre : accès historique
  return access.views[view] ?? "none";
}

/** Une entrée de menu est visible si la vue est au moins en lecture. Page sans vue connue (ex. « /documentation ») : toujours visible. */
export function canSee(access: Access | null, href: string): boolean {
  const base = "/" + (href.replace(/#.*$/, "").split("/")[1] ?? "");
  const view = HREF_VIEW[base === "/" ? "/" : base];
  if (!view) return true;
  return levelOf(access, view) !== "none";
}

export function canWrite(access: Access | null, view: string): boolean {
  return levelOf(access, view) === "write";
}

export const LEVEL_LABEL: Record<Level, string> = { none: "Aucun accès", read: "Lecture", write: "Lecture + écriture" };

/** Fiche équipement : les actions (ping, collecte, console) exigent le droit d'écriture sur le parc.
 *  Avec la seule vue « preuves » (audit), la fiche est une pièce consultable, sans aucune action. */
export function deviceSheetMode(access: Access | null): "actions" | "preuve" {
  return canWrite(access, "parc") ? "actions" : "preuve";
}

/** Audit global de l'assistant : il lit tout, donc exige la lecture du parc, de la conformité et des vulnérabilités. */
export function canRunFullAudit(access: Access | null): boolean {
  return ["parc", "conformite", "vulnerabilites"].every((v) => levelOf(access, v) !== "none");
}

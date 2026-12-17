/** Règles pures : mise en service, maintenances opérateurs, couverture par module. */
export interface Step { id: string; label: string; state: "DONE" | "PARTIAL" | "TODO"; detail: string; href: string }
export interface Maintenance { id: number; operator: string; site: string | null; starts_at: string; ends_at: string; description: string; reference: string | null; declared_by: string; state: "ONGOING" | "UPCOMING" | "PAST" | "CANCELLED"; cancel_reason: string | null }

export const STEP_LABEL: Record<Step["state"], string> = { DONE: "Fait", PARTIAL: "En partie", TODO: "À faire" };
export const MAINTENANCE_LABEL: Record<Maintenance["state"], string> = { ONGOING: "En cours", UPCOMING: "À venir", PAST: "Passée", CANCELLED: "Annulée" };

/** Contrôle avant envoi ; renvoie le message à afficher, ou null si la saisie est recevable. */
export function maintenanceError(f: { operator: string; starts_at: string; ends_at: string; description: string }): string | null {
  if (!f.operator.trim()) return "Indiquez l'opérateur.";
  if (!f.starts_at || !f.ends_at) return "Indiquez le début et la fin.";
  if (f.ends_at <= f.starts_at) return "La fin doit suivre le début.";
  if (!f.description.trim()) return "Décrivez la maintenance annoncée.";
  return null;
}

/** Jamais de pourcentage inventé : ce qui n'est pas mesurable est dit tel quel. */
export function fieldCoverageLabel(m: { covered: number | null; total: number | null; field_pct: number | null; unit: string }): string {
  if (m.field_pct === null || m.covered === null || m.total === null) return `Non mesurable — ${m.unit}`;
  return `${m.field_pct} % (${m.covered}/${m.total} ${m.unit})`;
}

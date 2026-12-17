/** Règles pures des Situations / À traiter / Pilotage IT (testées). Rien n'est calculé ici : le moteur qualifie, l'écran présente. */

export interface Situation {
  id: string; site: string; impact: number; impact_label: string; since: string | null;
  observations: Array<{ kind: string; ref: string | number | null; text: string | null; since: string | null; evidence: string | null }>;
  contexte: Record<string, number>;
  veille: { state: string; message: string };
  evaluation: { cause_confirmee: string | null; cause_candidate: string | null; etat: string };
  action_proposee: string;
}

export function filterBySite<T extends { site: string }>(items: T[], site: string | null): T[] {
  return site ? items.filter((i) => i.site === site) : items;
}

export const IMPACT_TONE: Record<number, string> = {
  3: "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-400",
  2: "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-400",
  1: "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-400",
  0: "border-slate-400/40 bg-slate-500/10 text-slate-700 dark:text-slate-300",
};

/** Une cause jamais confirmée n'est pas présentée comme telle. */
export function causeLabel(e: Situation["evaluation"]): string {
  if (e.cause_confirmee) return `Cause confirmée : ${e.cause_confirmee}`;
  if (e.cause_candidate) return `Cause probable (non confirmée) : ${e.cause_candidate}`;
  return "Cause non établie";
}

export function sourcesFailedMessage(failed: string[]): string | null {
  return failed.length ? `Données partielles : ${failed.join(", ")} indisponible(s).` : null;
}

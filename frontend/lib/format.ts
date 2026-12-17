/**
 * Formats d'affichage normalisés (fonctions pures, testables) : gravité, horodatage, bande de score.
 * Un seul vocabulaire dans toute l'interface ; aucune valeur absente n'est transformée en valeur « saine ».
 */

const SEVERITY_FR: Record<string, string> = {
  CRITICAL: "CRITIQUE",
  CRITIQUE: "CRITIQUE",
  HIGH: "HAUTE",
  HAUTE: "HAUTE",
  MEDIUM: "MOYENNE",
  MOYENNE: "MOYENNE",
  LOW: "BASSE",
  BASSE: "BASSE",
  INFO: "INFO",
};

/** CRITICAL/HIGH/MEDIUM/LOW (API opérationnelle) et CRITIQUE/HAUTE/… (historique) → un seul libellé français. */
export function severityLabel(severity: string | null | undefined): string {
  const s = (severity ?? "").trim().toUpperCase();
  if (!s) return "Non qualifiée";
  return SEVERITY_FR[s] ?? s;
}

const NAIVE = /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?)?$/;
const WITH_ZONE = /(?:Z|[+-]\d{2}:?\d{2})$/i;
const pad = (n: number) => String(n).padStart(2, "0");

/**
 * « 2026-10-19 08:03 ». Les horodatages du serveur sont déjà en heure locale (sans fuseau) : conservés tels quels.
 * Un horodatage ISO avec fuseau est converti en heure locale du navigateur. Absent → « — » ; illisible → texte brut.
 */
export function formatTimestamp(value: string | number | null | undefined): string {
  if (value === null || value === undefined || value === "") return "—";
  const raw = String(value).trim();
  const m = raw.match(NAIVE);
  if (m && !WITH_ZONE.test(raw)) return m[4] ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]}` : `${m[1]}-${m[2]}-${m[3]}`;
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export interface ScoreBand {
  tone: "good" | "warn" | "bad" | "unknown";
  /** Texte lu aussi par les lecteurs d'écran : la couleur ne porte jamais seule l'information. */
  label: string;
}

export function scoreBand(score: number | null | undefined): ScoreBand {
  if (score === null || score === undefined || Number.isNaN(score)) return { tone: "unknown", label: "score inconnu" };
  if (score >= 80) return { tone: "good", label: "bon" };
  if (score >= 50) return { tone: "warn", label: "à surveiller" };
  return { tone: "bad", label: "insuffisant" };
}

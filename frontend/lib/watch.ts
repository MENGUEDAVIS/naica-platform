/**
 * Veille externe — types du contrat et règles de vue PURES (aucune dépendance React/Next : `node --test`, tests/watch.test.ts).
 *
 * Règle d'honnêteté : l'absence de données n'est JAMAIS présentée comme une absence de risque ; une applicabilité
 * « possible » n'est jamais présentée comme confirmée ; un impact métier non déclaré reste « Non défini ».
 */

export type Applicability = "CONFIRMED" | "POSSIBLE" | "NOT_APPLICABLE" | "UNKNOWN" | "NOT_EVALUATED";
export type SignalClass = "DECIDE" | "MONITOR" | "INFORM";
export type Priority = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE" | "UNASSESSED";
export type Criticality = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

export interface WatchSignal {
  id: string;
  title: string;
  category: "VULNERABILITY" | "LIFECYCLE" | "NON_IMPACT";
  classification: SignalClass;
  executive_summary: string;
  affected_assets: number;
  confirmed_assets: number;
  possible_assets: number;
  highest_technical_priority: Priority;
  executive_priority: Priority;
  business_impact: string;
  decision_required: boolean;
  decision_type: string | null;
  recommended_action: string;
  deadline: { date: string; scope: string } | null;
  confidence: { min: number | null; max: number | null; label: "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN" };
  freshness: { published_at: string | null; updated_at: string | null; watch_last_success: string | null };
  source_refs: string[];
  cve_ids: string[];
  kev: boolean;
}

export interface ExecutiveWatch {
  state: "OK" | "NO_DATA";
  reason?: string;
  signals: WatchSignal[];
  counts: { DECIDE: number; MONITOR: number; INFORM: number };
  total: number;
  shown: number;
}

export const MAX_DIRECTION_SIGNALS = 5;

export const CLASS_LABEL: Record<SignalClass, string> = {
  DECIDE: "À décider",
  MONITOR: "À surveiller — vérification en cours",
  INFORM: "Pour information — aucun impact identifié",
};

export const APPLICABILITY_LABEL: Record<Applicability, string> = {
  CONFIRMED: "Confirmée",
  POSSIBLE: "Possible — non confirmée",
  NOT_APPLICABLE: "Non applicable",
  UNKNOWN: "Inconnue",
  NOT_EVALUATED: "Non évaluée",
};

export const DECISION_TYPE_LABEL: Record<string, string> = {
  MAINTENANCE_WINDOW: "Fenêtre de maintenance",
  MITIGATE_OR_ACCEPT: "Atténuer ou accepter le risque",
  RENEWAL_PLANNING: "Planification du renouvellement",
};

export function applicabilityLabel(a: string | null | undefined): string {
  return APPLICABILITY_LABEL[a as Applicability] ?? "Inconnue";
}

export function priorityLabel(p: string | null | undefined): string {
  switch (p) {
    case "CRITICAL": return "Critique";
    case "HIGH": return "Élevée";
    case "MEDIUM": return "Moyenne";
    case "LOW": return "Faible";
    case "NONE": return "Aucune";
    case "UNASSESSED": return "Non évaluée";
    default: return "Non évaluée";
  }
}

export function businessImpactLabel(v: string | null | undefined): string {
  if (!v || v === "UNKNOWN") return "Non défini";
  if (v === "MIXED") return "Variable selon les équipements";
  return criticalityLabel(v);
}

export function confidenceLabel(c: WatchSignal["confidence"] | null | undefined): string {
  switch (c?.label) {
    case "HIGH": return "Confiance élevée";
    case "MEDIUM": return "Confiance moyenne";
    case "LOW": return "Confiance faible";
    default: return "Confiance inconnue";
  }
}

export interface WatchBlockView {
  status: "unavailable" | "no_data" | "ready";
  message: string | null;
  signals: WatchSignal[];
  counts: { DECIDE: number; MONITOR: number; INFORM: number };
  hidden: number;
  caption: string;
}

const ZERO = { DECIDE: 0, MONITOR: 0, INFORM: 0 };

/** Bloc « Signaux externes pertinents » de /direction : 3 à 5 signaux, jamais de liste brute. */
export function watchBlockView(w: ExecutiveWatch | null | undefined): WatchBlockView {
  if (!w) {
    return { status: "unavailable", message: "Veille externe indisponible : la synthèse ne contient pas ce bloc.", signals: [], counts: ZERO, hidden: 0, caption: "" };
  }
  if (w.state !== "OK" || w.signals.length === 0) {
    return {
      status: "no_data",
      message: w.reason === "WATCH_NOT_INITIALISED"
        ? "Veille externe non initialisée : aucune source n'a encore été évaluée. Ce n'est pas une absence de risque."
        : "Aucun signal externe ne concerne le parc observé pour l'instant. La veille ne couvre que les sources activées et l'inventaire connu.",
      signals: [], counts: w.counts ?? ZERO, hidden: 0, caption: "",
    };
  }
  const signals = w.signals.slice(0, MAX_DIRECTION_SIGNALS);
  const hidden = Math.max(0, w.total - signals.length);
  const c = w.counts;
  return {
    status: "ready", message: null, signals, counts: c, hidden,
    caption: `${c.DECIDE} à décider · ${c.MONITOR} à surveiller · ${c.INFORM} pour information`,
  };
}

/* ------------------------------------------------------------------ vue opérateur /veille */

export interface WatchRow {
  item_id: string;
  title: string | null;
  vendor: string | null;
  source: string | null;
  advisory_id: string | null;
  cve_ids: string[];
  severity: string | null;
  cvss: number | null;
  url: string | null;
  published_at: string | null;
  updated_at: string | null;
  assets_count: number;
  assets: string[];
  applicability: Partial<Record<Applicability, number>>;
  technical_priority: Priority;
  executive_priority: Priority;
  decision_class: "DECIDE" | "MONITOR" | "NONE";
  decision_type: string | null;
  kev: boolean;
  epss_score: number | null;
}

export interface WatchSection<T> { total: number; rows: T[] }

export interface NonImpactRow { item_id: string; outcome: string; summary: string; title: string | null; advisory_id: string | null; cvss: number | null; url: string | null; published_at: string | null }

export interface IngestionHealth {
  source: string; mode: string; enabled: boolean;
  freshness: "FRESH" | "STALE" | "NEVER_SUCCEEDED" | "DISABLED";
  ttl_hours: number; last_success: string | null; last_failure: string | null; last_error: string | null;
  runs_ok_7d: number; runs_failed_7d: number; items: number;
}

export interface WatchWorkspace {
  state: "OK" | "NO_DATA";
  reason?: string;
  generated_at?: string;
  relevant?: WatchSection<WatchRow>;
  to_review?: WatchSection<WatchRow>;
  not_applicable?: { total: number; rows: NonImpactRow[]; assessed_not_applicable_assets: number };
  sources?: { id: string; source_type: string; mode: string; enabled: number }[];
  ingestion_health?: IngestionHealth[];
}

export function dominantApplicability(a: WatchRow["applicability"]): Applicability {
  for (const k of ["CONFIRMED", "POSSIBLE", "UNKNOWN", "NOT_EVALUATED", "NOT_APPLICABLE"] as Applicability[]) {
    if ((a[k] ?? 0) > 0) return k;
  }
  return "NOT_EVALUATED";
}

export type Tone = "good" | "warn" | "bad" | "unknown";

export function freshnessTone(f: IngestionHealth["freshness"]): Tone {
  return f === "FRESH" ? "good" : f === "STALE" ? "warn" : "unknown";
}

export function freshnessLabel(h: IngestionHealth): string {
  switch (h.freshness) {
    case "FRESH": return "À jour";
    case "STALE": return `Périmée (> ${h.ttl_hours} h)`;
    case "NEVER_SUCCEEDED": return "Jamais réussie";
    case "DISABLED": return "Désactivée";
  }
}

export function ingestionSummary(h: IngestionHealth[] | undefined): string {
  if (!h || h.length === 0) return "Aucune source configurée.";
  const enabled = h.filter((x) => x.enabled);
  if (enabled.length === 0) return "Aucune source n'est activée : la veille n'acquiert rien (état par défaut sûr).";
  const stale = enabled.filter((x) => x.freshness !== "FRESH").length;
  return stale === 0 ? `${enabled.length} source(s) active(s), toutes à jour.` : `${enabled.length} source(s) active(s), dont ${stale} périmée(s) ou jamais réussie(s).`;
}

export function sourceModeLabel(mode: string): string {
  switch (mode) {
    case "EXPLICIT_FETCH": return "Récupération explicite";
    case "OFFLINE_IMPORT": return "Import hors ligne";
    case "STORED_CACHE_IMPORT": return "Cache existant (Cisco)";
    case "OFFLINE_ENRICHMENT": return "Enrichissement hors ligne";
    default: return mode;
  }
}

/* ------------------------------------------------------------------ criticité métier */

export const CRITICALITY_VALUES: Criticality[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];

export function criticalityLabel(v: string | null | undefined): string {
  switch (v) {
    case "CRITICAL": return "Critique";
    case "HIGH": return "Élevée";
    case "MEDIUM": return "Moyenne";
    case "LOW": return "Faible";
    default: return "Non définie";
  }
}

/** Définir une criticité demande le rôle opérateur ou administrateur ; le viewer lit seulement. */
export function canEditCriticality(role: string | null | undefined): boolean {
  return role === "operator" || role === "admin";
}

export function criticalityFormError(scopeKey: string, value: string): string | null {
  if (!scopeKey.trim()) return "Choisissez un site ou un équipement.";
  if (!CRITICALITY_VALUES.includes(value as Criticality)) return "Valeur de criticité invalide.";
  return null;
}

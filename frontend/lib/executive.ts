/**
 * Decision Intelligence (profil DSI) — types du contrat `/api/v1/executive/overview` et règles de vue PURES
 * (aucune dépendance React/Next : testables avec `node --test`, voir tests/executive.test.ts).
 */

import type { ExecutiveWatch } from "./watch.ts";

export type ExecState = "STABLE" | "WATCH" | "AT_RISK" | "CRITICAL" | "UNKNOWN";
export type RiskLevel = "LOW" | "MODERATE" | "HIGH" | "CRITICAL" | "UNKNOWN";
export type DecisionClass = "DECIDE" | "MONITOR" | "INFORM";
export type Persona = "dsi" | "it_manager" | "network_operator" | "security_auditor";

export const NO_ACTION_LABEL = "Aucune décision attendue de la Direction";
export const NOT_ENOUGH_HISTORY = "Historique insuffisant";

export interface DecisionItem {
  id: string;
  category: string;
  title: string;
  executive_summary: string | null;
  decision_class: DecisionClass;
  decision_required: boolean;
  executive_action: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  operational_impact: string | null;
  business_impact: string | null;
  business_impact_state: string;
  recommendation: string | null;
  expected_decision: string | null;
  technical_action: string | null;
  deadline: string | null;
  deadline_state: string;
  horizon: string | null;
  budget_estimate: number | null;
  budget_label: string;
  domain: string | null;
  site: string | null;
  affected_assets_count: number;
  confidence: string;
  evidence_state: string;
  freshness: string;
  source_refs: { kind: string; ref: string }[];
  related_incidents: string[];
  related_renewal_plan: string | null;
  owner: string | null;
  status: string;
  why: { facts: string[]; evidence: string[]; rule: string | null; impact: string | null; recommendation: string | null };
}

export interface RiskCard {
  state: RiskLevel;
  trend: { direction: "improving" | "stable" | "worsening" | null; state: string };
  explanation: string;
  main_driver: string | null;
  action_required: boolean;
}

export interface SiteRow {
  site: string;
  executive_state: ExecState;
  state_reasons: string[];
  trust_state: string;
  main_risk: { domain: string | null; label: string } | null;
  open_major_incident: boolean;
  renewal_exposure: { critical: number; to_replace: number };
  wan_state: string;
  executive_action: string;
  technical_action_required: boolean;
  devices_total?: number;
  devices_online?: number;
  avg_latency_ms?: number | null;
  security_score?: number | null;
}

export interface PriorityItem { id: string; label: string; decision_class: DecisionClass; site: string | null; action: string }

export interface ExecutiveOverview {
  state: ExecState;
  generated_at: string;
  freshness: string;
  kpis: Record<string, { value: number | string | null; total?: number; state?: string; label?: string; link: string }>;
  decisions: DecisionItem[];
  risks: Record<string, RiskCard>;
  priorities: { "30d": PriorityItem[]; "90d": PriorityItem[]; "365d": PriorityItem[] };
  renewal: {
    analyzed: number; to_replace: number; to_keep: number; to_confirm: number; urgent: number; under_12_months: number; planned: number;
    budget_label: string; by_site: { site: string; devices: number; to_replace: number; to_keep: number; to_confirm: number; critical: number }[];
  };
  sites: SiteRow[];
  major_incidents: { id: string; site: string; title: string; impact: string; severity: string; service: string; decision: string; technical_owner: string }[];
  cyber_exposure: {
    state: RiskLevel; reason?: string; known: number; potentially_applicable: number; confirmed_applicable: number; actionable: number;
    decision_requiring: number; critical_applicable: number; devices_concerned: number; critical_assets: number; associated_incidents: number;
    decision_required?: boolean; decision_reason?: string | null; treatment_status_state?: string;
  };
  actions: {
    in_progress: { count: number }; blocked: { count: number | null; state?: string };
    waiting_for_decision: { count: number }; completed: { count: number };
  };
  trends: Record<string, { direction: "improving" | "stable" | "worsening" | null; state: string; delta?: number }>;
  data_gaps: { source: string; reason: string }[];
  /** Veille externe projetée pour la Direction (absent d'un backend plus ancien). */
  watch?: ExecutiveWatch;
}

/* ------------------------------------------------------------------ présentation d'un état */

export type Tone = "good" | "info" | "warn" | "bad" | "unknown";

export function stateTone(s: string | null | undefined): Tone {
  switch ((s ?? "").toUpperCase()) {
    case "STABLE": case "LOW": return "good";
    case "WATCH": case "MODERATE": return "info";
    case "AT_RISK": case "HIGH": return "warn";
    case "CRITICAL": return "bad";
    default: return "unknown";            // UNKNOWN, null, tout inattendu : jamais vert
  }
}

const STATE_LABEL: Record<string, string> = {
  STABLE: "Stable", WATCH: "À surveiller", AT_RISK: "À risque", CRITICAL: "Critique", UNKNOWN: "Inconnu",
  LOW: "Faible", MODERATE: "Modéré", HIGH: "Élevé",
};
export function stateLabel(s: string | null | undefined): string {
  return STATE_LABEL[(s ?? "").toUpperCase()] ?? "Inconnu";
}

export function trendLabel(t: { direction: string | null; state: string } | string | null | undefined): string {
  if (!t) return NOT_ENOUGH_HISTORY;
  if (typeof t === "string") {
    if (t === "improving") return "En amélioration";
    if (t === "worsening") return "En dégradation";
    if (t === "stable") return "Stable";
    return NOT_ENOUGH_HISTORY;
  }
  if (t.state === "NOT_ENOUGH_HISTORY" || t.state === NOT_ENOUGH_HISTORY || !t.direction) return NOT_ENOUGH_HISTORY;
  if (t.direction === "improving") return "En amélioration";
  if (t.direction === "worsening") return "En dégradation";
  if (t.direction === "stable") return "Stable";
  return NOT_ENOUGH_HISTORY;
}

export const DECISION_CLASS_LABEL: Record<DecisionClass, string> = { DECIDE: "À décider", MONITOR: "À surveiller", INFORM: "Pour information" };

export const RISK_LABEL: Record<string, string> = {
  availability: "Disponibilité", cyber: "Cyber", technology_debt: "Dette technologique", compliance: "Conformité",
  wan_resilience: "Résilience WAN", knowledge_quality: "Qualité de connaissance",
};

/* ------------------------------------------------------------------ vue décision-first (progressive disclosure) */

export type ViewStatus = "error" | "loading" | "empty" | "ready";

export interface ExecutiveView {
  status: ViewStatus;
  /** Sections de niveau 1 dans l'ordre d'affichage : DECIDE en premier. */
  sections: string[];
  decide: DecisionItem[];
  monitor: DecisionItem[];
  inform: DecisionItem[];
  /** Niveaux 3-5 (équipements, preuves) : repliés par défaut, jamais imposés. */
  technicalDetailsOpenByDefault: false;
  message: string | null;
}

export const SECTION_ORDER = ["situation", "attention", "priorities", "risks", "renewal", "sites", "incidents", "cyber", "actions", "trends"];

export function buildExecutiveView(data: ExecutiveOverview | null | undefined, opts?: { error?: string | null; loading?: boolean }): ExecutiveView {
  const base = { technicalDetailsOpenByDefault: false as const, decide: [], monitor: [], inform: [] };
  if (opts?.error && !data) return { ...base, status: "error", sections: [], message: opts.error };
  if (!data) return { ...base, status: opts?.loading ? "loading" : "empty", sections: [], message: opts?.loading ? null : "Aucune donnée de synthèse disponible." };
  const decide = data.decisions.filter((d) => d.decision_class === "DECIDE");
  const monitor = data.decisions.filter((d) => d.decision_class === "MONITOR");
  const inform = data.decisions.filter((d) => d.decision_class === "INFORM");
  const nothing = data.decisions.length === 0 && data.sites.length === 0;
  return {
    ...base, status: nothing ? "empty" : "ready", sections: nothing ? [] : SECTION_ORDER, decide, monitor, inform,
    message: nothing ? "Aucun site ni élément de décision connu : lancez une collecte puis le pipeline d'assurance." : null,
  };
}

/** Une décision sans action de direction affiche explicitement NO_ACTION_LABEL. */
export function executiveActionLabel(d: Pick<DecisionItem, "decision_required" | "expected_decision" | "executive_action">): string {
  return d.decision_required ? (d.expected_decision || d.executive_action || "Décision requise") : NO_ACTION_LABEL;
}

/** Jamais de valeur inventée : budget/échéance absents ⇒ libellé explicite. */
export function budgetLabel(d: Pick<DecisionItem, "budget_estimate" | "budget_label">): string {
  if (d.budget_estimate != null) return String(d.budget_estimate);
  if (!d.budget_label || d.budget_label === "Budget estimate unavailable") return "Estimation budgétaire non disponible";
  return d.budget_label;
}
export function deadlineLabel(d: Pick<DecisionItem, "deadline" | "deadline_state">): string {
  return d.deadline ? d.deadline : "Échéance non définie";
}

export function kpiDisplay(k: ExecutiveOverview["kpis"][string] | undefined, unit = ""): string {
  if (!k || k.value === null || k.value === undefined) return "Inconnu";
  return `${k.value}${unit}`;
}

/* ------------------------------------------------------------------ persona (UX) — jamais un droit */

export const PERSONAS: Persona[] = ["dsi", "it_manager", "network_operator", "security_auditor"];
export const PERSONA_LABEL: Record<Persona, string> = {
  dsi: "DSI / Direction", it_manager: "Responsable IT", network_operator: "Exploitation réseau", security_auditor: "Audit sécurité",
};

export function normalizePersona(p: string | null | undefined): Persona | null {
  return PERSONAS.includes(p as Persona) ? (p as Persona) : null;
}

export function personaHome(p: string | null | undefined): string {
  const n = normalizePersona(p);
  if (n === "dsi") return "/direction";
  if (n === "it_manager") return "/pilotage";
  if (n === "security_auditor") return "/audit";
  return "/";
}

/** Redirection d'accueil : seulement depuis "/" (un lien profond ou `/?view=tech` reste respecté) et jamais pour une persona technique. */
export function shouldRedirectHome(p: string | null | undefined, pathname: string, search = ""): boolean {
  if (pathname !== "/" || personaHome(p) === "/") return false;
  if (search && new URLSearchParams(search.startsWith("?") ? search : `?${search}`).get("view") === "tech") return false;
  return true;
}

export interface NavEntry { title: string; href: string }
export const DSI_NAV: NavEntry[] = [
  { title: "Pilotage", href: "/direction" },
  { title: "Décisions", href: "/direction#decisions" },
  { title: "Risques", href: "/direction#risks" },
  { title: "Renouvellement", href: "/direction#renewal" },
  { title: "Sites", href: "/direction#sites" },
  { title: "Criticité métier", href: "/criticite" },
  { title: "Veille externe", href: "/veille" },
  { title: "Rapports", href: "/rapports" },
];
export const DSI_TECHNICAL_ENTRY: NavEntry = { title: "Explorer les données techniques", href: "/" };
/** Entrées volontairement absentes de la navigation principale DSI. */
export const DSI_HIDDEN_FROM_MAIN_NAV = ["/ipam", "/vulnerabilites", "/conformite", "/parc", "/flux", "/alertes", "/collections"];

export function navFor(p: string | null | undefined): { main: NavEntry[]; technicalEntry: NavEntry | null } | null {
  const n = normalizePersona(p);
  return n === "dsi" ? { main: DSI_NAV, technicalEntry: DSI_TECHNICAL_ENTRY } : null;   // null = navigation technique complète (historique)
}

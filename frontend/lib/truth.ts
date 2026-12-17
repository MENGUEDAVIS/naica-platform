/**
 * Règles de vérité produit (RC2 Phase 0) — fonctions pures, sans dépendance React/Next,
 * testables avec `node --test` (voir tests/truth.test.ts).
 */

/* ------------------------------------------------------------------ */
/* GAP-003 — verrou d'exécution live                                    */
/* ------------------------------------------------------------------ */

export interface EditCapabilities {
  live_config_apply_enabled: boolean;
  locked: boolean;
  lock_code?: string | null;
  dry_run_available: boolean;
  reason?: string | null;
  phase_b_requires_explicit_approval: boolean;
  approved_change_required?: boolean;
}

/** Application directe depuis la fiche équipement : interdite tant qu'une demande approuvée est exigée (inconnu = exigée). */
export function directApplyNeedsChange(cap: EditCapabilities | null): boolean {
  return cap?.approved_change_required !== false;
}

export const LIVE_APPLY_LOCK_MESSAGE =
  "Application live verrouillée — seul le dry-run est disponible. L'activation (Phase B) requiert une autorisation opérationnelle explicite.";

/** Fail-closed : capacité inconnue (non chargée, erreur réseau) = verrouillé. */
export function isLiveApplyLocked(cap: EditCapabilities | null | undefined): boolean {
  if (!cap) return true;
  return cap.live_config_apply_enabled !== true || cap.locked === true;
}

/* ------------------------------------------------------------------ */
/* GAP-001 — joignabilité tri-état                                      */
/* ------------------------------------------------------------------ */

export type ReachabilityStatus =
  | "online_reachable"
  | "online_unreachable"
  | "online_console_unknown"
  | "offline"
  | "unknown"
  | "unmanaged"
  | string
  | null
  | undefined;

export type ReachabilityTone = "good" | "warn" | "bad" | "unknown";

export interface ReachabilityView {
  tone: ReachabilityTone;
  label: string;
}

/**
 * Seul « online_reachable » MESURÉ et FRAIS est vert. Inconnu / non mesuré / périmé ne le sont jamais.
 * `freshness` vient de l'API (fresh | stale | unknown) ; absent = on ne présume pas la fraîcheur.
 */
export function reachabilityView(status: ReachabilityStatus, freshness?: string | null): ReachabilityView {
  switch (status) {
    case "offline":
      return { tone: "bad", label: freshness === "stale" ? "Hors ligne · mesure périmée" : "Hors ligne" };
    case "online_unreachable":
      return { tone: "warn", label: "En ligne · console injoignable" };
    case "online_console_unknown":
      return { tone: "warn", label: "En ligne · console non vérifiée" };
    case "online_reachable":
      if (freshness === "stale") return { tone: "warn", label: "Joignable · mesure périmée" };
      if (freshness === "fresh") return { tone: "good", label: "Joignable" };
      return { tone: "warn", label: "Joignable · fraîcheur inconnue" };
    default:
      if (freshness === "stale") return { tone: "unknown", label: "Inconnu · mesure périmée" };
      return { tone: "unknown", label: "Inconnu · jamais mesuré" };
  }
}

/** « 3 h », « 2 j » — ou « jamais » : aucun horodatage n'est inventé. */
export function formatAge(ageSeconds: number | null | undefined): string {
  if (ageSeconds === null || ageSeconds === undefined || Number.isNaN(ageSeconds)) return "jamais mesuré";
  if (ageSeconds < 90) return "à l'instant";
  const m = Math.round(ageSeconds / 60);
  if (m < 90) return `il y a ${m} min`;
  const h = Math.round(ageSeconds / 3600);
  if (h < 48) return `il y a ${h} h`;
  return `il y a ${Math.round(ageSeconds / 86400)} j`;
}

/* ------------------------------------------------------------------ */
/* GAP-005 — ancrage des réponses IA                                    */
/* ------------------------------------------------------------------ */

export type GroundingState =
  | "DETERMINISTIC"
  | "GROUNDED"
  | "PARTIALLY_GROUNDED"
  | "UNGROUNDED"
  | "GROUNDING_NOT_VERIFIED";

export const AI_DISCLAIMER = "Analyse générée par IA — informative, non autoritaire";

export interface GroundingView {
  badge: string;
  tone: "neutral" | "info" | "warn";
  ai: boolean;
}

/** « Ancre base » n'est affiché que pour GROUNDED (ancrage réellement validé), jamais par défaut. */
export function groundingView(state: GroundingState | string | null | undefined): GroundingView {
  switch (state) {
    case "DETERMINISTIC":
      return { badge: "Réponse déterministe (base NAICA)", tone: "neutral", ai: false };
    case "GROUNDED":
      return { badge: "Ancre base (vérifié)", tone: "info", ai: true };
    case "PARTIALLY_GROUNDED":
      return { badge: "Partiellement ancré", tone: "warn", ai: true };
    case "UNGROUNDED":
      return { badge: "Non ancré", tone: "warn", ai: true };
    default:
      return { badge: "Généré par IA — ancrage non vérifié", tone: "warn", ai: true };
  }
}

/* ------------------------------------------------------------------ */
/* Frontière de données IA — local ou distant                           */
/* ------------------------------------------------------------------ */

const LOCAL_HOSTS = new Set(["localhost", "host.docker.internal", "ollama", "gateway.docker.internal"]);

/** Miroir de naica.llm_client._is_local_host : hôte local / LAN (loopback, RFC1918, .local/.lan/.internal). */
export function isLocalAiHost(host: string): boolean {
  const h = (host || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (LOCAL_HOSTS.has(h) || h.endsWith(".local") || h.endsWith(".lan") || h.endsWith(".internal")) return true;
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
  }
  return h === "::1";
}

/** « remote » si les prompts quittent le réseau local (ex. https://ollama.com), sinon « local ». */
export function aiProviderMode(baseUrl: string | null | undefined): "local" | "remote" {
  const raw = (baseUrl || "").trim() || "http://localhost:11434";
  try {
    const url = new URL(raw.includes("://") ? raw : `http://${raw}`);
    return isLocalAiHost(url.hostname) ? "local" : "remote";
  } catch {
    return "remote"; // illisible : on ne prétend jamais « local »
  }
}

/* ------------------------------------------------------------------ */
/* Billetterie — message de résultat honnête                            */
/* ------------------------------------------------------------------ */

export interface TicketOutcomeInput {
  ok?: boolean;
  created_new?: boolean;
  delivery_state?: string;
  failure_reason?: string | null;
  message?: string;
  ticket?: { id?: string; delivery_mode?: string | null } | null;
}

/** Jamais « transmis » si la livraison a échoué ; un ticket existant n'est pas présenté comme créé. */
export function ticketOutcome(res: TicketOutcomeInput): { tone: "success" | "info" | "error"; text: string } {
  const ref = res.ticket?.id ? ` (réf. locale ${res.ticket.id})` : "";
  if (res.created_new === false) return { tone: "info", text: `Un ticket existe déjà${ref} : aucun nouveau courriel envoyé.` };
  switch (res.delivery_state) {
    case "SENT":
      return res.ticket?.delivery_mode === "mock"
        ? { tone: "info", text: `Livraison simulée (mode mock du déploiement)${ref}.` }
        : { tone: "success", text: `Courriel remis au collecteur Helpdesk${ref}. Aucun numéro GLPI n'est renvoyé.` };
    case "FAILED":
      return { tone: "error", text: `Ticket enregistré mais livraison ÉCHOUÉE${ref} : ${res.failure_reason || "motif inconnu"}. Vous pouvez relancer l'envoi.` };
    case "PENDING":
    case "SENDING":
      return { tone: "info", text: `Ticket enregistré${ref} ; livraison en cours.` };
    default:
      return { tone: "error", text: res.message || "Résultat de ticket inconnu." };
  }
}

export function ticketDeliveryLabel(state?: string | null, mode?: string | null): string {
  if (state === "SENT") return mode === "mock" ? "Livraison simulée" : "Transmis au collecteur";
  if (state === "FAILED") return "Livraison échouée";
  if (state === "SENDING") return "Envoi en cours";
  return "En file d'envoi";
}

export function ticketLifecycleLabel(status?: string | null): string {
  switch (status) {
    case "RECOVERY_OBSERVED": return "Rétablissement observé (local)";
    case "RESOLVED_LOCALLY": return "Résolu localement (GLPI non modifié)";
    case "CLOSED": return "Clos (local)";
    default: return "Ouvert";
  }
}

/** Message d'erreur lisible pour un échec de requête de ticket (403 / 422 / 409 / 404 / autre). */
export function ticketRequestErrorMessage(err: string): string {
  if (err.includes("→ 403")) return "Droits insuffisants : le rôle opérateur est requis pour créer un ticket.";
  if (err.includes("→ 422")) return "Aucun destinataire de ticket configuré : contactez un administrateur.";
  if (err.includes("→ 409")) return "La billetterie est désactivée sur ce déploiement.";
  if (err.includes("→ 404")) return "Élément introuvable.";
  return `Erreur lors de l'opération sur le ticket : ${err}`;
}

/* ------------------------------------------------------------------ */
/* Niveaux de confiance de site (Trust / Coverage UX)                 */
/* ------------------------------------------------------------------ */

export type SiteTrustLevel = "AUTHORITATIVE" | "PARTIAL" | "LIMITED" | "UNKNOWN" | string;

export interface TrustStateDetail {
  level: string;
  label: string;
  tone: "good" | "warn" | "unknown";
  badgeClass: string;
  description: string;
  caveatAlerts: boolean;
  alertWarningMessage?: string;
}

export function trustStateDetails(level?: SiteTrustLevel | null): TrustStateDetail {
  const norm = (level || "").toUpperCase();
  switch (norm) {
    case "AUTHORITATIVE":
      return {
        level: "AUTHORITATIVE",
        label: "Autoritaire (découverte complète et fraîche)",
        tone: "good",
        badgeClass: "bg-emerald-500/15 text-emerald-700 border-emerald-500/30 dark:text-emerald-400",
        description: "Découverte réseau complète et récente : structure validée, aucune liaison de cœur obsolète.",
        caveatAlerts: false,
      };
    case "PARTIAL":
      return {
        level: "PARTIAL",
        label: "Partielle (données anciennes ou écarts)",
        tone: "warn",
        badgeClass: "bg-amber-500/15 text-amber-700 border-amber-500/30 dark:text-amber-400",
        description: "Topologie exploitable mais reposant sur des observations anciennes (> 48h) ou des écarts structurels.",
        caveatAlerts: false,
      };
    case "LIMITED":
      return {
        level: "LIMITED",
        label: "Restreinte (faible visibilité)",
        tone: "warn",
        badgeClass: "bg-blue-500/15 text-blue-700 border-blue-500/30 dark:text-blue-400",
        description: "Seul un sous-ensemble d'équipements est observé ; commutateurs ou VLANs non résolus.",
        caveatAlerts: true,
        alertWarningMessage: "L'absence d'alerte sur un site à connaissance restreinte n'implique PAS une infrastructure saine.",
      };
    default:
      return {
        level: "UNKNOWN",
        label: "Indéterminée (données insuffisantes)",
        tone: "unknown",
        badgeClass: "bg-muted text-muted-foreground border-border",
        description: "Données d'observation insuffisantes pour cartographier le site.",
        caveatAlerts: true,
        alertWarningMessage: "L'absence d'alerte sur un site à connaissance indéterminée n'implique PAS une infrastructure saine.",
      };
  }
}

/* ------------------------------------------------------------------ */
/* Corrélation d'incidents — distinction CONFIRMED / CANDIDATE        */
/* ------------------------------------------------------------------ */

export type CorrelationLevel = "confirmed" | "candidate" | "possible" | "unknown" | string;

export interface CorrelationView {
  state: string;
  label: string;
  tone: "confirmed" | "candidate" | "possible" | "unknown";
  isConfirmed: boolean;
  confidencePercent: number | null;
}

export function correlationStateView(state?: CorrelationLevel | null, confidence?: number | null): CorrelationView {
  const norm = (state || "").toLowerCase();
  const pct = typeof confidence === "number" ? Math.round(confidence * 100) : null;
  switch (norm) {
    case "confirmed":
      return {
        state: "confirmed",
        label: pct !== null ? `Corrélation confirmée (${pct}%)` : "Corrélation confirmée",
        tone: "confirmed",
        isConfirmed: true,
        confidencePercent: pct,
      };
    case "candidate":
      return {
        state: "candidate",
        label: pct !== null ? `Corrélation candidate (${pct}%)` : "Corrélation candidate (hypothèse)",
        tone: "candidate",
        isConfirmed: false,
        confidencePercent: pct,
      };
    case "possible":
      return {
        state: "possible",
        label: pct !== null ? `Corrélation possible (${pct}%)` : "Corrélation possible",
        tone: "possible",
        isConfirmed: false,
        confidencePercent: pct,
      };
    default:
      return {
        state: "unknown",
        label: "Corrélation indéterminée",
        tone: "unknown",
        isConfirmed: false,
        confidencePercent: pct,
      };
  }
}

export function rootCauseStatement(rootCauseState?: string | null, primaryDevice?: string | null, rootCause?: string | null): {
  isConfirmed: boolean;
  text: string;
} {
  const isConf = rootCauseState === "confirmed";
  const entity = rootCause || primaryDevice || "en cours d'évaluation";
  if (isConf) {
    return {
      isConfirmed: true,
      text: `Cause racine confirmée : ${entity}`,
    };
  }
  return {
    isConfirmed: false,
    text: `Équipement principal concerné (cause racine non confirmée) : ${entity}`,
  };
}

/* ------------------------------------------------------------------ */
/* Contrôle de permissions basé sur les rôles (RBAC côté client)      */
/* ------------------------------------------------------------------ */

export type OperationAction =
  | "ack_alert"
  | "resolve_alert"
  | "suppress_alert"
  | "reopen_alert"
  | "create_ticket"
  | "retry_ticket"
  | "resolve_incident"
  | "manage_admin"
  | "apply_treatment"
  | "export_treatment";

export function canPerformAction(role: string | null | undefined, action: OperationAction): boolean {
  // Verrou de sécurité : application en direct strictement désactivée pour tous les rôles
  if (action === "apply_treatment") return false;

  const r = (role || "").toLowerCase();
  if (r === "admin") return true;
  if (r === "operator") {
    return action !== "manage_admin";
  }
  // viewer ou inconnu : lecture seule stricte
  return false;
}

/* ------------------------------------------------------------------ */
/* Fraîcheur des données & Neutralité de l'inconnu                   */
/* ------------------------------------------------------------------ */

export interface FreshnessView {
  status: "fresh" | "stale" | "unknown";
  label: string;
  tone: "good" | "warn" | "neutral";
}

export function freshnessView(freshness?: string | null): FreshnessView {
  if (freshness === "fresh") {
    return { status: "fresh", label: "Données récentes (< 48h)", tone: "good" };
  }
  if (freshness === "stale") {
    return { status: "stale", label: "Données obsolètes (> 48h)", tone: "warn" };
  }
  return { status: "unknown", label: "Fraîcheur inconnue / non mesurée", tone: "neutral" };
}

export type FreshnessSource =
  | "ping"
  | "snmp"
  | "config"
  | "fortigate_api"
  | "watch"
  | "connectors";

export type FreshnessState = "fresh" | "stale" | "unknown";

/** Seuils par défaut (en secondes) au-delà desquels une source est considérée périmée. */
export const DEFAULT_FRESHNESS_SECONDS: Record<FreshnessSource, number> = {
  ping: 600,
  snmp: 1800,
  config: 86400,
  fortigate_api: 3600,
  watch: 172800,
  connectors: 3600,
};

/**
 * Évalue la fraîcheur d'une source de données par rapport à son seuil (en secondes).
 * Règle de vérité : toute mesure absente, illisible ou de source inconnue renvoie « unknown ».
 */
export function evaluateSourceFreshness(
  source: FreshnessSource | string,
  measuredAt: string | number | Date | null | undefined,
  nowMs: number = Date.now(),
  customThresholds?: Partial<Record<string, number>> | null,
): FreshnessState {
  if (measuredAt === null || measuredAt === undefined || measuredAt === "") {
    return "unknown";
  }

  let measuredMs: number;
  if (measuredAt instanceof Date) {
    measuredMs = measuredAt.getTime();
  } else if (typeof measuredAt === "number") {
    measuredMs = measuredAt;
  } else {
    measuredMs = Date.parse(measuredAt);
  }

  if (!Number.isFinite(measuredMs) || !Number.isFinite(nowMs)) {
    return "unknown";
  }

  const customVal = customThresholds?.[source];
  const threshold =
    typeof customVal === "number" && Number.isFinite(customVal) && customVal > 0
      ? customVal
      : DEFAULT_FRESHNESS_SECONDS[source as FreshnessSource];

  if (typeof threshold !== "number" || !Number.isFinite(threshold) || threshold <= 0) {
    return "unknown";
  }

  const ageSeconds = (nowMs - measuredMs) / 1000;
  return ageSeconds <= threshold ? "fresh" : "stale";
}

/** Libellé français opérationnel pour un état de fraîcheur. */
export function freshnessLabel(state: FreshnessState | string | null | undefined): string {
  switch (state) {
    case "fresh":
      return "Données fraîches";
    case "stale":
      return "Données périmées";
    default:
      return "Fraîcheur inconnue";
  }
}

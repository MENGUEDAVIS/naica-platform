import { cn } from "@/lib/utils";

export type ProofState =
  | "AUTHORITATIVE"
  | "INFERRED"
  | "DECLARED"
  | "UNKNOWN"
  | "confirmed"
  | "inferred"
  | "declared"
  | "unknown"
  | string
  | null
  | undefined;

export type CanonicalProofState = "measured" | "inferred" | "declared" | "unknown";

export function normalizeProofState(state: ProofState): CanonicalProofState {
  const s = (state ?? "").trim().toLowerCase();
  if (s === "authoritative" || s === "confirmed" || s === "measured") return "measured";
  if (s === "inferred") return "inferred";
  if (s === "declared") return "declared";
  return "unknown";
}

const PROOF_CONFIG: Record<
  CanonicalProofState,
  { label: string; badgeClass: string; defaultTooltip: string }
> = {
  measured: {
    label: "Mesuré",
    badgeClass: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
    defaultTooltip: "Observé directement sur le réseau",
  },
  inferred: {
    label: "Déduit",
    badgeClass: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-400",
    defaultTooltip: "Déduit d'indices réseau — à vérifier",
  },
  declared: {
    label: "Déclaré",
    badgeClass: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-400",
    defaultTooltip: "Non observé sur le réseau",
  },
  unknown: {
    label: "Inconnu",
    badgeClass: "border-border bg-muted text-muted-foreground",
    defaultTooltip: "Aucune preuve collectée",
  },
};

export function proofLabel(state: ProofState): string {
  return PROOF_CONFIG[normalizeProofState(state)].label;
}

function buildProofTooltip(
  canonical: CanonicalProofState,
  opts: { source?: string | null; observedAt?: string | null; detail?: string | null; reason?: string | null }
): string {
  const cfg = PROOF_CONFIG[canonical];
  if (canonical === "measured") {
    const parts = [
      opts.source && opts.source !== "none" ? `Source : ${opts.source}` : null,
      opts.observedAt ? `Observé : ${opts.observedAt}` : null,
      opts.detail || opts.reason || null,
    ].filter(Boolean);
    return parts.length > 0 ? parts.join(" · ") : cfg.defaultTooltip;
  }
  if (canonical === "inferred") {
    const parts = [
      opts.detail || opts.reason || cfg.defaultTooltip,
      opts.source && opts.source !== "none" ? `Source : ${opts.source}` : null,
      opts.observedAt ? `Observé : ${opts.observedAt}` : null,
    ].filter(Boolean);
    return parts.join(" · ");
  }
  if (canonical === "declared") {
    const parts = [
      "Non observé sur le réseau",
      opts.source && opts.source !== "none" ? `Source : ${opts.source}` : null,
      opts.detail || opts.reason || null,
    ].filter(Boolean);
    return parts.join(" · ");
  }
  return opts.reason || opts.detail || cfg.defaultTooltip;
}

/**
 * Badge de preuve homogène NAICA :
 * - Mesuré (pastille pleine verte)
 * - Déduit (pastille contour ambre)
 * - Déclaré (pastille pointillée bleue)
 * - Inconnu (pastille grise avec « ? », jamais verte)
 */
export function ProofBadge({
  state,
  source,
  observedAt,
  detail,
  reason,
  className,
}: {
  state: ProofState;
  source?: string | null;
  observedAt?: string | null;
  detail?: string | null;
  reason?: string | null;
  className?: string;
}) {
  const canonical = normalizeProofState(state);
  const cfg = PROOF_CONFIG[canonical];
  const tooltip = buildProofTooltip(canonical, { source, observedAt, detail, reason });

  return (
    <span
      title={tooltip}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium",
        cfg.badgeClass,
        className
      )}
    >
      {canonical === "measured" && (
        <span className="size-2 shrink-0 rounded-full bg-emerald-500" aria-hidden="true" />
      )}
      {canonical === "inferred" && (
        <span className="size-2 shrink-0 rounded-full border-2 border-amber-500 bg-transparent" aria-hidden="true" />
      )}
      {canonical === "declared" && (
        <span
          className="size-2 shrink-0 rounded-full border-2 border-dashed border-sky-500 bg-sky-500/20"
          aria-hidden="true"
        />
      )}
      {canonical === "unknown" && (
        <span
          className="inline-flex size-3.5 shrink-0 items-center justify-center rounded-full bg-muted-foreground/20 text-[9px] font-bold leading-none text-muted-foreground"
          aria-hidden="true"
        >
          ?
        </span>
      )}
      <span>{cfg.label}</span>
    </span>
  );
}

/* ------------------------------------------------------------------ */
/* SiteTwoAxisBadge — sépare État du site et Niveau de connaissance   */
/* ------------------------------------------------------------------ */

const SITE_STATE_META: Record<string, { label: string; cls: string }> = {
  STABLE: {
    label: "Stable",
    cls: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
  },
  WATCH: {
    label: "À surveiller",
    cls: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-400",
  },
  AT_RISK: {
    label: "À risque",
    cls: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-400",
  },
  CRITICAL: {
    label: "Critique",
    cls: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400",
  },
  UNKNOWN: {
    label: "Inconnu",
    cls: "border-border bg-muted text-muted-foreground",
  },
};

const KNOWLEDGE_META: Record<string, { label: string; cls: string; hint: string }> = {
  AUTHORITATIVE: {
    label: "Fiable",
    cls: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
    hint: "Connaissance fiable : collecte récente et complète.",
  },
  PARTIAL: {
    label: "Partiel",
    cls: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-400",
    hint: "Connaissance partielle : données anciennes ou couverture incomplète.",
  },
  LIMITED: {
    label: "Limité",
    cls: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-400",
    hint: "Connaissance limitée : visibilité partielle, l'absence d'alerte n'implique pas un site sain.",
  },
  UNKNOWN: {
    label: "Inconnu",
    cls: "border-border bg-muted text-muted-foreground",
    hint: "Connaissance inconnue : données d'observation insuffisantes.",
  },
};

function resolveSiteState(raw?: string | null) {
  const norm = (raw ?? "").trim().toUpperCase();
  if (norm in SITE_STATE_META) return SITE_STATE_META[norm];
  if (norm === "À SURVEILLER") return SITE_STATE_META.WATCH;
  if (norm === "À RISQUE") return SITE_STATE_META.AT_RISK;
  if (norm === "CRITIQUE") return SITE_STATE_META.CRITICAL;
  return SITE_STATE_META.UNKNOWN;
}

function resolveKnowledge(raw?: string | null) {
  const norm = (raw ?? "").trim().toUpperCase();
  if (norm in KNOWLEDGE_META) return KNOWLEDGE_META[norm];
  if (norm === "FIABLE") return KNOWLEDGE_META.AUTHORITATIVE;
  if (norm === "PARTIEL" || norm === "PARTIELLE") return KNOWLEDGE_META.PARTIAL;
  if (norm === "LIMITÉ" || norm === "LIMITÉE" || norm === "RESTREINTE") return KNOWLEDGE_META.LIMITED;
  return KNOWLEDGE_META.UNKNOWN;
}

/**
 * Affiche séparément l'état opérationnel d'un site et son niveau de connaissance,
 * sans jamais les fusionner en un seul indicateur.
 */
export function SiteTwoAxisBadge({
  state,
  knowledge,
  stateReason,
  knowledgeReason,
  className,
}: {
  state?: string | null;
  knowledge?: string | null;
  stateReason?: string | null;
  knowledgeReason?: string | null;
  className?: string;
}) {
  const s = resolveSiteState(state);
  const k = resolveKnowledge(knowledge);

  return (
    <span className={cn("inline-flex flex-wrap items-center gap-1.5", className)}>
      <span
        title={stateReason ? `État : ${s.label} — ${stateReason}` : `État du site : ${s.label}`}
        className={cn("inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium", s.cls)}
      >
        <span className="sr-only">État : </span>
        {s.label}
      </span>
      <span
        title={knowledgeReason || k.hint}
        className={cn("inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium", k.cls)}
      >
        <span className="opacity-75">Connaissance :</span>
        <span>{k.label}</span>
      </span>
    </span>
  );
}

import { CheckCircle2, AlertTriangle, CircleOff, HelpCircle, Inbox, Loader2, ShieldAlert, SearchX } from "lucide-react";
import { cn } from "@/lib/utils";
import { hasRole } from "@/lib/api";
import { classifyError } from "@/lib/errors";
import { formatTimestamp, scoreBand, severityLabel } from "@/lib/format";
import { emptyStateCopy, type EmptyKind, type EmptyOptions } from "@/lib/states";
import { formatAge, reachabilityView, trustStateDetails, type ReachabilityStatus, type ReachabilityTone } from "@/lib/truth";

const SEV_CLASS: Record<string, string> = {
  CRITIQUE: "bg-red-500/10 text-red-700 dark:text-red-400 border-red-500/30",
  CRITICAL: "bg-red-500/10 text-red-700 dark:text-red-400 border-red-500/30",
  HAUTE: "bg-amber-500/10 text-amber-800 dark:text-amber-400 border-amber-500/30",
  HIGH: "bg-amber-500/10 text-amber-800 dark:text-amber-400 border-amber-500/30",
  MOYENNE: "bg-blue-500/10 text-blue-700 dark:text-blue-400 border-blue-500/30",
  MEDIUM: "bg-blue-500/10 text-blue-700 dark:text-blue-400 border-blue-500/30",
  BASSE: "bg-slate-500/10 text-slate-700 dark:text-slate-400 border-slate-500/30",
  LOW: "bg-slate-500/10 text-slate-700 dark:text-slate-400 border-slate-500/30",
  INFO: "bg-slate-500/10 text-slate-700 dark:text-slate-400 border-slate-500/30",
};

export function SeverityBadge({ severity, className }: { severity: string; className?: string }) {
  const norm = (severity || "").toUpperCase();
  const cls = SEV_CLASS[norm] ?? "bg-blue-500/10 text-blue-700 dark:text-blue-400 border-blue-500/30";
  return (
    <span
      className={cn(
        "inline-block rounded-md border px-1.5 py-0.5 text-[11px] font-medium tracking-wide",
        cls,
        className
      )}
    >
      {severityLabel(severity)}
    </span>
  );
}

export function ScorePill({ score }: { score: number | null }) {
  if (score === null || score === undefined)
    return <span className="text-xs text-muted-foreground">— <span className="sr-only">score inconnu</span></span>;
  const band = scoreBand(score);
  const tone =
    band.tone === "good"
      ? "text-emerald-700 dark:text-emerald-400"
      : band.tone === "warn"
        ? "text-amber-800 dark:text-amber-400"
        : "text-red-700 dark:text-red-400";
  return (
    <span className={cn("font-medium tabular-nums", tone)} title={`Score ${score} % — ${band.label}`}>
      {score}%<span className="sr-only"> ({band.label})</span>
    </span>
  );
}

const TONE_CLASS: Record<ReachabilityTone, string> = {
  good: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
  warn: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-400",
  bad: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400",
  unknown: "border-border bg-muted text-muted-foreground",
};

/**
 * Badge de joignabilité tri-état (GAP-001). Vert UNIQUEMENT pour « joignable » mesuré et frais ;
 * un équipement jamais mesuré est gris « Inconnu », jamais vert.
 * `status` (API) prime ; à défaut il est dérivé de isOnline / isReachable (null/undefined = inconnu).
 */
export function DeviceStatusBadge({
  isOnline,
  isReachable,
  status,
  freshness,
  ageSeconds,
  pingLatency,
  className,
}: {
  isOnline?: boolean | null;
  isReachable?: boolean | null;
  status?: ReachabilityStatus;
  freshness?: string | null;
  ageSeconds?: number | null;
  pingLatency?: number | null;
  className?: string;
}) {
  const derived: ReachabilityStatus =
    status ??
    (isOnline === false
      ? "offline"
      : isOnline === true && isReachable === true
        ? "online_reachable"
        : isOnline === true && isReachable === false
          ? "online_unreachable"
          : isOnline === true
            ? "online_console_unknown"
            : "unknown");
  const view = reachabilityView(derived, freshness ?? (status ? undefined : "unknown"));
  const Icon =
    view.tone === "good" ? CheckCircle2 : view.tone === "bad" ? CircleOff : view.tone === "warn" ? AlertTriangle : HelpCircle;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-medium",
        TONE_CLASS[view.tone],
        className
      )}
      title={`${view.label} — dernière observation : ${formatAge(ageSeconds)}`}
    >
      <Icon className="size-3" /> {view.label}
      {view.tone !== "unknown" && pingLatency !== undefined && pingLatency !== null && (
        <span className="font-mono text-[10px] opacity-80">· {pingLatency} ms</span>
      )}
    </span>
  );
}

export function Loading({ label = "Chargement…" }: { label?: string }) {
  return (
    <div role="status" aria-live="polite" className="flex items-center gap-2 p-6 text-sm text-muted-foreground">
      <Loader2 className="size-4 animate-spin" aria-hidden="true" /> {label}
    </div>
  );
}

const ERROR_TONE: Record<string, string> = {
  warn: "border-amber-500/30 bg-amber-500/10 text-amber-900 dark:text-amber-200",
  error: "border-red-500/30 bg-red-500/10 text-red-900 dark:text-red-200",
  neutral: "border-border bg-muted/40 text-foreground",
};

/**
 * Erreur de chargement contextuelle : 401 / 403 / 404 / indisponible / délai / configuration manquante.
 * Le détail technique (code, chemin d'API) n'est montré qu'aux administrateurs.
 */
export function ErrorBox({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const v = classifyError(error);
  const Icon = v.kind === "forbidden" || v.kind === "unauthorized" ? ShieldAlert : AlertTriangle;
  return (
    <div
      role={v.tone === "error" ? "alert" : "status"}
      className={cn("space-y-1.5 rounded-xl border p-5 text-sm", ERROR_TONE[v.tone])}
    >
      <h4 className="flex items-center gap-1.5 text-sm font-semibold">
        <Icon className="size-4" aria-hidden="true" /> {v.title}
      </h4>
      <p className="text-xs opacity-90">{v.message}</p>
      <div className="flex flex-wrap items-center gap-2 pt-1">
        {v.action === "retry" && (
          <button
            type="button"
            onClick={onRetry ?? (() => window.location.reload())}
            className="inline-flex items-center gap-1.5 rounded-md border border-current/30 bg-background px-3 py-1 text-xs font-medium text-foreground hover:bg-muted"
          >
            {onRetry ? "Réessayer" : "Réessayer (recharger la page)"}
          </button>
        )}
        {v.action === "login" && (
          <a href="/login" className="rounded-md border border-current/30 bg-background px-3 py-1 text-xs font-medium text-foreground hover:bg-muted">
            Se reconnecter
          </a>
        )}
      </div>
      {hasRole("admin") && (
        <details className="pt-1 text-[11px] opacity-80">
          <summary className="cursor-pointer">Détail technique (administrateur)</summary>
          <p className="mt-1 break-all font-mono">{v.technical}</p>
        </details>
      )}
    </div>
  );
}

const EMPTY_ICON: Record<EmptyKind, typeof Inbox> = {
  none: Inbox,
  none_yet: Inbox,
  no_data: HelpCircle,
  insufficient_knowledge: HelpCircle,
  not_applicable: Inbox,
  filtered: SearchX,
};

/** État vide : dit POURQUOI c'est vide. « Rien » n'est jamais présenté comme « tout va bien ». */
export function EmptyState({ kind, className, children, ...options }: { kind: EmptyKind; className?: string; children?: React.ReactNode } & EmptyOptions) {
  const copy = emptyStateCopy(kind, options);
  const Icon = EMPTY_ICON[kind];
  const unknownish = kind === "no_data" || kind === "insufficient_knowledge";
  return (
    <div
      role="status"
      className={cn(
        "flex flex-col items-center gap-1.5 rounded-xl border border-dashed p-6 text-center",
        unknownish ? "border-amber-500/30 bg-amber-500/5" : "border-border bg-muted/20",
        className,
      )}
    >
      <Icon className="size-5 text-muted-foreground" aria-hidden="true" />
      <p className="text-sm font-medium">{copy.title}</p>
      <p className="max-w-md text-xs text-muted-foreground">{copy.message}</p>
      {children}
    </div>
  );
}

/** Horodatage normalisé « AAAA-MM-JJ HH:MM » (valeur brute en info-bulle, balise <time> si parsable). */
export function Timestamp({ value, className }: { value: string | null | undefined; className?: string }) {
  if (!value) return <span className={cn("text-muted-foreground", className)}>—</span>;
  return (
    <time dateTime={String(value).replace(" ", "T")} title={String(value)} className={cn("tabular-nums", className)}>
      {formatTimestamp(value)}
    </time>
  );
}

const TRUST_SHORT: Record<string, string> = {
  AUTHORITATIVE: "Fiable",
  PARTIAL: "Partiel",
  LIMITED: "Limité",
  UNKNOWN: "Inconnu",
};

export { ProofBadge, SiteTwoAxisBadge, proofLabel, normalizeProofState } from "./proof-badge";
export { StandardEmptyState } from "./empty-state";

/** Badge de confiance de site unique (texte + icône : la couleur n'est jamais le seul signal). */
export function TrustBadge({ level, reason, className }: { level?: string | null; reason?: string | null; className?: string }) {
  const d = trustStateDetails(level);
  const Icon = d.tone === "good" ? CheckCircle2 : d.tone === "warn" ? AlertTriangle : HelpCircle;
  return (
    <span
      title={reason || d.description}
      className={cn("inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold", d.badgeClass, className)}
    >
      <Icon className="size-3" aria-hidden="true" />
      <span className="sr-only">Confiance du site : </span>
      {TRUST_SHORT[d.level] ?? d.level}
    </span>
  );
}

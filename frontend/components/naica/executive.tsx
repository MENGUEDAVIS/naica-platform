"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { useRouter, usePathname } from "next/navigation";
import { useApiGet } from "@/hooks/use-api";
import { getPersona, getAccess } from "@/lib/api";
import { type Access, canSee } from "@/lib/access";
import { cn } from "@/lib/utils";
import { severityLabel } from "@/lib/format";
import { WatchSignalsBlock } from "@/components/naica/watch-signals";
import { ProofBadge, SiteTwoAxisBadge } from "@/components/naica/proof-badge";
import {
  type ExecutiveOverview, type DecisionItem, type ExecState, type SiteRow, type Tone, DECISION_CLASS_LABEL, RISK_LABEL,
  buildExecutiveView, budgetLabel, deadlineLabel, executiveActionLabel, kpiDisplay,
  personaHome, shouldRedirectHome, stateLabel, stateTone, trendLabel, NO_ACTION_LABEL,
} from "@/lib/executive";

const NO_ACTION_FR = "Aucune action de direction requise";

function formatExecutiveAction(raw: string): string {
  const norm = raw.trim().toUpperCase();
  if (raw === NO_ACTION_LABEL || norm === "NO EXECUTIVE ACTION REQUIRED") {
    return NO_ACTION_FR;
  }
  return raw;
}

function formatBudget(d: Pick<DecisionItem, "budget_estimate" | "budget_label">): string {
  const b = budgetLabel(d);
  return b === "Budget estimate unavailable" ? "Estimation budgétaire non disponible" : b;
}

function formatFreshness(f: string | null | undefined): string {
  if (f === "fresh") return "fraîche";
  if (f === "stale") return "à rafraîchir";
  return "inconnue";
}

function formatWanState(s: string | null | undefined): string {
  const norm = (s ?? "").toUpperCase();
  if (norm === "UP" || norm === "NOMINAL" || norm === "STABLE" || norm === "OK") return "Actif";
  if (norm === "DEGRADED" || norm === "AT_RISK" || norm === "WATCH") return "Dégradé";
  if (norm === "DOWN" || norm === "CRITICAL") return "Indisponible";
  return "Inconnu";
}

function formatTrendLabel(t: { direction: string | null; state: string } | null | undefined): string {
  const raw = trendLabel(t);
  if (raw === "NOT_ENOUGH_HISTORY") return "Historique insuffisant";
  if (raw === "improving" || raw === "↑ en amélioration") return "↑ En amélioration";
  if (raw === "worsening" || raw === "↓ en dégradation") return "↓ En dégradation";
  if (raw === "stable" || raw === "→ stable") return "→ Stable";
  return raw;
}

/* Redirection d'accueil par persona : seulement depuis « / » (les liens profonds et `/?view=tech` restent respectés). */
export function PersonaRedirect() {
  const router = useRouter();
  const pathname = usePathname();
  useEffect(() => {
    const search = typeof window !== "undefined" ? window.location.search : "";
    const p = getPersona();
    if (shouldRedirectHome(p, pathname, search)) router.replace(personaHome(p));
  }, [router, pathname]);
  return null;
}

/* La couleur ne signale QUE risque / statut / tendance / action. */
const TONE: Record<Tone, string> = {
  good: "text-emerald-700 dark:text-emerald-400 border-emerald-500/25 bg-emerald-500/[0.08]",
  info: "text-sky-700 dark:text-sky-400 border-sky-500/25 bg-sky-500/[0.08]",
  warn: "text-amber-800 dark:text-amber-400 border-amber-500/25 bg-amber-500/[0.08]",
  bad: "text-red-700 dark:text-red-400 border-red-500/25 bg-red-500/[0.08]",
  unknown: "text-muted-foreground border-border bg-muted/40",
};

const TONE_DOT: Record<Tone, string> = {
  good: "bg-emerald-500",
  info: "bg-sky-500",
  warn: "bg-amber-500",
  bad: "bg-red-500",
  unknown: "bg-muted-foreground/50",
};

function StateChip({ state }: { state: string | null | undefined }) {
  const tone = stateTone(state);
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-medium", TONE[tone])}>
      <span className={cn("size-1.5 shrink-0 rounded-full", TONE_DOT[tone])} aria-hidden="true" />
      {stateLabel(state)}
    </span>
  );
}

function Section({ id, title, hint, children }: { id: string; title: string; hint?: string; children: React.ReactNode }) {
  return (
    <section id={id} aria-labelledby={`${id}-t`} className="scroll-mt-4 space-y-3">
      <div className="space-y-0.5">
        <h2 id={`${id}-t`} className="text-[13px] font-semibold tracking-tight text-foreground">{title}</h2>
        {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
      </div>
      {children}
    </section>
  );
}

type ExecutiveTab = "synthese" | "decisions" | "risks" | "renewal" | "sites";

function tabFromHash(rawHash: string): ExecutiveTab {
  const clean = rawHash.replace(/^#/, "").trim().toLowerCase();
  if (clean === "decisions" || clean === "actions") return "decisions";
  if (clean === "risks" || clean === "cyber" || clean === "incidents" || clean === "trends") return "risks";
  if (clean === "renewal") return "renewal";
  if (clean === "sites") return "sites";
  return "synthese";
}

function hashForTab(tab: ExecutiveTab): string {
  return tab === "synthese" ? "" : `#${tab}`;
}

function fallbackTabForHref(href: string, explicitFallback?: ExecutiveTab): ExecutiveTab {
  if (explicitFallback) return explicitFallback;
  const base = "/" + (href.replace(/#.*$/, "").split("/")[1] ?? "");
  if (base === "/sites") return "sites";
  if (base === "/cycle-de-vie") return "renewal";
  if (
    base === "/incidents" ||
    base === "/vulnerabilites" ||
    base === "/conformite" ||
    base === "/standards" ||
    base === "/wan"
  ) {
    return "risks";
  }
  return "decisions";
}

function resolveExecutiveHref(
  href: string,
  access: Access | null,
  fallbackTab?: ExecutiveTab,
): { href: string; tab: ExecutiveTab | null } {
  if (href.startsWith("/direction")) {
    const hashIndex = href.indexOf("#");
    const targetTab = hashIndex >= 0 ? tabFromHash(href.slice(hashIndex)) : "synthese";
    return { href: `/direction${hashForTab(targetTab)}`, tab: targetTab };
  }
  if (canSee(access, href)) {
    return { href, tab: null };
  }
  const targetTab = fallbackTabForHref(href, fallbackTab);
  return { href: `/direction${hashForTab(targetTab)}`, tab: targetTab };
}

function SafeLink({
  href,
  fallbackTab,
  access,
  onSelectTab,
  className,
  children,
}: {
  href: string;
  fallbackTab?: ExecutiveTab;
  access: Access | null;
  onSelectTab: (tab: ExecutiveTab) => void;
  className?: string;
  children: React.ReactNode;
}) {
  const resolved = resolveExecutiveHref(href, access, fallbackTab);
  const handleClick = (e: React.MouseEvent<HTMLAnchorElement>) => {
    if (resolved.tab) {
      e.preventDefault();
      onSelectTab(resolved.tab);
    }
  };
  return (
    <Link href={resolved.href} onClick={handleClick} className={className}>
      {children}
    </Link>
  );
}

function Kpi({
  label,
  value,
  href,
  tone,
  caveat,
  fallbackTab,
  access,
  onSelectTab,
}: {
  label: string;
  value: string;
  href: string;
  tone?: Tone;
  caveat?: string | null;
  fallbackTab?: ExecutiveTab;
  access: Access | null;
  onSelectTab: (tab: ExecutiveTab) => void;
}) {
  return (
    <SafeLink
      href={href}
      fallbackTab={fallbackTab}
      access={access}
      onSelectTab={onSelectTab}
      className="group rounded-lg border border-border bg-card px-3.5 py-3 transition-colors hover:border-foreground/20 hover:bg-muted/20"
    >
      <p className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">{label}</p>
      <p
        className={cn(
          "mt-1 text-xl font-semibold tracking-tight tabular-nums",
          tone && tone !== "unknown"
            ? TONE[tone].split(" ")[0]
            : tone === "unknown"
              ? "text-muted-foreground"
              : "text-foreground",
        )}
      >
        {value}
      </p>
      {caveat && <p className="mt-1 text-[10px] leading-tight text-amber-700 dark:text-amber-400">{caveat}</p>}
    </SafeLink>
  );
}

function DecisionCard({
  d,
  access,
  onSelectTab,
}: {
  d: DecisionItem;
  access: Access | null;
  onSelectTab: (tab: ExecutiveTab) => void;
}) {
  const sevTone: Tone = stateTone(d.severity === "MEDIUM" ? "MODERATE" : d.severity === "INFO" ? "UNKNOWN" : d.severity);
  return (
    <article
      className="flex flex-col justify-between rounded-lg border border-border bg-card p-3.5 transition-colors hover:border-foreground/15"
      data-decision-class={d.decision_class}
    >
      <div>
        <div className="mb-2 flex items-start justify-between gap-2">
          <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[11px] text-muted-foreground">
            <span className="font-medium text-foreground/80">{DECISION_CLASS_LABEL[d.decision_class]}</span>
            {d.site && <span>· {d.site}</span>}
            {d.horizon && <span>· Horizon : {d.horizon}</span>}
          </div>
          <span className={cn("inline-flex shrink-0 items-center gap-1.5 rounded-md border px-1.5 py-0.5 text-[11px] font-medium", TONE[sevTone])}>
            <span className={cn("size-1.5 rounded-full", TONE_DOT[sevTone])} aria-hidden="true" />
            {severityLabel(d.severity)}
          </span>
        </div>

        <h3 className="text-[13px] font-semibold leading-snug tracking-tight text-foreground">{d.title}</h3>
        {d.executive_summary && <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{d.executive_summary}</p>}
        {d.operational_impact && (
          <p className="mt-1.5 text-xs leading-relaxed text-foreground/90">
            <span className="text-muted-foreground">Impact potentiel : </span>
            {d.operational_impact}
          </p>
        )}
        {d.recommendation && (
          <p className="mt-1 text-xs leading-relaxed text-foreground/90">
            <span className="text-muted-foreground">Recommandation : </span>
            {d.recommendation}
          </p>
        )}
      </div>

      <div className="mt-3 border-t border-border/60 pt-2.5">
        <p className={cn("text-xs font-medium", d.decision_required ? "text-foreground" : "text-muted-foreground")}>
          {d.decision_required ? `Décision attendue : ${formatExecutiveAction(executiveActionLabel(d))}` : NO_ACTION_FR}
          {!d.decision_required && d.technical_action ? ` — action technique : ${d.technical_action}` : ""}
        </p>
        <p className="mt-0.5 text-[11px] tabular-nums text-muted-foreground">{formatBudget(d)} · {deadlineLabel(d)}</p>

        {/* Niveau 5 : preuve technique, repliée par défaut */}
        <details className="mt-2">
          <summary className="cursor-pointer select-none text-xs font-medium text-muted-foreground transition-colors hover:text-foreground">
            Pourquoi NAICA me montre cela ?
          </summary>
          <dl className="mt-2 space-y-1.5 rounded-md border border-border/60 bg-muted/20 p-2.5 text-xs">
            <div><dt className="font-medium text-foreground">Faits</dt><dd className="text-muted-foreground">{d.why.facts.length ? d.why.facts.map((f, i) => <span key={i} className="block">• {f}</span>) : "—"}</dd></div>
            <div><dt className="font-medium text-foreground">Preuves</dt><dd className="text-muted-foreground">{d.why.evidence.length ? d.why.evidence.map((f, i) => <span key={i} className="block">• {f}</span>) : "—"}</dd></div>
            <div><dt className="font-medium text-foreground">Règle</dt><dd className="text-muted-foreground">{d.why.rule ?? "—"}</dd></div>
            <div><dt className="font-medium text-foreground">Impact</dt><dd className="text-muted-foreground">{d.why.impact ?? "—"}</dd></div>
            <div><dt className="font-medium text-foreground">Recommandation</dt><dd className="text-muted-foreground">{d.why.recommendation ?? "—"}</dd></div>
            <div>
              <dt className="font-medium text-foreground">Fiabilité</dt>
              <dd className="mt-0.5 flex flex-wrap items-center gap-1.5 text-muted-foreground">
                <ProofBadge state={d.evidence_state} />
                <span>· confiance {stateLabel(d.confidence)}</span>
                <span>· fraîcheur {formatFreshness(d.freshness)}</span>
              </dd>
            </div>
          </dl>
        </details>

        {d.related_renewal_plan && (
          <SafeLink
            href="/cycle-de-vie"
            fallbackTab="renewal"
            access={access}
            onSelectTab={onSelectTab}
            className="mt-2 inline-block text-xs font-medium text-primary hover:underline"
          >
            Voir le plan →
          </SafeLink>
        )}
      </div>
    </article>
  );
}

const SITE_STATE_DOT: Record<ExecState, string> = {
  STABLE: "bg-emerald-500",
  WATCH: "bg-amber-500",
  AT_RISK: "bg-amber-500",
  CRITICAL: "bg-rose-500",
  UNKNOWN: "bg-muted-foreground/50",
};

function securityBarColor(score: number): string {
  if (score >= 80) return "bg-emerald-500/80";
  if (score >= 60) return "bg-amber-500/80";
  return "bg-rose-500/80";
}

function wanPillTone(s: string | null | undefined): { pill: string; dot: string } {
  const norm = (s ?? "").toUpperCase();
  if (norm === "UP" || norm === "NOMINAL" || norm === "STABLE" || norm === "OK") {
    return {
      pill: "border-emerald-500/20 bg-emerald-500/[0.06] text-emerald-700 dark:text-emerald-400",
      dot: "bg-emerald-500",
    };
  }
  if (norm === "DEGRADED" || norm === "AT_RISK" || norm === "WATCH") {
    return {
      pill: "border-amber-500/25 bg-amber-500/[0.06] text-amber-800 dark:text-amber-400",
      dot: "bg-amber-500",
    };
  }
  if (norm === "DOWN" || norm === "CRITICAL") {
    return {
      pill: "border-rose-500/25 bg-rose-500/[0.06] text-rose-700 dark:text-rose-400",
      dot: "bg-rose-500",
    };
  }
  return {
    pill: "border-border bg-muted/40 text-muted-foreground",
    dot: "bg-muted-foreground/50",
  };
}

function ExecutiveSiteCard({
  s,
  access,
  onSelectTab,
}: {
  s: SiteRow;
  access: Access | null;
  onSelectTab: (tab: ExecutiveTab) => void;
}) {
  const dotColor = SITE_STATE_DOT[s.executive_state] ?? SITE_STATE_DOT.UNKNOWN;
  const wanTone = wanPillTone(s.wan_state);
  const score = typeof s.security_score === "number" ? Math.max(0, Math.min(100, Math.round(s.security_score))) : null;

  return (
    <SafeLink
      href={`/sites/${encodeURIComponent(s.site)}`}
      fallbackTab="sites"
      access={access}
      onSelectTab={onSelectTab}
      className="group flex flex-col justify-between overflow-hidden rounded-lg border border-border bg-card transition-colors hover:border-foreground/20"
    >
      <div>
        {/* En-tête compact monochrome + statut */}
        <div className="flex items-center justify-between gap-2 px-3.5 py-3">
          <div className="flex min-w-0 items-center gap-2">
            <span className={cn("size-2 shrink-0 rounded-full", dotColor)} aria-hidden="true" />
            <h3 className="truncate text-[13px] font-semibold tracking-tight text-foreground">{s.site}</h3>
          </div>
          <div className="shrink-0">
            <SiteTwoAxisBadge state={s.executive_state} knowledge={s.trust_state} />
          </div>
        </div>

        {/* Bandeau horizontal 3 métriques (surface bi-ton calme) */}
        <div className="grid grid-cols-3 divide-x divide-border/60 border-t border-border/60 bg-muted/25">
          <div className="px-3 py-2.5">
            <p className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">Équipements</p>
            <p className="mt-1 text-[13px] font-semibold tabular-nums text-foreground">
              {s.devices_online ?? "—"} <span className="font-normal text-muted-foreground">/ {s.devices_total ?? "—"}</span>
            </p>
          </div>

          <div className="px-3 py-2.5">
            <p className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">Latence moy.</p>
            <p className={cn("mt-1 text-[13px] tabular-nums", s.avg_latency_ms != null ? "font-semibold text-foreground" : "font-medium text-muted-foreground")}>
              {s.avg_latency_ms != null ? `${s.avg_latency_ms} ms` : "Inconnue"}
            </p>
          </div>

          <div className="px-3 py-2.5">
            <p className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">Conformité</p>
            <p className={cn("mt-1 text-[13px] tabular-nums", score != null ? "font-semibold text-foreground" : "font-medium text-muted-foreground")}>
              {score != null ? `${score} %` : "Non évaluée"}
            </p>
            {score != null && (
              <div className="mt-1 h-1 w-full overflow-hidden rounded-full bg-border/60">
                <div className={cn("h-full rounded-full", securityBarColor(score))} style={{ width: `${score}%` }} />
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Bandeau opérationnel + pied d'action */}
      <div className="space-y-2 border-t border-border/60 px-3.5 py-2.5">
        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className={cn("inline-flex items-center gap-1.5 rounded-md border px-1.5 py-0.5 font-medium", wanTone.pill)}>
            <span className={cn("size-1.5 rounded-full", wanTone.dot)} aria-hidden="true" />
            WAN : {formatWanState(s.wan_state)}
          </span>
          {s.open_major_incident && (
            <span className="inline-flex items-center rounded-md border border-rose-500/25 bg-rose-500/[0.06] px-1.5 py-0.5 font-medium text-rose-700 dark:text-rose-400">
              Incident majeur
            </span>
          )}
          {s.renewal_exposure.critical > 0 && (
            <span className="inline-flex items-center rounded-md border border-amber-500/25 bg-amber-500/[0.06] px-1.5 py-0.5 font-medium text-amber-800 dark:text-amber-400">
              {s.renewal_exposure.critical} renouv. critique{s.renewal_exposure.critical > 1 ? "s" : ""}
            </span>
          )}
        </div>

        {s.main_risk && (
          <p className="truncate text-xs text-muted-foreground" title={s.main_risk.label}>
            <span className="font-medium text-foreground/80">Risque :</span> {s.main_risk.label}
          </p>
        )}

        <div className="flex items-center justify-between gap-2 border-t border-border/50 pt-2 text-[11px]">
          <span className="truncate text-muted-foreground" title={formatExecutiveAction(s.executive_action)}>
            {formatExecutiveAction(s.executive_action)}
          </span>
          <span className="shrink-0 font-medium text-muted-foreground transition-colors group-hover:text-foreground">
            Voir la fiche →
          </span>
        </div>
      </div>
    </SafeLink>
  );
}

function PriorityColumn({ label, items }: { label: string; items: ExecutiveOverview["priorities"]["30d"] }) {
  return (
    <div className="rounded-lg border border-border bg-card p-3.5">
      <div className="mb-2.5 flex items-center justify-between border-b border-border/60 pb-2">
        <h3 className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">{label}</h3>
        <span className="text-[11px] font-medium tabular-nums text-muted-foreground">{items.length}</span>
      </div>
      {items.length === 0 ? (
        <p className="text-xs text-muted-foreground">Rien d&apos;identifié.</p>
      ) : (
        <ul className="divide-y divide-border/50 text-xs">
          {items.map((p) => (
            <li key={p.id} className="py-2 first:pt-0 last:pb-0">
              <span className="font-medium text-foreground">{p.label}</span>
              <span className="mt-0.5 block text-[11px] text-muted-foreground">{p.action}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function ExecutiveContent() {
  const { data, error, loading, refresh } = useApiGet<ExecutiveOverview>("/api/v1/executive/overview");
  const [activeTab, setActiveTab] = useState<ExecutiveTab>("synthese");
  const [access, setAccess] = useState<Access | null>(null);
  const [canSeeTech, setCanSeeTech] = useState(false);
  const view = buildExecutiveView(data, { error, loading });

  useEffect(() => {
    const a = getAccess();
    setAccess(a);
    setCanSeeTech(canSee(a, "/"));
    if (typeof window === "undefined") return;
    setActiveTab(tabFromHash(window.location.hash));
    const onHashChange = () => {
      setActiveTab(tabFromHash(window.location.hash));
    };
    const onDsiHash = (e: Event) => {
      const detail = (e as CustomEvent<string>).detail;
      setActiveTab(tabFromHash(typeof detail === "string" ? detail : window.location.hash));
    };
    window.addEventListener("hashchange", onHashChange);
    window.addEventListener("naica:dsi-hash", onDsiHash);
    return () => {
      window.removeEventListener("hashchange", onHashChange);
      window.removeEventListener("naica:dsi-hash", onDsiHash);
    };
  }, []);

  function selectTab(tab: ExecutiveTab) {
    setActiveTab(tab);
    if (typeof window !== "undefined") {
      const nextHash = hashForTab(tab);
      const nextUrl = `/direction${nextHash}`;
      if (window.location.pathname + window.location.hash !== nextUrl) {
        window.history.replaceState(null, "", nextUrl);
      }
      window.dispatchEvent(new CustomEvent("naica:dsi-hash", { detail: nextHash }));
    }
  }

  if (view.status === "loading") return <p role="status" className="p-6 text-sm text-muted-foreground">Synthèse en cours de chargement…</p>;
  if (view.status === "error")
    return (
      <div role="alert" className="m-6 rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-sm">
        <p className="font-medium">La synthèse de direction n&apos;a pas pu être chargée.</p>
        <p className="mt-1 text-xs text-muted-foreground">{view.message}</p>
        <button onClick={() => void refresh(true).catch(() => undefined)} className="mt-3 rounded-md border px-3 py-1 text-xs hover:bg-muted">Réessayer</button>
      </div>
    );
  if (view.status === "empty" || !data)
    return <p className="p-6 text-sm text-muted-foreground">{view.message}</p>;

  const k = data.kpis;
  const orderedDecisions = [...view.decide, ...view.monitor, ...view.inform];
  const topDecisions = orderedDecisions.slice(0, 3);
  const hasGaps = data.data_gaps.length > 0;
  const cyberRaw = String(k.cyber_exposure?.value ?? "").toUpperCase();
  const complianceNum = typeof k.compliance?.value === "number" ? k.compliance.value : Number(k.compliance?.value);
  const cyberCaveat = hasGaps && cyberRaw === "LOW" ? "Périmètre partiel — ne vaut pas absence de risque" : null;
  const complianceCaveat = hasGaps && (!Number.isNaN(complianceNum) && complianceNum === 0) ? "Périmètre partiel — ne vaut pas absence de risque" : null;
  const infraCaveat = hasGaps && data.state === "STABLE" ? "Périmètre partiel / lacunes actives" : null;

  const tabs: { id: ExecutiveTab; label: string }[] = [
    { id: "synthese", label: "Synthèse" },
    { id: "decisions", label: `Décisions (${orderedDecisions.length})` },
    { id: "risks", label: "Risques" },
    { id: "renewal", label: "Renouvellement" },
    { id: "sites", label: "Sites" },
  ];

  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto max-w-7xl space-y-6 p-4 lg:p-6">
        {/* Barre d'en-tête persistante + onglets flush style Sentry */}
        <header className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
              <StateChip state={data.state} />
              <span>
                Périmètre évalué : <strong className="font-medium tabular-nums text-foreground">{data.sites.length}</strong> site(s) ·{" "}
                <strong className="font-medium tabular-nums text-foreground">{data.renewal.analyzed}</strong> équipement(s)
              </span>
              <span>
                · Fraîcheur : <strong className="font-medium text-foreground">{formatFreshness(data.freshness)}</strong>
              </span>
              <span className="tabular-nums">· {data.generated_at.replace("T", " ")}</span>
              {hasGaps && (
                <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/[0.08] px-2 py-0.5 text-[11px] font-medium text-amber-800 dark:text-amber-400">
                  {data.data_gaps.length} lacune(s) active(s)
                </span>
              )}
            </div>
            <div className="text-xs tabular-nums text-muted-foreground">
              {view.decide.length} à décider · {view.monitor.length} à surveiller · {view.inform.length} pour information
            </div>
          </div>

          <nav aria-label="Vues de direction" className="flex flex-wrap items-center gap-5 border-b border-border" role="tablist">
            {tabs.map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => selectTab(tab.id)}
                  className={cn(
                    "whitespace-nowrap border-b-2 py-2 text-[13px] font-medium transition-colors -mb-px",
                    active
                      ? "border-primary text-foreground"
                      : "border-transparent text-muted-foreground hover:text-foreground",
                  )}
                >
                  {tab.label}
                </button>
              );
            })}
          </nav>
        </header>

        {/* Onglet 1 : Synthèse */}
        {activeTab === "synthese" && (
          <div className="space-y-6">
            <Section id="situation" title="État global de l'infrastructure" hint={`Synthèse du ${data.generated_at.replace("T", " ")} · données ${formatFreshness(data.freshness)}`}>
              <div className="grid grid-cols-2 gap-2.5 md:grid-cols-4">
                <Kpi label="Infrastructure" value={stateLabel(data.state)} href={k.infrastructure.link} tone={stateTone(data.state)} caveat={infraCaveat} fallbackTab="risks" access={access} onSelectTab={selectTab} />
                <Kpi label="Sites nominaux" value={`${k.sites_nominal.value} / ${k.sites_nominal.total}`} href={k.sites_nominal.link} fallbackTab="sites" access={access} onSelectTab={selectTab} />
                <Kpi label="Incidents majeurs" value={String(k.major_incidents.value)} href={k.major_incidents.link} tone={Number(k.major_incidents.value) > 0 ? "warn" : undefined} fallbackTab="risks" access={access} onSelectTab={selectTab} />
                <Kpi label="Décisions requises" value={String(k.decisions_required.value)} href={k.decisions_required.link} tone={Number(k.decisions_required.value) > 0 ? "warn" : undefined} fallbackTab="decisions" access={access} onSelectTab={selectTab} />
                <Kpi label="Exposition cyber" value={stateLabel(String(k.cyber_exposure.value))} href={k.cyber_exposure.link} tone={hasGaps && cyberRaw === "LOW" ? "warn" : stateTone(String(k.cyber_exposure.value))} caveat={cyberCaveat} fallbackTab="risks" access={access} onSelectTab={selectTab} />
                <Kpi label="Dette technologique" value={stateLabel(String(k.technology_debt.value))} href={k.technology_debt.link} tone={stateTone(String(k.technology_debt.value))} fallbackTab="renewal" access={access} onSelectTab={selectTab} />
                <Kpi label="Liens WAN actifs" value={kpiDisplay(k.wan_links_up, " %")} href={k.wan_links_up.link} fallbackTab="sites" access={access} onSelectTab={selectTab} />
                <Kpi label="Conformité" value={kpiDisplay(k.compliance, " %")} href={k.compliance.link} caveat={complianceCaveat} fallbackTab="risks" access={access} onSelectTab={selectTab} />
              </div>
              {hasGaps && (
                <p className="rounded-lg border border-amber-500/30 bg-amber-500/[0.08] px-3.5 py-2 text-xs text-amber-800 dark:text-amber-300">
                  <strong>Périmètre partiel / lacunes actives — ne vaut pas absence de risque.</strong>{" "}
                  Sources incomplètes : {data.data_gaps.map((g) => g.source).join(", ")} — les états correspondants restent « Inconnu ».
                </p>
              )}
            </Section>

            {/* Max 3 décisions prioritaires dans la synthèse initiale */}
            <Section id="decisions" title="Décisions prioritaires" hint={`${view.decide.length} à décider · ${view.monitor.length} à surveiller · ${view.inform.length} pour information`}>
              {orderedDecisions.length === 0 ? (
                <p className="rounded-lg border border-border bg-card p-4 text-sm text-muted-foreground">{NO_ACTION_FR} — aucun élément n&apos;a été identifié par les règles de décision.</p>
              ) : (
                <div className="space-y-3">
                  <div className="grid gap-3 md:grid-cols-3">
                    {topDecisions.map((d) => <DecisionCard key={d.id} d={d} access={access} onSelectTab={selectTab} />)}
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-xs text-muted-foreground">
                      Affichage des {topDecisions.length} élément(s) les plus prioritaires sur {orderedDecisions.length}.
                    </p>
                    <button
                      type="button"
                      onClick={() => selectTab("decisions")}
                      className="rounded-md border border-border bg-card px-3 py-1.5 text-xs font-medium text-foreground transition-colors hover:border-foreground/20 hover:bg-muted/40"
                    >
                      Voir toutes les décisions ({orderedDecisions.length}) →
                    </button>
                  </div>
                </div>
              )}
            </Section>

            <Section id="watch" title="Signaux externes pertinents" hint="Bulletins constructeurs et menaces confrontés au parc observé — 5 au maximum.">
              <WatchSignalsBlock watch={data.watch} />
            </Section>

            <Section id="priorities" title="Priorités 30 / 90 / 365 jours" hint="Dérivées du cycle de vie, du renouvellement, des incidents, des vulnérabilités et des lacunes de connaissance.">
              <div className="grid gap-3 md:grid-cols-3">
                <PriorityColumn label="30 jours" items={data.priorities["30d"]} />
                <PriorityColumn label="90 jours" items={data.priorities["90d"]} />
                <PriorityColumn label="12 mois" items={data.priorities["365d"]} />
              </div>
            </Section>
          </div>
        )}

        {/* Onglet 2 : Décisions */}
        {activeTab === "decisions" && (
          <div className="space-y-6">
            <Section id="decisions" title="Toutes les décisions et points d'attention" hint={`${view.decide.length} à décider · ${view.monitor.length} à surveiller · ${view.inform.length} pour information`}>
              {orderedDecisions.length === 0 ? (
                <p className="rounded-lg border bg-card p-4 text-sm text-muted-foreground">{NO_ACTION_FR} — aucun élément n&apos;a été identifié par les règles de décision.</p>
              ) : (
                <div className="grid gap-3 md:grid-cols-2">
                  {orderedDecisions.map((d) => <DecisionCard key={d.id} d={d} access={access} onSelectTab={selectTab} />)}
                </div>
              )}
            </Section>

            <Section id="actions" title="Plans d'action" hint="Seuls les tickets opérationnels et les décisions en attente sont suivis aujourd'hui.">
              <div className="grid grid-cols-2 gap-2 md:grid-cols-4 text-sm">
                <Kpi label="En cours" value={String(data.actions.in_progress.count)} href="/incidents" fallbackTab="risks" access={access} onSelectTab={selectTab} />
                <Kpi label="Bloqués" value={data.actions.blocked.count == null ? "Non suivi" : String(data.actions.blocked.count)} href="/direction#decisions" tone={data.actions.blocked.count == null ? "unknown" : undefined} fallbackTab="decisions" access={access} onSelectTab={selectTab} />
                <Kpi label="En attente de décision" value={String(data.actions.waiting_for_decision.count)} href="/direction#decisions" fallbackTab="decisions" access={access} onSelectTab={selectTab} />
                <Kpi label="Terminés" value={String(data.actions.completed.count)} href="/incidents" fallbackTab="risks" access={access} onSelectTab={selectTab} />
              </div>
            </Section>
          </div>
        )}

        {/* Onglet 3 : Risques */}
        {activeTab === "risks" && (
          <div className="space-y-6">
            {hasGaps && (
              <p className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
                <strong>Périmètre partiel / lacunes actives — ne vaut pas absence de risque.</strong>{" "}
                Sources incomplètes : {data.data_gaps.map((g) => g.source).join(", ")}.
              </p>
            )}

            <Section id="risks" title="Risques stratégiques">
              <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
                {Object.entries(data.risks).map(([key, r]) => (
                  <div key={key} className="rounded-lg border border-border bg-card p-3.5">
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="text-[13px] font-semibold tracking-tight text-foreground">{RISK_LABEL[key] ?? key}</h3>
                      <StateChip state={r.state} />
                    </div>
                    <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">{r.explanation}</p>
                    {r.main_driver && <p className="mt-1.5 text-xs text-foreground/90"><span className="text-muted-foreground">Facteur principal : </span>{r.main_driver}</p>}
                    <p className="mt-2 border-t border-border/50 pt-2 text-[11px] text-muted-foreground">{formatTrendLabel(r.trend)} · {r.action_required ? "Action de direction requise" : "Aucune action de direction"}</p>
                  </div>
                ))}
              </div>
            </Section>

            <Section id="cyber" title="Exposition cyber">
              {data.cyber_exposure.state === "UNKNOWN" ? (
                <p className="text-sm text-muted-foreground">Inconnue — {data.cyber_exposure.reason}</p>
              ) : (
                <div className="rounded-lg border border-border bg-card p-3.5 text-xs leading-relaxed">
                  <p className="text-[13px] text-foreground tabular-nums"><strong className="font-semibold">{data.cyber_exposure.critical_applicable}</strong> vulnérabilité(s) critique(s) applicable(s) · <strong className="font-semibold">{data.cyber_exposure.devices_concerned}</strong> équipement(s) · <strong className="font-semibold">{data.cyber_exposure.critical_assets}</strong> actif(s) structurant(s) · <strong className="font-semibold">{data.cyber_exposure.associated_incidents}</strong> incident(s) associé(s)</p>
                  <p className="mt-1.5 tabular-nums text-muted-foreground">
                    Connues {data.cyber_exposure.known} · potentiellement applicables {data.cyber_exposure.potentially_applicable} · confirmées {data.cyber_exposure.confirmed_applicable} · à traiter {data.cyber_exposure.actionable} · nécessitant une décision {data.cyber_exposure.decision_requiring}
                  </p>
                  <p className="mt-2 border-t border-border/50 pt-2 text-foreground/90">Décision requise : {data.cyber_exposure.decision_required ? `OUI — ${data.cyber_exposure.decision_reason ?? ""}` : "NON"} · Suivi du traitement : {data.cyber_exposure.treatment_status_state === "NOT_TRACKED" ? "non suivi par NAICA" : "—"}</p>
                </div>
              )}
            </Section>

            <Section id="incidents" title="Incidents majeurs">
              {data.major_incidents.length === 0 ? <p className="text-sm text-muted-foreground">Aucun incident majeur actif.</p> : (
                <div className="grid gap-3 md:grid-cols-2">{data.major_incidents.map((i) => (
                  <div key={i.id} className="rounded-lg border border-border bg-card p-3.5 text-xs">
                    <h3 className="text-[13px] font-semibold tracking-tight text-foreground">{i.site} — {i.title}</h3>
                    <p className="mt-1.5"><span className="text-muted-foreground">Impact : </span>{i.impact}</p>
                    <p><span className="text-muted-foreground">Service : </span>{i.service}</p>
                    <p><span className="text-muted-foreground">Décision : </span>{i.decision}</p>
                    <p><span className="text-muted-foreground">Responsable technique : </span>{i.technical_owner}</p>
                    <SafeLink href={`/incidents/${encodeURIComponent(i.id)}`} fallbackTab="decisions" access={access} onSelectTab={selectTab} className="mt-2 inline-block font-medium text-primary hover:underline">Examiner →</SafeLink>
                  </div>
                ))}</div>
              )}
            </Section>

            <Section id="trends" title="Tendances">
              <ul className="grid gap-2 text-xs md:grid-cols-2">
                {Object.entries(data.trends).map(([key, t]) => (
                  <li key={key} className="flex items-center justify-between rounded-lg border border-border bg-card px-3.5 py-2.5">
                    <span className="font-medium text-foreground">{RISK_LABEL[key] ?? key.replace(/_/g, " ")}</span>
                    <span className="text-muted-foreground">{formatTrendLabel(t)}</span>
                  </li>
                ))}
              </ul>
            </Section>
          </div>
        )}

        {/* Onglet 4 : Renouvellement */}
        {activeTab === "renewal" && (
          <Section id="renewal" title="Parc & renouvellement" hint={data.renewal.budget_label}>
            <div className="overflow-hidden rounded-lg border border-border bg-card">
              <div className="border-b border-border/60 p-3.5">
                <p className="text-[13px] tabular-nums text-foreground"><strong className="font-semibold">{data.renewal.analyzed}</strong> équipements analysés : <strong className="font-semibold">{data.renewal.to_replace}</strong> à remplacer · <strong className="font-semibold">{data.renewal.to_keep}</strong> à maintenir · <strong className="font-semibold">{data.renewal.to_confirm}</strong> à confirmer</p>
                <p className="mt-1 text-xs tabular-nums text-muted-foreground">Urgent {data.renewal.urgent} · &lt; 12 mois {data.renewal.under_12_months} · Planifié {data.renewal.planned}</p>
              </div>
              {data.renewal.by_site.length === 0 ? (
                <p className="p-3.5 text-xs text-muted-foreground">Aucune répartition par site disponible.</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-border bg-muted/25 text-left text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                        <th className="py-2 pl-3.5 pr-3">Site</th>
                        <th className="py-2 px-3 text-right">Équipements</th>
                        <th className="py-2 px-3 text-right">À remplacer</th>
                        <th className="py-2 px-3 text-right">À maintenir</th>
                        <th className="py-2 px-3 text-right">À confirmer</th>
                        <th className="py-2 pl-3 pr-3.5 text-right">Critiques</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border/60 tabular-nums">
                      {data.renewal.by_site.map((s) => (
                        <tr key={s.site} className="transition-colors hover:bg-muted/25">
                          <td className="py-2 pl-3.5 pr-3 font-medium text-foreground">
                            <SafeLink href={`/sites/${encodeURIComponent(s.site)}`} fallbackTab="sites" access={access} onSelectTab={selectTab} className="hover:underline">{s.site}</SafeLink>
                          </td>
                          <td className="py-2 px-3 text-right">{s.devices}</td>
                          <td className="py-2 px-3 text-right">{s.to_replace}</td>
                          <td className="py-2 px-3 text-right">{s.to_keep}</td>
                          <td className="py-2 px-3 text-right">{s.to_confirm}</td>
                          <td className={cn("py-2 pl-3 pr-3.5 text-right font-medium", s.critical > 0 ? "text-amber-700 dark:text-amber-400" : "text-muted-foreground")}>{s.critical}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              <div className="border-t border-border/60 px-3.5 py-2.5">
                <SafeLink href="/cycle-de-vie" fallbackTab="renewal" access={access} onSelectTab={selectTab} className="inline-block text-xs font-medium text-primary hover:underline">Consulter le plan détaillé par équipement →</SafeLink>
              </div>
            </div>
          </Section>
        )}

        {/* Onglet 5 : Sites */}
        {activeTab === "sites" && (
          <Section id="sites" title="Sites" hint={`${data.sites.length} site(s) suivis`}>
            {data.sites.length === 0 ? (
              <p className="rounded-lg border border-border bg-card p-4 text-sm text-muted-foreground">Aucun site recensé sur le périmètre actuel.</p>
            ) : (
              <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
                {data.sites.map((s) => (
                  <ExecutiveSiteCard key={s.site} s={s} access={access} onSelectTab={selectTab} />
                ))}
              </div>
            )}
          </Section>
        )}

        {canSeeTech && (
          <p className="pb-6 text-center text-xs text-muted-foreground">
            <Link href="/?view=tech" className="text-primary hover:underline">Explorer les données techniques</Link>
          </p>
        )}
      </div>
    </div>
  );
}

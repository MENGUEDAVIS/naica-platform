"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { AlertTriangle, ArrowRight, List, Map as MapIcon, LayoutGrid } from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import type { SiteAgg, SitesResponse, MultisiteSummaryResponse, MultisiteSiteSummary } from "@/lib/api";
import { ScorePill, Loading, ErrorBox, SiteTwoAxisBadge } from "./bits";
import { PostureLabel, RoleBadge, WanPill } from "./topology/status";
import { GlobalArchitectureMap } from "./topology/global-architecture-map";
import { cn } from "@/lib/utils";

const STATUS: Record<SiteAgg["status"], { label: string; dot: string }> = {
  ok: {
    label: "Opérationnel",
    dot: "bg-emerald-500",
  },
  degraded: {
    label: "Accès partiel",
    dot: "bg-amber-500",
  },
  down: {
    label: "Hors ligne",
    dot: "bg-rose-500",
  },
  unknown: {
    label: "Non mesuré",
    dot: "bg-muted-foreground/50",
  },
};

function siteAvgLatencyMs(s: SiteAgg): number | null {
  const direct = (s as SiteAgg & { avg_latency_ms?: number | null }).avg_latency_ms;
  if (typeof direct === "number" && Number.isFinite(direct)) {
    return Math.round(direct * 10) / 10;
  }
  const values = (s.wan.links ?? [])
    .map((l) => l.latency_ms)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  if (values.length === 0) return null;
  const avg = values.reduce((acc, v) => acc + v, 0) / values.length;
  return Math.round(avg * 10) / 10;
}

function securityBarTone(score: number): string {
  if (score >= 80) return "bg-emerald-500/80";
  if (score >= 60) return "bg-amber-500/80";
  return "bg-rose-500/80";
}

/** Motifs « à traiter » d'un site — les décisions et exceptions d'abord. */
export function siteExceptions(s: SiteAgg): string[] {
  const out: string[] = [];
  if (s.outage) out.push(s.status === "down" ? "Site isolé" : s.outage.kind === "core_down" ? "Cœur/distribution hors ligne" : "Équipements hors ligne");
  if ((s.unknown ?? 0) > 0) out.push(`${s.unknown} équipement(s) jamais mesuré(s)`);
  if (s.incidents.important > 0) out.push(`${s.incidents.important} incident(s) important(s)`);
  if (s.wan.state === "down" || s.wan.state === "degraded") out.push(`WAN ${s.wan.state === "down" ? "hors service" : "dégradé"}`);
  if (s.compliance.posture === "critical") out.push("Conformité critique");
  return out;
}

export function severityRank(s: SiteAgg): number {
  if (s.status === "down") return 0;
  if (s.outage?.severity === "CRITIQUE" || s.wan.state === "down") return 1;
  if (s.incidents.important > 0 || s.outage?.severity === "HAUTE") return 2;
  if (s.status === "degraded" || siteExceptions(s).length > 0) return 3;
  if (s.status === "unknown") return 4;
  return 5;
}

export function SiteCard({ s, summary }: { s: SiteAgg; summary?: MultisiteSiteSummary }) {
  const st = STATUS[s.status] ?? STATUS.unknown;
  const ex = siteExceptions(s);
  const avgLatency = siteAvgLatencyMs(s);
  const rawScore = s.compliance.score ?? s.score;
  const securityScore = typeof rawScore === "number" && Number.isFinite(rawScore) ? Math.max(0, Math.min(100, Math.round(rawScore))) : null;

  return (
    <Link
      href={`/sites/${encodeURIComponent(s.site)}`}
      className="group flex flex-col justify-between overflow-hidden rounded-lg border border-border bg-card transition-colors hover:border-foreground/20"
    >
      <div>
        {/* En-tête compact monochrome + statut */}
        <div className="flex items-start justify-between gap-2 px-3.5 py-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className={cn("size-2 shrink-0 rounded-full", st.dot)} aria-hidden="true" />
              <h3 className="truncate text-[13px] font-semibold tracking-tight text-foreground">{s.site}</h3>
            </div>
            <div className="mt-1.5 flex items-center gap-2">
              <RoleBadge role={s.role} />
              {summary?.governing_coverage != null && (
                <span className="text-[11px] tabular-nums text-muted-foreground">
                  Couv. {summary.governing_coverage} %
                </span>
              )}
            </div>
          </div>
          <div className="shrink-0">
            <SiteTwoAxisBadge
              state={{ ok: "STABLE", degraded: "WATCH", down: "CRITICAL" }[s.status as string] ?? "UNKNOWN"}
              stateReason={st.label}
              knowledge={summary?.trust_state ?? "UNKNOWN"}
              knowledgeReason={summary?.trust_reason}
            />
          </div>
        </div>

        {/* Bandeau horizontal 3 métriques (surface bi-ton calme) */}
        <div className="grid grid-cols-3 divide-x divide-border/60 border-t border-border/60 bg-muted/25">
          <div className="px-3 py-2.5">
            <p className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">Équipements</p>
            <p className="mt-1 text-[13px] font-semibold tabular-nums text-foreground">
              {s.online} <span className="font-normal text-muted-foreground">/ {s.devices}</span>
            </p>
          </div>

          <div className="px-3 py-2.5">
            <p className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">Latence moy.</p>
            <p className={cn("mt-1 text-[13px] tabular-nums", avgLatency != null ? "font-semibold text-foreground" : "font-medium text-muted-foreground")}>
              {avgLatency != null ? `${avgLatency} ms` : "Inconnue"}
            </p>
          </div>

          <div className="px-3 py-2.5">
            <p className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">Conformité</p>
            <p className={cn("mt-1 text-[13px] tabular-nums", securityScore != null ? "font-semibold text-foreground" : "font-medium text-muted-foreground")}>
              {securityScore != null ? `${securityScore} %` : "Non évaluée"}
            </p>
            {securityScore != null && (
              <div className="mt-1 h-1 w-full overflow-hidden rounded-full bg-border/60">
                <div
                  className={cn("h-full rounded-full", securityBarTone(securityScore))}
                  style={{ width: `${securityScore}%` }}
                />
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Bandeau opérationnel + exceptions + pied d'action */}
      <div className="space-y-2 border-t border-border/60 px-3.5 py-2.5">
        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <WanPill
            state={s.wan.state}
            title={s.wan.operators.length ? `Opérateurs : ${s.wan.operators.join(", ")}` : "Aucune mesure WAN"}
          />
          <span
            className={cn(
              "inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 font-medium tabular-nums",
              s.incidents.important > 0
                ? "border-rose-500/25 bg-rose-500/[0.06] text-rose-700 dark:text-rose-400"
                : "border-border bg-muted/40 text-muted-foreground",
            )}
          >
            {s.incidents.important} incident{s.incidents.important > 1 ? "s" : ""}
          </span>
          {s.wan.operators.length > 0 && (
            <span className="truncate text-[10px] text-muted-foreground" title={s.wan.operators.join(" · ")}>
              {s.wan.operators.join(" · ")}
            </span>
          )}
        </div>

        {ex.length > 0 && (
          <p className="flex items-center gap-1.5 truncate text-[11px] text-amber-700 dark:text-amber-400" title={ex.join(" · ")}>
            <AlertTriangle className="size-3 shrink-0" />
            <span className="truncate">{ex.join(" · ")}</span>
          </p>
        )}

        <div className="flex items-center justify-between gap-2 border-t border-border/50 pt-2 text-[11px]">
          <PostureLabel posture={s.compliance.posture} />
          <span className="inline-flex shrink-0 items-center gap-1 font-medium text-muted-foreground transition-colors group-hover:text-foreground">
            Voir la fiche <ArrowRight className="size-3" />
          </span>
        </div>
      </div>
    </Link>
  );
}

function FreshnessCell({ summary }: { summary?: MultisiteSiteSummary }) {
  if (!summary) {
    return <span className="text-xs text-muted-foreground">Non mesuré</span>;
  }
  const live = summary.live_collected_devices ?? summary.fresh_devices ?? 0;
  const stale = summary.stale_only_devices ?? summary.stale_devices ?? 0;
  const staleLinks = summary.stale_confirmed_links ?? 0;
  const freshLinks = summary.fresh_confirmed_links ?? 0;
  return (
    <div className="space-y-0.5 text-[11px] leading-tight">
      <div className="tabular-nums text-foreground">
        <span>{live} live</span>
        {stale > 0 && (
          <span className="ml-1 font-medium text-amber-700 dark:text-amber-400">· {stale} obs.</span>
        )}
      </div>
      <div className="text-[10px] text-muted-foreground tabular-nums">
        {freshLinks} lien{freshLinks > 1 ? "s" : ""} frais
        {staleLinks > 0 && (
          <span className="ml-1 text-amber-700 dark:text-amber-400">· {staleLinks} obs.</span>
        )}
      </div>
    </div>
  );
}

export function SitesContent() {
  const { data, error } = useApiGet<SitesResponse>("/api/v1/sites");
  const { data: summaryData } = useApiGet<MultisiteSummaryResponse>("/api/v1/topology/multisite/summary");
  const [viewMode, setViewMode] = useState<"list" | "cards" | "map">("list");
  const [onlyIssues, setOnlyIssues] = useState(false);

  const summaryBySite = useMemo(() => {
    const map = new Map<string, MultisiteSiteSummary>();
    if (summaryData?.sites) {
      for (const s of summaryData.sites) {
        map.set(s.site, s);
      }
    }
    return map;
  }, [summaryData]);

  const sorted = useMemo(
    () => [...(data?.sites ?? [])].sort((a, b) => severityRank(a) - severityRank(b) || a.site.localeCompare(b.site)),
    [data]
  );
  const issues = useMemo(
    () => sorted.filter((s) => siteExceptions(s).length > 0 || s.status === "down" || s.status === "degraded" || s.status === "unknown"),
    [sorted]
  );
  const shown = onlyIssues ? issues : sorted;

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  const op = summaryData?.operational_summary;

  return (
    <div className="h-full w-full overflow-y-auto p-4 lg:p-6">
      <div className="mx-auto w-full max-w-7xl space-y-4">
        {/* Barre d'en-tête & contrôles compacts style Linear */}
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <h1 className="text-sm font-semibold tracking-tight text-foreground">Liste des sites</h1>
            <span className="rounded-md border border-border bg-muted/40 px-1.5 py-0.5 text-[11px] font-medium tabular-nums text-muted-foreground">
              {sorted.length} site{sorted.length > 1 ? "s" : ""}
            </span>
            {issues.length > 0 ? (
              <span className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/25 bg-amber-500/[0.08] px-2 py-0.5 text-[11px] font-medium tabular-nums text-amber-800 dark:text-amber-400">
                <span className="size-1.5 rounded-full bg-amber-500" aria-hidden="true" />
                {issues.length} à traiter
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/25 bg-emerald-500/[0.08] px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
                <span className="size-1.5 rounded-full bg-emerald-500" aria-hidden="true" />
                Aucune exception mesurée
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Filtre Tous / À traiter (en mode liste ou cartes) */}
            {viewMode !== "map" && (
              <div className="inline-flex items-center rounded-md border border-border bg-muted/30 p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => setOnlyIssues(false)}
                  className={cn(
                    "rounded px-2.5 py-1 text-xs font-medium tabular-nums transition-colors",
                    !onlyIssues
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  Tous ({sorted.length})
                </button>
                <button
                  type="button"
                  onClick={() => setOnlyIssues(true)}
                  className={cn(
                    "rounded px-2.5 py-1 text-xs font-medium tabular-nums transition-colors",
                    onlyIssues
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  À traiter ({issues.length})
                </button>
              </div>
            )}

            {/* Bascule Vue Liste / Cartes / Vue Carte */}
            <div
              className="inline-flex items-center rounded-md border border-border bg-muted/30 p-0.5 text-xs"
              role="group"
              aria-label="Mode d'affichage des sites"
            >
              <button
                type="button"
                onClick={() => setViewMode("list")}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors",
                  viewMode === "list"
                    ? "bg-background text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                <List className="size-3.5" /> Liste
              </button>
              <button
                type="button"
                onClick={() => setViewMode("cards")}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors",
                  viewMode === "cards"
                    ? "bg-background text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                <LayoutGrid className="size-3.5" /> Cartes
              </button>
              <button
                type="button"
                onClick={() => setViewMode("map")}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors",
                  viewMode === "map"
                    ? "bg-background text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                <MapIcon className="size-3.5" /> Carte
              </button>
            </div>
          </div>
        </header>

        {/* Bandeau de synthèse opérationnelle compact (1 ligne) */}
        {op && (
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
            <div className="flex items-center justify-between rounded-lg border border-border bg-card px-3 py-2 text-xs">
              <span className="text-[11px] font-medium text-muted-foreground">Incidents actifs</span>
              <span className={cn("font-semibold tabular-nums", op.active_incidents > 0 ? "text-rose-600 dark:text-rose-400" : "text-foreground")}>{op.active_incidents}</span>
            </div>
            <div className="flex items-center justify-between rounded-lg border border-border bg-card px-3 py-2 text-xs">
              <span className="text-[11px] font-medium text-muted-foreground">Alertes critiques</span>
              <span className={cn("font-semibold tabular-nums", op.critical_alerts > 0 ? "text-rose-600 dark:text-rose-400" : "text-foreground")}>{op.critical_alerts}</span>
            </div>
            <div className="flex items-center justify-between rounded-lg border border-border bg-card px-3 py-2 text-xs">
              <span className="text-[11px] font-medium text-muted-foreground">Sites dégradés</span>
              <span className={cn("font-semibold tabular-nums", op.degraded_sites_count > 0 ? "text-amber-700 dark:text-amber-400" : "text-foreground")}>{op.degraded_sites_count}</span>
            </div>
            <div className="flex items-center justify-between rounded-lg border border-border bg-card px-3 py-2 text-xs">
              <span className="text-[11px] font-medium text-muted-foreground">Acquittées</span>
              <span className="font-semibold tabular-nums text-foreground">{op.acknowledged_alerts}</span>
            </div>
            <div className="col-span-2 flex items-center justify-between rounded-lg border border-border bg-card px-3 py-2 text-xs sm:col-span-1">
              <span className="text-[11px] font-medium text-muted-foreground">Constats non résolus</span>
              <span className="font-semibold tabular-nums text-foreground">{op.unresolved_high_impact_findings}</span>
            </div>
          </div>
        )}

        {/* VUE CARTE (ouverte à la demande uniquement) */}
        {viewMode === "map" && (
          <div className="space-y-3">
            <GlobalArchitectureMap sites={data.sites} summaryData={summaryData ?? undefined} />
            <p className="text-[11px] text-muted-foreground">
              Les liens entre sites ne sont pas dessinés : la topologie WAN (technologie, chemin) n&apos;est pas collectée. Seuls les
              opérateurs déclarés et leur état mesuré par les pare-feux sont affichés.
            </p>
          </div>
        )}

        {/* VUE LISTE PAR DÉFAUT (attention-first, scannable) */}
        {viewMode === "list" && (
          <div className="overflow-hidden rounded-lg border border-border bg-card">
            {shown.length === 0 ? (
              <div className="p-8 text-center text-xs text-muted-foreground">
                Aucun site dans ce filtre (un site jamais mesuré ou à connaissance limitée reste « inconnu », pas « sain »).
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-border bg-muted/25 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                      <th className="py-2 pl-4 pr-3">Site &amp; rôle</th>
                      <th className="py-2 px-3">État &amp; confiance</th>
                      <th className="py-2 px-3">Fraîcheur / preuves</th>
                      <th className="py-2 px-3">WAN</th>
                      <th className="py-2 px-3 text-right">Incidents</th>
                      <th className="py-2 px-3 text-right">Conformité</th>
                      <th className="py-2 px-3 text-right">Couverture</th>
                      <th className="py-2 pl-3 pr-4 text-right">Topologie</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {shown.map((s) => {
                      const st = STATUS[s.status] ?? STATUS.unknown;
                      const summary = summaryBySite.get(s.site);
                      const ex = siteExceptions(s);
                      const needsAttention = s.status === "down" || s.status === "degraded" || ex.length > 0;
                      return (
                        <tr
                          key={s.site}
                          className={cn(
                            "transition-colors hover:bg-muted/25",
                            s.status === "down" && "bg-rose-500/[0.03]",
                            s.status === "degraded" && "bg-amber-500/[0.03]",
                          )}
                        >
                          <td className="py-2.5 pl-4 pr-3">
                            <div className="flex items-center gap-2">
                              <span className={cn("size-2 shrink-0 rounded-full", st.dot)} />
                              <Link
                                href={`/sites/${encodeURIComponent(s.site)}`}
                                className="text-[13px] font-semibold tracking-tight text-foreground hover:text-primary hover:underline"
                              >
                                {s.site}
                              </Link>
                              <RoleBadge role={s.role} />
                              <span className="text-[11px] tabular-nums text-muted-foreground">
                                {s.devices} éq.
                              </span>
                            </div>
                            {needsAttention && ex.length > 0 && (
                              <p className="mt-1 flex items-center gap-1 pl-4 text-[11px] text-amber-700 dark:text-amber-400">
                                <AlertTriangle className="size-3 shrink-0" />
                                <span>{ex.join(" · ")}</span>
                              </p>
                            )}
                          </td>
                          <td className="py-2.5 px-3">
                            <SiteTwoAxisBadge
                              state={{ ok: "STABLE", degraded: "WATCH", down: "CRITICAL" }[s.status as string] ?? "UNKNOWN"}
                              stateReason={st.label}
                              knowledge={summary?.trust_state ?? "UNKNOWN"}
                              knowledgeReason={summary?.trust_reason}
                            />
                          </td>
                          <td className="py-2.5 px-3">
                            <FreshnessCell summary={summary} />
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="flex flex-col items-start gap-0.5">
                              <WanPill
                                state={s.wan.state}
                                title={s.wan.operators.length ? `Opérateurs : ${s.wan.operators.join(", ")}` : "Aucune mesure WAN"}
                              />
                              {s.wan.operators.length > 0 && (
                                <span className="text-[10px] text-muted-foreground">{s.wan.operators.join(" · ")}</span>
                              )}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 text-right tabular-nums">
                            <span className={cn("font-semibold", s.incidents.important > 0 ? "text-rose-600 dark:text-rose-400" : "text-muted-foreground")}>
                              {s.incidents.important}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 text-right">
                            <div className="inline-flex flex-col items-end">
                              <ScorePill score={s.compliance.score} />
                              <PostureLabel posture={s.compliance.posture} />
                            </div>
                          </td>
                          <td className="py-2.5 px-3 text-right font-medium tabular-nums">
                            {summary?.governing_coverage != null ? (
                              <span>{summary.governing_coverage}%</span>
                            ) : (
                              <span className="text-muted-foreground">Non évalué</span>
                            )}
                          </td>
                          <td className="py-2.5 pl-3 pr-4 text-right">
                            <Link
                              href={`/sites/${encodeURIComponent(s.site)}`}
                              className="inline-flex items-center gap-1 rounded-md border border-border px-2.5 py-1 text-[11px] font-medium text-foreground transition-colors hover:border-foreground/20 hover:bg-muted/40"
                            >
                              Ouvrir <ArrowRight className="size-3" />
                            </Link>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {/* VUE CARTES (optionnelle) */}
        {viewMode === "cards" && (
          <div className="grid w-full grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
            {shown.map((s) => (
              <SiteCard key={s.site} s={s} summary={summaryBySite.get(s.site)} />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

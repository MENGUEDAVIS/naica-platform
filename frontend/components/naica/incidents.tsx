"use client";

import { Fragment, useMemo, useState } from "react";
import Link from "next/link";
import {
  Siren,
  ServerCrash,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Search,
  Info,
  ArrowUpRight,
  Layers,
  List,
} from "lucide-react";
import { type Incident, type IncidentsResponse } from "@/lib/api";
import { useApiGet } from "@/hooks/use-api";
import { KpiCard } from "./kpi-card";
import { Loading, ErrorBox, SeverityBadge, Timestamp } from "./bits";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

export function EvaluationBanner({ ev }: { ev?: IncidentsResponse["evaluation"] }) {
  if (!ev) return null;
  if (!ev.ever_run)
    return (
      <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-400">
        Évaluation opérationnelle jamais exécutée : l&apos;absence d&apos;incident ne prouve rien.
      </div>
    );
  if (ev.last_run && ev.last_run.status !== "ok")
    return (
      <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-700 dark:text-red-400">
        Dernier cycle d&apos;évaluation : {ev.last_run.status} ({ev.last_run.sites_failed} site(s) en échec).
      </div>
    );
  if (ev.stale)
    return (
      <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-400">
        Évaluation opérationnelle périmée ({typeof ev.last_run_age_seconds === "number" ? `${Math.round(ev.last_run_age_seconds / 60)} min` : "âge inconnu"}).
      </div>
    );
  return null;
}

/** Niveau de certitude #1 : Regroupement des observations (JAMAIS présenté comme cause racine confirmée). */
function getGroupingMeta(state: string): { label: string; cls: string; title: string } {
  const s = (state || "").toLowerCase();
  if (s === "confirmed") {
    return {
      label: "Confirmé",
      cls: "border-blue-500/35 bg-blue-500/10 text-blue-700 dark:text-blue-400",
      title: "Regroupement des observations confirmé — indique des alertes liées, sans prouver la cause racine.",
    };
  }
  if (s === "candidate") {
    return {
      label: "Candidat",
      cls: "border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-400",
      title: "Regroupement candidat d'observations concomitantes — à vérifier.",
    };
  }
  if (s === "rejected") {
    return {
      label: "Écarté",
      cls: "border-slate-500/30 bg-slate-500/10 text-slate-600 dark:text-slate-400",
      title: "Regroupement écarté lors de l'analyse.",
    };
  }
  return {
    label: "Possible",
    cls: "border-border bg-muted/60 text-muted-foreground",
    title: "Regroupement possible d'observations — lien non confirmé.",
  };
}

/** Niveau de certitude #2 : Cause probable / établie (distinct visuellement et sémantiquement du regroupement). */
function getRootCauseMeta(inc: Incident): {
  badge: string;
  target: string | null;
  cls: string;
  title: string;
} {
  const rcState = (inc.root_cause_state || "").toLowerCase();
  const target = inc.primary_device || inc.root_cause || inc.root_cause_candidate || null;

  if (rcState === "confirmed") {
    return {
      badge: "Établie",
      target: target || "Identifiée",
      cls: "border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-400",
      title: "Cause racine techniquement établie par les preuves collectées.",
    };
  }
  if (rcState === "candidate" || rcState === "probable" || target) {
    return {
      badge: "Probable",
      target: target || "À confirmer",
      cls: "border-dashed border-amber-500/50 bg-amber-500/10 text-amber-800 dark:text-amber-400",
      title: "Cause probable (hypothèse) — requiert confirmation opérateur.",
    };
  }
  return {
    badge: "Non établie",
    target: null,
    cls: "border-border bg-muted/50 text-muted-foreground",
    title: "Aucune cause racine établie à ce stade.",
  };
}

function severityAccentBar(severity: string, isResolved: boolean): string {
  if (isResolved) return "border-l-slate-400/50 dark:border-l-slate-600";
  const s = (severity || "").toLowerCase();
  if (s === "critical" || s === "critique" || s === "high" || s === "haute" || s === "error") {
    return "border-l-red-500";
  }
  if (s === "medium" || s === "moyenne" || s === "warning" || s === "warn") {
    return "border-l-amber-500";
  }
  return "border-l-slate-400 dark:border-l-slate-500";
}

export function IncidentsContent() {
  const [status, setStatus] = useState<"active" | "resolved" | "all">("active");
  const [site, setSite] = useState<string>("");
  const [severityFilter, setSeverityFilter] = useState<string>("");
  const [kindFilter, setKindFilter] = useState<string>("");
  const [query, setQuery] = useState<string>("");
  const [groupBySite, setGroupBySite] = useState<boolean>(false);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  const qs = new URLSearchParams({ status, site }).toString();
  const { data, error, refresh } = useApiGet<IncidentsResponse>(`/api/v1/incidents?${qs}`);

  const incidents = data?.incidents ?? [];

  const sitesList = useMemo(
    () => Array.from(new Set(incidents.map((i) => i.site))).sort(),
    [incidents]
  );

  const severitiesList = useMemo(
    () => Array.from(new Set(incidents.map((i) => i.severity).filter(Boolean))).sort(),
    [incidents]
  );

  const kindsList = useMemo(
    () => Array.from(new Set(incidents.map((i) => i.kind).filter(Boolean))).sort(),
    [incidents]
  );

  const filteredIncidents = useMemo(() => {
    const q = query.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (severityFilter && inc.severity !== severityFilter) return false;
      if (kindFilter && inc.kind !== kindFilter) return false;
      if (!q) return true;
      return [
        inc.site,
        inc.title,
        inc.kind,
        inc.primary_device,
        inc.root_cause,
        inc.root_cause_candidate,
        inc.llm_summary,
      ]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q));
    });
  }, [incidents, severityFilter, kindFilter, query]);

  const groupedBySite = useMemo(() => {
    const map = new Map<string, Incident[]>();
    for (const inc of filteredIncidents) {
      const list = map.get(inc.site) ?? [];
      list.push(inc);
      map.set(inc.site, list);
    }
    return Array.from(map.entries()).sort(([a], [b]) => a.localeCompare(b));
  }, [filteredIncidents]);

  function toggleRow(id: string) {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  }

  if (error) return <ErrorBox error={error} onRetry={() => refresh(true)} />;
  if (!data) return <Loading />;
  const r = data.reachability;

  function renderIncidentRows(rows: Incident[]) {
    return rows.map((inc) => {
      const grouping = getGroupingMeta(inc.correlation_state);
      const cause = getRootCauseMeta(inc);
      const isExpanded = !!expandedIds[inc.id];
      const isResolved = inc.status === "RESOLVED";
      const detailHref = `/incidents/${encodeURIComponent(inc.id)}`;

      return (
        <div
          key={inc.id}
          className={cn(
            "border-l-[3px] transition-colors",
            severityAccentBar(inc.severity, isResolved),
            isResolved && "bg-muted/20 text-muted-foreground"
          )}
        >
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2 px-3 py-2.5 hover:bg-muted/35 sm:flex-nowrap">
            <button
              type="button"
              onClick={() => toggleRow(inc.id)}
              aria-expanded={isExpanded}
              aria-label={isExpanded ? "Replier les détails" : "Déplier les détails"}
              className="inline-flex size-6 shrink-0 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
            >
              {isExpanded ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
            </button>

            {/* Primary issue identity: crisp title + secondary mono/site metadata line */}
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex flex-wrap items-center gap-2">
                <Link
                  href={detailHref}
                  className="truncate text-[13px] font-medium text-foreground hover:text-primary hover:underline"
                  title={inc.title}
                >
                  {inc.title}
                </Link>
                <SeverityBadge severity={inc.severity} />
                <span
                  className={cn(
                    "rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase",
                    inc.status === "OPEN"
                      ? "border border-red-500/25 bg-red-500/10 text-red-700 dark:text-red-400"
                      : "border border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                  )}
                >
                  {inc.status === "OPEN" ? "Ouvert" : "Résolu"}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-muted-foreground">
                <span className="font-medium text-foreground/80">{inc.site}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-[11px]">{inc.kind}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums text-[11px]">
                  {inc.alert_count} alerte{inc.alert_count > 1 ? "s" : ""}
                  {typeof inc.correlation_confidence === "number"
                    ? ` (${Math.round(inc.correlation_confidence * 100)}%)`
                    : ""}
                </span>
                {cause.target && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span
                      className="max-w-[200px] truncate font-mono text-[11px] text-foreground/90"
                      title={`Cause : ${cause.target}`}
                    >
                      {cause.target}
                    </span>
                  </>
                )}
              </div>
            </div>

            {/* Right-aligned compact regroupement / cause badges + tabular timestamp + link */}
            <div className="ml-9 flex flex-wrap items-center gap-2 sm:ml-0 sm:shrink-0">
              <span
                title={grouping.title}
                className={cn(
                  "inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium",
                  grouping.cls
                )}
              >
                {grouping.label}
              </span>
              <span
                title={cause.title}
                className={cn(
                  "inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium",
                  cause.cls
                )}
              >
                {cause.badge}
              </span>
              <span className="min-w-[84px] text-right font-mono text-[11px] tabular-nums text-muted-foreground whitespace-nowrap">
                <Timestamp value={inc.first_seen} />
              </span>
              <Link
                href={detailHref}
                className="inline-flex items-center gap-1 rounded-md border border-border bg-background px-2 py-1 text-[11px] font-medium text-foreground transition-colors hover:border-primary/50 hover:text-primary"
              >
                Examiner
                <ArrowUpRight className="size-3" />
              </Link>
            </div>
          </div>

          {isExpanded && (
            <div className="border-t border-border/50 bg-muted/20 px-4 py-3 pl-11">
              <div className="grid grid-cols-1 gap-3 text-xs md:grid-cols-2">
                <div className="rounded-lg border border-border/70 bg-card p-2.5 space-y-1">
                  <div className="text-[11px] font-semibold text-foreground">
                    Regroupement des observations ({grouping.label})
                  </div>
                  <p className="text-[11px] text-muted-foreground">
                    {inc.correlation_reason ||
                      "Alertes regroupées sur critères temporels/topologiques. Un regroupement confirmé ne prouve pas à lui seul la cause racine."}
                  </p>
                  <div className="text-[10px] font-mono tabular-nums text-muted-foreground pt-1">
                    {inc.alert_count} alerte(s) associée(s) · Dernière observation :{" "}
                    <Timestamp value={inc.last_seen} />
                  </div>
                </div>

                <div className="rounded-lg border border-border/70 bg-card p-2.5 space-y-1">
                  <div className="text-[11px] font-semibold text-foreground">
                    Cause probable / établie ({cause.badge})
                  </div>
                  <p className="text-[11px] text-muted-foreground">
                    {inc.root_cause ||
                      inc.root_cause_candidate ||
                      (inc.primary_device
                        ? `Équipement suspecté : ${inc.primary_device} (${inc.root_cause_state === "confirmed" ? "confirmé" : "à confirmer"}).`
                        : "Cause racine non établie — examen du périmètre recommandé.")}
                  </p>
                  {inc.resolved_at && (
                    <div className="text-[10px] font-mono tabular-nums text-muted-foreground pt-1">
                      Résolu le <Timestamp value={inc.resolved_at} />
                      {inc.resolution_reason ? ` · ${inc.resolution_reason}` : ""}
                    </div>
                  )}
                </div>
              </div>

              {inc.llm_summary && (
                <p className="mt-2.5 rounded-lg border border-border/60 bg-card/80 px-3 py-2 text-[11px] italic text-foreground/90">
                  {inc.llm_summary}
                </p>
              )}
            </div>
          )}
        </div>
      );
    });
  }

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-4">
        <EvaluationBanner ev={data.evaluation} />

        {/* KPIs de synthèse d'incidents */}
        <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
          <KpiCard
            title="Incidents actifs"
            value={data.summary.active_incidents}
            icon={Siren}
            tone={data.summary.active_incidents > 0 ? "danger" : "default"}
          />
          <KpiCard
            title="Sites impactés"
            value={data.summary.sites_impacted}
            icon={ServerCrash}
            tone={data.summary.sites_impacted > 0 ? "warning" : "default"}
          />
          <KpiCard
            title="Hors ligne (mesuré)"
            value={data.summary.devices_down}
            icon={AlertTriangle}
            tone={data.summary.devices_down > 0 ? "danger" : "default"}
          />
          <KpiCard
            title="Résolus (historique)"
            value={data.summary.resolved_incidents}
            icon={CheckCircle2}
            tone="default"
          />
        </div>

        {/* Barre d'outils unique style Sentry */}
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-card p-2">
          <div className="relative min-w-[200px] flex-1 max-w-xs">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Rechercher incident, site, équipement…"
              className="h-7 pl-8 text-xs"
            />
          </div>

          <div className="flex items-center rounded-md border border-border bg-background p-0.5">
            {(
              [
                ["active", "Actifs"],
                ["resolved", "Résolus"],
                ["all", "Tous"],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                onClick={() => setStatus(k)}
                className={cn(
                  "rounded px-2.5 py-0.5 text-xs font-medium transition-colors",
                  status === k
                    ? "bg-primary text-primary-foreground shadow-xs"
                    : "text-muted-foreground hover:bg-muted hover:text-foreground"
                )}
              >
                {label}
              </button>
            ))}
          </div>

          {severitiesList.length > 0 && (
            <select
              aria-label="Filtrer par sévérité"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="h-7 rounded-md border border-border bg-background px-2 text-xs font-medium text-foreground"
            >
              <option value="">Toutes sévérités</option>
              {severitiesList.map((sev) => (
                <option key={sev} value={sev}>
                  {sev}
                </option>
              ))}
            </select>
          )}

          {sitesList.length > 0 && (
            <select
              aria-label="Filtrer par site"
              value={site}
              onChange={(e) => setSite(e.target.value)}
              className="h-7 rounded-md border border-border bg-background px-2 text-xs font-medium text-foreground"
            >
              <option value="">Tous les sites</option>
              {sitesList.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          )}

          {kindsList.length > 0 && (
            <select
              aria-label="Filtrer par type d'incident"
              value={kindFilter}
              onChange={(e) => setKindFilter(e.target.value)}
              className="h-7 rounded-md border border-border bg-background px-2 text-xs font-medium text-foreground"
            >
              <option value="">Tous les types</option>
              {kindsList.map((k) => (
                <option key={k} value={k}>
                  {k}
                </option>
              ))}
            </select>
          )}

          <div className="ml-auto flex items-center gap-2">
            <span className="font-mono text-xs tabular-nums text-muted-foreground">
              {filteredIncidents.length} / {data.incidents.length}
            </span>
            <div className="flex items-center rounded-md border border-border bg-background p-0.5">
              <button
                type="button"
                onClick={() => setGroupBySite(false)}
                className={cn(
                  "inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-medium transition-colors",
                  !groupBySite
                    ? "bg-primary text-primary-foreground shadow-xs"
                    : "text-muted-foreground hover:bg-muted hover:text-foreground"
                )}
              >
                <List className="size-3" />
                Liste
              </button>
              <button
                type="button"
                onClick={() => setGroupBySite(true)}
                className={cn(
                  "inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-medium transition-colors",
                  groupBySite
                    ? "bg-primary text-primary-foreground shadow-xs"
                    : "text-muted-foreground hover:bg-muted hover:text-foreground"
                )}
              >
                <Layers className="size-3" />
                Par site
              </button>
            </div>
          </div>
        </div>

        {/* Légende de distinction des deux niveaux de certitude (Constat #9) */}
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border border-border/70 bg-muted/25 px-3 py-1.5 text-[11px] text-muted-foreground">
          <span className="inline-flex items-center gap-1 font-medium text-foreground">
            <Info className="size-3.5 text-primary shrink-0" />
            Distinction de certitude :
          </span>
          <span>
            <strong className="text-foreground">Regroupement des observations</strong> (Confirmé / Candidat / Possible) = corrélation d&apos;alertes, jamais preuve de cause.
          </span>
          <span>
            <strong className="text-foreground">Cause probable / établie</strong> (Établie / Probable / Non établie) = origine technique identifiée ou hypothèse à confirmer.
          </span>
        </div>

        {/* Liste d'incidents style Sentry Issues */}
        {filteredIncidents.length === 0 ? (
          <div className="rounded-lg border border-border bg-card p-8 text-center text-sm text-muted-foreground space-y-1">
            {data.incidents.length > 0
              ? "Aucun incident ne correspond aux filtres sélectionnés."
              : !r || r.total === 0
                ? "Aucun incident — joignabilité non évaluable (aucune mesure disponible)."
                : r.unknown > 0
                  ? `Aucun incident parmi les ${r.up + r.down} équipement(s) mesuré(s) — ${r.unknown} jamais mesuré(s) : leur état est inconnu, pas sain.`
                  : `Aucun incident ouvert — l'ensemble des ${r.total} équipement(s) a été mesuré.`}
          </div>
        ) : (
          <div className="overflow-hidden rounded-lg border border-border bg-card divide-y divide-border/60">
            {groupBySite
              ? groupedBySite.map(([siteName, siteRows]) => (
                  <Fragment key={siteName}>
                    <div className="flex items-center justify-between bg-muted/40 px-3 py-1.5 text-xs font-semibold text-foreground">
                      <span>{siteName}</span>
                      <span className="font-mono text-[11px] font-normal tabular-nums text-muted-foreground">
                        {siteRows.length} incident{siteRows.length > 1 ? "s" : ""}
                      </span>
                    </div>
                    {renderIncidentRows(siteRows)}
                  </Fragment>
                ))
              : renderIncidentRows(filteredIncidents)}
          </div>
        )}
      </div>
    </div>
  );
}

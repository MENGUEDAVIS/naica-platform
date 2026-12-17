"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { RefreshCw, Power, Search, ShieldAlert, Eye, Archive, Radio } from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import { apiPost, hasRole } from "@/lib/api";
import { cn } from "@/lib/utils";
import {
  type WatchWorkspace, type WatchRow, type IngestionHealth, type Tone, CLASS_LABEL, DECISION_TYPE_LABEL, applicabilityLabel, dominantApplicability,
  freshnessLabel, freshnessTone, ingestionSummary, priorityLabel, sourceModeLabel,
} from "@/lib/watch";

type WatchTab = "relevant" | "review" | "na" | "sources";

const TONE: Record<Tone, string> = {
  good: "text-emerald-700 dark:text-emerald-400",
  warn: "text-amber-800 dark:text-amber-400",
  bad: "text-red-700 dark:text-red-400",
  unknown: "text-muted-foreground",
};

const APP_BADGE: Record<string, string> = {
  CONFIRMED: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400",
  POSSIBLE: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-400",
  NOT_APPLICABLE: "border-border bg-muted/50 text-muted-foreground",
  UNKNOWN: "border-border bg-muted/40 text-muted-foreground",
  NOT_EVALUATED: "border-border bg-muted/40 text-muted-foreground",
};

const PRIO_BADGE: Record<string, string> = {
  CRITICAL: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400",
  HIGH: "border-orange-500/30 bg-orange-500/10 text-orange-700 dark:text-orange-400",
  MEDIUM: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-400",
  LOW: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-400",
  NONE: "border-border bg-muted/40 text-muted-foreground",
  UNASSESSED: "border-border bg-muted/40 text-muted-foreground",
};

function RowsTable({ rows, total, empty, query }: { rows: WatchRow[]; total: number; empty: string; query: string }) {
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return rows;
    return rows.filter((r) =>
      [r.advisory_id, r.title, r.vendor, r.source, ...r.cve_ids, ...r.assets]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q))
    );
  }, [rows, query]);

  if (filtered.length === 0) {
    return <p className="rounded-xl border border-border bg-card p-6 text-center text-sm text-muted-foreground">{query.trim() ? "Aucun bulletin ne correspond à votre recherche." : empty}</p>;
  }

  return (
    <div className="overflow-x-auto rounded-xl border border-border bg-card">
      <table className="w-full text-xs">
        <thead className="border-b border-border bg-muted/30">
          <tr className="text-left text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
            <th className="px-3 py-2.5 min-w-[260px]">Bulletin &amp; CVE</th>
            <th className="px-3 py-2.5 whitespace-nowrap">Publié</th>
            <th className="px-3 py-2.5 whitespace-nowrap">Score / Menace</th>
            <th className="px-3 py-2.5 min-w-[170px]">Équipements</th>
            <th className="px-3 py-2.5 whitespace-nowrap">Applicabilité</th>
            <th className="px-3 py-2.5 whitespace-nowrap">Priorité</th>
            <th className="px-3 py-2.5 min-w-[160px]">Décision</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border/60">
          {filtered.map((r) => {
            const app = dominantApplicability(r.applicability);
            const heading = r.advisory_id || r.title;
            const showSubtitle = Boolean(r.advisory_id && r.title && r.advisory_id !== r.title);
            return (
              <tr key={r.item_id} className="align-top transition-colors hover:bg-muted/30">
                <td className="px-3 py-2.5">
                  <div className="font-medium leading-snug">
                    {r.url ? (
                      <a href={r.url} target="_blank" rel="noreferrer" className="text-primary hover:underline">
                        {heading}
                      </a>
                    ) : heading}
                  </div>
                  {showSubtitle && <div className="mt-0.5 text-muted-foreground">{r.title}</div>}
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                    <span className="rounded bg-muted px-1.5 py-0.5">{r.vendor ?? "—"} · {r.source ?? "—"}</span>
                    {r.cve_ids.map((cve) => (
                      <span key={cve} className="rounded border border-border px-1.5 py-0.5 font-mono text-[10px] text-foreground">{cve}</span>
                    ))}
                  </div>
                </td>
                <td className="px-3 py-2.5 whitespace-nowrap tabular-nums text-muted-foreground">
                  {r.published_at?.slice(0, 10) ?? "—"}
                </td>
                <td className="px-3 py-2.5 whitespace-nowrap">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {r.cvss != null && (
                      <span className="rounded-md border border-border bg-muted/50 px-1.5 py-0.5 font-medium tabular-nums">
                        CVSS {r.cvss}
                      </span>
                    )}
                    {r.kev && (
                      <span className="rounded-md border border-red-500/30 bg-red-500/10 px-1.5 py-0.5 font-semibold text-red-700 dark:text-red-400">
                        KEV
                      </span>
                    )}
                    {r.epss_score != null && (
                      <span className="rounded-md border border-border px-1.5 py-0.5 tabular-nums text-muted-foreground" title="Probabilité d'exploitation EPSS">
                        EPSS {Math.round(r.epss_score * 100)} %
                      </span>
                    )}
                    {r.cvss == null && !r.kev && r.epss_score == null && <span className="text-muted-foreground">—</span>}
                  </div>
                </td>
                <td className="px-3 py-2.5" title={r.assets.join(", ")}>
                  <div className="font-medium tabular-nums">{r.assets_count} équipement{r.assets_count > 1 ? "s" : ""}</div>
                  {r.assets.length > 0 && (
                    <div className="mt-0.5 text-[11px] text-muted-foreground">
                      {r.assets.slice(0, 3).join(", ")}{r.assets_count > 3 ? ` (+${r.assets_count - 3})` : ""}
                    </div>
                  )}
                </td>
                <td className="px-3 py-2.5 whitespace-nowrap">
                  <span className={cn("inline-block rounded-md border px-2 py-0.5 text-[11px] font-medium", APP_BADGE[app] ?? APP_BADGE.UNKNOWN)}>
                    {applicabilityLabel(app)}
                  </span>
                </td>
                <td className="px-3 py-2.5 whitespace-nowrap">
                  <span className={cn("inline-block rounded-md border px-2 py-0.5 text-[11px] font-medium", PRIO_BADGE[r.technical_priority] ?? PRIO_BADGE.UNASSESSED)}>
                    {priorityLabel(r.technical_priority)}
                  </span>
                </td>
                <td className="px-3 py-2.5 text-muted-foreground">
                  {r.decision_class === "NONE" ? "—" : (
                    <div>
                      <span className="font-medium text-foreground">{CLASS_LABEL[r.decision_class]}</span>
                      {r.decision_type && <div className="text-[11px]">{DECISION_TYPE_LABEL[r.decision_type] ?? r.decision_type}</div>}
                    </div>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {total > rows.length && (
        <p className="border-t border-border px-3 py-2 text-[11px] text-muted-foreground">
          {total - rows.length} ligne(s) supplémentaire(s) non affichée(s).
        </p>
      )}
    </div>
  );
}

function HealthTable({
  health,
  isAdmin,
  busyKey,
  onToggle,
  onFetch,
}: {
  health: IngestionHealth[];
  isAdmin: boolean;
  busyKey: string | null;
  onToggle: (sourceId: string, nextEnabled: boolean) => void;
  onFetch: (sourceId: string) => void;
}) {
  return (
    <div className="overflow-x-auto rounded-xl border border-border bg-card">
      <table className="w-full text-xs">
        <thead className="border-b border-border bg-muted/30">
          <tr className="text-left text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
            <th className="px-3 py-2.5">Source</th>
            <th className="px-3 py-2.5">Mode</th>
            <th className="px-3 py-2.5">État</th>
            <th className="px-3 py-2.5 whitespace-nowrap">Dernier succès</th>
            <th className="px-3 py-2.5">Dernier échec</th>
            <th className="px-3 py-2.5 whitespace-nowrap">7 j (OK / échec)</th>
            <th className="px-3 py-2.5 text-right">Éléments</th>
            {isAdmin && <th className="px-3 py-2.5 text-right">Actions</th>}
          </tr>
        </thead>
        <tbody className="divide-y divide-border/60">
          {health.map((h) => {
            const toggling = busyKey === `toggle:${h.source}`;
            const fetching = busyKey === `fetch:${h.source}`;
            const canFetch = h.enabled && h.mode !== "OFFLINE_IMPORT" && h.mode !== "OFFLINE_ENRICHMENT";
            return (
              <tr key={h.source} className="align-middle transition-colors hover:bg-muted/30">
                <td className="px-3 py-2.5 font-medium">{h.source}</td>
                <td className="px-3 py-2.5 text-muted-foreground">{sourceModeLabel(h.mode)}</td>
                <td className={cn("px-3 py-2.5 font-medium", TONE[freshnessTone(h.freshness)])}>{freshnessLabel(h)}</td>
                <td className="px-3 py-2.5 whitespace-nowrap tabular-nums text-muted-foreground">{h.last_success?.slice(0, 16) ?? "—"}</td>
                <td className="px-3 py-2.5 text-muted-foreground">{h.last_failure ? `${h.last_failure.slice(0, 16)} — ${h.last_error ?? ""}` : "—"}</td>
                <td className="px-3 py-2.5 whitespace-nowrap tabular-nums">{h.runs_ok_7d} / {h.runs_failed_7d}</td>
                <td className="px-3 py-2.5 text-right tabular-nums font-medium">{h.items}</td>
                {isAdmin && (
                  <td className="px-3 py-2.5 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={busyKey !== null}
                        onClick={() => onToggle(h.source, !h.enabled)}
                        className={cn(
                          "inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] font-medium transition-colors disabled:opacity-50",
                          h.enabled
                            ? "border-amber-500/40 bg-amber-500/10 text-amber-700 hover:bg-amber-500/20 dark:text-amber-400"
                            : "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-400"
                        )}
                      >
                        <Power className="size-3" />
                        {toggling ? "…" : h.enabled ? "Désactiver" : "Activer"}
                      </button>
                      {h.mode !== "OFFLINE_IMPORT" && h.mode !== "OFFLINE_ENRICHMENT" && (
                        <button
                          type="button"
                          disabled={!canFetch || busyKey !== null}
                          onClick={() => onFetch(h.source)}
                          title={h.enabled ? "Lancer une récupération explicite maintenant" : "Activez d'abord la source"}
                          className="inline-flex items-center gap-1 rounded-md border border-border bg-background px-2 py-1 text-[11px] font-medium hover:bg-muted disabled:opacity-40"
                        >
                          <RefreshCw className={cn("size-3", fetching && "animate-spin")} />
                          {fetching ? "Récupération…" : "Récupérer"}
                        </button>
                      )}
                    </div>
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/** Vue opérateur / analyste de la veille, avec actions explicites d'activation/récupération réservées aux administrateurs. */
export function VeilleContent() {
  const { data, error, loading, refresh } = useApiGet<WatchWorkspace>("/api/v1/watch/workspace");
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [tab, setTab] = useState<WatchTab | null>(null);
  const [query, setQuery] = useState("");
  const isAdmin = hasRole("admin");

  async function handleToggle(sourceId: string, nextEnabled: boolean) {
    setBusyKey(`toggle:${sourceId}`);
    setNotice(null);
    try {
      await apiPost(`/api/v1/watch/sources/${encodeURIComponent(sourceId)}/enable`, { enabled: nextEnabled });
      setNotice({ kind: "ok", text: `Source « ${sourceId} » ${nextEnabled ? "activée" : "désactivée"}.` });
      await refresh(true);
    } catch (e) {
      setNotice({ kind: "err", text: `Échec sur ${sourceId} : ${String(e)}` });
    } finally {
      setBusyKey(null);
    }
  }

  async function handleFetch(sourceId: string) {
    setBusyKey(`fetch:${sourceId}`);
    setNotice(null);
    try {
      await apiPost(`/api/v1/watch/sources/${encodeURIComponent(sourceId)}/fetch`, {});
      setNotice({ kind: "ok", text: `Récupération et évaluation terminées pour « ${sourceId} ».` });
      await refresh(true);
    } catch (e) {
      setNotice({ kind: "err", text: `Échec de récupération sur ${sourceId} : ${String(e)}` });
    } finally {
      setBusyKey(null);
    }
  }

  async function handleEvaluateAll() {
    setBusyKey("evaluate:all");
    setNotice(null);
    try {
      const res = await apiPost<{ psirt_devices_assessed?: number; assessments?: number }>("/api/v1/watch/evaluate?assess_psirt=true", {});
      setNotice({
        kind: "ok",
        text: `Applicabilité évaluée (${res.psirt_devices_assessed ?? 0} équipement(s) PSIRT, ${res.assessments ?? 0} évaluation(s) de veille).`,
      });
      await refresh(true);
    } catch (e) {
      setNotice({ kind: "err", text: `Échec de l'évaluation d'applicabilité : ${String(e)}` });
    } finally {
      setBusyKey(null);
    }
  }

  if (loading && !data) return <p className="p-6 text-sm text-muted-foreground">Chargement de la veille…</p>;
  if (error && !data) return <p className="p-6 text-sm text-red-700 dark:text-red-400">Veille indisponible : {error}</p>;

  const noticeBox = notice && (
    <p
      role="status"
      className={cn(
        "rounded-lg border px-3 py-2 text-xs",
        notice.kind === "ok"
          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300"
          : "border-red-500/30 bg-red-500/10 text-red-800 dark:text-red-300"
      )}
    >
      {notice.text}
    </p>
  );

  if (!data || data.state === "NO_DATA" || !data.relevant) {
    return (
      <div className="h-full overflow-y-auto">
        <div className="mx-auto max-w-6xl space-y-4 p-4 lg:p-6">
          <div className="rounded-xl border border-border bg-card p-4 text-sm">
            Aucune donnée de veille évaluée{data?.reason === "DATABASE_SCHEMA_NOT_READY" ? " (schéma non migré)" : ""}. Ce n&apos;est pas une absence de risque :
            {isAdmin
              ? " activez une ou plusieurs sources ci-dessous puis cliquez sur « Récupérer »."
              : " demandez à un administrateur d'activer une source et de lancer une récupération."}
          </div>
          {noticeBox}
          {data?.ingestion_health && (
            <HealthTable
              health={data.ingestion_health}
              isAdmin={isAdmin}
              busyKey={busyKey}
              onToggle={handleToggle}
              onFetch={handleFetch}
            />
          )}
        </div>
      </div>
    );
  }

  const relCount = data.relevant.total;
  const revCount = data.to_review?.total ?? 0;
  const na = data.not_applicable!;
  const health = data.ingestion_health ?? [];
  const enabledSources = health.filter((h) => h.enabled).length;
  const activeTab: WatchTab = tab ?? (relCount > 0 ? "relevant" : revCount > 0 ? "review" : "sources");

  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto max-w-7xl space-y-5 p-4 lg:p-6">
        {/* Synthèse KPI cliquable */}
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <button type="button" onClick={() => setTab("relevant")} className={cn("rounded-xl border bg-card p-3.5 text-left transition-colors hover:border-primary/50", activeTab === "relevant" && "border-primary ring-1 ring-primary/20")}>
            <div className="flex items-center justify-between text-xs text-muted-foreground"><span>Pertinents</span><ShieldAlert className="size-4 text-red-500" /></div>
            <p className="mt-1 text-2xl font-semibold tabular-nums">{relCount}</p>
            <p className="text-[11px] text-muted-foreground">Confirmés ou possibles</p>
          </button>
          <button type="button" onClick={() => setTab("review")} className={cn("rounded-xl border bg-card p-3.5 text-left transition-colors hover:border-primary/50", activeTab === "review" && "border-primary ring-1 ring-primary/20")}>
            <div className="flex items-center justify-between text-xs text-muted-foreground"><span>À revoir</span><Eye className="size-4 text-amber-500" /></div>
            <p className="mt-1 text-2xl font-semibold tabular-nums">{revCount}</p>
            <p className="text-[11px] text-muted-foreground">Applicabilité à évaluer</p>
          </button>
          <button type="button" onClick={() => setTab("na")} className={cn("rounded-xl border bg-card p-3.5 text-left transition-colors hover:border-primary/50", activeTab === "na" && "border-primary ring-1 ring-primary/20")}>
            <div className="flex items-center justify-between text-xs text-muted-foreground"><span>Non applicables</span><Archive className="size-4 text-muted-foreground" /></div>
            <p className="mt-1 text-2xl font-semibold tabular-nums">{na.total}</p>
            <p className="text-[11px] text-muted-foreground">Sans actif observé concerné</p>
          </button>
          <button type="button" onClick={() => setTab("sources")} className={cn("rounded-xl border bg-card p-3.5 text-left transition-colors hover:border-primary/50", activeTab === "sources" && "border-primary ring-1 ring-primary/20")}>
            <div className="flex items-center justify-between text-xs text-muted-foreground"><span>Sources actives</span><Radio className="size-4 text-emerald-500" /></div>
            <p className="mt-1 text-2xl font-semibold tabular-nums">{enabledSources} / {health.length}</p>
            <p className="text-[11px] text-muted-foreground">Configuration &amp; ingestion</p>
          </button>
        </div>

        {noticeBox}

        {/* Barre d'onglets + recherche */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-2">
          <div className="flex flex-wrap gap-1">
            {([
              ["relevant", `Pertinents (${relCount})`],
              ["review", `À revoir (${revCount})`],
              ["na", `Non applicables (${na.total})`],
              ["sources", `Sources & Ingestion (${enabledSources}/${health.length})`],
            ] as [WatchTab, string][]).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                className={cn(
                  "rounded-md px-3 py-1.5 text-xs font-medium transition-colors",
                  activeTab === id ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted hover:text-foreground"
                )}
              >
                {label}
              </button>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {isAdmin && (
              <button
                type="button"
                disabled={busyKey !== null}
                onClick={handleEvaluateAll}
                className="inline-flex h-8 items-center gap-1.5 rounded-md border border-primary/40 bg-primary/10 px-3 text-xs font-medium text-primary hover:bg-primary/20 disabled:opacity-50"
              >
                <RefreshCw className={cn("size-3.5", busyKey === "evaluate:all" && "animate-spin")} />
                {busyKey === "evaluate:all" ? "Évaluation…" : "Évaluer l'applicabilité"}
              </button>
            )}
            {activeTab !== "sources" && (
              <div className="relative min-w-[220px]">
                <Search className="pointer-events-none absolute left-2.5 top-2 size-3.5 text-muted-foreground" />
                <input
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filtrer par CVE, titre, équipement…"
                  className="h-8 w-full rounded-md border border-border bg-background pl-8 pr-3 text-xs outline-none focus:border-primary"
                />
              </div>
            )}
          </div>
        </div>

        {activeTab === "relevant" && (
          <div className="space-y-2">
            <p className="text-xs text-muted-foreground">Applicabilité confirmée ou possible sur au moins un équipement. « Possible » = version listée affectée, configuration non évaluée.</p>
            <RowsTable rows={data.relevant.rows} total={relCount} query={query} empty="Aucun bulletin ne concerne confirmé ou possiblement le parc observé." />
          </div>
        )}

        {activeTab === "review" && (
          <div className="space-y-2">
            <p className="text-xs text-muted-foreground">Applicabilité inconnue ou non évaluée (ex. constats hérités sans évaluation). Aucune priorité n&apos;est inventée tant que l&apos;évaluation manque.</p>
            <RowsTable rows={data.to_review?.rows ?? []} total={revCount} query={query} empty="Rien à revoir." />
          </div>
        )}

        {activeTab === "na" && (
          <div className="space-y-2">
            <p className="text-xs text-muted-foreground">Bulletins publiés sans équipement observé concerné. Conservés pour information, jamais une alerte.</p>
            {na.rows.length === 0 ? (
              <p className="rounded-xl border border-border bg-card p-6 text-center text-sm text-muted-foreground">Aucun bulletin non applicable.</p>
            ) : (
              <div className="overflow-x-auto rounded-xl border border-border bg-card">
                <table className="w-full text-xs">
                  <thead className="border-b border-border bg-muted/30">
                    <tr className="text-left text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
                      <th className="px-3 py-2.5">Bulletin</th>
                      <th className="px-3 py-2.5 whitespace-nowrap">Publié</th>
                      <th className="px-3 py-2.5 whitespace-nowrap">CVSS</th>
                      <th className="px-3 py-2.5">Constat</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {na.rows
                      .filter((r) => !query.trim() || `${r.advisory_id ?? ""} ${r.title ?? ""} ${r.summary ?? ""}`.toLowerCase().includes(query.trim().toLowerCase()))
                      .map((r) => (
                        <tr key={r.item_id} className="align-top transition-colors hover:bg-muted/30">
                          <td className="px-3 py-2.5">
                            <div className="font-medium">
                              {r.url ? <a href={r.url} target="_blank" rel="noreferrer" className="text-primary hover:underline">{r.advisory_id ?? r.title}</a> : (r.advisory_id ?? r.title)}
                            </div>
                            {r.advisory_id && r.title && r.advisory_id !== r.title && <div className="mt-0.5 text-muted-foreground">{r.title}</div>}
                          </td>
                          <td className="px-3 py-2.5 whitespace-nowrap tabular-nums text-muted-foreground">{r.published_at?.slice(0, 10) ?? "—"}</td>
                          <td className="px-3 py-2.5 whitespace-nowrap tabular-nums">{r.cvss ?? "—"}</td>
                          <td className="px-3 py-2.5 text-muted-foreground">{r.summary}</td>
                        </tr>
                      ))}
                  </tbody>
                </table>
                {na.total > na.rows.length && <p className="border-t border-border px-3 py-2 text-[11px] text-muted-foreground">{na.total - na.rows.length} ligne(s) supplémentaire(s) non affichée(s).</p>}
              </div>
            )}
          </div>
        )}

        {activeTab === "sources" && (
          <div className="space-y-3">
            <p className="text-xs text-muted-foreground">{ingestionSummary(health)}</p>
            <HealthTable
              health={health}
              isAdmin={isAdmin}
              busyKey={busyKey}
              onToggle={handleToggle}
              onFetch={handleFetch}
            />
          </div>
        )}

        <p className="pb-4 text-center text-xs text-muted-foreground">
          <Link href="/direction" className="text-primary hover:underline">Vue Direction</Link>
        </p>
      </div>
    </div>
  );
}

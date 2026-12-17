"use client";

import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  RefreshCw, Loader2, Gauge, PackageX, X, Settings2, Plus, Pencil, Trash2, Check,
  ChevronDown, ChevronRight, Activity, Clock, Search,
} from "lucide-react";
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend,
} from "recharts";
import {
  apiGet, apiPost, apiDelete, hasRole,
  type WanWeather, type WanSite, type WanLink, type WanHistory, type WanHistoryAll,
  type WanLinkConfig, type WanLinksResponse, type FortiWanBlock,
} from "@/lib/api";
import { toast } from "@/lib/toast";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Loading, ErrorBox } from "./bits";
import { cn } from "@/lib/utils";
import { Modal } from "@/components/naica/modal";
import { WanSdwanIntel } from "./wan-sdwan-intel";
import { useSiteFilter } from "./site-context";

// Couleur de courbe par opérateur (marque). Identité renforcée par le style de trait
// (MTN plein, Orange pointillé) + légende : jamais la couleur seule (accessibilité daltonisme).
function opLineColor(op: string): string {
  const o = op.toLowerCase();
  if (o.includes("mtn")) return "#eab308";
  if (o.includes("orange")) return "#ea580c";
  return "#6366f1";
}
function opDash(op: string): string | undefined {
  return op.toLowerCase().includes("orange") ? "6 4" : undefined;
}
function fmtTime(t: string): string {
  if (!t || t.length < 16) return t ?? "";
  return `${t.slice(8, 10)}/${t.slice(5, 7)} ${t.slice(11, 16)}`;
}

const SITE_STATUS: Record<WanSite["status"], { label: string; dot: string; text: string }> = {
  ok: { label: "Nominal", dot: "bg-emerald-500", text: "text-emerald-600 dark:text-emerald-400" },
  degraded: { label: "Dégradé", dot: "bg-amber-500", text: "text-amber-600 dark:text-amber-400" },
  down: { label: "Isolé", dot: "bg-red-500", text: "text-red-600 dark:text-red-400" },
};

const LINK_STATUS_BADGE: Record<WanLink["status"], { label: string; cls: string; dot: string; rank: number }> = {
  down: { label: "HS", cls: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400", dot: "bg-red-500", rank: 0 },
  degraded: { label: "Dégradé", cls: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300", dot: "bg-amber-500", rank: 1 },
  ok: { label: "OK", cls: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400", dot: "bg-emerald-500", rank: 2 },
};

function operatorStyle(op: string): string {
  const o = op.toLowerCase();
  if (o.includes("mtn")) return "bg-yellow-400/15 text-yellow-700 dark:text-yellow-400 border-yellow-500/30";
  if (o.includes("orange")) return "bg-orange-500/15 text-orange-700 dark:text-orange-400 border-orange-500/30";
  return "bg-muted text-muted-foreground border-border";
}

interface FlatWanRow {
  rowKey: string;
  site: WanSite;
  link: WanLink;
  hist?: WanHistory;
}

export function WanContent() {
  const [activeView, setActiveView] = useState<"weather" | "sdwan">("weather");
  const { selectedSite } = useSiteFilter();
  const [data, setData] = useState<WanWeather | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [probing, setProbing] = useState(false);
  const [hist, setHist] = useState<WanHistoryAll | null>(null);
  const [manageLinks, setManageLinks] = useState(false);
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const [onlyAlert, setOnlyAlert] = useState(false);
  const [query, setQuery] = useState("");
  const [showFortiRaw, setShowFortiRaw] = useState(false);
  const canOp = hasRole("operator");

  function load() {
    apiGet<WanWeather>("/api/v1/wan/weather", { fresh: true })
      .then((w) => {
        setData(w);
        if (w.probing) setProbing(true);
      })
      .catch((e) => setError(String(e)));
    apiGet<WanHistoryAll>("/api/v1/wan/history/all?limit=120", { fresh: true })
      .then(setHist)
      .catch(() => setHist(null));
  }

  useEffect(() => {
    load();
  }, []);

  async function probe() {
    setProbing(true);
    try {
      await apiPost("/api/v1/wan/probe", {});
      toast.info("Sonde WAN lancée", "Lecture FortiGate SD-WAN (latences underlay)…");
      for (let i = 0; i < 40; i++) {
        await new Promise((r) => setTimeout(r, 2500));
        const w = await apiGet<WanWeather>("/api/v1/wan/weather", { fresh: true });
        setData(w);
        if (!w.probing) {
          const s = w.summary;
          const src = w.metric_source === "fortigate" ? "Forti SD-WAN" : "ping";
          toast.success(
            "Sonde WAN terminée",
            `${src} · ${s.links_ok} OK · ${s.links_degraded} dégradés · ${s.links_down} HS`,
          );
          apiGet<WanHistoryAll>("/api/v1/wan/history/all?limit=120", { fresh: true })
            .then(setHist)
            .catch(() => {});
          return;
        }
      }
    } catch (e) {
      toast.error("Sonde WAN échouée", String(e));
      setError(String(e));
    } finally {
      setProbing(false);
    }
  }

  const allRows = useMemo<FlatWanRow[]>(() => {
    if (!data) return [];
    const rows: FlatWanRow[] = [];
    for (const s of data.sites || []) {
      if (selectedSite && s.site !== selectedSite) continue;
      for (const l of s.links || []) {
        rows.push({
          rowKey: `${s.site}::${l.operator}::${l.iface ?? l.target ?? ""}`,
          site: s,
          link: l,
          hist: hist?.sites?.[s.site],
        });
      }
    }
    return rows.sort(
      (a, b) =>
        (LINK_STATUS_BADGE[a.link.status]?.rank ?? 9) - (LINK_STATUS_BADGE[b.link.status]?.rank ?? 9) ||
        a.site.site.localeCompare(b.site.site) ||
        a.link.operator.localeCompare(b.link.operator)
    );
  }, [data, hist, selectedSite]);

  const alertCount = useMemo(
    () => allRows.filter((r) => r.link.status !== "ok").length,
    [allRows]
  );

  const visibleRows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return allRows.filter((r) => {
      if (onlyAlert && r.link.status === "ok") return false;
      if (!q) return true;
      return [r.site.site, r.link.operator, r.link.iface, r.link.target, r.link.probe_source]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q));
    });
  }, [allRows, onlyAlert, query]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  const summary = data.summary;

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full max-w-7xl space-y-4">
        {/* Sélecteur de vue WAN / SD-WAN + liens vers pages dédiées */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2.5">
          <div className="flex flex-wrap items-center gap-2">
            {(
              [
                ["weather", "État des liaisons WAN"],
                ["sdwan", "Underlay/Overlay & IPsec"],
              ] as ["weather" | "sdwan", string][]
            ).map(([id, label]) => (
              <button
                key={id}
                onClick={() => setActiveView(id)}
                className={cn(
                  "rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-all",
                  activeView === id
                    ? "bg-foreground text-background shadow-sm"
                    : "bg-muted/40 text-muted-foreground hover:bg-muted hover:text-foreground"
                )}
              >
                {label}
              </button>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <Link href="/capacite" className="rounded-md border border-border px-2.5 py-1 text-muted-foreground hover:bg-muted hover:text-foreground">
              Capacité &amp; SLA opérateurs →
            </Link>
            <Link href="/resilience" className="rounded-md border border-border px-2.5 py-1 text-muted-foreground hover:bg-muted hover:text-foreground">
              Résilience &amp; SPOF →
            </Link>
            <Link href="/topologie-l3" className="rounded-md border border-border px-2.5 py-1 text-muted-foreground hover:bg-muted hover:text-foreground">
              Topologie L3 &amp; BGP →
            </Link>
          </div>
        </div>

        {activeView === "sdwan" && <WanSdwanIntel selectedSite={selectedSite} />}

        {activeView === "weather" && (
          <>
            {/* Barre d'état compacte + actions opérateur */}
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-card px-4 py-3">
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <div className="flex items-center gap-2">
                  <span className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-semibold text-emerald-700 dark:text-emerald-400 tabular-nums">
                    {summary.links_ok} OK
                  </span>
                  <span className={cn(
                    "rounded-md border px-2 py-0.5 font-semibold tabular-nums",
                    summary.links_degraded > 0
                      ? "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300"
                      : "border-border bg-muted text-muted-foreground"
                  )}>
                    {summary.links_degraded} dégradé{summary.links_degraded > 1 ? "s" : ""}
                  </span>
                  <span className={cn(
                    "rounded-md border px-2 py-0.5 font-semibold tabular-nums",
                    summary.links_down > 0
                      ? "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400"
                      : "border-border bg-muted text-muted-foreground"
                  )}>
                    {summary.links_down} HS
                  </span>
                </div>
                <span className="text-muted-foreground">
                  Dernière mesure : <span className="font-mono text-foreground">{data.generated_at ?? "—"}</span>
                  {" · "}
                  Source : <strong className="text-foreground">
                    {data.metric_source === "fortigate" ? "FortiGate SD-WAN" : data.metric_source === "ping" ? "ICMP serveur" : "mixte (par lien)"}
                  </strong>
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {data.fortigate?.available && (
                  <Button size="sm" variant="outline" onClick={() => setShowFortiRaw((v) => !v)}>
                    {showFortiRaw ? "Masquer détail FortiGate" : "Détail FortiGate"}
                  </Button>
                )}
                {canOp && (
                  <>
                    <Button size="sm" variant="outline" onClick={() => setManageLinks(true)}>
                      <Settings2 className="size-3.5" /> Gérer les liens
                    </Button>
                    <Button size="sm" onClick={probe} disabled={probing}>
                      {probing ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}
                      Sonder maintenant
                    </Button>
                  </>
                )}
              </div>
            </div>

            {showFortiRaw && data.fortigate?.available && <FortiWanPanel fortigate={data.fortigate} />}

            {/* Filtres table compacte */}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="relative w-full max-w-xs">
                <Search className="absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  placeholder="Filtrer site, opérateur, interface, IP…"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  className="h-8 pl-8 text-xs"
                />
              </div>
              <div className="flex items-center gap-2 text-xs">
                <span className="hidden md:inline text-[11px] text-muted-foreground">
                  Cliquer sur une ligne pour ouvrir l&apos;historique et les détails de sonde.
                </span>
                <div className="flex items-center gap-0.5 rounded-lg border border-border bg-card p-0.5">
                  <button
                    onClick={() => setOnlyAlert(false)}
                    className={cn(
                      "rounded-md px-2.5 py-1 font-medium transition-colors",
                      !onlyAlert ? "bg-foreground text-background" : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    Tous ({allRows.length})
                  </button>
                  <button
                    onClick={() => setOnlyAlert(true)}
                    className={cn(
                      "rounded-md px-2.5 py-1 font-medium transition-colors",
                      onlyAlert ? "bg-foreground text-background" : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    En alerte ({alertCount})
                  </button>
                </div>
              </div>
            </div>

            {/* Table compacte des liaisons WAN avec historique à la demande */}
            {visibleRows.length === 0 ? (
              <div className="rounded-xl border border-border bg-card p-8 text-center text-sm text-muted-foreground">
                {probing || data.probing
                  ? "Sonde WAN en cours…"
                  : allRows.length > 0
                    ? "Aucune liaison WAN ne correspond aux filtres actifs."
                    : canOp
                      ? "Aucune mesure WAN encore. Cliquez « Sonder maintenant »."
                      : "En attente de la sonde planifiée."}
              </div>
            ) : (
              <div className="rounded-xl border border-border bg-card overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-border bg-muted/30 text-[11px] font-medium text-muted-foreground">
                        <th className="py-2.5 pl-3 pr-2 w-8" aria-label="Détail" />
                        <th className="py-2.5 px-2">Site</th>
                        <th className="py-2.5 px-2">Opérateur</th>
                        <th className="py-2.5 px-2">Interface / IP cible</th>
                        <th className="py-2.5 px-2">État courant</th>
                        <th className="py-2.5 px-2 text-right">Latence / Perte</th>
                        <th className="py-2.5 px-2">Fraîcheur &amp; source</th>
                        <th className="py-2.5 pl-2 pr-4 text-right">Historique</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border/60">
                      {visibleRows.map((row) => {
                        const { site, link, rowKey, hist: siteHist } = row;
                        const isOpen = expandedKey === rowKey;
                        const lst = LINK_STATUS_BADGE[link.status] ?? LINK_STATUS_BADGE.ok;
                        const sst = SITE_STATUS[site.status] ?? SITE_STATUS.ok;
                        const ptsCount = siteHist?.series?.length ?? 0;

                        return (
                          <Fragment key={rowKey}>
                            <tr
                              onClick={() => setExpandedKey(isOpen ? null : rowKey)}
                              className={cn(
                                "cursor-pointer transition-colors hover:bg-muted/40",
                                isOpen && "bg-muted/30",
                                link.status === "down" && !isOpen && "bg-red-500/5",
                                link.status === "degraded" && !isOpen && "bg-amber-500/5"
                              )}
                            >
                              <td className="py-2.5 pl-3 pr-2 text-muted-foreground">
                                {isOpen ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
                              </td>
                              <td className="py-2.5 px-2">
                                <div className="flex items-center gap-1.5">
                                  <span className={cn("size-2 rounded-full shrink-0", sst.dot)} title={`Site ${sst.label}`} />
                                  <span className="font-semibold text-foreground">{site.site}</span>
                                </div>
                              </td>
                              <td className="py-2.5 px-2">
                                <span className={cn("inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-semibold", operatorStyle(link.operator))}>
                                  {link.operator}
                                </span>
                              </td>
                              <td className="py-2.5 px-2 font-mono text-[11px] text-muted-foreground">
                                {link.iface ? <span className="text-foreground">{link.iface}</span> : null}
                                {link.iface && link.target ? " · " : ""}
                                {link.target ?? (!link.iface ? "—" : "")}
                              </td>
                              <td className="py-2.5 px-2">
                                <span className={cn("inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-semibold", lst.cls)}>
                                  <span className={cn("size-1.5 rounded-full", lst.dot)} />
                                  {lst.label}
                                </span>
                              </td>
                              <td className="py-2.5 px-2 text-right tabular-nums">
                                <span className="font-medium text-foreground">
                                  {link.latency_ms !== null && link.latency_ms !== undefined ? `${link.latency_ms} ms` : "—"}
                                </span>
                                <span className={cn("ml-2", link.loss_pct > 0 ? "font-semibold text-amber-600 dark:text-amber-400" : "text-muted-foreground")}>
                                  {link.loss_pct}% perte
                                </span>
                              </td>
                              <td className="py-2.5 px-2 text-[11px] text-muted-foreground">
                                <div className="font-medium text-foreground">
                                  {link.probe_source === "fortigate" ? "FortiGate SD-WAN" : "ICMP serveur"}
                                </div>
                                <div className="font-mono text-[10px]">
                                  {link.observed_at ? fmtTime(link.observed_at) : "date inconnue"}
                                </div>
                              </td>
                              <td className="py-2.5 pl-2 pr-4 text-right tabular-nums">
                                {ptsCount > 0 ? (
                                  <span className="inline-flex items-center gap-1 rounded-md border border-border bg-background px-2 py-0.5 text-[11px] text-foreground">
                                    <Activity className="size-3 text-primary" /> {ptsCount} pt{ptsCount > 1 ? "s" : ""}
                                  </span>
                                ) : (
                                  <span className="text-[11px] text-muted-foreground">Sans historique</span>
                                )}
                              </td>
                            </tr>
                            {isOpen && (
                              <tr className="bg-muted/15">
                                <td colSpan={8} className="p-4 border-t border-border/60">
                                  <ExpandedLinkDetail site={site} link={link} hist={siteHist} />
                                </td>
                              </tr>
                            )}
                          </Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </>
        )}
      </div>

      {manageLinks && <LinksManager onClose={() => { setManageLinks(false); load(); }} />}
    </div>
  );
}

/** Détail à la demande : sépare clairement État courant vs Fenêtre d'historique disponible. */
function ExpandedLinkDetail({
  site,
  link,
  hist,
}: {
  site: WanSite;
  link: WanLink;
  hist?: WanHistory;
}) {
  const series = (hist?.series ?? []).map((p) => ({ ...p, label: fmtTime(String(p.t)) }));
  const operators = (hist?.operators?.length ? hist.operators : site.links.map((l) => l.operator)).filter(Boolean);
  const showDots = series.length > 0 && series.length < 24;
  const lst = LINK_STATUS_BADGE[link.status] ?? LINK_STATUS_BADGE.ok;
  const firstT = series.length > 0 ? series[0].label : null;
  const lastT = series.length > 0 ? series[series.length - 1].label : null;

  return (
    <div className="space-y-3">
      {/* Séparation explicite : État courant vs Fenêtre d'historique */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <div className="rounded-lg border border-border bg-card p-3 space-y-1.5 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-foreground flex items-center gap-1.5">
              <Gauge className="size-3.5 text-primary" /> État courant ({site.site} · {link.operator})
            </span>
            <span className={cn("rounded-full border px-2 py-0.5 text-[10px] font-semibold", lst.cls)}>
              {lst.label}
            </span>
          </div>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-[11px] pt-1">
            <div>
              <dt className="text-muted-foreground">Source de sonde</dt>
              <dd className="font-medium text-foreground">{link.probe_source === "fortigate" ? "FortiGate SD-WAN" : "ICMP serveur"}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Dernière observation</dt>
              <dd className="font-mono text-foreground">{link.observed_at ?? "Inconnue"}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Interface / Cible</dt>
              <dd className="font-mono text-foreground">{[link.iface, link.target].filter(Boolean).join(" · ") || "—"}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Latence / Perte</dt>
              <dd className="font-medium tabular-nums text-foreground">
                {link.latency_ms != null ? `${link.latency_ms} ms` : "—"} · {link.loss_pct}%
              </dd>
            </div>
          </dl>
        </div>

        <div className="rounded-lg border border-border bg-card p-3 space-y-1.5 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-foreground flex items-center gap-1.5">
              <Clock className="size-3.5 text-primary" /> Fenêtre d&apos;historique disponible
            </span>
            <span className="text-[11px] text-muted-foreground tabular-nums">
              {series.length} mesure{series.length > 1 ? "s" : ""}
            </span>
          </div>
          {series.length === 0 ? (
            <p className="text-[11px] text-muted-foreground pt-1">
              Aucun point historique FortiGate SD-WAN enregistré pour {site.site}. L&apos;état courant ci-contre reste valide ; chaque sonde planifiée ou manuelle enrichira cette courbe.
            </p>
          ) : (
            <div className="space-y-1 text-[11px] text-muted-foreground pt-1">
              <p>
                Fenêtre couverte : <span className="font-mono text-foreground">{firstT}</span> → <span className="font-mono text-foreground">{lastT}</span>
              </p>
              <p>
                Opérateurs tracés : <span className="text-foreground">{operators.join(", ")}</span> (MTN trait plein, Orange pointillé).
              </p>
              {hist?.targets && Object.entries(hist.targets).length > 0 && (
                <p className="font-mono text-[10px]">
                  Cibles : {Object.entries(hist.targets).map(([o, ip]) => `${o} ${ip ?? "?"}`).join(" · ")}
                </p>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Courbe de latence affichée à la demande uniquement */}
      {series.length > 0 && (
        <div className="rounded-xl border border-border bg-card p-3">
          {series.length < 3 && (
            <p className="mb-2 text-[11px] text-amber-700 dark:text-amber-300">
              Courbe en construction : chaque sonde ajoute un point ({series.length} mesure{series.length > 1 ? "s" : ""} disponible{series.length > 1 ? "s" : ""}).
            </p>
          )}
          <ResponsiveContainer width="100%" height={220}>
            <LineChart data={series} margin={{ top: 6, right: 16, left: 0, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
              <XAxis dataKey="label" tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} tickLine={false} axisLine={false} minTickGap={24} />
              <YAxis tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} tickLine={false} axisLine={false} width={44} unit=" ms" />
              <Tooltip
                contentStyle={{ background: "var(--card)", border: "1px solid var(--border)", borderRadius: 8, fontSize: 12 }}
                formatter={(v: number | string, name: string) => [v === null || v === undefined ? "hors service" : `${v} ms`, name]}
              />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              {operators.map((op) => (
                <Line
                  key={op}
                  type="monotone"
                  dataKey={op}
                  name={op}
                  stroke={opLineColor(op)}
                  strokeWidth={2}
                  strokeDasharray={opDash(op)}
                  dot={showDots ? { r: series.length < 4 ? 5 : 3 } : false}
                  activeDot={{ r: 5 }}
                  connectNulls={false}
                  isAnimationActive={false}
                />
              ))}
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}

/** Bloc underlay FortiGate / SD-WAN (affiché à la demande via bouton). */
function FortiWanPanel({ fortigate }: { fortigate: FortiWanBlock }) {
  const sites = Object.entries(fortigate.sites || {});
  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-medium">Underlay FortiGate (SD-WAN)</h3>
        <span className="text-[11px] text-muted-foreground">
          Latence mesurée par le pare-feu sur chaque ISP — indépendant du ping LAN
        </span>
      </div>
      {fortigate.note && (
        <p className="mb-3 text-[11px] text-muted-foreground">{fortigate.note}</p>
      )}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {sites.map(([siteName, snap]) => {
          const links = (snap.sdwan_links || []).filter(
            (l) => l.operator || /wan|port12|isp/i.test(l.interface),
          );
          const uplinks = snap.wan_uplinks || [];
          return (
            <div key={siteName} className="rounded-lg border border-border p-3">
              <p className="mb-2 text-xs font-semibold">
                {siteName}
                {snap.hostname ? <span className="ml-1 font-normal text-muted-foreground">· {snap.hostname}</span> : null}
                {snap.host ? <span className="ml-1 font-mono text-[10px] text-muted-foreground">{snap.host}</span> : null}
              </p>
              {uplinks.length > 0 && (
                <div className="mb-2 flex flex-wrap gap-1.5">
                  {uplinks.map((u) => (
                    <span
                      key={u.name}
                      className={cn(
                        "rounded-md border px-1.5 py-0.5 text-[10px]",
                        u.link_up
                          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                          : "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400",
                      )}
                      title={`${u.alias || u.name} · ${u.ip || "?"}`}
                    >
                      {u.operator || u.name} {u.link_up ? "UP" : "DOWN"}
                      {u.ip ? ` · ${u.ip}` : ""}
                    </span>
                  ))}
                </div>
              )}
              {links.length === 0 ? (
                <p className="text-[11px] text-muted-foreground">Pas de health-check SD-WAN exposé.</p>
              ) : (
                <div className="space-y-1.5">
                  {links.map((l) => (
                    <div
                      key={l.interface}
                      className="flex flex-wrap items-center gap-2 rounded-md border border-border/60 px-2 py-1.5 text-xs"
                    >
                      <span className={cn("rounded border px-1.5 py-0.5 text-[10px] font-semibold", operatorStyle(l.operator || l.interface))}>
                        {l.operator || l.interface}
                      </span>
                      <span className="font-mono text-[10px] text-muted-foreground">{l.interface}</span>
                      <span className="ml-auto tabular-nums">{l.latency_ms != null ? `${l.latency_ms} ms` : "—"}</span>
                      <span className="tabular-nums text-muted-foreground">j {l.jitter_ms != null ? `${l.jitter_ms}` : "—"}</span>
                      <span className={cn("tabular-nums", (l.loss_pct ?? 0) > 0 ? "text-amber-500" : "text-muted-foreground")}>
                        {l.loss_pct != null ? `${l.loss_pct}%` : "—"}
                      </span>
                      <span className={cn("font-medium", l.status === "ok" ? "text-emerald-500" : l.status === "degraded" ? "text-amber-500" : "text-red-500")}>
                        {l.status === "ok" ? "OK" : l.status === "degraded" ? "Dégradé" : "HS"}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

/** Gestion manuelle des liens WAN supervisés (site · opérateur · IP). */
function LinksManager({ onClose }: { onClose: () => void }) {
  const [data, setData] = useState<WanLinksResponse | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<WanLinkConfig | null>(null);
  const [form, setForm] = useState({ site: "", operator: "", target: "", source_ip: "" });

  const load = useCallback(() => {
    apiGet<WanLinksResponse>("/api/v1/wan/links", { fresh: true }).then(setData).catch((e) => setErr(String(e)));
  }, []);
  useEffect(() => { load(); }, [load]);

  async function save(payload: { id?: number; site: string; operator: string; target: string; source_ip?: string }) {
    if (!payload.site.trim() || !payload.operator.trim() || !payload.target.trim()) {
      toast.error("Champs manquants", "Site, opérateur et adresse IP sont obligatoires.");
      return;
    }
    setBusy(true);
    try {
      await apiPost("/api/v1/wan/links", {
        ...payload,
        source_ip: (payload.source_ip || "").trim() || null,
      });
      toast.success(payload.id ? "Lien mis à jour" : "Lien ajouté", `${payload.site} · ${payload.operator}`);
      setEditing(null);
      setForm({ site: "", operator: "", target: "", source_ip: "" });
      load();
    } catch (e) {
      toast.error("Enregistrement impossible", String(e));
    } finally {
      setBusy(false);
    }
  }

  async function remove(l: WanLinkConfig) {
    if (!confirm(`Retirer le lien ${l.site} · ${l.operator} (${l.target}) de la supervision ?`)) return;
    try {
      await apiDelete(`/api/v1/wan/links/${l.id}`);
      toast.success("Lien supprimé", `${l.site} · ${l.operator}`);
      load();
    } catch (e) {
      toast.error("Suppression impossible", String(e));
    }
  }

  return (
    <Modal onClose={onClose} labelledBy="wan-links-title" variant="center">
      <div className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-border bg-card p-5 shadow-xl" onClick={(e) => e.stopPropagation()}>
        <div className="mb-4 flex items-start justify-between">
          <div>
            <h2 id="wan-links-title" className="text-lg font-semibold">Liens WAN supervisés</h2>
            <p className="text-xs text-muted-foreground">
              Chaque lien est une adresse d&apos;accès opérateur déclarée pour la supervision. Les modifications sont prises en compte à la prochaine sonde.
            </p>
          </div>
          <button onClick={onClose} className="rounded-md border border-border p-1.5 text-muted-foreground hover:bg-muted" aria-label="Fermer"><X className="size-4" /></button>
        </div>

        {err && <ErrorBox error={err} />}
        {!err && !data && <div className="py-10"><Loading /></div>}

        {data && (
          <>
            <div className="mb-4 rounded-xl border border-border bg-muted/30 p-3">
              <p className="mb-2 text-xs font-medium">Ajouter un lien</p>
              <p className="mb-2 text-[11px] text-muted-foreground">
                IP source = adresse locale de la carte réseau à utiliser (anti SD-WAN). Laisser vide = route par défaut.
              </p>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-5">
                <Input list="wan-sites" placeholder="Site" value={form.site} onChange={(e) => setForm({ ...form, site: e.target.value })} />
                <Input list="wan-operators" placeholder="Opérateur" value={form.operator} onChange={(e) => setForm({ ...form, operator: e.target.value })} />
                <Input placeholder="IP cible (PE)" value={form.target} onChange={(e) => setForm({ ...form, target: e.target.value })} />
                <Input placeholder="IP source (carte)" value={form.source_ip} onChange={(e) => setForm({ ...form, source_ip: e.target.value })} />
                <Button size="sm" disabled={busy} onClick={() => save(form)}>
                  <Plus className="size-4" /> Ajouter
                </Button>
              </div>
              <datalist id="wan-sites">{data.sites.map((s) => <option key={s} value={s} />)}</datalist>
              <datalist id="wan-operators">{data.operators.map((o) => <option key={o} value={o} />)}</datalist>
            </div>

            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs text-muted-foreground">
                  <th className="pb-2">Site</th>
                  <th className="pb-2">Opérateur</th>
                  <th className="pb-2">IP cible</th>
                  <th className="pb-2">IP source</th>
                  <th className="pb-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((l) => {
                  const isEd = editing?.id === l.id;
                  return (
                    <tr key={l.id} className="border-b border-border/50">
                      <td className="py-1.5 pr-2">
                        {isEd ? <Input value={editing.site} onChange={(e) => setEditing({ ...editing, site: e.target.value })} /> : <span className="font-medium">{l.site}</span>}
                      </td>
                      <td className="py-1.5 pr-2">
                        {isEd ? <Input value={editing.operator} onChange={(e) => setEditing({ ...editing, operator: e.target.value })} />
                              : <span className={cn("rounded-md border px-1.5 py-0.5 text-[11px] font-semibold", operatorStyle(l.operator))}>{l.operator}</span>}
                      </td>
                      <td className="py-1.5 pr-2">
                        {isEd ? <Input value={editing.target} onChange={(e) => setEditing({ ...editing, target: e.target.value })} /> : <span className="font-mono text-xs">{l.target}</span>}
                      </td>
                      <td className="py-1.5 pr-2">
                        {isEd ? (
                          <Input
                            value={editing.source_ip ?? ""}
                            onChange={(e) => setEditing({ ...editing, source_ip: e.target.value })}
                            placeholder="(défaut)"
                          />
                        ) : (
                          <span className="font-mono text-xs text-muted-foreground">{l.source_ip || "—"}</span>
                        )}
                      </td>
                      <td className="py-1.5 text-right">
                        <div className="flex items-center justify-end gap-1">
                          {isEd ? (
                            <>
                              <button
                                onClick={() => save({
                                  id: editing.id, site: editing.site, operator: editing.operator,
                                  target: editing.target, source_ip: editing.source_ip ?? "",
                                })}
                                disabled={busy} className="rounded-md border border-border p-1 text-emerald-500 hover:bg-emerald-500/10" title="Valider"><Check className="size-3.5" /></button>
                              <button onClick={() => setEditing(null)} className="rounded-md border border-border p-1 text-muted-foreground hover:bg-muted" title="Annuler"><X className="size-3.5" /></button>
                            </>
                          ) : (
                            <>
                              <button onClick={() => setEditing(l)} className="rounded-md border border-border p-1 text-muted-foreground hover:bg-muted" title="Modifier"><Pencil className="size-3.5" /></button>
                              <button onClick={() => remove(l)} className="rounded-md border border-border p-1 text-muted-foreground hover:bg-red-500/10 hover:text-red-500" title="Supprimer"><Trash2 className="size-3.5" /></button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {data.items.length === 0 && <p className="py-6 text-center text-xs text-muted-foreground">Aucun lien configuré.</p>}
          </>
        )}
      </div>
    </Modal>
  );
}

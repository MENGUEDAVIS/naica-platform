"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CalendarClock,
  Cpu,
  Eye,
  FileText,
  HelpCircle,
  Loader2,
  MapPin,
  Network,
  Search,
  Server,
  ShieldAlert,
} from "lucide-react";
import {
  apiGet,
  getAccess,
  type AssetIdentityResponse,
  type AssetLifecycleResponse,
  type EvidenceState,
  type MilestoneT,
  type RenewalItem,
  type RenewalPlanResponse,
} from "@/lib/api";
import { canSee } from "@/lib/access";

interface AssetSummaryDevice {
  hostname: string;
  ip?: string | null;
  site?: string | null;
  role?: string | null;
  model?: string | null;
  os_version?: string | null;
  status?: string | null;
  is_online?: boolean | null;
  reachable?: boolean | null;
  reachability_state?: string | null;
  ping_latency_ms?: number | null;
  last_seen?: string | null;
  last_observed_at?: string | null;
  score?: number | null;
  technical_score?: number | null;
  architecture_score?: number | null;
  system_score?: number | null;
  coverage_pct?: number | null;
}

interface AssetSummaryResponse {
  hostname: string;
  device: AssetSummaryDevice;
  cves_count: number;
  critical_cves: number;
  findings_count: number;
  critical_findings: number;
  high_findings: number;
  latest_finding?: {
    rule_name: string;
    severity: string;
    description?: string | null;
    created_at?: string | null;
  } | null;
}
import { KpiCard } from "./kpi-card";
import { Loading, ErrorBox } from "./bits";
import { AssetIntelligencePanel } from "./asset-intelligence";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const H_CLS: Record<string, string> = {
  immediate: "bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/25",
  "0-6 months": "bg-orange-500/10 text-orange-600 dark:text-orange-400 border-orange-500/25",
  "6-12 months": "bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/25",
  "12-24 months": "bg-blue-500/10 text-blue-600 dark:text-blue-400 border-blue-500/25",
  monitor: "bg-muted text-muted-foreground border-border",
};

const H_LABEL: Record<string, string> = {
  immediate: "Immédiat",
  "0-6 months": "0–6 mois",
  "6-12 months": "6–12 mois",
  "12-24 months": "12–24 mois",
  monitor: "À surveiller",
};

const EV_BADGE: Record<EvidenceState, { label: string; className: string }> = {
  confirmed: {
    label: "Mesuré",
    className: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
  },
  inferred: {
    label: "Déduit",
    className: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400",
  },
  declared: {
    label: "Déclaré",
    className: "border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-400",
  },
  unknown: {
    label: "Inconnu",
    className: "border-border bg-muted text-muted-foreground",
  },
};

function formatDateFr(raw?: string | null): string {
  if (!raw) return "Inconnue";
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toLocaleDateString("fr-FR", { day: "2-digit", month: "2-digit", year: "numeric" });
}

function formatDateTimeFr(raw?: string | null): string {
  if (!raw) return "—";
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toLocaleString("fr-FR", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function pickMilestone(lifecycle: AssetLifecycleResponse | null, keys: string[]): MilestoneT | null {
  if (!lifecycle) return null;
  const hw = lifecycle.hardware?.record?.milestones ?? {};
  const sw = lifecycle.software?.record?.milestones ?? {};
  for (const k of keys) {
    if (hw[k]?.date) return hw[k];
  }
  for (const k of keys) {
    if (sw[k]?.date) return sw[k];
  }
  for (const k of keys) {
    if (hw[k]) return hw[k];
    if (sw[k]) return sw[k];
  }
  return null;
}

function resolveEolStatus(
  lifecycle: AssetLifecycleResponse | null,
  eosMilestone: MilestoneT | null,
  eolMilestone: MilestoneT | null
): { label: "En fin de vie" | "En fin de support" | "Maintenu" | "Inconnu"; className: string } {
  const candidates = [
    lifecycle?.overall_status,
    lifecycle?.hardware?.presentation?.status,
    lifecycle?.software?.presentation?.status,
  ]
    .filter(Boolean)
    .map((s) => String(s).toLowerCase());

  const joined = candidates.join(" ");

  if (
    /eol|end_of_life|past_ldos|unsupported|obsolete|expired|fin_de_vie/.test(joined) ||
    (eolMilestone?.date && Date.parse(eolMilestone.date) < Date.now())
  ) {
    return {
      label: "En fin de vie",
      className: "border-red-500/30 bg-red-500/15 text-red-700 dark:text-red-400",
    };
  }

  if (
    /eos|end_of_sale|end_of_support|approaching|expiring|near_eol|maintenance_ended|fin_de_support/.test(joined) ||
    (eosMilestone?.date && Date.parse(eosMilestone.date) < Date.now())
  ) {
    return {
      label: "En fin de support",
      className: "border-amber-500/30 bg-amber-500/15 text-amber-700 dark:text-amber-400",
    };
  }

  if (/supported|active|maintained|current|maintenu/.test(joined)) {
    return {
      label: "Maintenu",
      className: "border-emerald-500/30 bg-emerald-500/15 text-emerald-700 dark:text-emerald-400",
    };
  }

  return {
    label: "Inconnu",
    className: "border-border bg-muted text-muted-foreground",
  };
}

function resolveDominantEvidence(
  item: RenewalItem,
  eosMilestone: MilestoneT | null,
  eolMilestone: MilestoneT | null,
  identity: AssetIdentityResponse | null
): { state: EvidenceState; source: string | null } {
  const preferred = eolMilestone?.date ? eolMilestone : eosMilestone?.date ? eosMilestone : null;
  if (preferred) {
    return { state: preferred.state ?? "unknown", source: preferred.source || null };
  }
  if (identity?.identity?.identity_state) {
    return { state: identity.identity.identity_state, source: "Identité collectée" };
  }
  const knownComp = (item.components ?? []).find((c) => c.known && c.evidence_state);
  if (knownComp) {
    return { state: knownComp.evidence_state, source: "Plan de renouvellement" };
  }
  return { state: "unknown", source: null };
}

function defaultRecommendation(horizon: string): string {
  switch (horizon) {
    case "immediate":
      return "Remplacement prioritaire recommandé sans délai (fin de support atteinte ou criticité élevée).";
    case "0-6 months":
      return "Planifier le remplacement à court terme (fenêtre de 0 à 6 mois) et préparer l'approvisionnement.";
    case "6-12 months":
      return "Intégrer le renouvellement au budget annuel (fenêtre de 6 à 12 mois).";
    case "12-24 months":
      return "Anticiper le renouvellement dans le plan pluriannuel (12 à 24 mois).";
    default:
      return "Maintenir sous surveillance régulière et compléter les données de cycle de vie manquantes si besoin.";
  }
}

function reachabilityInfo(device?: AssetSummaryDevice | null): {
  label: string;
  tone: "ok" | "warn" | "danger" | "muted";
} {
  if (!device) return { label: "Inconnue", tone: "muted" };
  if (device.status === "online_reachable" || (device.is_online === true && device.reachable === true)) {
    return { label: "En ligne · joignable", tone: "ok" };
  }
  if (device.status === "online_unreachable" || (device.is_online === true && device.reachable === false)) {
    return { label: "En ligne · console injoignable", tone: "warn" };
  }
  if (device.status === "online_console_unknown") {
    return { label: "En ligne · console non testée", tone: "warn" };
  }
  if (device.status === "offline" || device.is_online === false || device.reachability_state === "DOWN") {
    return { label: "Hors ligne", tone: "danger" };
  }
  if (device.reachability_state === "UP" || device.reachable === true) {
    return { label: "En ligne · joignable", tone: "ok" };
  }
  return { label: "Inconnue", tone: "muted" };
}

export function EquipmentLifecycleDetailContent({ hostname }: { hostname: string }) {
  const [item, setItem] = useState<RenewalItem | null>(null);
  const [summary, setSummary] = useState<AssetSummaryResponse | null>(null);
  const [lifecycle, setLifecycle] = useState<AssetLifecycleResponse | null>(null);
  const [identity, setIdentity] = useState<AssetIdentityResponse | null>(null);
  const [loadingLive, setLoadingLive] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const canOpenFullDevice = canSee(getAccess(), "/parc");

  useEffect(() => {
    let cancelled = false;
    setLoadingLive(true);
    setError(null);
    setSummary(null);
    setLifecycle(null);
    setIdentity(null);

    const encoded = encodeURIComponent(hostname);
    Promise.allSettled([
      apiGet<RenewalPlanResponse>("/api/v1/renewal-plan"),
      apiGet<AssetSummaryResponse>(`/api/v1/assets/${encoded}/summary`),
      apiGet<AssetLifecycleResponse>(`/api/v1/assets/${encoded}/lifecycle`),
      apiGet<AssetIdentityResponse>(`/api/v1/assets/${encoded}/identity`),
    ]).then(([planRes, sumRes, lcRes, idRes]) => {
      if (cancelled) return;
      if (planRes.status === "fulfilled") {
        const found = planRes.value.items.find(
          (i) => i.hostname.toLowerCase() === hostname.toLowerCase()
        ) ?? null;
        setItem(found);
      }
      if (sumRes.status === "fulfilled") setSummary(sumRes.value);
      if (lcRes.status === "fulfilled") setLifecycle(lcRes.value);
      if (idRes.status === "fulfilled") setIdentity(idRes.value);
      if (sumRes.status === "rejected" && lcRes.status === "rejected" && planRes.status === "rejected") {
        setError(`Impossible de charger la fiche de ${hostname}.`);
      }
      setLoadingLive(false);
    });

    return () => {
      cancelled = true;
    };
  }, [hostname]);

  if (error) return <ErrorBox error={error} />;
  if (loadingLive && !summary && !item && !lifecycle) return <Loading />;

  const dev = summary?.device ?? null;
  const eosMilestone = pickMilestone(lifecycle, ["end_of_sale"]);
  const eolMilestone = pickMilestone(lifecycle, ["last_date_of_support", "end_of_security_support", "end_of_software_maintenance"]);
  const eolBadge = resolveEolStatus(lifecycle, eosMilestone, eolMilestone);
  const evidence = item
    ? resolveDominantEvidence(item, eosMilestone, eolMilestone, identity)
    : { state: (identity?.identity?.identity_state ?? "unknown") as EvidenceState, source: null };
  const evStyle = EV_BADGE[evidence.state] ?? EV_BADGE.unknown;

  const displayIp = dev?.ip ?? "—";
  const displaySite = item?.site ?? dev?.site ?? "—";
  const displayRole = item?.role ?? dev?.role ?? "—";
  const displayModel =
    dev?.model ??
    identity?.identity?.product.exact_pid.value ??
    identity?.identity?.product.model_label.value ??
    identity?.identity?.product.product_family.value ??
    "—";
  const displayOs =
    dev?.os_version ??
    identity?.identity?.software.version_raw ??
    identity?.identity?.software.train ??
    "Inconnue";

  const reach = reachabilityInfo(dev);
  const findingsCount = summary?.findings_count ?? null;
  const cvesCount = summary?.cves_count ?? null;
  const criticalCves = summary?.critical_cves ?? 0;
  const latestFinding = summary?.latest_finding ?? null;

  const rationaleLines = [
    ...(item?.rationale ?? []),
    ...(item?.horizon_basis ?? []),
    ...(lifecycle?.hardware?.presentation?.note ? [lifecycle.hardware.presentation.note] : []),
    ...(lifecycle?.software?.presentation?.note ? [lifecycle.software.presentation.note] : []),
  ].filter((v, idx, arr) => Boolean(v) && arr.indexOf(v) === idx);

  const deviceHref = `/device/${encodeURIComponent(hostname)}`;

  const reachDotCls =
    reach.tone === "ok"
      ? "bg-emerald-500"
      : reach.tone === "warn"
        ? "bg-amber-500"
        : reach.tone === "danger"
          ? "bg-red-500"
          : "bg-muted-foreground/50";

  return (
    <div className="h-full w-full overflow-y-auto p-4 md:p-6">
      <div className="mx-auto max-w-6xl space-y-5">
        {/* Barre de navigation supérieure */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Link
            href="/cycle-de-vie"
            className="inline-flex items-center gap-1.5 rounded-md border border-border bg-card px-2.5 py-1.5 text-xs font-medium text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          >
            <ArrowLeft className="size-3.5" />
            Plan de renouvellement
          </Link>
          {canOpenFullDevice && (
            <Button asChild size="sm" className="h-8 text-xs">
              <Link href={deviceHref}>
                Ouvrir la fiche technique complète
                <ArrowRight className="size-3.5" />
              </Link>
            </Button>
          )}
        </div>

        {/* En-tête pleine largeur style Sentry Issue Detail */}
        <header className="rounded-lg border border-border bg-card px-5 py-4">
          <div className="flex flex-wrap items-center gap-2">
            <Server className="size-4 shrink-0 text-primary" />
            <h1 className="text-lg font-semibold tracking-tight text-foreground">{hostname}</h1>
            <span className={cn("rounded-full border px-2 py-0.5 text-[11px] font-medium", eolBadge.className)}>
              {eolBadge.label}
            </span>
            {item && (
              <span
                className={cn(
                  "rounded-md border px-2 py-0.5 text-[11px] font-medium tabular-nums",
                  H_CLS[item.horizon] ?? H_CLS.monitor
                )}
              >
                Priorité : {H_LABEL[item.horizon] ?? item.horizon} ({item.score}/100)
              </span>
            )}
          </div>

          <div className="mt-2 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1 font-mono text-foreground/90">
              <Network className="size-3.5 text-muted-foreground" />
              {displayIp}
            </span>
            <span aria-hidden="true">·</span>
            <span className="inline-flex items-center gap-1">
              <MapPin className="size-3.5 text-muted-foreground" />
              {displaySite}
            </span>
            <span aria-hidden="true">·</span>
            <span className="inline-flex items-center gap-1">
              <Cpu className="size-3.5 text-muted-foreground" />
              {displayModel}
            </span>
            <span aria-hidden="true">·</span>
            <span className="capitalize">{displayRole}</span>
          </div>
        </header>

        {/* Layout Sentry Issue Detail 2 colonnes : Contenu principal + Sidebar sticky */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-[minmax(0,1fr)_340px]">
          {/* Colonne principale gauche */}
          <div className="min-w-0 space-y-5">
            {/* 1. Intelligence d'actif détaillée (onglets flush Sentry) */}
            <section className="overflow-hidden rounded-lg border border-border bg-card">
              <AssetIntelligencePanel hostname={hostname} />
            </section>

            {/* 2. Composantes du score de renouvellement (avec barres horizontales) */}
            {item && (
              <section className="rounded-lg border border-border bg-card p-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-xs font-semibold uppercase tracking-wide text-foreground">
                    Composantes du score de renouvellement
                  </h2>
                  <span className="font-mono text-xs tabular-nums text-muted-foreground">
                    {item.score}/100 · plage {item.score_range[0]}–{item.score_range[1]}
                  </span>
                </div>
                <div className="divide-y divide-border/50">
                  {(item.components ?? []).map((c) => {
                    const ratio = c.known && c.weight > 0 ? Math.min(100, Math.max(0, Math.round((c.points / c.weight) * 100))) : 0;
                    const barFill = ratio >= 75 ? "bg-red-500" : "bg-primary";
                    return (
                      <div key={c.id} className="flex items-center justify-between gap-4 py-2 text-xs">
                        <span className="min-w-0 truncate text-foreground">{c.label}</span>
                        <div className="flex shrink-0 items-center gap-3">
                          <div className="h-1.5 w-24 overflow-hidden rounded-full bg-muted sm:w-32">
                            {c.known && ratio > 0 && (
                              <div
                                className={cn("h-full rounded-full transition-all", barFill)}
                                style={{ width: `${ratio}%` }}
                              />
                            )}
                          </div>
                          <span className="w-24 text-right font-mono text-[11px] tabular-nums">
                            {c.known ? (
                              <span className="font-medium text-foreground">
                                {c.points}/{c.weight}
                              </span>
                            ) : (
                              <span className="text-muted-foreground">inconnu (0/{c.weight})</span>
                            )}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </section>
            )}
          </div>

          {/* Sidebar propriétés sticky droite */}
          <aside className="space-y-4 self-start lg:sticky lg:top-4">
            {/* Carte 1 : État en direct */}
            <section className="rounded-lg border border-border bg-card p-4">
              <div className="mb-2.5 flex items-center justify-between gap-2">
                <h2 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-foreground">
                  <Activity className="size-3.5 text-primary" />
                  État en direct
                </h2>
                {loadingLive && (
                  <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground">
                    <Loader2 className="size-3 animate-spin" />
                    Mesures…
                  </span>
                )}
              </div>

              <div className="divide-y divide-border/60 text-xs">
                <div className="flex items-start justify-between gap-3 py-2">
                  <span className="text-muted-foreground">Joignabilité</span>
                  <div className="text-right">
                    <div className="inline-flex items-center gap-1.5 font-medium text-foreground">
                      <span aria-hidden="true" className={cn("size-2 shrink-0 rounded-full", reachDotCls)} />
                      <span>{reach.label}</span>
                    </div>
                    {typeof dev?.ping_latency_ms === "number" && (
                      <div className="mt-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
                        Latence : {Math.round(dev.ping_latency_ms)} ms
                      </div>
                    )}
                  </div>
                </div>

                <div className="flex items-start justify-between gap-3 py-2">
                  <span className="text-muted-foreground">Score de conformité</span>
                  <div className="text-right">
                    <div className="font-semibold tabular-nums text-foreground">
                      {dev?.score != null ? `${Math.round(dev.score)} %` : "Inconnu"}
                    </div>
                    <div className="mt-0.5 text-[11px] text-muted-foreground">
                      {dev?.last_observed_at || dev?.last_seen
                        ? `Vu le ${formatDateTimeFr(dev.last_observed_at ?? dev.last_seen)}`
                        : "Observation indisponible"}
                    </div>
                  </div>
                </div>

                <div className="flex items-start justify-between gap-3 py-2">
                  <span className="text-muted-foreground">CVE &amp; constats</span>
                  <div className="text-right">
                    <div className="inline-flex items-center gap-1 font-medium tabular-nums text-foreground">
                      <ShieldAlert className="size-3.5 shrink-0 text-amber-500" />
                      {cvesCount != null || findingsCount != null ? (
                        <span>
                          {cvesCount ?? 0} CVE · {findingsCount ?? 0} constat(s)
                        </span>
                      ) : (
                        <span className="font-normal text-muted-foreground">Données non chargées</span>
                      )}
                    </div>
                    {criticalCves > 0 && (
                      <div className="mt-0.5 text-[11px] font-medium text-red-600 dark:text-red-400">
                        Dont {criticalCves} CVE critique(s)
                      </div>
                    )}
                  </div>
                </div>

                <div className="pt-2.5">
                  <div className="text-[11px] font-medium text-muted-foreground">Constat prioritaire</div>
                  {latestFinding ? (
                    <div className="mt-1 flex flex-wrap items-center justify-between gap-1.5">
                      <span className="font-medium text-foreground">{latestFinding.rule_name}</span>
                      <span className="rounded border border-border bg-muted/50 px-1.5 py-0.5 font-mono text-[10px] font-medium text-muted-foreground">
                        {latestFinding.severity}
                      </span>
                    </div>
                  ) : (
                    <p className="mt-1 text-[11px] text-muted-foreground">
                      {loadingLive
                        ? "Récupération des constats en cours…"
                        : summary
                          ? "Aucun constat actif remonté pour cet équipement."
                          : "Fiche en direct indisponible — affichage basé sur les données de cycle de vie."}
                    </p>
                  )}
                </div>
              </div>
            </section>

            {/* Carte 2 : Jalons Cycle de vie & Recommandation */}
            <section className="rounded-lg border border-border bg-card p-4">
              <div className="mb-2.5 flex items-center justify-between gap-2">
                <h2 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-foreground">
                  <CalendarClock className="size-3.5 text-primary" />
                  Jalons Cycle de vie &amp; Recommandation
                </h2>
              </div>

              <div className="divide-y divide-border/60 text-xs">
                <div className="flex items-center justify-between gap-3 py-2">
                  <span className="text-muted-foreground">Fin de vente (EoS)</span>
                  <span className="font-mono font-medium tabular-nums text-foreground">
                    {formatDateFr(eosMilestone?.date)}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-3 py-2">
                  <span className="text-muted-foreground">Fin de support (EoL)</span>
                  <span className="font-mono font-medium tabular-nums text-foreground">
                    {formatDateFr(eolMilestone?.date)}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-3 py-2">
                  <span className="text-muted-foreground">Version OS</span>
                  <span className="max-w-[180px] truncate font-mono font-medium text-foreground" title={displayOs}>
                    {displayOs}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-3 py-2">
                  <span className="text-muted-foreground">Preuve</span>
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className={cn("rounded border px-1.5 py-0.5 text-[11px] font-medium", evStyle.className)}>
                      {evStyle.label}
                    </span>
                    {evidence.source && (
                      <span className="max-w-[110px] truncate text-[11px] text-muted-foreground" title={evidence.source}>
                        {evidence.source}
                      </span>
                    )}
                  </div>
                </div>
              </div>

              <div className="mt-3 rounded-md border border-border/70 bg-muted/25 p-3 text-xs">
                <div className="mb-1 text-[11px] font-semibold text-foreground">Justification</div>
                {rationaleLines.length > 0 ? (
                  <ul className="list-disc space-y-1 pl-4 text-[11px] text-muted-foreground">
                    {rationaleLines.map((line) => (
                      <li key={line}>{line}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-[11px] text-muted-foreground">{defaultRecommendation(item?.horizon ?? "monitor")}</p>
                )}
                {item?.priority_may_be_underestimated && (
                  <p className="mt-2 flex items-start gap-1.5 text-[11px] text-amber-600 dark:text-amber-400">
                    <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
                    <span>
                      Priorité potentiellement sous-estimée : {item.unknown_components.length} composante(s) inconnue(s)
                      (plage estimée {item.score_range[0]}–{item.score_range[1]}).
                    </span>
                  </p>
                )}
              </div>
            </section>
          </aside>
        </div>
      </div>
    </div>
  );
}

export function CycleDeVieContent() {
  const router = useRouter();
  const [data, setData] = useState<RenewalPlanResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [siteFilter, setSiteFilter] = useState("all");
  const [roleFilter, setRoleFilter] = useState("all");
  const [horizonFilter, setHorizonFilter] = useState("all");

  useEffect(() => {
    apiGet<RenewalPlanResponse>("/api/v1/renewal-plan").then(setData).catch((e) => setError(String(e)));
  }, []);

  const sites = useMemo(() => {
    if (!data) return [];
    return Array.from(new Set(data.items.map((i) => i.site).filter(Boolean) as string[])).sort();
  }, [data]);

  const roles = useMemo(() => {
    if (!data) return [];
    return Array.from(new Set(data.items.map((i) => i.role).filter(Boolean) as string[])).sort();
  }, [data]);

  const filtered = useMemo(() => {
    if (!data) return [];
    const q = query.trim().toLowerCase();
    return data.items.filter((it) => {
      if (q && !it.hostname.toLowerCase().includes(q) && !(it.site ?? "").toLowerCase().includes(q)) return false;
      if (siteFilter !== "all" && it.site !== siteFilter) return false;
      if (roleFilter !== "all" && it.role !== roleFilter) return false;
      if (horizonFilter !== "all" && it.horizon !== horizonFilter) return false;
      return true;
    });
  }, [data, query, siteFilter, roleFilter, horizonFilter]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const s = data.summary;

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-4">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <KpiCard title="Immédiat" value={s.by_horizon["immediate"] ?? 0} icon={AlertTriangle} tone="danger" />
          <KpiCard title="0–6 mois" value={s.by_horizon["0-6 months"] ?? 0} icon={CalendarClock} tone="warning" />
          <KpiCard title="6–24 mois" value={(s.by_horizon["6-12 months"] ?? 0) + (s.by_horizon["12-24 months"] ?? 0)} icon={Eye} />
          <KpiCard title="Priorité potentiellement sous-estimée" value={s.priority_may_be_underestimated} icon={HelpCircle} tone="warning" />
        </div>

        <details className="rounded-lg border border-border bg-muted/20 px-3 py-2 text-xs text-muted-foreground">
          <summary className="cursor-pointer font-medium text-foreground">Méthode de calcul du score et des composantes inconnues</summary>
          <p className="mt-1">{data.formula} Une composante inconnue n&apos;ajoute aucun point ; elle est comptabilisée et peut sous-estimer la priorité.</p>
        </details>

        {/* Barre de filtres unique style Linear */}
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-card p-2.5">
          <div className="relative min-w-[200px] flex-1 max-w-xs">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filtrer par équipement ou site…"
              className="h-7 w-full rounded-md border border-border bg-background pl-8 pr-3 text-xs outline-none focus:border-primary"
            />
          </div>
          <select value={siteFilter} onChange={(e) => setSiteFilter(e.target.value)} aria-label="Filtrer par site" className="h-7 rounded-md border border-border bg-background px-2 text-xs font-medium text-foreground">
            <option value="all">Tous les sites</option>
            {sites.map((site) => <option key={site} value={site}>{site}</option>)}
          </select>
          <select value={roleFilter} onChange={(e) => setRoleFilter(e.target.value)} aria-label="Filtrer par rôle" className="h-7 rounded-md border border-border bg-background px-2 text-xs font-medium text-foreground">
            <option value="all">Tous les rôles</option>
            {roles.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
          <select value={horizonFilter} onChange={(e) => setHorizonFilter(e.target.value)} aria-label="Filtrer par horizon" className="h-7 rounded-md border border-border bg-background px-2 text-xs font-medium text-foreground">
            <option value="all">Tous les horizons</option>
            {Object.entries(H_LABEL).map(([k, lbl]) => <option key={k} value={k}>{lbl}</option>)}
          </select>
          <span className="ml-auto font-mono text-xs tabular-nums text-muted-foreground">
            {filtered.length} / {s.total} équipements
          </span>
        </div>

        {/* Tableau du plan de renouvellement */}
        <div className="overflow-hidden rounded-lg border border-border bg-card">
          <div className="border-b border-border/70 px-3.5 py-2 text-[11px] text-muted-foreground">
            Cliquez sur un équipement pour ouvrir sa fiche complète de cycle de vie et son état en direct
          </div>
          <div className="max-h-[65vh] overflow-y-auto">
            <Table>
              <TableHeader>
                <TableRow className="text-[11px] hover:bg-transparent">
                  <TableHead className="h-8">Équipement</TableHead>
                  <TableHead className="h-8">Site</TableHead>
                  <TableHead className="h-8">Rôle</TableHead>
                  <TableHead className="h-8 text-right">Score</TableHead>
                  <TableHead className="h-8">Plage</TableHead>
                  <TableHead className="h-8">Horizon</TableHead>
                  <TableHead className="h-8">Données manquantes</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody className="divide-y divide-border/50">
                {filtered.map((it) => {
                  const unkCount = it.unknown_components.length;
                  const totalComp = (it.components ?? []).length || 7;
                  const unkTooltip = (it.components ?? [])
                    .filter((c) => !c.known)
                    .map((c) => c.label)
                    .join(" · ");
                  const href = `/cycle-de-vie/${encodeURIComponent(it.hostname)}`;
                  return (
                    <TableRow
                      key={it.hostname}
                      className="cursor-pointer text-xs transition-colors hover:bg-muted/35"
                      onClick={() => router.push(href)}
                    >
                      <TableCell className="py-2 font-medium">
                        <Link
                          href={href}
                          onClick={(e) => e.stopPropagation()}
                          className="group inline-flex items-center gap-1.5 text-left font-medium text-foreground hover:text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                          title={`Ouvrir la fiche cycle de vie de ${it.hostname}`}
                        >
                          <span>{it.hostname}</span>
                          <FileText className="size-3.5 shrink-0 text-muted-foreground opacity-60 transition-opacity group-hover:text-primary group-hover:opacity-100" />
                        </Link>
                      </TableCell>
                      <TableCell className="py-2 text-muted-foreground">{it.site ?? "—"}</TableCell>
                      <TableCell className="py-2 text-muted-foreground capitalize">{it.role ?? "—"}</TableCell>
                      <TableCell className="py-2 text-right font-mono font-semibold tabular-nums">{it.score}</TableCell>
                      <TableCell className="py-2 font-mono text-[11px] tabular-nums text-muted-foreground">{it.score_range[0]}–{it.score_range[1]}</TableCell>
                      <TableCell className="py-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className={cn("rounded border px-1.5 py-0.5 text-[11px] font-medium", H_CLS[it.horizon] ?? H_CLS.monitor)}>
                            {H_LABEL[it.horizon] ?? it.horizon}
                          </span>
                          {it.priority_may_be_underestimated && (
                            <span className="text-[11px] text-amber-600 dark:text-amber-400" title="Une ou plusieurs composantes du score sont inconnues">
                              ⚠ sous-estimée
                            </span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="py-2">
                        {unkCount === 0 ? (
                          <span className="rounded border border-emerald-500/20 bg-emerald-500/10 px-1.5 py-0.5 text-[11px] text-emerald-700 dark:text-emerald-400">
                            Complet
                          </span>
                        ) : (
                          <span
                            title={unkTooltip || it.unknown_components.join(", ")}
                            className="rounded border border-border bg-muted/50 px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-muted-foreground"
                          >
                            {unkCount}/{totalComp} inconnues
                          </span>
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })}
                {filtered.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={7} className="py-8 text-center text-xs text-muted-foreground">
                      Aucun équipement ne correspond aux filtres sélectionnés.
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </div>
        </div>
      </div>
    </div>
  );
}

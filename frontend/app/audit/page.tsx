"use client";

import { useMemo } from "react";
import Link from "next/link";
import {
  ShieldCheck,
  ShieldAlert,
  Flame,
  Lock,
  GitCompare,
  FileCheck2,
  ArrowRight,
  AlertTriangle,
  Info,
} from "lucide-react";
import { AppShell } from "@/components/naica/app-shell";
import { useSiteFilter } from "@/components/naica/site-context";
import { useApiGet } from "@/hooks/use-api";
import { type CvesResponse } from "@/lib/api";
import { KpiCard } from "@/components/naica/kpi-card";
import { ScorePill, Loading, ErrorBox } from "@/components/naica/bits";
import { cn } from "@/lib/utils";

interface ComplianceBreakdown {
  devices: number;
  score: number | null;
  technical: number | null;
  architecture: number | null;
  system: number | null;
  unmeasured: number;
  coverage_pct: number | null;
  accepted_exceptions: number;
  method: string;
}

interface SecurityHygieneSynthesis {
  generated_at: string;
  site_filter: string | null;
  summary: {
    global_security_score: number | null;
    fortigate_avg_score: number | null;
    l2_avg_score: number | null;
    fortigate_sites_audited: number;
    fortigate_p1_tasks: number;
    fortigate_p2_tasks: number;
    fortigate_total_tasks: number;
    l2_switches_audited: number;
    l2_exposed_switches: number;
    l2_exposed_access_ports: number;
  };
  fortigate: {
    summary: {
      sites_audited: number;
      avg_hygiene_score: number | null;
      total_policies: number;
      total_all_to_all: number;
      total_temporary: number;
      total_service_any: number;
      total_disabled: number;
      p1_tasks: number;
      p2_tasks: number;
      total_tasks: number;
    };
  };
  l2_port_security: {
    summary: {
      switches_total: number;
      switches_audited: number;
      switches_uncollected: number;
      avg_hardening_score: number | null;
      hardened_switches: number;
      exposed_switches: number;
      total_access_ports: number;
      exposed_access_ports: number;
      controls_adoption: {
        port_security: number;
        bpdu_guard: number;
        dhcp_snooping: number;
        storm_control: number;
        dot1x_nac: number;
      };
    };
  };
  unused_policies?: {
    evidence_state: string;
    sites_total: number;
    sites_collected: number;
    sites_uncollected: number;
    total_policies_analyzed: number;
    zero_hit_policies: number | null;
    stale_policies: number | null;
  };
}

function AuditDashboard() {
  const { selectedSite } = useSiteFilter();

  const hygieneEndpoint = selectedSite
    ? `/api/v1/security/hygiene/overview?site=${encodeURIComponent(selectedSite)}`
    : "/api/v1/security/hygiene/overview";

  const { data: compliance, error: compError } =
    useApiGet<ComplianceBreakdown>("/api/v1/compliance/score-breakdown");
  const { data: cves, error: cveError } =
    useApiGet<CvesResponse>("/api/v1/cves?min_cvss=7");
  const { data: hygiene, error: hygieneError } =
    useApiGet<SecurityHygieneSynthesis>(hygieneEndpoint);

  const cveMetrics = useMemo(() => {
    if (!cves) return null;
    const filteredItems = selectedSite
      ? cves.items.filter((row) => row.site === selectedSite)
      : cves.items;
    const distinctCves = new Set(filteredItems.map((row) => row.cve_id)).size;
    const distinctDevices = new Set(filteredItems.map((row) => row.hostname)).size;
    const occurrences = selectedSite ? filteredItems.length : cves.count;
    const critical = selectedSite
      ? filteredItems.filter((row) => (row.cvss_score ?? 0) >= 9).length
      : cves.summary.critical;
    const high = selectedSite
      ? filteredItems.filter((row) => (row.cvss_score ?? 0) >= 7 && (row.cvss_score ?? 0) < 9).length
      : cves.summary.high;
    return {
      distinctCves,
      distinctDevices,
      occurrences,
      critical,
      high,
      capped: !selectedSite && cves.items.length < cves.count,
      loadedRows: filteredItems.length,
    };
  }, [cves, selectedSite]);

  const anyLoading = !compliance && !cves && !hygiene && !compError && !cveError && !hygieneError;
  if (anyLoading) {
    return <Loading label="Chargement de la synthèse sécurité & conformité…" />;
  }

  const fg = hygiene?.fortigate.summary;
  const l2 = hygiene?.l2_port_security.summary;
  const unused = hygiene?.unused_policies;

  const priorityItems: Array<{
    id: string;
    tone: "danger" | "warning" | "info";
    title: string;
    detail: string;
    href: string;
    cta: string;
  }> = [];

  if (fg && fg.p1_tasks > 0) {
    priorityItems.push({
      id: "fg-p1",
      tone: "danger",
      title: `${fg.p1_tasks} action(s) pare-feu P1 (ANY→ANY)`,
      detail: `${fg.total_all_to_all} règle(s) permissive(s) sur ${fg.sites_audited} site(s) audité(s).`,
      href: "/fortigate",
      cta: "Revue pare-feu",
    });
  }
  if (cveMetrics && cveMetrics.critical > 0) {
    priorityItems.push({
      id: "cve-crit",
      tone: "danger",
      title: `${cveMetrics.critical.toLocaleString("fr-FR")} occurrence(s) CVE critique(s) (CVSS ≥ 9)`,
      detail: `${cveMetrics.distinctCves} CVE distincte(s) observée(s) sur ${cveMetrics.distinctDevices} actif(s).`,
      href: "/vulnerabilites",
      cta: "Voir les CVE",
    });
  }
  if (l2 && l2.exposed_switches > 0) {
    priorityItems.push({
      id: "l2-exp",
      tone: "warning",
      title: `${l2.exposed_switches} / ${l2.switches_audited} commutateur(s) L2 exposé(s)`,
      detail: `${l2.exposed_access_ports.toLocaleString("fr-FR")} port(s) d'accès sans Port-Security sur ${l2.total_access_ports.toLocaleString("fr-FR")} évalué(s).`,
      href: "/securite-l2",
      cta: "Durcir le L2",
    });
  }
  if (compliance && compliance.unmeasured > 0) {
    priorityItems.push({
      id: "comp-unm",
      tone: "info",
      title: `${compliance.unmeasured} équipement(s) sans preuve fraîche (< 7j)`,
      detail: `Couverture conformité actuelle : ${compliance.coverage_pct !== null ? `${compliance.coverage_pct}%` : "—"} (les équipements sans preuve ne sont pas notés).`,
      href: "/conformite",
      cta: "Inspecter les preuves",
    });
  }

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-5">
        {selectedSite && (
          <div className="flex items-center gap-2 rounded-lg border border-primary/30 bg-primary/5 px-3 py-2 text-xs text-foreground">
            <Info className="size-3.5 text-primary shrink-0" />
            <span>
              Périmètre filtré sur le site <strong>{selectedSite}</strong> (FortiGate, L2 et CVE chargées). Le score de conformité CIS global reste calculé à l&apos;échelle du parc.
            </span>
          </div>
        )}

        {(compError || cveError || hygieneError) && (
          <ErrorBox error={[compError, cveError, hygieneError].filter(Boolean).join(" · ")} />
        )}

        {/* Bandeau de KPIs transversaux (1 par domaine + couverture des preuves) */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
          <KpiCard
            title="Conformité CIS (gouvernée)"
            value={compliance?.score !== null && compliance?.score !== undefined ? `${compliance.score}%` : "—"}
            hint={
              compliance
                ? `Technique : ${compliance.technical ?? "—"}% · ${compliance.accepted_exceptions} exception(s)`
                : "Chargement…"
            }
            icon={ShieldCheck}
            href="/conformite"
            tone={
              compliance?.score === null || compliance?.score === undefined
                ? "default"
                : compliance.score >= 80
                  ? "success"
                  : compliance.score >= 50
                    ? "warning"
                    : "danger"
            }
          />
          <KpiCard
            title="CVE distinctes (CVSS ≥ 7)"
            value={cveMetrics ? cveMetrics.distinctCves.toLocaleString("fr-FR") : "—"}
            hint={
              cveMetrics
                ? `${cveMetrics.distinctDevices} actifs · ${cveMetrics.occurrences.toLocaleString("fr-FR")} occurrences`
                : "Chargement…"
            }
            icon={ShieldAlert}
            href="/vulnerabilites"
            tone={cveMetrics && cveMetrics.critical > 0 ? "danger" : cveMetrics && cveMetrics.high > 0 ? "warning" : "default"}
          />
          <KpiCard
            title="Hygiène pare-feu FortiGate"
            value={fg?.avg_hygiene_score !== null && fg?.avg_hygiene_score !== undefined ? `${fg.avg_hygiene_score}%` : "—"}
            hint={
              fg
                ? `${fg.p1_tasks} P1 · ${fg.p2_tasks} P2 · ${fg.total_policies.toLocaleString("fr-FR")} règles`
                : "Chargement…"
            }
            icon={Flame}
            href="/fortigate"
            tone={
              fg?.avg_hygiene_score === null || fg?.avg_hygiene_score === undefined
                ? "default"
                : fg.p1_tasks > 0 || fg.avg_hygiene_score < 50
                  ? "danger"
                  : fg.avg_hygiene_score < 80
                    ? "warning"
                    : "success"
            }
          />
          <KpiCard
            title="Durcissement ports (L2)"
            value={l2?.avg_hardening_score !== null && l2?.avg_hardening_score !== undefined ? `${l2.avg_hardening_score}%` : "—"}
            hint={
              l2
                ? `${l2.switches_audited}/${l2.switches_total} commutateurs · ${l2.exposed_access_ports.toLocaleString("fr-FR")} ports exposés`
                : "Chargement…"
            }
            icon={Lock}
            href="/securite-l2"
            tone={
              l2?.avg_hardening_score === null || l2?.avg_hardening_score === undefined
                ? "default"
                : l2.avg_hardening_score >= 80
                  ? "success"
                  : l2.avg_hardening_score >= 50
                    ? "warning"
                    : "danger"
            }
          />
          <KpiCard
            title="Couverture des preuves"
            value={compliance?.coverage_pct !== null && compliance?.coverage_pct !== undefined ? `${compliance.coverage_pct}%` : "—"}
            hint={
              compliance
                ? `${compliance.devices - compliance.unmeasured}/${compliance.devices} équipements mesurés (< 7j)`
                : "Chargement…"
            }
            icon={FileCheck2}
            href="/conformite"
            tone={
              compliance?.coverage_pct === null || compliance?.coverage_pct === undefined
                ? "default"
                : compliance.coverage_pct >= 80
                  ? "success"
                  : compliance.coverage_pct >= 50
                    ? "warning"
                    : "danger"
            }
          />
        </div>

        {/* Synthèse par domaine spécialisé (sans duplication des tables détaillées) */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {/* Domaine 1 : Conformité CIS */}
          <div className="rounded-xl border border-border bg-card p-4 shadow-xs flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="size-4 text-primary shrink-0" />
                  <div>
                    <h2 className="text-sm font-semibold text-foreground">Conformité CIS &amp; politiques NAICA</h2>
                    <p className="text-xs text-muted-foreground">Scores par axe, écarts de configuration et exceptions</p>
                  </div>
                </div>
                <ScorePill score={compliance?.score ?? null} />
              </div>

              <div className="grid grid-cols-3 gap-2 text-xs">
                <div className="rounded-lg bg-muted/50 px-2.5 py-2">
                  <div className="text-[11px] text-muted-foreground">Architecture</div>
                  <div className="font-mono text-sm font-semibold tabular-nums">
                    {compliance?.architecture !== null && compliance?.architecture !== undefined ? `${compliance.architecture}%` : "—"}
                  </div>
                </div>
                <div className="rounded-lg bg-muted/50 px-2.5 py-2">
                  <div className="text-[11px] text-muted-foreground">Système</div>
                  <div className="font-mono text-sm font-semibold tabular-nums">
                    {compliance?.system !== null && compliance?.system !== undefined ? `${compliance.system}%` : "—"}
                  </div>
                </div>
                <div className="rounded-lg bg-muted/50 px-2.5 py-2">
                  <div className="text-[11px] text-muted-foreground">Sans preuve (&gt; 7j)</div>
                  <div className={cn("font-mono text-sm font-semibold tabular-nums", (compliance?.unmeasured ?? 0) > 0 && "text-amber-600 dark:text-amber-400")}>
                    {compliance ? `${compliance.unmeasured} / ${compliance.devices}` : "—"}
                  </div>
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between border-t border-border/60 pt-3 text-xs">
              <span className="text-muted-foreground">
                {compliance ? `${compliance.accepted_exceptions} exception(s) approuvée(s)` : "—"}
              </span>
              <Link href="/conformite" className="inline-flex items-center gap-1 font-medium text-primary hover:underline">
                Ouvrir Conformité CIS <ArrowRight className="size-3.5" />
              </Link>
            </div>
          </div>

          {/* Domaine 2 : Vulnérabilités / CVE */}
          <div className="rounded-xl border border-border bg-card p-4 shadow-xs flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="size-4 text-primary shrink-0" />
                  <div>
                    <h2 className="text-sm font-semibold text-foreground">Vulnérabilités applicables (CVE / PSIRT)</h2>
                    <p className="text-xs text-muted-foreground">Distinction explicite : CVE distinctes, actifs et occurrences</p>
                  </div>
                </div>
                {cveMetrics && (
                  <span className="rounded-md border border-border bg-muted px-2 py-0.5 font-mono text-xs font-semibold tabular-nums">
                    {cveMetrics.distinctCves} CVE
                  </span>
                )}
              </div>

              <div className="grid grid-cols-3 gap-2 text-xs">
                <div className="rounded-lg bg-muted/50 px-2.5 py-2">
                  <div className="text-[11px] text-muted-foreground">CVE distinctes</div>
                  <div className="font-mono text-sm font-semibold tabular-nums">
                    {cveMetrics ? cveMetrics.distinctCves.toLocaleString("fr-FR") : "—"}
                  </div>
                </div>
                <div className="rounded-lg bg-muted/50 px-2.5 py-2">
                  <div className="text-[11px] text-muted-foreground">Actifs concernés</div>
                  <div className="font-mono text-sm font-semibold tabular-nums">
                    {cveMetrics ? cveMetrics.distinctDevices.toLocaleString("fr-FR") : "—"}
                  </div>
                </div>
                <div className="rounded-lg bg-muted/50 px-2.5 py-2">
                  <div className="text-[11px] text-muted-foreground">Occurrences (CVE × actif)</div>
                  <div className="font-mono text-sm font-semibold tabular-nums">
                    {cveMetrics ? cveMetrics.occurrences.toLocaleString("fr-FR") : "—"}
                  </div>
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between border-t border-border/60 pt-3 text-xs">
              <span className="text-muted-foreground">
                {cveMetrics
                  ? `${cveMetrics.critical.toLocaleString("fr-FR")} critiques (CVSS ≥ 9) · ${cveMetrics.high.toLocaleString("fr-FR")} hautes`
                  : "—"}
              </span>
              <Link href="/vulnerabilites" className="inline-flex items-center gap-1 font-medium text-primary hover:underline">
                Ouvrir Vulnérabilités <ArrowRight className="size-3.5" />
              </Link>
            </div>
          </div>

          {/* Domaine 3 : Hygiène pare-feu FortiGate */}
          <div className="rounded-xl border border-border bg-card p-4 shadow-xs flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Flame className="size-4 text-primary shrink-0" />
                  <div>
                    <h2 className="text-sm font-semibold text-foreground">Politiques pare-feu FortiGate</h2>
                    <p className="text-xs text-muted-foreground">Plan de nettoyage priorisé (P1–P4) et règles 0 hit</p>
                  </div>
                </div>
                <ScorePill score={fg?.avg_hygiene_score ?? null} />
              </div>

              <div className="grid grid-cols-3 gap-2 text-xs">
                <div className="rounded-lg bg-muted/50 px-2.5 py-2">
                  <div className="text-[11px] text-muted-foreground">ANY→ANY (P1)</div>
                  <div className={cn("font-mono text-sm font-semibold tabular-nums", (fg?.total_all_to_all ?? 0) > 0 && "text-red-600 dark:text-red-400")}>
                    {fg ? fg.total_all_to_all : "—"}
                  </div>
                </div>
                <div className="rounded-lg bg-muted/50 px-2.5 py-2">
                  <div className="text-[11px] text-muted-foreground">Temporaires (P2)</div>
                  <div className={cn("font-mono text-sm font-semibold tabular-nums", (fg?.total_temporary ?? 0) > 0 && "text-amber-600 dark:text-amber-400")}>
                    {fg ? fg.total_temporary : "—"}
                  </div>
                </div>
                <div className="rounded-lg bg-muted/50 px-2.5 py-2">
                  <div className="text-[11px] text-muted-foreground">Règles 0 hit</div>
                  <div className="font-mono text-sm font-semibold tabular-nums">
                    {unused?.evidence_state === "UNCOLLECTED"
                      ? "Non collecté"
                      : unused?.zero_hit_policies !== null && unused?.zero_hit_policies !== undefined
                        ? unused.zero_hit_policies.toLocaleString("fr-FR")
                        : "—"}
                  </div>
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between border-t border-border/60 pt-3 text-xs">
              <span className="text-muted-foreground">
                {fg ? `${fg.sites_audited} site(s) audité(s) · ${fg.total_policies.toLocaleString("fr-FR")} règles` : "—"}
              </span>
              <Link href="/fortigate" className="inline-flex items-center gap-1 font-medium text-primary hover:underline">
                Ouvrir FortiGate <ArrowRight className="size-3.5" />
              </Link>
            </div>
          </div>

          {/* Domaine 4 : Sécurité des ports L2 */}
          <div className="rounded-xl border border-border bg-card p-4 shadow-xs flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Lock className="size-4 text-primary shrink-0" />
                  <div>
                    <h2 className="text-sm font-semibold text-foreground">Sécurité des ports (L2)</h2>
                    <p className="text-xs text-muted-foreground">Port-Security, BPDU Guard, DHCP Snooping, Storm-Control, 802.1X</p>
                  </div>
                </div>
                <ScorePill score={l2?.avg_hardening_score ?? null} />
              </div>

              <div className="grid grid-cols-3 gap-2 text-xs">
                <div className="rounded-lg bg-muted/50 px-2.5 py-2">
                  <div className="text-[11px] text-muted-foreground">Commutateurs évalués</div>
                  <div className="font-mono text-sm font-semibold tabular-nums">
                    {l2 ? `${l2.switches_audited} / ${l2.switches_total}` : "—"}
                  </div>
                </div>
                <div className="rounded-lg bg-muted/50 px-2.5 py-2">
                  <div className="text-[11px] text-muted-foreground">Commutateurs exposés</div>
                  <div className={cn("font-mono text-sm font-semibold tabular-nums", (l2?.exposed_switches ?? 0) > 0 && "text-red-600 dark:text-red-400")}>
                    {l2 ? `${l2.exposed_switches} / ${l2.switches_audited}` : "—"}
                  </div>
                </div>
                <div className="rounded-lg bg-muted/50 px-2.5 py-2">
                  <div className="text-[11px] text-muted-foreground">Ports d&apos;accès exposés</div>
                  <div className={cn("font-mono text-sm font-semibold tabular-nums", (l2?.exposed_access_ports ?? 0) > 0 && "text-red-600 dark:text-red-400")}>
                    {l2 ? `${l2.exposed_access_ports.toLocaleString("fr-FR")} / ${l2.total_access_ports.toLocaleString("fr-FR")}` : "—"}
                  </div>
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between border-t border-border/60 pt-3 text-xs">
              <span className="text-muted-foreground">
                {l2
                  ? `BPDU Guard : ${l2.controls_adoption.bpdu_guard}/${l2.switches_audited} · DHCP Snoop : ${l2.controls_adoption.dhcp_snooping}/${l2.switches_audited}`
                  : "—"}
              </span>
              <Link href="/securite-l2" className="inline-flex items-center gap-1 font-medium text-primary hover:underline">
                Ouvrir Sécurité L2 <ArrowRight className="size-3.5" />
              </Link>
            </div>
          </div>
        </div>

        {/* Couverture des preuves & Dérive + Priorités transversales */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <div className="rounded-xl border border-border bg-card p-4 shadow-xs space-y-3 lg:col-span-2">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-foreground">Priorités transversales à traiter</h3>
              <span className="text-[11px] text-muted-foreground">
                {priorityItems.length} point(s) d&apos;attention actif(s)
              </span>
            </div>
            {priorityItems.length === 0 ? (
              <p className="text-xs text-muted-foreground">
                Aucune priorité critique détectée sur les données collectées.
              </p>
            ) : (
              <div className="divide-y divide-border/60">
                {priorityItems.map((p) => (
                  <div key={p.id} className="flex flex-wrap items-center justify-between gap-3 py-2.5 first:pt-0 last:pb-0">
                    <div className="flex items-start gap-2.5 min-w-0">
                      <AlertTriangle
                        className={cn(
                          "size-4 mt-0.5 shrink-0",
                          p.tone === "danger"
                            ? "text-red-500"
                            : p.tone === "warning"
                              ? "text-amber-500"
                              : "text-blue-500"
                        )}
                      />
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-foreground">{p.title}</div>
                        <div className="text-[11px] text-muted-foreground">{p.detail}</div>
                      </div>
                    </div>
                    <Link
                      href={p.href}
                      className="inline-flex items-center gap-1 rounded-md border border-border bg-muted/50 px-2.5 py-1 text-xs font-medium text-foreground hover:bg-muted shrink-0"
                    >
                      {p.cta} <ArrowRight className="size-3" />
                    </Link>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-xl border border-border bg-card p-4 shadow-xs flex flex-col justify-between gap-3">
            <div className="space-y-2.5">
              <div className="flex items-center gap-2">
                <GitCompare className="size-4 text-primary shrink-0" />
                <h3 className="text-sm font-semibold text-foreground">Preuves &amp; dérive</h3>
              </div>
              <ul className="space-y-1.5 text-xs text-muted-foreground">
                <li className="flex items-center justify-between gap-2">
                  <span>Preuves conformité (&lt; 7j)</span>
                  <span className="font-mono font-medium text-foreground">
                    {compliance?.coverage_pct !== null && compliance?.coverage_pct !== undefined
                      ? `${compliance.coverage_pct}%`
                      : "—"}
                  </span>
                </li>
                <li className="flex items-center justify-between gap-2">
                  <span>Commutateurs L2 collectés</span>
                  <span className="font-mono font-medium text-foreground">
                    {l2 ? `${l2.switches_audited} / ${l2.switches_total}` : "—"}
                  </span>
                </li>
                <li className="flex items-center justify-between gap-2">
                  <span>Compteurs 0-hit FortiGate</span>
                  <span className="font-mono font-medium text-foreground">
                    {unused
                      ? unused.evidence_state === "UNCOLLECTED"
                        ? "Non collectés"
                        : `${unused.sites_collected} / ${unused.sites_total} site(s)`
                      : "—"}
                  </span>
                </li>
              </ul>
            </div>

            <div className="flex items-center justify-between border-t border-border/60 pt-3 text-xs">
              <Link href="/derive" className="inline-flex items-center gap-1 font-medium text-primary hover:underline">
                Ouvrir Dérive <ArrowRight className="size-3.5" />
              </Link>
              <Link href="/conformite" className="inline-flex items-center gap-1 font-medium text-muted-foreground hover:text-foreground">
                Preuves &amp; écarts
              </Link>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default function AuditPage() {
  return (
    <AppShell
      title="Synthèse sécurité & conformité"
      subtitle="Vue transversale : conformité CIS, vulnérabilités CVE, hygiène pare-feu, durcissement L2 et couverture des preuves"
    >
      <AuditDashboard />
    </AppShell>
  );
}

"use client";

import { useMemo, useState } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  Flame,
  Lock,
  Terminal,
  Copy,
  Check,
  Search,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Network,
  Clock,
  SlidersHorizontal,
  Ghost,
  Info,
} from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import { KpiCard } from "./kpi-card";
import { DataTable, type Column } from "./data-table";
import { Input } from "@/components/ui/input";
import { Loading, ErrorBox, SeverityBadge, ScorePill } from "./bits";
import { cn } from "@/lib/utils";

// ---------------------------------------------------------------------------
// Interfaces TypeScript locales (Module 5 : Hygiène FortiGate & Durcissement L2)
// ---------------------------------------------------------------------------

interface FortigateSiteCounts {
  total: number;
  accept: number;
  deny: number;
  all_to_all: number;
  service_any: number;
  temporary: number;
  disabled: number;
  no_log: number;
  no_inspection: number;
}

interface FortigateSiteHygiene {
  site: string;
  source: string;
  scanned_at: string | null;
  policy_count: number;
  hygiene_score: number;
  status: "HEALTHY" | "NEEDS_CLEANUP" | "CRITICAL" | string;
  counts: FortigateSiteCounts;
  penalties: Record<string, number>;
  tasks_count: number;
  p1_count: number;
  p2_count: number;
}

interface FortigateCleanupTask {
  id: string;
  priority: "P1" | "P2" | "P3" | "P4" | string;
  severity: string;
  category: "all_to_all" | "temporary" | "service_any" | "disabled" | string;
  site: string;
  policy: string;
  affected_count: number;
  title: string;
  description: string;
  remediation: string;
  cli_hint: string;
}

interface FortigateHygieneData {
  summary: {
    sites_audited: number;
    avg_hygiene_score: number | null;
    total_policies: number;
    total_all_to_all: number;
    total_temporary: number;
    total_service_any: number;
    total_disabled: number;
    total_no_log: number;
    total_no_inspection: number;
    p1_tasks: number;
    p2_tasks: number;
    p3_tasks: number;
    p4_tasks: number;
    total_tasks: number;
  };
  sites: FortigateSiteHygiene[];
  cleanup_tasks: FortigateCleanupTask[];
}

interface L2Controls {
  port_security: boolean;
  bpdu_guard: boolean;
  dhcp_snooping: boolean;
  storm_control: boolean;
  dot1x_nac: boolean;
}

interface L2SwitchAudit {
  device_id: number | null;
  hostname: string;
  ip: string;
  site: string;
  role: string;
  model: string;
  collected_at: string | null;
  status: "HARDENED" | "PARTIAL" | "EXPOSED" | "UNCOLLECTED" | string;
  hardening_score: number | null;
  controls: L2Controls;
  controls_passed: number;
  controls_total: number;
  total_access_ports: number;
  protected_access_ports: number;
  exposed_access_ports: number;
  shutdown_access_ports: number;
  exposed_port_names: string[];
  uplink_ports: string[];
  hardening_cli: string;
}

interface L2PortSecurityData {
  summary: {
    switches_total: number;
    switches_audited: number;
    switches_uncollected: number;
    avg_hardening_score: number | null;
    hardened_switches: number;
    exposed_switches: number;
    total_access_ports: number;
    exposed_access_ports: number;
    controls_adoption: Record<keyof L2Controls, number>;
  };
  switches: L2SwitchAudit[];
}

interface UnusedPolicyEntry {
  site: string;
  hostname: string | null;
  policyid: number | string;
  name: string;
  hit_count: number;
  bytes: number;
  packets: number;
  last_used: string | null;
  days_since_last_used: number | null;
  classification: "ZERO_HIT" | "STALE" | string;
  disable_cli: string;
}

interface UnusedPolicySiteReport {
  site: string;
  hostname: string | null;
  collected_at: string | null;
  evidence_state: "COLLECTED" | "UNCOLLECTED" | string;
  status: "CLEAN" | "NEEDS_CLEANUP" | "HIT_COUNTS_UNCOLLECTED" | string;
  source: string | null;
  total_policies: number | null;
  zero_hit_count: number | null;
  stale_count: number | null;
  active_count: number | null;
  unused_pct: number | null;
  zero_hit_policies: UnusedPolicyEntry[];
  stale_policies: UnusedPolicyEntry[];
  cleanup_cli: string;
  verification_cli: string;
  verification_api: string;
  reason: string | null;
}

interface UnusedPoliciesSummary {
  evidence_state: "COLLECTED" | "PARTIAL" | "UNCOLLECTED" | string;
  status: "ANALYZED" | "PARTIAL" | "HIT_COUNTS_UNCOLLECTED" | string;
  sites_total: number;
  sites_collected: number;
  sites_uncollected: number;
  total_policies_analyzed: number;
  zero_hit_policies: number | null;
  stale_policies: number | null;
  active_policies: number | null;
  unused_pct: number | null;
}

interface UnusedPoliciesResponse {
  generated_at: string;
  site_filter: string | null;
  stale_threshold_days: number;
  verification_cli: string;
  verification_api: string;
  summary: UnusedPoliciesSummary;
  sites: UnusedPolicySiteReport[];
  zero_hit_rules: UnusedPolicyEntry[];
  stale_rules: UnusedPolicyEntry[];
}

interface SecurityHygieneOverviewResponse {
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
  fortigate: FortigateHygieneData;
  l2_port_security: L2PortSecurityData;
  unused_policies?: UnusedPoliciesSummary;
}

type HygieneTab = "fortigate" | "l2" | "unused";
export type SecurityHygieneMode = "all" | "fortigate" | "l2";

const PRIORITY_STYLE: Record<string, string> = {
  P1: "bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/30",
  P2: "bg-amber-500/15 text-amber-800 dark:text-amber-400 border-amber-500/30",
  P3: "bg-blue-500/15 text-blue-700 dark:text-blue-400 border-blue-500/30",
  P4: "bg-slate-500/15 text-slate-700 dark:text-slate-400 border-slate-500/30",
};

const SITE_STATUS_STYLE: Record<string, { label: string; cls: string }> = {
  HEALTHY: {
    label: "Sain",
    cls: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30",
  },
  NEEDS_CLEANUP: {
    label: "À nettoyer",
    cls: "bg-amber-500/15 text-amber-800 dark:text-amber-400 border-amber-500/30",
  },
  CRITICAL: {
    label: "Critique",
    cls: "bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/30",
  },
};

function ControlBadge({ label, ok, uncollected }: { label: string; ok: boolean; uncollected?: boolean }) {
  if (uncollected) {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-border bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">
        {label}
      </span>
    );
  }
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-medium",
        ok
          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
          : "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400"
      )}
    >
      {ok ? <CheckCircle2 className="size-3" /> : <XCircle className="size-3" />}
      {label}
    </span>
  );
}

export function SecurityHygiene({
  selectedSite,
  defaultTab,
  mode,
}: {
  selectedSite?: string | null;
  defaultTab?: HygieneTab;
  mode?: SecurityHygieneMode;
}) {
  const effectiveMode: SecurityHygieneMode =
    mode ?? (defaultTab === "l2" ? "l2" : "fortigate");
  const initialTab: HygieneTab =
    effectiveMode === "l2"
      ? "l2"
      : defaultTab && (effectiveMode === "all" || defaultTab !== "l2")
        ? defaultTab
        : "fortigate";

  const endpoint = selectedSite
    ? `/api/v1/security/hygiene/overview?site=${encodeURIComponent(selectedSite)}`
    : "/api/v1/security/hygiene/overview";
  const unusedEndpoint =
    effectiveMode === "l2"
      ? null
      : selectedSite
        ? `/api/v1/security/hygiene/unused-policies?site=${encodeURIComponent(selectedSite)}`
        : "/api/v1/security/hygiene/unused-policies";

  const { data, error } = useApiGet<SecurityHygieneOverviewResponse>(endpoint);
  const { data: unusedData, error: unusedError } = useApiGet<UnusedPoliciesResponse>(unusedEndpoint);
  const [activeTab, setActiveTab] = useState<HygieneTab>(initialTab);
  const [priorityFilter, setPriorityFilter] = useState<string>("ALL");
  const [fgQuery, setFgQuery] = useState("");
  const [l2Query, setL2Query] = useState("");
  const [unusedQuery, setUnusedQuery] = useState("");
  const [selectedSwitchId, setSelectedSwitchId] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const filteredTasks = useMemo(() => {
    const tasks = data?.fortigate?.cleanup_tasks ?? [];
    const q = fgQuery.trim().toLowerCase();
    return tasks.filter((t) => {
      if (priorityFilter !== "ALL" && t.priority !== priorityFilter) return false;
      if (!q) return true;
      return [t.site, t.policy, t.title, t.description, t.remediation, t.priority]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q));
    });
  }, [data?.fortigate?.cleanup_tasks, priorityFilter, fgQuery]);

  const filteredSwitches = useMemo(() => {
    const switches = data?.l2_port_security?.switches ?? [];
    const q = l2Query.trim().toLowerCase();
    return switches.filter((sw) => {
      if (!q) return true;
      return [sw.hostname, sw.ip, sw.site, sw.role, sw.model, sw.status]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q));
    });
  }, [data?.l2_port_security?.switches, l2Query]);

  const activeSwitch = useMemo(() => {
    if (!filteredSwitches.length) return null;
    if (selectedSwitchId) {
      const found = filteredSwitches.find(
        (s) => `${s.hostname}-${s.device_id ?? ""}` === selectedSwitchId
      );
      if (found) return found;
    }
    return filteredSwitches[0];
  }, [filteredSwitches, selectedSwitchId]);

  const filteredUnusedRules = useMemo(() => {
    const combined = [
      ...(unusedData?.zero_hit_rules ?? []),
      ...(unusedData?.stale_rules ?? []),
    ];
    const q = unusedQuery.trim().toLowerCase();
    if (!q) return combined;
    return combined.filter((r) =>
      [r.site, r.hostname, r.policyid, r.name, r.classification]
        .filter((v) => v !== null && v !== undefined)
        .some((v) => String(v).toLowerCase().includes(q))
    );
  }, [unusedData?.zero_hit_rules, unusedData?.stale_rules, unusedQuery]);

  function handleCopy(text: string, key: string) {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      navigator.clipboard.writeText(text).catch(() => {});
    }
    setCopiedKey(key);
    setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 2000);
  }

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading label="Chargement de l'audit d'hygiène sécurité…" />;

  const { summary, fortigate, l2_port_security } = data;
  const fgScore = summary.fortigate_avg_score;
  const l2Score = summary.l2_avg_score;

  const CLEANUP_COLS: Column<FortigateCleanupTask>[] = [
    {
      key: "priority",
      header: "Priorité",
      sortValue: (t) => t.priority,
      csv: (t) => t.priority,
      render: (t) => (
        <span
          className={cn(
            "inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-xs font-semibold",
            PRIORITY_STYLE[t.priority] ?? "border-border bg-muted text-foreground"
          )}
        >
          {t.priority}
        </span>
      ),
    },
    {
      key: "severity",
      header: "Sévérité",
      sortValue: (t) => t.severity,
      csv: (t) => t.severity,
      render: (t) => <SeverityBadge severity={t.severity} />,
    },
    {
      key: "site",
      header: "Site",
      sortValue: (t) => t.site,
      csv: (t) => t.site,
      render: (t) => <span className="text-xs font-medium text-foreground">{t.site}</span>,
    },
    {
      key: "policy",
      header: "Règle / Cible",
      sortValue: (t) => t.policy,
      csv: (t) => t.policy,
      render: (t) => (
        <div className="flex flex-col">
          <span className="font-mono text-xs font-semibold text-foreground">{t.policy}</span>
          <span className="text-[11px] text-muted-foreground">{t.title}</span>
        </div>
      ),
    },
    {
      key: "remediation",
      header: "Action recommandée",
      sortValue: (t) => t.remediation,
      csv: (t) => t.remediation,
      render: (t) => (
        <div className="max-w-md space-y-1">
          <p className="text-xs text-foreground">{t.remediation}</p>
          {t.cli_hint && (
            <button
              type="button"
              onClick={() => handleCopy(t.cli_hint, t.id)}
              className="inline-flex items-center gap-1 rounded border border-border bg-muted/60 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground hover:text-foreground"
              title="Copier la commande FortiOS"
            >
              {copiedKey === t.id ? <Check className="size-3 text-emerald-500" /> : <Copy className="size-3" />}
              {copiedKey === t.id ? "Copié" : "Copier CLI FortiOS"}
            </button>
          )}
        </div>
      ),
    },
  ];

  const L2_COLS: Column<L2SwitchAudit>[] = [
    {
      key: "hostname",
      header: "Switch",
      sortValue: (s) => s.hostname,
      csv: (s) => `${s.hostname} (${s.ip})`,
      render: (s) => (
        <div className="flex flex-col">
          <span className="font-mono text-xs font-semibold text-foreground">{s.hostname}</span>
          <span className="font-mono text-[11px] text-muted-foreground">
            {s.ip || "—"} · {s.site} ({s.role})
          </span>
        </div>
      ),
    },
    {
      key: "score",
      header: "Score L2",
      align: "right",
      sortValue: (s) => s.hardening_score ?? -1,
      csv: (s) => (s.hardening_score !== null ? `${s.hardening_score}%` : "Non collecté"),
      render: (s) => <ScorePill score={s.hardening_score} />,
    },
    {
      key: "exposed",
      header: "Ports exposés",
      align: "right",
      sortValue: (s) => s.exposed_access_ports,
      csv: (s) => `${s.exposed_access_ports}/${s.total_access_ports}`,
      render: (s) => (
        <span
          className={cn(
            "font-mono text-xs font-semibold",
            s.exposed_access_ports > 0 ? "text-red-600 dark:text-red-400" : "text-emerald-600 dark:text-emerald-400"
          )}
        >
          {s.exposed_access_ports} / {s.total_access_ports}
        </span>
      ),
    },
    {
      key: "controls",
      header: "Contrôles L2 (5)",
      sortValue: (s) => s.controls_passed,
      csv: (s) => `${s.controls_passed}/5`,
      render: (s) => {
        const uncol = s.status === "UNCOLLECTED";
        return (
          <div className="flex flex-wrap gap-1">
            <ControlBadge label="Port-Sec" ok={s.controls.port_security} uncollected={uncol} />
            <ControlBadge label="BPDU Guard" ok={s.controls.bpdu_guard} uncollected={uncol} />
            <ControlBadge label="DHCP Snoop" ok={s.controls.dhcp_snooping} uncollected={uncol} />
            <ControlBadge label="Storm-Ctrl" ok={s.controls.storm_control} uncollected={uncol} />
            <ControlBadge label="802.1X" ok={s.controls.dot1x_nac} uncollected={uncol} />
          </div>
        );
      },
    },
    {
      key: "cli",
      header: "Remédiation",
      render: (s) => {
        const key = `${s.hostname}-${s.device_id ?? ""}`;
        const isSelected = activeSwitch && `${activeSwitch.hostname}-${activeSwitch.device_id ?? ""}` === key;
        return (
          <button
            type="button"
            onClick={() => setSelectedSwitchId(key)}
            className={cn(
              "inline-flex items-center gap-1 rounded-md border px-2 py-1 text-xs font-medium transition-colors",
              isSelected
                ? "border-primary bg-primary/10 text-primary"
                : "border-border bg-card text-muted-foreground hover:bg-muted hover:text-foreground"
            )}
          >
            <Terminal className="size-3.5" />
            CLI IOS
          </button>
        );
      },
    },
  ];

  const UNUSED_COLS: Column<UnusedPolicyEntry>[] = [
    {
      key: "site",
      header: "Site / Pare-feu",
      sortValue: (r) => r.site,
      csv: (r) => `${r.site}${r.hostname ? ` (${r.hostname})` : ""}`,
      render: (r) => (
        <div className="flex flex-col">
          <span className="text-xs font-semibold text-foreground">{r.site}</span>
          {r.hostname && <span className="font-mono text-[11px] text-muted-foreground">{r.hostname}</span>}
        </div>
      ),
    },
    {
      key: "policyid",
      header: "Règle FortiGate",
      sortValue: (r) => Number(r.policyid) || 0,
      csv: (r) => `#${r.policyid} ${r.name}`,
      render: (r) => (
        <div className="flex flex-col">
          <span className="font-mono text-xs font-semibold text-foreground">#{r.policyid}</span>
          <span className="text-[11px] text-muted-foreground">{r.name}</span>
        </div>
      ),
    },
    {
      key: "classification",
      header: "État",
      sortValue: (r) => r.classification,
      csv: (r) => r.classification,
      render: (r) => (
        <span
          title={r.classification}
          className={cn(
            "inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium",
            r.classification === "ZERO_HIT"
              ? "border-red-500/30 bg-red-500/15 text-red-700 dark:text-red-400"
              : "border-amber-500/30 bg-amber-500/15 text-amber-800 dark:text-amber-400"
          )}
        >
          {r.classification === "ZERO_HIT" ? "0 hit (jamais utilisée)" : `Obsolète (> ${unusedData?.stale_threshold_days ?? 90}j)`}
        </span>
      ),
    },
    {
      key: "hit_count",
      header: "Hits / Paquets",
      align: "right",
      sortValue: (r) => r.hit_count,
      csv: (r) => `${r.hit_count} hits / ${r.packets} pkts`,
      render: (r) => (
        <div className="font-mono text-xs tabular-nums">
          <div className={cn("font-semibold", r.hit_count === 0 && "text-red-600 dark:text-red-400")}>
            {r.hit_count.toLocaleString("fr-FR")} hits
          </div>
          <div className="text-[11px] text-muted-foreground">
            {r.packets.toLocaleString("fr-FR")} pkts · {r.bytes.toLocaleString("fr-FR")} B
          </div>
        </div>
      ),
    },
    {
      key: "last_used",
      header: "Dernier usage",
      sortValue: (r) => r.days_since_last_used ?? 99999,
      csv: (r) => r.last_used ?? "Jamais",
      render: (r) => (
        <span className="font-mono text-xs text-muted-foreground">
          {r.last_used
            ? `${r.last_used.slice(0, 10)}${r.days_since_last_used !== null ? ` (${r.days_since_last_used}j)` : ""}`
            : "Jamais"}
        </span>
      ),
    },
    {
      key: "disable_cli",
      header: "Désactivation CLI",
      render: (r) => {
        const key = `unused-rule-${r.site}-${r.policyid}`;
        return (
          <button
            type="button"
            onClick={() => handleCopy(r.disable_cli, key)}
            className="inline-flex items-center gap-1 rounded border border-border bg-muted/60 px-2 py-1 font-mono text-[11px] text-muted-foreground hover:text-foreground"
            title="Copier le bloc FortiOS set status disable"
          >
            {copiedKey === key ? <Check className="size-3 text-emerald-500" /> : <Copy className="size-3" />}
            {copiedKey === key ? "Copié" : "Copier CLI"}
          </button>
        );
      },
    },
  ];

  const unusedSummary = unusedData?.summary ?? data.unused_policies;
  const unusedBadge =
    unusedSummary?.evidence_state === "UNCOLLECTED"
      ? "Non collecté"
      : unusedSummary?.zero_hit_policies !== null && unusedSummary?.zero_hit_policies !== undefined
        ? String(unusedSummary.zero_hit_policies)
        : "—";

  const currentTab: HygieneTab =
    effectiveMode === "l2"
      ? "l2"
      : effectiveMode === "fortigate" && activeTab === "l2"
        ? "fortigate"
        : activeTab;

  const l2Sum = l2_port_security.summary;
  const l2Adoption = l2Sum.controls_adoption;

  return (
    <div className="space-y-6">
      {/* KPIs de synthèse — strictement filtrés selon le mode (fortigate / l2 / all) */}
      {effectiveMode === "l2" ? (
        <div className="space-y-3">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <KpiCard
              title="Score durcissement L2"
              value={l2Score !== null ? `${l2Score}%` : "—"}
              hint={`${l2Sum.switches_audited} / ${l2Sum.switches_total} commutateur(s) évalué(s)${l2Sum.switches_uncollected > 0 ? ` · ${l2Sum.switches_uncollected} non collecté(s)` : ""}`}
              icon={ShieldCheck}
              tone={
                l2Score === null
                  ? "default"
                  : l2Score >= 80
                    ? "success"
                    : l2Score >= 50
                      ? "warning"
                      : "danger"
              }
            />
            <KpiCard
              title="Commutateurs exposés"
              value={`${l2Sum.exposed_switches} / ${l2Sum.switches_audited}`}
              hint={`${l2Sum.hardened_switches} durci(s) sur ${l2Sum.switches_audited} commutateur(s) évalué(s)`}
              icon={ShieldAlert}
              tone={l2Sum.exposed_switches > 0 ? "danger" : l2Sum.switches_audited > 0 ? "success" : "default"}
            />
            <KpiCard
              title="Ports d'accès exposés"
              value={l2Sum.exposed_access_ports.toLocaleString("fr-FR")}
              hint={`Sur ${l2Sum.total_access_ports.toLocaleString("fr-FR")} port(s) d'accès évalué(s) (sans Port-Security)`}
              icon={Lock}
              tone={l2Sum.exposed_access_ports > 0 ? "danger" : "success"}
            />
            <KpiCard
              title="BPDU Guard / DHCP Snooping"
              value={`${l2Adoption.bpdu_guard} / ${l2Sum.switches_audited}`}
              hint={`BPDU Guard · DHCP Snooping : ${l2Adoption.dhcp_snooping}/${l2Sum.switches_audited} · Port-Sec : ${l2Adoption.port_security}/${l2Sum.switches_audited}`}
              icon={Network}
              tone={
                l2Sum.switches_audited === 0
                  ? "default"
                  : l2Adoption.bpdu_guard === l2Sum.switches_audited && l2Adoption.dhcp_snooping === l2Sum.switches_audited
                    ? "success"
                    : "warning"
              }
            />
          </div>

          {/* Adoption des 5 contrôles L2 avec dénominateur explicite */}
          <div className="rounded-xl border border-border bg-card px-4 py-3 shadow-xs">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-medium text-foreground">
                Adoption par contrôle L2{" "}
                <span className="font-normal text-muted-foreground">
                  (population évaluée : {l2Sum.switches_audited} commutateur(s) sur {l2Sum.switches_total} inventorié(s))
                </span>
              </span>
              {l2Sum.switches_uncollected > 0 && (
                <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-700 dark:text-amber-400">
                  <Info className="size-3" />
                  {l2Sum.switches_uncollected} commutateur(s) non collecté(s) exclus du score
                </span>
              )}
            </div>
            <div className="mt-2.5 grid grid-cols-2 gap-2 sm:grid-cols-5">
              {(
                [
                  ["Port-Security", l2Adoption.port_security],
                  ["BPDU Guard", l2Adoption.bpdu_guard],
                  ["DHCP Snooping", l2Adoption.dhcp_snooping],
                  ["Storm-Control", l2Adoption.storm_control],
                  ["802.1X NAC", l2Adoption.dot1x_nac],
                ] as const
              ).map(([label, adopted]) => {
                const denom = l2Sum.switches_audited;
                const pct = denom > 0 ? Math.round((adopted / denom) * 100) : null;
                return (
                  <div key={label} className="rounded-lg border border-border/70 bg-muted/40 px-2.5 py-1.5">
                    <div className="text-[11px] text-muted-foreground">{label}</div>
                    <div className="mt-0.5 flex items-baseline justify-between gap-1">
                      <span className="font-mono text-xs font-semibold text-foreground tabular-nums">
                        {adopted} / {denom}
                      </span>
                      <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                        {pct !== null ? `${pct}%` : "—"}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      ) : effectiveMode === "fortigate" ? (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <KpiCard
            title="Score hygiène FortiGate"
            value={fgScore !== null ? `${fgScore}%` : "—"}
            hint={`${fortigate.summary.sites_audited} site(s) audité(s) · ${fortigate.summary.total_policies.toLocaleString("fr-FR")} règles`}
            icon={Flame}
            tone={
              fgScore === null
                ? "default"
                : fgScore >= 80
                  ? "success"
                  : fgScore >= 50
                    ? "warning"
                    : "danger"
            }
          />
          <KpiCard
            title="Actions critiques (P1 / P2)"
            value={`${fortigate.summary.p1_tasks} / ${fortigate.summary.p2_tasks}`}
            hint={`${fortigate.summary.total_all_to_all} ANY→ANY · ${fortigate.summary.total_temporary} temporaires`}
            icon={ShieldAlert}
            tone={fortigate.summary.p1_tasks > 0 ? "danger" : fortigate.summary.p2_tasks > 0 ? "warning" : "success"}
          />
          <KpiCard
            title="Règles à durcir (P3 / P4)"
            value={`${fortigate.summary.p3_tasks} / ${fortigate.summary.p4_tasks}`}
            hint={`${fortigate.summary.total_service_any} Service ANY · ${fortigate.summary.total_disabled} désactivées`}
            icon={SlidersHorizontal}
            tone={fortigate.summary.p3_tasks > 0 ? "warning" : "default"}
          />
          <KpiCard
            title="Règles sans correspondance (0 hit)"
            value={unusedBadge}
            hint={
              unusedSummary?.evidence_state === "UNCOLLECTED"
                ? "Compteurs hit_count non collectés"
                : `${unusedSummary?.stale_policies ?? 0} obsolète(s) sur ${unusedSummary?.total_policies_analyzed ?? 0} analysée(s)`
            }
            icon={Ghost}
            tone={
              unusedSummary?.evidence_state === "UNCOLLECTED"
                ? "warning"
                : (unusedSummary?.zero_hit_policies ?? 0) > 0
                  ? "danger"
                  : "success"
            }
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <KpiCard
            title="Score hygiène FortiGate"
            value={fgScore !== null ? `${fgScore}%` : "—"}
            hint={`${fortigate.summary.sites_audited} site(s) · ${fortigate.summary.total_policies} règles`}
            icon={Flame}
            tone={
              fgScore === null
                ? "default"
                : fgScore >= 80
                  ? "success"
                  : fgScore >= 50
                    ? "warning"
                    : "danger"
            }
          />
          <KpiCard
            title="Actions critiques (P1 / P2)"
            value={`${fortigate.summary.p1_tasks} / ${fortigate.summary.p2_tasks}`}
            hint={`${fortigate.summary.total_all_to_all} ANY→ANY · ${fortigate.summary.total_temporary} temporaires`}
            icon={ShieldAlert}
            tone={fortigate.summary.p1_tasks > 0 ? "danger" : fortigate.summary.p2_tasks > 0 ? "warning" : "success"}
          />
          <KpiCard
            title="Score durcissement L2"
            value={l2Score !== null ? `${l2Score}%` : "—"}
            hint={`${l2Sum.switches_audited}/${l2Sum.switches_total} commutateurs évalués`}
            icon={ShieldCheck}
            tone={
              l2Score === null
                ? "default"
                : l2Score >= 80
                  ? "success"
                  : l2Score >= 50
                    ? "warning"
                    : "danger"
            }
          />
          <KpiCard
            title="Ports d'accès exposés"
            value={l2Sum.exposed_access_ports}
            hint={`Sur ${l2Sum.total_access_ports} ports access (sans Port-Security)`}
            icon={Lock}
            tone={l2Sum.exposed_access_ports > 0 ? "danger" : "success"}
          />
        </div>
      )}

      {/* Sélecteur d'onglets (masqué en mode L2 pur) */}
      {effectiveMode !== "l2" && (
        <div className="flex flex-wrap items-center gap-2 border-b border-border pb-3">
          <button
            type="button"
            onClick={() => setActiveTab("fortigate")}
            className={cn(
              "inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-sm font-medium transition-colors",
              currentTab === "fortigate"
                ? "border-primary bg-primary text-primary-foreground shadow-xs"
                : "border-border bg-card text-muted-foreground hover:bg-muted hover:text-foreground"
            )}
          >
            <Flame className="size-4" />
            Revue des règles de filtrage
            <span className="rounded-full bg-background/20 px-1.5 py-0.5 text-xs">
              {fortigate.summary.total_tasks}
            </span>
          </button>

          {effectiveMode === "all" && (
            <button
              type="button"
              onClick={() => setActiveTab("l2")}
              className={cn(
                "inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-sm font-medium transition-colors",
                currentTab === "l2"
                  ? "border-primary bg-primary text-primary-foreground shadow-xs"
                  : "border-border bg-card text-muted-foreground hover:bg-muted hover:text-foreground"
              )}
            >
              <Network className="size-4" />
              Audit Port-Security &amp; durcissement L2
              <span className="rounded-full bg-background/20 px-1.5 py-0.5 text-xs">
                {l2Sum.switches_total}
              </span>
            </button>
          )}

          <button
            type="button"
            onClick={() => setActiveTab("unused")}
            className={cn(
              "inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-sm font-medium transition-colors",
              currentTab === "unused"
                ? "border-primary bg-primary text-primary-foreground shadow-xs"
                : "border-border bg-card text-muted-foreground hover:bg-muted hover:text-foreground"
            )}
          >
            <Ghost className="size-4" />
            Règles sans correspondance (0 hit)
            <span className="rounded-full bg-background/20 px-1.5 py-0.5 text-xs">
              {unusedBadge}
            </span>
          </button>
        </div>
      )}

      {/* Onglet 1 : Nettoyage Pare-feux FortiGate */}
      {currentTab === "fortigate" && (
        <div className="space-y-6">
          {/* Cartes d'hygiène par site */}
          {fortigate.sites.length === 0 ? (
            <div className="rounded-xl border border-dashed border-border bg-card p-8 text-center text-sm text-muted-foreground">
              Aucun scan FortiGate disponible{selectedSite ? ` pour le site ${selectedSite}` : ""}.
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
              {fortigate.sites.map((s) => {
                const st = SITE_STATUS_STYLE[s.status] ?? SITE_STATUS_STYLE.NEEDS_CLEANUP;
                return (
                  <div
                    key={s.site}
                    className="rounded-xl border border-border bg-card p-4 shadow-xs space-y-3"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <h3 className="text-sm font-semibold text-foreground">{s.site}</h3>
                        <p className="flex items-center gap-1 text-[11px] text-muted-foreground">
                          <Clock className="size-3" />
                          {s.scanned_at ? s.scanned_at.replace("T", " ").slice(0, 16) : "Date inconnue"} ·{" "}
                          {s.policy_count} règles
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className={cn("rounded-md border px-2 py-0.5 text-[11px] font-medium", st.cls)}>
                          {st.label}
                        </span>
                        <span className="text-lg font-semibold tabular-nums">
                          <ScorePill score={s.hygiene_score} />
                        </span>
                      </div>
                    </div>

                    <div className="grid grid-cols-3 gap-2 text-xs">
                      <div className="rounded-lg bg-muted/60 px-2.5 py-1.5">
                        <div className="text-[10px] text-muted-foreground">ANY→ANY</div>
                        <div className={cn("font-mono font-semibold", s.counts.all_to_all > 0 && "text-red-500")}>
                          {s.counts.all_to_all}
                        </div>
                      </div>
                      <div className="rounded-lg bg-muted/60 px-2.5 py-1.5">
                        <div className="text-[10px] text-muted-foreground">Temporaires</div>
                        <div className={cn("font-mono font-semibold", s.counts.temporary > 0 && "text-amber-500")}>
                          {s.counts.temporary}
                        </div>
                      </div>
                      <div className="rounded-lg bg-muted/60 px-2.5 py-1.5">
                        <div className="text-[10px] text-muted-foreground">Service ANY</div>
                        <div className="font-mono font-semibold">{s.counts.service_any}</div>
                      </div>
                      <div className="rounded-lg bg-muted/60 px-2.5 py-1.5">
                        <div className="text-[10px] text-muted-foreground">Désactivées</div>
                        <div className="font-mono font-semibold">{s.counts.disabled}</div>
                      </div>
                      <div className="rounded-lg bg-muted/60 px-2.5 py-1.5">
                        <div className="text-[10px] text-muted-foreground">Sans log</div>
                        <div className="font-mono font-semibold">{s.counts.no_log}</div>
                      </div>
                      <div className="rounded-lg bg-muted/60 px-2.5 py-1.5">
                        <div className="text-[10px] text-muted-foreground">Sans UTM</div>
                        <div className="font-mono font-semibold">{s.counts.no_inspection}</div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {/* Plan de nettoyage priorisé P1-P4 */}
          <div className="rounded-xl border border-border bg-card shadow-xs">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border p-4">
              <div>
                <h3 className="text-sm font-semibold text-foreground">
                  Plan de nettoyage priorisé (P1 → P4)
                </h3>
                <p className="text-xs text-muted-foreground">
                  P1 : ANY→ANY · P2 : Règles temporaires · P3 : Service ALL · P4 : Règles désactivées
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center gap-1">
                  <SlidersHorizontal className="size-3.5 text-muted-foreground mr-1" />
                  {["ALL", "P1", "P2", "P3", "P4"].map((prio) => (
                    <button
                      key={prio}
                      type="button"
                      onClick={() => setPriorityFilter(prio)}
                      className={cn(
                        "rounded-md border px-2 py-1 text-xs font-medium transition-colors",
                        priorityFilter === prio
                          ? "border-primary bg-primary/10 text-primary"
                          : "border-border bg-background text-muted-foreground hover:text-foreground"
                      )}
                    >
                      {prio === "ALL" ? "Toutes" : prio}
                    </button>
                  ))}
                </div>
                <div className="relative w-56">
                  <Search className="pointer-events-none absolute left-2.5 top-2.5 size-3.5 text-muted-foreground" />
                  <Input
                    value={fgQuery}
                    onChange={(e) => setFgQuery(e.target.value)}
                    placeholder="Filtrer règle, site…"
                    className="h-8 pl-8 text-xs"
                  />
                </div>
              </div>
            </div>

            <DataTable
              columns={CLEANUP_COLS}
              rows={filteredTasks}
              rowKey={(t) => t.id}
              csvName="naica-fortigate-cleanup-plan"
              pageSize={15}
            />
          </div>
        </div>
      )}

      {/* Onglet 2 : Audit Port-Security & Durcissement L2 */}
      {currentTab === "l2" && (
        <div className="space-y-6">
          {/* Matrice des switches */}
          <div className="rounded-xl border border-border bg-card shadow-xs">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border p-4">
              <div>
                <h3 className="text-sm font-semibold text-foreground">
                  Matrice de durcissement L2 des switches Cisco
                </h3>
                <p className="text-xs text-muted-foreground">
                  5 contrôles audités : Port-Security, BPDU Guard, DHCP Snooping, Storm Control, 802.1X NAC
                </p>
              </div>
              <div className="relative w-64">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 size-3.5 text-muted-foreground" />
                <Input
                  value={l2Query}
                  onChange={(e) => setL2Query(e.target.value)}
                  placeholder="Rechercher switch, IP, site…"
                  className="h-8 pl-8 text-xs"
                />
              </div>
            </div>

            <DataTable
              columns={L2_COLS}
              rows={filteredSwitches}
              rowKey={(s, idx) => `${s.hostname}-${s.device_id ?? idx}`}
              csvName="naica-l2-port-security-audit"
              pageSize={15}
            />
          </div>

          {/* Extrait CLI Cisco IOS copiable pour le switch sélectionné */}
          {activeSwitch && (
            <div className="rounded-xl border border-border bg-card p-4 shadow-xs space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Terminal className="size-4 text-primary" />
                  <div>
                    <h4 className="text-sm font-semibold text-foreground">
                      Script de durcissement Cisco IOS —{" "}
                      <span className="font-mono">{activeSwitch.hostname}</span>
                    </h4>
                    <p className="text-xs text-muted-foreground">
                      {activeSwitch.site} · Score actuel :{" "}
                      {activeSwitch.hardening_score !== null ? `${activeSwitch.hardening_score}%` : "Non collecté"} ·{" "}
                      {activeSwitch.exposed_access_ports} port(s) d&apos;accès exposé(s)
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => handleCopy(activeSwitch.hardening_cli, "l2-cli")}
                  className="inline-flex items-center gap-1.5 rounded-md border border-border bg-muted px-3 py-1.5 text-xs font-medium text-foreground hover:bg-muted/80"
                >
                  {copiedKey === "l2-cli" ? (
                    <>
                      <Check className="size-3.5 text-emerald-500" />
                      Copié dans le presse-papiers
                    </>
                  ) : (
                    <>
                      <Copy className="size-3.5" />
                      Copier la CLI Cisco
                    </>
                  )}
                </button>
              </div>

              {activeSwitch.exposed_port_names.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  <AlertTriangle className="size-3.5 text-amber-500" />
                  <span className="text-muted-foreground">Ports d&apos;accès exposés :</span>
                  {activeSwitch.exposed_port_names.slice(0, 12).map((p) => (
                    <span
                      key={p}
                      className="rounded border border-red-500/30 bg-red-500/10 px-1.5 py-0.5 font-mono text-[11px] text-red-700 dark:text-red-400"
                    >
                      {p}
                    </span>
                  ))}
                  {activeSwitch.exposed_access_ports > 12 && (
                    <span className="text-[11px] text-muted-foreground">
                      +{activeSwitch.exposed_access_ports - 12} autres
                    </span>
                  )}
                </div>
              )}

              <pre className="max-h-80 overflow-auto rounded-lg border border-border bg-zinc-950 p-4 font-mono text-xs leading-relaxed text-emerald-300">
                {activeSwitch.hardening_cli}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* Onglet 3 : Règles Inutilisées (0 Hit & Obsolètes > 90j) */}
      {currentTab === "unused" && (
        <div className="space-y-6">
          {unusedError ? (
            <ErrorBox error={unusedError} />
          ) : !unusedData ? (
            <Loading label="Chargement des compteurs hit_count FortiGate…" />
          ) : (
            <>
              {/* Bannière NAICA Truth si tout ou partie des sites n'a pas encore collecté hit_count */}
              {(unusedData.summary.evidence_state === "UNCOLLECTED" ||
                unusedData.summary.sites_uncollected > 0) && (
                <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 space-y-3">
                  <div className="flex items-start gap-3">
                    <Info className="mt-0.5 size-5 shrink-0 text-amber-600 dark:text-amber-400" />
                    <div className="space-y-1 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-foreground">
                          {unusedData.summary.evidence_state === "UNCOLLECTED"
                            ? "Compteurs de correspondances non collectés"
                            : `Collecte partielle : ${unusedData.summary.sites_uncollected} site(s) sans compteurs de correspondances`}
                        </span>
                        <span
                          title="HIT_COUNTS_UNCOLLECTED"
                          className="rounded-md border border-amber-500/40 bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800 dark:text-amber-300"
                        >
                          Compteurs non collectés
                        </span>
                      </div>
                      <p className="text-muted-foreground">
                        NAICA n&apos;invente jamais de règles 0-hit sans preuve directe de l&apos;API monitor FortiOS.
                        Les prochaines collectes FortiGate captureront automatiquement{" "}
                        <code className="font-mono text-foreground">{unusedData.verification_api}</code>. En attendant,
                        vous pouvez inspecter les compteurs directement sur le pare-feu :
                      </p>
                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        <code className="rounded border border-border bg-background/80 px-2.5 py-1 font-mono text-[11px] text-foreground">
                          {unusedData.verification_cli}
                        </code>
                        <button
                          type="button"
                          onClick={() => handleCopy(unusedData.verification_cli, "unused-verify-cli")}
                          className="inline-flex items-center gap-1 rounded border border-border bg-card px-2 py-1 text-[11px] font-medium text-foreground hover:bg-muted"
                        >
                          {copiedKey === "unused-verify-cli" ? (
                            <>
                              <Check className="size-3 text-emerald-500" />
                              Copié
                            </>
                          ) : (
                            <>
                              <Copy className="size-3" />
                              Copier CLI FortiOS
                            </>
                          )}
                        </button>
                        <code className="rounded border border-border bg-background/80 px-2.5 py-1 font-mono text-[11px] text-muted-foreground">
                          GET {unusedData.verification_api}
                        </code>
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {/* Statut par site */}
              {unusedData.sites.length === 0 ? (
                <div className="rounded-xl border border-dashed border-border bg-card p-8 text-center text-sm text-muted-foreground">
                  Aucun pare-feu FortiGate enregistré{selectedSite ? ` pour le site ${selectedSite}` : ""}.
                </div>
              ) : (
                <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
                  {unusedData.sites.map((s) => {
                    const isCollected = s.evidence_state === "COLLECTED";
                    return (
                      <div
                        key={`${s.site}-${s.hostname ?? ""}`}
                        className="rounded-xl border border-border bg-card p-4 shadow-xs space-y-3"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div>
                            <h3 className="text-sm font-semibold text-foreground">{s.site}</h3>
                            <p className="flex items-center gap-1 text-[11px] text-muted-foreground">
                              <Clock className="size-3" />
                              {s.hostname ? `${s.hostname} · ` : ""}
                              {s.collected_at ? s.collected_at.replace("T", " ").slice(0, 16) : "Date inconnue"}
                            </p>
                          </div>
                          <span
                            className={cn(
                              "rounded-md border px-2 py-0.5 text-[11px] font-medium",
                              !isCollected
                                ? "border-amber-500/30 bg-amber-500/15 text-amber-800 dark:text-amber-400"
                                : s.status === "CLEAN"
                                  ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
                                  : "border-red-500/30 bg-red-500/15 text-red-700 dark:text-red-400"
                            )}
                          >
                            {!isCollected
                              ? "Non collecté"
                              : s.status === "CLEAN"
                                ? "Propre (0 inutilisée)"
                                : `${s.unused_pct ?? 0}% à 0 hit`}
                          </span>
                        </div>

                        {isCollected ? (
                          <>
                            <div className="grid grid-cols-3 gap-2 text-xs">
                              <div className="rounded-lg bg-muted/60 px-2.5 py-1.5">
                                <div className="text-[10px] text-muted-foreground">0 hit</div>
                                <div
                                  className={cn(
                                    "font-mono font-semibold",
                                    (s.zero_hit_count ?? 0) > 0 && "text-red-500"
                                  )}
                                >
                                  {s.zero_hit_count ?? 0}
                                </div>
                              </div>
                              <div className="rounded-lg bg-muted/60 px-2.5 py-1.5">
                                <div className="text-[10px] text-muted-foreground">&gt; 90 jours</div>
                                <div
                                  className={cn(
                                    "font-mono font-semibold",
                                    (s.stale_count ?? 0) > 0 && "text-amber-500"
                                  )}
                                >
                                  {s.stale_count ?? 0}
                                </div>
                              </div>
                              <div className="rounded-lg bg-muted/60 px-2.5 py-1.5">
                                <div className="text-[10px] text-muted-foreground">Total analysé</div>
                                <div className="font-mono font-semibold">{s.total_policies ?? 0}</div>
                              </div>
                            </div>
                            {s.cleanup_cli && (
                              <button
                                type="button"
                                onClick={() => handleCopy(s.cleanup_cli, `site-cli-${s.site}`)}
                                className="inline-flex items-center gap-1.5 rounded-md border border-border bg-muted px-2.5 py-1 text-xs font-medium text-foreground hover:bg-muted/80"
                              >
                                {copiedKey === `site-cli-${s.site}` ? (
                                  <>
                                    <Check className="size-3.5 text-emerald-500" />
                                    CLI de désactivation copié
                                  </>
                                ) : (
                                  <>
                                    <Terminal className="size-3.5" />
                                    Copier CLI désactivation ({s.zero_hit_count} règle(s))
                                  </>
                                )}
                              </button>
                            )}
                          </>
                        ) : (
                          <div className="space-y-2 rounded-lg border border-dashed border-amber-500/30 bg-muted/30 p-2.5 text-xs">
                            <p className="text-muted-foreground">
                              {s.total_policies !== null
                                ? `${s.total_policies} règle(s) recensée(s), compteurs hit_count non encore collectés.`
                                : "Compteurs hit_count non encore collectés."}
                            </p>
                            <code className="block truncate font-mono text-[11px] text-foreground">
                              {s.verification_cli}
                            </code>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}

              {/* Table des règles 0-hit et obsolètes (> 90j) lorsque collectées */}
              {unusedData.summary.sites_collected > 0 && (
                <div className="rounded-xl border border-border bg-card shadow-xs">
                  <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border p-4">
                    <div>
                      <h3 className="text-sm font-semibold text-foreground">
                        Règles FortiGate sans correspondance (0 hit) &amp; obsolètes (&gt; {unusedData.stale_threshold_days} jours)
                      </h3>
                      <p className="text-xs text-muted-foreground">
                        {unusedData.summary.zero_hit_policies ?? 0} règle(s) à 0 hit ·{" "}
                        {unusedData.summary.stale_policies ?? 0} règle(s) obsolète(s) sur{" "}
                        {unusedData.summary.total_policies_analyzed} politiques analysées
                      </p>
                    </div>
                    <div className="relative w-60">
                      <Search className="pointer-events-none absolute left-2.5 top-2.5 size-3.5 text-muted-foreground" />
                      <Input
                        value={unusedQuery}
                        onChange={(e) => setUnusedQuery(e.target.value)}
                        placeholder="Filtrer site, ID, nom…"
                        className="h-8 pl-8 text-xs"
                      />
                    </div>
                  </div>

                  <DataTable
                    columns={UNUSED_COLS}
                    rows={filteredUnusedRules}
                    rowKey={(r, idx) => `${r.site}-${r.policyid}-${idx}`}
                    csvName="naica-fortigate-unused-policies"
                    pageSize={15}
                  />
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}

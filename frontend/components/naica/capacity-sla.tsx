"use client";

import { useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  FileText,
  Gauge,
  Network,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  X,
  Zap,
} from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import { KpiCard } from "./kpi-card";
import { DataTable, type Column } from "./data-table";
import { Loading, ErrorBox } from "./bits";
import { cn } from "@/lib/utils";

// ---------------------------------------------------------------------------
// Interfaces TypeScript locales
// ---------------------------------------------------------------------------

interface SitePortsCapacity {
  switches_total: number;
  switches_measured: number;
  total_ports: number;
  connected_ports: number;
  free_ports: number;
  occupancy_pct: number | null;
  risk_level: string;
  evidence_state: string;
  critical_switches: number;
  warning_switches: number;
}

interface SitePoeCapacity {
  poe_switches_measured: number;
  budget_watts: number | null;
  used_watts: number | null;
  remaining_watts: number | null;
  utilization_pct: number | null;
  risk_level: string;
  source: string;
  evidence_state: string;
}

interface SiteDhcpCapacity {
  scopes_count: number;
  total_capacity: number;
  active_leases: number;
  free_ips: number | null;
  utilization_pct: number | null;
  risk_level: string;
  evidence_state: string;
}

interface SiteSnmpCapacity {
  sample_count: number;
  cpu_avg_pct: number | null;
  cpu_max_pct: number | null;
  mem_avg_pct: number | null;
  mem_max_pct: number | null;
  risk_level: string;
  evidence_state: string;
  latest_collected_at: string | null;
}

interface SiteForecast {
  horizon_30d: string;
  horizon_90d: string;
  overall_risk: string;
  recommendation: string;
}

interface SiteCapacitySummary {
  site: string;
  ports: SitePortsCapacity;
  poe: SitePoeCapacity;
  dhcp: SiteDhcpCapacity;
  snmp: SiteSnmpCapacity;
  forecast: SiteForecast;
}

interface SwitchPortRow {
  device_id: number;
  hostname: string;
  site: string;
  role: string;
  model: string;
  total_ports: number;
  connected_ports: number;
  free_ports: number;
  disabled_ports: number;
  occupancy_pct: number | null;
  risk_level: string;
  evidence_state: string;
  collected_at: string | null;
}

interface DhcpScopeCapacityRow {
  id: string;
  site: string;
  server_hostname: string;
  interface: string;
  subnet: string;
  total_capacity: number;
  active_leases: number;
  free_ips: number | null;
  utilization_pct: number | null;
  risk_level: string;
  evidence_state: string;
  source: string;
}

interface CapacityOverviewResponse {
  generated_at: string;
  site_filter: string | null;
  thresholds: {
    warning_pct: number;
    critical_pct: number;
  };
  summary: {
    total_sites: number;
    total_switches: number;
    measured_switches: number;
    total_ports: number;
    connected_ports: number;
    free_ports: number;
    global_port_occupancy_pct: number | null;
    critical_switches: number;
    warning_switches: number;
    poe_measured_sites: number;
    poe_at_risk_sites: number;
    total_dhcp_scopes: number;
    critical_dhcp_scopes: number;
    warning_dhcp_scopes: number;
  };
  sites: SiteCapacitySummary[];
  switch_ports: SwitchPortRow[];
  dhcp_scopes: DhcpScopeCapacityRow[];
}

interface OperatorSlaSummary {
  operator: string;
  links_total: number;
  links_measured: number;
  links_compliant: number;
  links_breached: number;
  total_probes: number;
  availability_pct: number | null;
  strict_availability_pct: number | null;
  estimated_downtime_minutes: number | null;
  avg_latency_ms: number | null;
  avg_loss_pct: number | null;
  sla_target_pct: number;
  sla_met: boolean;
  evidence_state: string;
}

interface OperatorSlaLink {
  site: string;
  operator: string;
  total_probes: number;
  ok_probes: number;
  degraded_probes: number;
  down_probes: number;
  availability_pct: number | null;
  strict_availability_pct: number | null;
  estimated_downtime_minutes: number | null;
  avg_latency_ms: number | null;
  avg_loss_pct: number | null;
  sla_target_pct: number;
  sla_gap_pct: number | null;
  sla_met: boolean;
  evidence_state: string;
  first_probed_at: string | null;
  last_probed_at: string | null;
}

interface OperatorSlaResponse {
  generated_at: string;
  period_days: number;
  window_start: string;
  window_end: string;
  sla_target_pct: number;
  summary: {
    total_links: number;
    measured_links: number;
    compliant_links: number;
    breached_links: number;
    unknown_links: number;
    global_availability_pct: number | null;
    total_estimated_downtime_minutes: number;
  };
  operators: OperatorSlaSummary[];
  links: OperatorSlaLink[];
}

interface SlaClaimReportResponse {
  generated_at: string;
  period_days: number;
  sla_target_pct: number;
  operator_filter: string | null;
  links_evaluated: number;
  breaches_count: number;
  markdown: string;
}

type ActiveTab = "capacity" | "sla";

interface CapacitySlaProps {
  selectedSite?: string | null;
}

// ---------------------------------------------------------------------------
// Helpers visuels
// ---------------------------------------------------------------------------

function RiskBadge({ level }: { level: string }) {
  const norm = (level || "UNKNOWN").toUpperCase();
  const label =
    norm === "CRITICAL"
      ? "Critique"
      : norm === "WARNING"
        ? "Alerte"
        : norm === "OK"
          ? "OK"
          : "Inconnu";
  const cls =
    norm === "CRITICAL"
      ? "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400"
      : norm === "WARNING"
        ? "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-400"
        : norm === "OK"
          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
          : "border-border bg-muted text-muted-foreground";
  return (
    <span title={norm} className={cn("inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium", cls)}>
      {label}
    </span>
  );
}

function EvidenceBadge({ state }: { state: string }) {
  const norm = (state || "UNKNOWN").toUpperCase();
  const label =
    norm === "AUTHORITATIVE"
      ? "Fiable"
      : norm === "MEASURED"
        ? "Mesurée"
        : norm === "LIMITED"
          ? "Limitée"
          : norm === "ESTIMATED"
            ? "Estimée"
            : "Inconnue";
  const cls =
    norm === "AUTHORITATIVE" || norm === "MEASURED"
      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
      : norm === "LIMITED" || norm === "ESTIMATED"
        ? "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-400"
        : "border-border bg-muted text-muted-foreground";
  return (
    <span title={norm} className={cn("inline-flex items-center rounded-md border px-1.5 py-0.5 text-[10px] font-medium", cls)}>
      {label}
    </span>
  );
}

function SlaStatusBadge({ link }: { link: OperatorSlaLink }) {
  if (link.total_probes === 0 || link.availability_pct === null) {
    return (
      <span title="UNKNOWN" className="inline-flex items-center gap-1 rounded-full border border-border bg-muted px-2 py-0.5 text-[11px] font-medium text-muted-foreground">
        Non mesuré
      </span>
    );
  }
  if (link.sla_met) {
    return (
      <span title="CONFORME" className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
        <CheckCircle2 className="size-3" /> Conforme
      </span>
    );
  }
  return (
    <span title="BREACH" className="inline-flex items-center gap-1 rounded-full border border-red-500/30 bg-red-500/10 px-2 py-0.5 text-[11px] font-medium text-red-700 dark:text-red-400">
      <ShieldAlert className="size-3" /> Hors SLA
    </span>
  );
}

function PctBar({ pct }: { pct: number | null }) {
  if (pct === null || pct === undefined) {
    return <span title="UNKNOWN" className="text-xs text-muted-foreground">Non mesuré</span>;
  }
  const clamped = Math.max(0, Math.min(100, pct));
  const barColor =
    pct >= 90 ? "bg-red-500" : pct >= 75 ? "bg-amber-500" : "bg-emerald-500";
  return (
    <div className="flex items-center gap-2">
      <div className="h-2 w-20 overflow-hidden rounded-full bg-muted">
        <div className={cn("h-full rounded-full", barColor)} style={{ width: `${clamped}%` }} />
      </div>
      <span className="text-xs font-medium tabular-nums">{pct.toFixed(1)}%</span>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Composant Principal
// ---------------------------------------------------------------------------

export function CapacitySla({ selectedSite = null }: CapacitySlaProps) {
  const [activeTab, setActiveTab] = useState<ActiveTab>("capacity");
  const [slaDays, setSlaDays] = useState<number>(30);
  const [slaTarget] = useState<number>(99.5);
  const [reportOpen, setReportOpen] = useState<boolean>(false);
  const [reportOperator, setReportOperator] = useState<string>("");
  const [copiedReport, setCopiedReport] = useState<boolean>(false);

  const overviewUrl = selectedSite
    ? `/api/v1/capacity/overview?site=${encodeURIComponent(selectedSite)}`
    : "/api/v1/capacity/overview";

  const slaUrl = `/api/v1/capacity/sla/operators?days=${slaDays}&sla_target_pct=${slaTarget}`;

  const reportUrl = reportOpen
    ? `/api/v1/capacity/sla/report?days=${slaDays}&sla_target_pct=${slaTarget}${
        reportOperator ? `&operator=${encodeURIComponent(reportOperator)}` : ""
      }`
    : null;

  const {
    data: overview,
    error: overviewError,
    refresh: refreshOverview,
  } = useApiGet<CapacityOverviewResponse>(overviewUrl);

  const {
    data: slaData,
    error: slaError,
    refresh: refreshSla,
  } = useApiGet<OperatorSlaResponse>(slaUrl);

  const {
    data: reportData,
    error: reportError,
    loading: reportLoading,
  } = useApiGet<SlaClaimReportResponse>(reportUrl);

  const filteredSlaLinks = useMemo(() => {
    if (!slaData?.links) return [];
    if (!selectedSite) return slaData.links;
    return slaData.links.filter(
      (l) => l.site.toLowerCase() === selectedSite.toLowerCase()
    );
  }, [slaData?.links, selectedSite]);

  const handleCopyReport = () => {
    if (!reportData?.markdown) return;
    navigator.clipboard.writeText(reportData.markdown);
    setCopiedReport(true);
    setTimeout(() => setCopiedReport(false), 2000);
  };

  // Colonnes Table Synthèse Sites
  const SITE_COLUMNS: Column<SiteCapacitySummary>[] = [
    {
      key: "site",
      header: "Site",
      sortValue: (s) => s.site,
      csv: (s) => s.site,
      render: (s) => <span className="font-medium text-foreground">{s.site}</span>,
    },
    {
      key: "ports",
      header: "Ports d'accès",
      sortValue: (s) => s.ports.occupancy_pct ?? -1,
      csv: (s) => (s.ports.occupancy_pct !== null ? `${s.ports.occupancy_pct}%` : "UNKNOWN"),
      render: (s) => (
        <div className="space-y-0.5">
          <PctBar pct={s.ports.occupancy_pct} />
          <div className="text-[11px] text-muted-foreground">
            {s.ports.total_ports > 0
              ? `${s.ports.connected_ports}/${s.ports.total_ports} (${s.ports.free_ports} libres)`
              : "Non collecté"}
          </div>
        </div>
      ),
    },
    {
      key: "poe",
      header: "Budget PoE",
      sortValue: (s) => s.poe.utilization_pct ?? -1,
      csv: (s) => (s.poe.utilization_pct !== null ? `${s.poe.utilization_pct}%` : "UNKNOWN"),
      render: (s) => (
        <div className="space-y-0.5">
          <PctBar pct={s.poe.utilization_pct} />
          <div className="text-[11px] text-muted-foreground">
            {s.poe.budget_watts !== null
              ? `${s.poe.used_watts}W / ${s.poe.budget_watts}W`
              : "Non mesuré"}
          </div>
        </div>
      ),
    },
    {
      key: "dhcp",
      header: "Pools DHCP",
      sortValue: (s) => s.dhcp.utilization_pct ?? -1,
      csv: (s) => (s.dhcp.utilization_pct !== null ? `${s.dhcp.utilization_pct}%` : "UNKNOWN"),
      render: (s) => (
        <div className="space-y-0.5">
          <PctBar pct={s.dhcp.utilization_pct} />
          <div className="text-[11px] text-muted-foreground">
            {s.dhcp.total_capacity > 0
              ? `${s.dhcp.active_leases}/${s.dhcp.total_capacity} baux`
              : "Aucun pool"}
          </div>
        </div>
      ),
    },
    {
      key: "snmp",
      header: "CPU / RAM (SNMP)",
      sortValue: (s) => s.snmp.cpu_max_pct ?? -1,
      csv: (s) =>
        s.snmp.cpu_avg_pct !== null
          ? `CPU ${s.snmp.cpu_avg_pct}% (max ${s.snmp.cpu_max_pct}%) / RAM ${s.snmp.mem_avg_pct ?? "—"}%`
          : "UNKNOWN",
      render: (s) =>
        s.snmp.evidence_state === "MEASURED" ? (
          <div className="text-xs tabular-nums">
            <div>
              CPU: <span className="font-medium">{s.snmp.cpu_avg_pct ?? "—"}%</span>{" "}
              <span className="text-muted-foreground">(max {s.snmp.cpu_max_pct ?? "—"}%)</span>
            </div>
            <div>
              RAM: <span className="font-medium">{s.snmp.mem_avg_pct ?? "—"}%</span>{" "}
              <span className="text-muted-foreground">(max {s.snmp.mem_max_pct ?? "—"}%)</span>
            </div>
          </div>
        ) : (
          <span title="UNKNOWN" className="text-xs text-muted-foreground">Non mesuré</span>
        ),
    },
    {
      key: "h30",
      header: "Risque 30j",
      sortValue: (s) => s.forecast.horizon_30d,
      csv: (s) => s.forecast.horizon_30d,
      render: (s) => <RiskBadge level={s.forecast.horizon_30d} />,
    },
    {
      key: "h90",
      header: "Risque 90j",
      sortValue: (s) => s.forecast.horizon_90d,
      csv: (s) => s.forecast.horizon_90d,
      render: (s) => <RiskBadge level={s.forecast.horizon_90d} />,
    },
  ];

  // Colonnes Table Ports Switchs
  const SWITCH_COLUMNS: Column<SwitchPortRow>[] = [
    {
      key: "hostname",
      header: "Switch",
      sortValue: (r) => r.hostname,
      csv: (r) => r.hostname,
      render: (r) => (
        <div className="flex flex-col">
          <span className="font-mono text-xs font-semibold text-foreground">{r.hostname}</span>
          <span className="text-[11px] text-muted-foreground">{r.model}</span>
        </div>
      ),
    },
    {
      key: "site",
      header: "Site",
      sortValue: (r) => r.site,
      csv: (r) => r.site,
      render: (r) => <span className="text-xs">{r.site}</span>,
    },
    {
      key: "connected",
      header: "Connectés / Total",
      align: "right",
      sortValue: (r) => r.connected_ports,
      csv: (r) => `${r.connected_ports}/${r.total_ports}`,
      render: (r) => (
        <span className="font-mono text-xs tabular-nums">
          {r.total_ports > 0 ? `${r.connected_ports} / ${r.total_ports}` : "—"}
        </span>
      ),
    },
    {
      key: "free",
      header: "Libres",
      align: "right",
      sortValue: (r) => r.free_ports,
      csv: (r) => r.free_ports,
      render: (r) => (
        <span className="font-mono text-xs tabular-nums">
          {r.total_ports > 0 ? r.free_ports : "—"}
        </span>
      ),
    },
    {
      key: "occupancy",
      header: "Occupation",
      sortValue: (r) => r.occupancy_pct ?? -1,
      csv: (r) => (r.occupancy_pct !== null ? `${r.occupancy_pct}%` : "UNKNOWN"),
      render: (r) => <PctBar pct={r.occupancy_pct} />,
    },
    {
      key: "risk",
      header: "Statut",
      sortValue: (r) => r.risk_level,
      csv: (r) => r.risk_level,
      render: (r) => <RiskBadge level={r.risk_level} />,
    },
  ];

  // Colonnes Table Scopes DHCP
  const DHCP_COLUMNS: Column<DhcpScopeCapacityRow>[] = [
    {
      key: "site",
      header: "Site",
      sortValue: (s) => s.site,
      csv: (s) => s.site,
      render: (s) => <span className="text-xs font-medium">{s.site}</span>,
    },
    {
      key: "server",
      header: "Serveur / Interface",
      sortValue: (s) => s.server_hostname,
      csv: (s) => `${s.server_hostname} (${s.interface})`,
      render: (s) => (
        <div className="flex flex-col">
          <span className="font-mono text-xs font-medium">{s.server_hostname}</span>
          <span className="text-[11px] text-muted-foreground">{s.interface}</span>
        </div>
      ),
    },
    {
      key: "subnet",
      header: "Sous-réseau",
      sortValue: (s) => s.subnet,
      csv: (s) => s.subnet,
      render: (s) => <span className="font-mono text-xs">{s.subnet}</span>,
    },
    {
      key: "leases",
      header: "Baux / Capacité",
      align: "right",
      sortValue: (s) => s.active_leases,
      csv: (s) => `${s.active_leases}/${s.total_capacity}`,
      render: (s) => (
        <span className="font-mono text-xs tabular-nums">
          {s.total_capacity > 0 ? `${s.active_leases} / ${s.total_capacity}` : "—"}
        </span>
      ),
    },
    {
      key: "utilization",
      header: "Utilisation",
      sortValue: (s) => s.utilization_pct ?? -1,
      csv: (s) => (s.utilization_pct !== null ? `${s.utilization_pct}%` : "UNKNOWN"),
      render: (s) => <PctBar pct={s.utilization_pct} />,
    },
    {
      key: "risk",
      header: "Risque",
      sortValue: (s) => s.risk_level,
      csv: (s) => s.risk_level,
      render: (s) => <RiskBadge level={s.risk_level} />,
    },
  ];

  // Colonnes Table SLA Opérateurs
  const SLA_COLUMNS: Column<OperatorSlaLink>[] = [
    {
      key: "site",
      header: "Site",
      sortValue: (l) => l.site,
      csv: (l) => l.site,
      render: (l) => <span className="font-medium text-foreground">{l.site}</span>,
    },
    {
      key: "operator",
      header: "Opérateur",
      sortValue: (l) => l.operator,
      csv: (l) => l.operator,
      render: (l) => (
        <span className="inline-flex rounded-md border border-border bg-muted px-2 py-0.5 text-xs font-semibold">
          {l.operator}
        </span>
      ),
    },
    {
      key: "status",
      header: `SLA (cible ${slaTarget}%)`,
      sortValue: (l) => (l.total_probes === 0 ? 2 : l.sla_met ? 1 : 0),
      csv: (l) => (l.total_probes === 0 ? "UNKNOWN" : l.sla_met ? "CONFORME" : "BREACH"),
      render: (l) => <SlaStatusBadge link={l} />,
    },
    {
      key: "availability",
      header: "Disponibilité",
      align: "right",
      sortValue: (l) => l.availability_pct ?? -1,
      csv: (l) => (l.availability_pct !== null ? `${l.availability_pct}%` : "UNKNOWN"),
      render: (l) =>
        l.availability_pct !== null ? (
          <div className="text-right tabular-nums">
            <div
              className={cn(
                "text-xs font-semibold",
                l.sla_met
                  ? "text-emerald-700 dark:text-emerald-400"
                  : "text-red-600 dark:text-red-400"
              )}
            >
              {l.availability_pct.toFixed(2)}%
            </div>
            <div className="text-[10px] text-muted-foreground">
              Strict: {l.strict_availability_pct?.toFixed(2)}%
            </div>
          </div>
        ) : (
          <span title="UNKNOWN" className="text-xs text-muted-foreground">Non mesuré</span>
        ),
    },
    {
      key: "downtime",
      header: "Indispo. est.",
      align: "right",
      sortValue: (l) => l.estimated_downtime_minutes ?? -1,
      csv: (l) => (l.estimated_downtime_minutes !== null ? `${l.estimated_downtime_minutes} min` : "—"),
      render: (l) => (
        <span className="font-mono text-xs tabular-nums">
          {l.estimated_downtime_minutes !== null ? `${l.estimated_downtime_minutes.toFixed(1)} min` : "—"}
        </span>
      ),
    },
    {
      key: "probes",
      header: "Sondes (OK / dég. / HS)",
      align: "right",
      sortValue: (l) => l.total_probes,
      csv: (l) => `${l.ok_probes}/${l.degraded_probes}/${l.down_probes} (total ${l.total_probes})`,
      render: (l) => (
        <span className="font-mono text-xs tabular-nums">
          <span className="text-emerald-600 dark:text-emerald-400">{l.ok_probes}</span>
          {" / "}
          <span className="text-amber-600 dark:text-amber-400">{l.degraded_probes}</span>
          {" / "}
          <span className="text-red-600 dark:text-red-400">{l.down_probes}</span>
          <span className="text-muted-foreground"> ({l.total_probes})</span>
        </span>
      ),
    },
    {
      key: "latency",
      header: "Latence / Perte",
      align: "right",
      sortValue: (l) => l.avg_latency_ms ?? -1,
      csv: (l) =>
        `${l.avg_latency_ms !== null ? `${l.avg_latency_ms} ms` : "—"} / ${
          l.avg_loss_pct !== null ? `${l.avg_loss_pct}%` : "—"
        }`,
      render: (l) => (
        <div className="text-right font-mono text-xs tabular-nums">
          <div>{l.avg_latency_ms !== null ? `${l.avg_latency_ms.toFixed(1)} ms` : "—"}</div>
          <div className="text-[10px] text-muted-foreground">
            Perte: {l.avg_loss_pct !== null ? `${l.avg_loss_pct.toFixed(1)}%` : "—"}
          </div>
        </div>
      ),
    },
    {
      key: "evidence",
      header: "Fiabilité",
      sortValue: (l) => l.evidence_state,
      csv: (l) => l.evidence_state,
      render: (l) => <EvidenceBadge state={l.evidence_state} />,
    },
  ];

  return (
    <div className="space-y-6">
      {/* En-tête + Barre d'onglets */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setActiveTab("capacity")}
            className={cn(
              "flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-medium transition-colors",
              activeTab === "capacity"
                ? "border-primary bg-primary text-primary-foreground"
                : "border-border bg-card text-muted-foreground hover:bg-muted"
            )}
          >
            <BarChart3 className="size-4" />
            Prévision de capacité (ports, PoE, DHCP)
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("sla")}
            className={cn(
              "flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-medium transition-colors",
              activeTab === "sla"
                ? "border-primary bg-primary text-primary-foreground"
                : "border-border bg-card text-muted-foreground hover:bg-muted"
            )}
          >
            <ShieldCheck className="size-4" />
            SLA mensuel opérateurs (MTN / Orange / Camtel)
          </button>
        </div>

        <button
          type="button"
          onClick={() => {
            if (activeTab === "capacity") refreshOverview(true);
            else refreshSla(true);
          }}
          className="inline-flex items-center gap-1.5 self-start rounded-lg border border-border bg-card px-3 py-1.5 text-xs font-medium text-muted-foreground hover:bg-muted sm:self-auto"
        >
          <RefreshCw className="size-3.5" /> Actualiser
        </button>
      </div>

      {/* =================================================================== */}
      {/* ONGLET 1 : PRÉVISION DE CAPACITÉ (PORTS, PoE, DHCP, CPU/RAM)        */}
      {/* =================================================================== */}
      {activeTab === "capacity" && (
        <div className="space-y-6">
          {overviewError && <ErrorBox error={overviewError} />}
          {!overview && !overviewError && <Loading />}
          {overview && (
            <>
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <KpiCard
                  title="Occupation ports d'accès"
                  value={
                    overview.summary.global_port_occupancy_pct !== null
                      ? `${overview.summary.global_port_occupancy_pct}%`
                      : "Non mesuré"
                  }
                  hint={`${overview.summary.connected_ports} / ${overview.summary.total_ports} ports (${overview.summary.free_ports} libres)`}
                  icon={Network}
                  tone={
                    (overview.summary.global_port_occupancy_pct ?? 0) >= 90
                      ? "danger"
                      : (overview.summary.global_port_occupancy_pct ?? 0) >= 75
                        ? "warning"
                        : "success"
                  }
                />
                <KpiCard
                  title="Switchs en tension"
                  value={overview.summary.critical_switches + overview.summary.warning_switches}
                  hint={`${overview.summary.critical_switches} critiques (>=90%) · ${overview.summary.warning_switches} alerte (>=75%)`}
                  icon={AlertTriangle}
                  tone={
                    overview.summary.critical_switches > 0
                      ? "danger"
                      : overview.summary.warning_switches > 0
                        ? "warning"
                        : "success"
                  }
                />
                <KpiCard
                  title="Sites PoE mesurés"
                  value={`${overview.summary.poe_measured_sites} / ${overview.summary.total_sites}`}
                  hint={`${overview.summary.poe_at_risk_sites} site(s) en tension PoE`}
                  icon={Zap}
                  tone={overview.summary.poe_at_risk_sites > 0 ? "warning" : "default"}
                />
                <KpiCard
                  title="Scopes DHCP"
                  value={overview.summary.total_dhcp_scopes}
                  hint={`${overview.summary.critical_dhcp_scopes} critiques · ${overview.summary.warning_dhcp_scopes} alerte`}
                  icon={Cpu}
                  tone={
                    overview.summary.critical_dhcp_scopes > 0
                      ? "danger"
                      : overview.summary.warning_dhcp_scopes > 0
                        ? "warning"
                        : "success"
                  }
                />
              </div>

              {/* Synthèse Capacitaire par Site (30j / 90j) */}
              <div className="rounded-xl border border-border bg-card">
                <div className="flex items-center justify-between border-b border-border px-4 py-3">
                  <div>
                    <h3 className="text-sm font-semibold text-foreground">
                      Prévision capacitaire par site (horizon 30 / 90 jours)
                    </h3>
                    <p className="text-xs text-muted-foreground">
                      Seuils : alerte &ge; {overview.thresholds.warning_pct}% · critique &ge;{" "}
                      {overview.thresholds.critical_pct}% · Les métriques non collectées restent non mesurées.
                    </p>
                  </div>
                </div>
                <DataTable
                  columns={SITE_COLUMNS}
                  rows={overview.sites}
                  rowKey={(s) => s.site}
                  csvName="naica-capacity-sites"
                  pageSize={15}
                />
              </div>

              {/* Détail Occupation des Ports par Switch */}
              <div className="rounded-xl border border-border bg-card">
                <div className="border-b border-border px-4 py-3">
                  <h3 className="text-sm font-semibold text-foreground">
                    Occupation des ports d&apos;accès par switch ({overview.summary.measured_switches}/
                    {overview.summary.total_switches} mesurés)
                  </h3>
                </div>
                <DataTable
                  columns={SWITCH_COLUMNS}
                  rows={overview.switch_ports}
                  rowKey={(r) => r.device_id}
                  csvName="naica-capacity-switch-ports"
                  pageSize={15}
                />
              </div>

              {/* Détail Utilisation des Pools DHCP */}
              <div className="rounded-xl border border-border bg-card">
                <div className="border-b border-border px-4 py-3">
                  <h3 className="text-sm font-semibold text-foreground">
                    Utilisation des pools DHCP par site &amp; scope
                  </h3>
                </div>
                <DataTable
                  columns={DHCP_COLUMNS}
                  rows={overview.dhcp_scopes}
                  rowKey={(s) => s.id}
                  csvName="naica-capacity-dhcp-scopes"
                  pageSize={15}
                />
              </div>
            </>
          )}
        </div>
      )}

      {/* =================================================================== */}
      {/* ONGLET 2 : SLA MENSUEL OPÉRATEURS (MTN / ORANGE / CAMTEL)           */}
      {/* =================================================================== */}
      {activeTab === "sla" && (
        <div className="space-y-6">
          {/* Barre de contrôle SLA */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-card px-4 py-3">
            <div className="flex flex-wrap items-center gap-3">
              <div className="inline-flex items-center gap-1.5 rounded-md border border-primary/30 bg-primary/10 px-2.5 py-1 text-xs font-semibold text-primary">
                <Gauge className="size-3.5" />
                Cible SLA contractuelle : {slaTarget.toFixed(1)}%
              </div>
              <div className="flex items-center gap-1.5 text-xs">
                <span className="text-muted-foreground">Fenêtre :</span>
                {[7, 30, 90].map((d) => (
                  <button
                    key={d}
                    type="button"
                    onClick={() => setSlaDays(d)}
                    className={cn(
                      "rounded-md border px-2 py-1 text-xs font-medium",
                      slaDays === d
                        ? "border-primary bg-primary text-primary-foreground"
                        : "border-border bg-background text-muted-foreground hover:bg-muted"
                    )}
                  >
                    {d}j
                  </button>
                ))}
              </div>
            </div>

            <button
              type="button"
              onClick={() => setReportOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-primary bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:opacity-90"
            >
              <FileText className="size-3.5" />
              Dossier de réclamation opérateur (Markdown)
            </button>
          </div>

          {slaError && <ErrorBox error={slaError} />}
          {!slaData && !slaError && <Loading />}
          {slaData && (
            <>
              {/* KPIs SLA */}
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <KpiCard
                  title="Disponibilité globale"
                  value={
                    slaData.summary.global_availability_pct !== null
                      ? `${slaData.summary.global_availability_pct.toFixed(2)}%`
                      : "Non mesurée"
                  }
                  hint={`Objectif contractuel : ${slaData.sla_target_pct.toFixed(1)}%`}
                  icon={Activity}
                  tone={
                    slaData.summary.global_availability_pct === null
                      ? "default"
                      : slaData.summary.global_availability_pct >= slaData.sla_target_pct
                        ? "success"
                        : "danger"
                  }
                />
                <KpiCard
                  title="Violations SLA"
                  value={slaData.summary.breached_links}
                  hint={`Sur ${slaData.summary.measured_links} lien(s) mesuré(s)`}
                  icon={ShieldAlert}
                  tone={slaData.summary.breached_links > 0 ? "danger" : "success"}
                />
                <KpiCard
                  title="Liens conformes"
                  value={slaData.summary.compliant_links}
                  hint={`${slaData.summary.unknown_links} lien(s) sans sonde`}
                  icon={ShieldCheck}
                  tone="success"
                />
                <KpiCard
                  title="Indisponibilité estimée"
                  value={`${slaData.summary.total_estimated_downtime_minutes.toFixed(0)} min`}
                  hint={`Cumul sur les ${slaData.period_days} derniers jours`}
                  icon={AlertTriangle}
                  tone={slaData.summary.total_estimated_downtime_minutes > 0 ? "warning" : "default"}
                />
              </div>

              {/* Cartes Synthèse par Opérateur (MTN / Orange / Camtel) */}
              {slaData.operators.length > 0 && (
                <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
                  {slaData.operators.map((op) => (
                    <div
                      key={op.operator}
                      className="rounded-xl border border-border bg-card p-4 shadow-xs"
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-sm font-semibold text-foreground">
                          {op.operator}
                        </span>
                        <span
                          title={op.total_probes === 0 ? "UNKNOWN" : op.sla_met ? "CONFORME" : "BREACH"}
                          className={cn(
                            "rounded-full border px-2 py-0.5 text-[11px] font-medium",
                            op.total_probes === 0
                              ? "border-border bg-muted text-muted-foreground"
                              : op.sla_met
                                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                                : "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400"
                          )}
                        >
                          {op.total_probes === 0
                            ? "Non mesuré"
                            : op.sla_met
                              ? "Conforme"
                              : `${op.links_breached} hors SLA`}
                        </span>
                      </div>

                      <div className="mt-3 flex items-baseline justify-between">
                        <span className="text-2xl font-semibold tabular-nums text-foreground">
                          {op.availability_pct !== null
                            ? `${op.availability_pct.toFixed(2)}%`
                            : "Non mesurée"}
                        </span>
                        <span className="text-xs text-muted-foreground">
                          Cible {op.sla_target_pct}%
                        </span>
                      </div>

                      <div className="mt-3 grid grid-cols-3 gap-2 border-t border-border pt-2.5 text-[11px] text-muted-foreground">
                        <div>
                          <div>Liens</div>
                          <div className="font-medium text-foreground">
                            {op.links_measured}/{op.links_total}
                          </div>
                        </div>
                        <div>
                          <div>Latence moy.</div>
                          <div className="font-medium text-foreground">
                            {op.avg_latency_ms !== null ? `${op.avg_latency_ms} ms` : "—"}
                          </div>
                        </div>
                        <div>
                          <div>Indispo. est.</div>
                          <div className="font-medium text-foreground">
                            {op.estimated_downtime_minutes !== null
                              ? `${op.estimated_downtime_minutes} min`
                              : "—"}
                          </div>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {/* Table Détaillée par Liaison (Site, Opérateur) */}
              <div className="rounded-xl border border-border bg-card">
                <div className="border-b border-border px-4 py-3">
                  <h3 className="text-sm font-semibold text-foreground">
                    Conformité SLA par site &amp; opérateur ({slaData.period_days} jours)
                  </h3>
                  <p className="text-xs text-muted-foreground">
                    Disponibilité = (OK + dégradé) / total · Fiabilité : fiable (&ge;10 sondes),
                    limitée (1-9), inconnue (0).
                  </p>
                </div>
                <DataTable
                  columns={SLA_COLUMNS}
                  rows={filteredSlaLinks}
                  rowKey={(l) => `${l.site}::${l.operator}`}
                  csvName="naica-sla-operators"
                  pageSize={20}
                />
              </div>
            </>
          )}

          {/* Modale / Panneau Rapport Markdown de Réclamation SLA */}
          {reportOpen && (
            <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
              <div className="flex max-h-[85vh] w-full max-w-4xl flex-col rounded-xl border border-border bg-card shadow-xl">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
                  <div>
                    <h3 className="text-sm font-semibold text-foreground">
                      Dossier de réclamation opérateur (Markdown)
                    </h3>
                    <p className="text-xs text-muted-foreground">
                      Prêt à copier et transmettre à MTN / Orange / Camtel pour ouverture de ticket SLA.
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <select
                      value={reportOperator}
                      onChange={(e) => setReportOperator(e.target.value)}
                      className="rounded-md border border-border bg-background px-2 py-1 text-xs"
                    >
                      <option value="">Tous opérateurs</option>
                      <option value="MTN">MTN</option>
                      <option value="Orange">Orange</option>
                      <option value="Camtel">Camtel</option>
                    </select>
                    <button
                      type="button"
                      onClick={handleCopyReport}
                      disabled={!reportData?.markdown}
                      className="inline-flex items-center gap-1.5 rounded-md border border-primary bg-primary px-2.5 py-1 text-xs font-medium text-primary-foreground disabled:opacity-50"
                    >
                      {copiedReport ? (
                        <>
                          <Check className="size-3.5" /> Copié
                        </>
                      ) : (
                        <>
                          <Copy className="size-3.5" /> Copier Markdown
                        </>
                      )}
                    </button>
                    <button
                      type="button"
                      onClick={() => setReportOpen(false)}
                      className="rounded-md border border-border p-1 text-muted-foreground hover:bg-muted"
                      aria-label="Fermer"
                    >
                      <X className="size-4" />
                    </button>
                  </div>
                </div>

                <div className="flex-1 overflow-auto p-4">
                  {reportError && <ErrorBox error={reportError} />}
                  {reportLoading && !reportData && <Loading />}
                  {reportData && (
                    <pre className="whitespace-pre-wrap rounded-lg border border-border bg-muted/40 p-4 font-mono text-xs leading-relaxed text-foreground">
                      {reportData.markdown}
                    </pre>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default CapacitySla;

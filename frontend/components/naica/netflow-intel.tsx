"use client";

import { useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  FileCode2,
  Globe,
  Loader2,
  Radio,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
  XCircle,
} from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import { apiGet } from "@/lib/api";
import { KpiCard } from "./kpi-card";
import { DataTable, type Column } from "./data-table";
import { Loading, ErrorBox } from "./bits";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

/* ------------------------------------------------------------------ */
/* Types locaux (autonomes, sans dépendance à lib/api.ts)             */
/* ------------------------------------------------------------------ */

type NetflowTier =
  | "SUPPORTED_HARDWARE_ASIC"
  | "PARTIAL_NETFLOW_LITE"
  | "RISKY_SOFTWARE_CPU"
  | "UNSUPPORTED_HARDWARE";

interface NetflowDeviceReadiness {
  hostname: string;
  ip: string | null;
  site: string;
  model: string;
  role: string;
  tier: NetflowTier;
  recommended: boolean;
  platform: string;
  protocol: string;
  cpu_impact: string;
  reason: string;
  active_exporting: boolean;
  syntax: string;
  cli_config: string | null;
}

interface NetflowReadinessResponse {
  generated_at: string;
  collector_ip: string;
  collector_port: number;
  summary: {
    total_devices: number;
    supported_asic_count: number;
    fortigate_count: number;
    catalyst_9k_count: number;
    partial_count: number;
    risky_cpu_count: number;
    unsupported_count: number;
    active_exporters_count: number;
  };
  devices: NetflowDeviceReadiness[];
}

interface NetflowTopTalker {
  src_ip: string;
  hostname: string;
  site: string;
  vendor: string;
  device_type: string;
  known: boolean;
  bytes: number;
  packets: number;
  flows: number;
  share_pct: number;
  unique_destinations: number;
  top_app: string;
}

interface NetflowTopDestination {
  dst_ip: string;
  hostname: string;
  site: string;
  vendor: string;
  is_external: boolean;
  bytes: number;
  packets: number;
  flows: number;
  share_pct: number;
  unique_sources: number;
}

interface NetflowAppBreakdown {
  category: string;
  bytes: number;
  packets: number;
  flows: number;
  share_pct: number;
}

interface NetflowAnomaly {
  type: string;
  severity: string;
  src_ip: string;
  hostname: string;
  site: string;
  bytes: number;
  detail: string;
}

interface NetflowExporterStat {
  exporter_ip: string;
  hostname: string;
  site: string;
  bytes: number;
  packets: number;
  flows: number;
}

interface NetflowAnalyticsResponse {
  status: "OK" | "NO_FLOWS_COLLECTED";
  has_data: boolean;
  hours: number;
  collector: {
    collector_ip: string;
    collector_port: number;
    enabled: boolean;
    running: boolean;
  };
  summary: {
    total_bytes: number;
    total_packets: number;
    total_flows: number;
    unique_talkers: number;
    unique_destinations: number;
    active_exporters: number;
    anomaly_count: number;
    last_seen: string | null;
  };
  top_talkers: NetflowTopTalker[];
  top_destinations: NetflowTopDestination[];
  app_breakdown: NetflowAppBreakdown[];
  anomalies: NetflowAnomaly[];
  exporters: NetflowExporterStat[];
  message: string | null;
  generated_at: string;
}

interface NetflowCollectorStatus {
  collector_ip: string;
  collector_port: number;
  flows_total: number;
  active_exporters: string[];
  latest_flow_at: string | null;
  listening_or_bound?: boolean;
  status: "RECEIVING_FLOWS" | "WAITING_FOR_EXPORTERS";
}

interface NetflowDeploymentBundle {
  generated_at: string;
  collector_ip: string;
  collector_port: number;
  filename: string;
  included_count: number;
  fortigate_count: number;
  catalyst_9k_count: number;
  excluded_count: number;
  excluded_breakdown: {
    partial_netflow_lite: number;
    risky_software_cpu: number;
    unsupported_hardware: number;
  };
  included_devices: {
    hostname: string;
    ip: string | null;
    site: string;
    model: string;
    platform: string;
    protocol: string;
  }[];
  exclusion_summary: string;
  bundle_text: string;
}

type NetflowTab = "readiness" | "analytics";

const HOUR_RANGES: [number, string][] = [
  [1, "1 h"],
  [6, "6 h"],
  [24, "24 h"],
  [168, "7 j"],
];

function fmtBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 o";
  const units = ["o", "Ko", "Mo", "Go", "To"];
  const idx = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const val = bytes / 1024 ** idx;
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

function tierBadge(tier: NetflowTier) {
  switch (tier) {
    case "SUPPORTED_HARDWARE_ASIC":
      return {
        label: "ASIC supporté (recommandé)",
        cls: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
        Icon: CheckCircle2,
      };
    case "PARTIAL_NETFLOW_LITE":
      return {
        label: "NetFlow-Lite (partiel)",
        cls: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-400",
        Icon: AlertTriangle,
      };
    case "RISKY_SOFTWARE_CPU":
      return {
        label: "Risque CPU (déconseillé)",
        cls: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400",
        Icon: ShieldAlert,
      };
    default:
      return {
        label: "Non supporté (ASIC L2)",
        cls: "border-border bg-muted text-muted-foreground",
        Icon: XCircle,
      };
  }
}

function appBarColor(category: string): string {
  switch (category) {
    case "HTTP/HTTPS":
      return "bg-indigo-500";
    case "SMB":
      return "bg-amber-500";
    case "ERP":
      return "bg-emerald-500";
    case "RDP":
      return "bg-rose-500";
    case "DNS":
      return "bg-sky-500";
    case "VoIP/SIP":
      return "bg-teal-500";
    default:
      return "bg-slate-400";
  }
}

export function NetflowIntel({ selectedSite }: { selectedSite?: string | null }) {
  const [tab, setTab] = useState<NetflowTab>("readiness");
  const [hours, setHours] = useState<number>(24);
  const [query, setQuery] = useState<string>("");
  const [tierFilter, setTierFilter] = useState<string>("ALL");
  const [selectedDeviceHost, setSelectedDeviceHost] = useState<string | null>(null);
  const [copiedHost, setCopiedHost] = useState<string | null>(null);
  const [collectorIp, setCollectorIp] = useState<string>("192.0.2.10");
  const [bundle, setBundle] = useState<NetflowDeploymentBundle | null>(null);
  const [bundleLoading, setBundleLoading] = useState<boolean>(false);
  const [bundleError, setBundleError] = useState<string | null>(null);
  const [bundleCopied, setBundleCopied] = useState<boolean>(false);

  const effectiveCollectorIp = collectorIp.trim() || "192.0.2.10";
  const ipParam = encodeURIComponent(effectiveCollectorIp);

  const collectorStatus = useApiGet<NetflowCollectorStatus>(
    `/api/v1/netflow/collector-status?collector_ip=${ipParam}&collector_port=2055`
  );
  const readiness = useApiGet<NetflowReadinessResponse>(
    `/api/v1/netflow/readiness?collector_ip=${ipParam}&collector_port=2055`
  );
  const analytics = useApiGet<NetflowAnalyticsResponse>(
    `/api/v1/netflow/analytics?hours=${hours}&collector_ip=${ipParam}&collector_port=2055`
  );

  const filteredDevices = useMemo(() => {
    const list = readiness.data?.devices ?? [];
    const q = query.trim().toLowerCase();
    return list.filter((d) => {
      if (selectedSite && d.site.toLowerCase() !== selectedSite.toLowerCase()) return false;
      if (tierFilter !== "ALL" && d.tier !== tierFilter) return false;
      if (!q) return true;
      return [d.hostname, d.ip, d.site, d.model, d.role, d.protocol]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q));
    });
  }, [readiness.data?.devices, selectedSite, tierFilter, query]);

  const activeConfigDevice = useMemo(() => {
    const list = readiness.data?.devices ?? [];
    if (selectedDeviceHost) {
      const found = list.find((d) => d.hostname === selectedDeviceHost);
      if (found) return found;
    }
    return list.find((d) => d.recommended && d.cli_config) ?? null;
  }, [readiness.data?.devices, selectedDeviceHost]);

  function handleCopyCli(hostname: string, cli: string) {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      navigator.clipboard.writeText(cli).catch(() => {});
    }
    setCopiedHost(hostname);
    setTimeout(() => {
      setCopiedHost((cur) => (cur === hostname ? null : cur));
    }, 2000);
  }

  async function handleGenerateBundle() {
    setBundleLoading(true);
    setBundleError(null);
    try {
      const res = await apiGet<NetflowDeploymentBundle>(
        `/api/v1/netflow/bundle-script?collector_ip=${ipParam}&collector_port=2055`,
        { fresh: true }
      );
      setBundle(res);
    } catch (err) {
      setBundleError(err instanceof Error ? err.message : String(err));
    } finally {
      setBundleLoading(false);
    }
  }

  function handleCopyBundle() {
    if (!bundle?.bundle_text) return;
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      navigator.clipboard.writeText(bundle.bundle_text).catch(() => {});
    }
    setBundleCopied(true);
    setTimeout(() => setBundleCopied(false), 2000);
  }

  function handleDownloadBundle() {
    if (!bundle?.bundle_text || typeof window === "undefined") return;
    const blob = new Blob([bundle.bundle_text], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = bundle.filename || "naica-netflow-bundle.txt";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  const READINESS_COLS: Column<NetflowDeviceReadiness>[] = [
    {
      key: "device",
      header: "Équipement / Site",
      sortValue: (d) => `${d.site}-${d.hostname}`,
      csv: (d) => `${d.hostname} (${d.site})`,
      render: (d) => (
        <div className="flex flex-col">
          <span className="font-mono text-xs font-semibold text-foreground">{d.hostname}</span>
          <span className="text-[11px] text-muted-foreground">
            {d.site} {d.ip ? `· ${d.ip}` : ""}
          </span>
        </div>
      ),
    },
    {
      key: "model",
      header: "Modèle / Rôle",
      sortValue: (d) => d.model,
      csv: (d) => `${d.model} (${d.role})`,
      render: (d) => (
        <div className="flex flex-col">
          <span className="text-xs font-medium text-foreground">{d.model || "—"}</span>
          <span className="text-[11px] uppercase text-muted-foreground">{d.role}</span>
        </div>
      ),
    },
    {
      key: "tier",
      header: "Compatibilité matérielle",
      sortValue: (d) => d.tier,
      csv: (d) => d.tier,
      render: (d) => {
        const b = tierBadge(d.tier);
        const Icon = b.Icon;
        return (
          <span title={d.tier} className={cn("inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium", b.cls)}>
            <Icon className="size-3" />
            {b.label}
          </span>
        );
      },
    },
    {
      key: "protocol",
      header: "Protocole & impact CPU",
      sortValue: (d) => d.protocol,
      csv: (d) => `${d.protocol} | ${d.cpu_impact}`,
      render: (d) => (
        <div className="flex flex-col">
          <span className="text-xs font-medium text-foreground">{d.protocol}</span>
          <span className="text-[11px] text-muted-foreground">{d.cpu_impact}</span>
        </div>
      ),
    },
    {
      key: "status",
      header: "Export",
      sortValue: (d) => (d.active_exporting ? 1 : 0),
      csv: (d) => (d.active_exporting ? "Actif" : d.recommended ? "Prêt" : "Non éligible"),
      render: (d) =>
        d.active_exporting ? (
          <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
            <Radio className="size-3 animate-pulse" /> Flux reçus
          </span>
        ) : d.recommended ? (
          <button
            onClick={() => setSelectedDeviceHost(d.hostname)}
            className={cn(
              "inline-flex items-center gap-1 rounded-md border px-2 py-1 text-xs font-medium transition-colors",
              activeConfigDevice?.hostname === d.hostname
                ? "border-primary bg-primary text-primary-foreground"
                : "border-border bg-card text-foreground hover:bg-muted"
            )}
          >
            <Terminal className="size-3" /> Config CLI
          </button>
        ) : (
          <span className="text-xs text-muted-foreground">Non recommandé</span>
        ),
    },
  ];

  const TALKER_COLS: Column<NetflowTopTalker>[] = [
    {
      key: "src_ip",
      header: "Émetteur (IP / IPAM)",
      sortValue: (t) => t.hostname || t.src_ip,
      csv: (t) => `${t.hostname} (${t.src_ip})`,
      render: (t) => (
        <div className="flex flex-col">
          <span className="text-xs font-semibold text-foreground">{t.hostname}</span>
          <span className="font-mono text-[11px] text-muted-foreground">
            {t.src_ip} · {t.site}
          </span>
        </div>
      ),
    },
    {
      key: "vendor",
      header: "Constructeur / Type",
      sortValue: (t) => t.vendor,
      csv: (t) => `${t.vendor} (${t.device_type})`,
      render: (t) => (
        <div className="flex flex-col">
          <span className="text-xs text-foreground">{t.vendor}</span>
          <span className="text-[11px] text-muted-foreground">{t.device_type}</span>
        </div>
      ),
    },
    {
      key: "top_app",
      header: "Application dominante",
      sortValue: (t) => t.top_app,
      csv: (t) => t.top_app,
      render: (t) => (
        <span className="rounded bg-indigo-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-indigo-700 dark:text-indigo-400">
          {t.top_app}
        </span>
      ),
    },
    {
      key: "bytes",
      header: "Volume",
      align: "right",
      sortValue: (t) => t.bytes,
      csv: (t) => t.bytes,
      render: (t) => (
        <div className="text-right font-mono text-xs font-semibold tabular-nums">
          {fmtBytes(t.bytes)}
          <span className="ml-1.5 text-[11px] font-normal text-muted-foreground">({t.share_pct}%)</span>
        </div>
      ),
    },
    {
      key: "dests",
      header: "Dest. uniques",
      align: "right",
      sortValue: (t) => t.unique_destinations,
      csv: (t) => t.unique_destinations,
      render: (t) => <span className="font-mono text-xs tabular-nums">{t.unique_destinations}</span>,
    },
  ];

  const DEST_COLS: Column<NetflowTopDestination>[] = [
    {
      key: "dst_ip",
      header: "Destination (IP / Hôte)",
      sortValue: (d) => d.hostname || d.dst_ip,
      csv: (d) => `${d.hostname} (${d.dst_ip})`,
      render: (d) => (
        <div className="flex flex-col">
          <span className="font-mono text-xs font-semibold text-foreground">{d.hostname}</span>
          <span className="font-mono text-[11px] text-muted-foreground">
            {d.dst_ip} · {d.site}
          </span>
        </div>
      ),
    },
    {
      key: "scope",
      header: "Zone",
      sortValue: (d) => (d.is_external ? "EXT" : "INT"),
      csv: (d) => (d.is_external ? "Externe" : "Interne"),
      render: (d) =>
        d.is_external ? (
          <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-800 dark:text-amber-400">
            <Globe className="size-3" /> Externe (Internet)
          </span>
        ) : (
          <span className="inline-flex items-center gap-1 rounded-full border border-border bg-muted px-2 py-0.5 text-[11px] font-medium text-muted-foreground">
            <Server className="size-3" /> Interne (LAN)
          </span>
        ),
    },
    {
      key: "bytes",
      header: "Volume reçu",
      align: "right",
      sortValue: (d) => d.bytes,
      csv: (d) => d.bytes,
      render: (d) => (
        <div className="text-right font-mono text-xs font-semibold tabular-nums">
          {fmtBytes(d.bytes)}
          <span className="ml-1.5 text-[11px] font-normal text-muted-foreground">({d.share_pct}%)</span>
        </div>
      ),
    },
    {
      key: "sources",
      header: "Sources",
      align: "right",
      sortValue: (d) => d.unique_sources,
      csv: (d) => d.unique_sources,
      render: (d) => <span className="font-mono text-xs tabular-nums">{d.unique_sources}</span>,
    },
  ];

  const isReceivingFlows = collectorStatus.data?.status === "RECEIVING_FLOWS";

  return (
    <div className="space-y-4">
      {/* Bandeau compact Statut Collecteur UDP 2055 + Pack Config Exporteurs */}
      <div className="rounded-xl border border-border bg-card p-3 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <span
              className={cn(
                "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold",
                isReceivingFlows
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                  : "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-400"
              )}
            >
              <Radio className={cn("size-3.5", isReceivingFlows && "animate-pulse")} />
              Collecteur NetFlow/IPFIX UDP 2055 :{" "}
              {isReceivingFlows ? "Flux actifs" : "En attente d'exporteurs"}
            </span>
            {collectorStatus.data && (
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
                <span className="rounded border border-border bg-muted/60 px-2 py-0.5 font-mono">
                  {collectorStatus.data.flows_total.toLocaleString("fr-FR")} flux
                </span>
                <span className="rounded border border-border bg-muted/60 px-2 py-0.5 font-mono">
                  {collectorStatus.data.active_exporters.length} exporteur(s)
                </span>
                <span
                  className={cn(
                    "rounded border px-2 py-0.5 font-mono",
                    collectorStatus.data.listening_or_bound
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                      : "border-border bg-muted/60 text-muted-foreground"
                  )}
                >
                  {collectorStatus.data.listening_or_bound ? "UDP 2055 en écoute" : "UDP 2055 libre"}
                </span>
                {collectorStatus.data.latest_flow_at && (
                  <span className="hidden sm:inline">
                    Dernier flux : {collectorStatus.data.latest_flow_at}
                  </span>
                )}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
              <span className="whitespace-nowrap font-medium">IP collecteur :</span>
              <Input
                value={collectorIp}
                onChange={(e) => setCollectorIp(e.target.value)}
                placeholder="192.0.2.10"
                aria-label="IP du collecteur NetFlow"
                className="h-8 w-36 font-mono text-xs"
              />
            </label>
            <button
              type="button"
              onClick={handleGenerateBundle}
              disabled={bundleLoading}
              className="inline-flex h-8 items-center gap-1.5 rounded-md bg-primary px-3 text-xs font-semibold text-primary-foreground shadow-xs transition-opacity hover:opacity-90 disabled:opacity-60"
            >
              {bundleLoading ? (
                <Loader2 className="size-3.5 animate-spin" />
              ) : (
                <FileCode2 className="size-3.5" />
              )}
              Configuration des exportateurs NetFlow (7 FortiGate + Cat 9200L)
            </button>
          </div>
        </div>

        {bundleError && (
          <div className="mt-3">
            <ErrorBox error={bundleError} />
          </div>
        )}

        {bundle && (
          <div className="mt-3 rounded-lg border border-emerald-500/30 bg-muted/20 p-3 space-y-2.5">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div>
                <h3 className="text-xs font-semibold text-foreground">
                  Configuration des exportateurs NetFlow — {bundle.included_count} équipement(s) ASIC ({bundle.fortigate_count} FortiGate(s) + {bundle.catalyst_9k_count} Catalyst 9200L/9300) · UDP {bundle.collector_ip}:{bundle.collector_port}
                </h3>
                <p className="mt-0.5 text-[11px] text-muted-foreground">
                  {bundle.exclusion_summary}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={handleCopyBundle}
                  className="inline-flex items-center gap-1.5 rounded-md border border-border bg-card px-2.5 py-1 text-xs font-medium text-foreground hover:bg-muted"
                >
                  {bundleCopied ? (
                    <>
                      <Check className="size-3.5 text-emerald-500" /> Copié !
                    </>
                  ) : (
                    <>
                      <Copy className="size-3.5" /> Copier tout
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={handleDownloadBundle}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-emerald-700"
                >
                  <Download className="size-3.5" /> Télécharger .txt
                </button>
                <button
                  type="button"
                  onClick={() => setBundle(null)}
                  aria-label="Fermer le pack de configuration"
                  className="inline-flex items-center rounded-md border border-border bg-card p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
                >
                  <X className="size-3.5" />
                </button>
              </div>
            </div>
            <pre className="max-h-72 overflow-auto rounded-lg border border-border bg-zinc-950 p-3 font-mono text-[11px] leading-relaxed text-emerald-300">
              {bundle.bundle_text}
            </pre>
          </div>
        )}
      </div>

      {/* Barre d'onglets du Module 6 */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setTab("readiness")}
            className={cn(
              "inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors",
              tab === "readiness"
                ? "bg-primary text-primary-foreground shadow-xs"
                : "border border-border bg-card text-muted-foreground hover:bg-muted"
            )}
          >
            <Cpu className="size-3.5" />
            Compatibilité ASIC &amp; configuration des exportateurs
          </button>
          <button
            onClick={() => setTab("analytics")}
            className={cn(
              "inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors",
              tab === "analytics"
                ? "bg-primary text-primary-foreground shadow-xs"
                : "border border-border bg-card text-muted-foreground hover:bg-muted"
            )}
          >
            <Activity className="size-3.5" />
            Top Talkers &amp; consommation applicative
          </button>
        </div>

        {tab === "analytics" && (
          <div className="flex items-center gap-1 rounded-lg border border-border bg-card p-1">
            {HOUR_RANGES.map(([h, label]) => (
              <button
                key={h}
                onClick={() => setHours(h)}
                className={cn(
                  "rounded-md px-2.5 py-1 text-xs font-medium transition-colors",
                  hours === h
                    ? "bg-primary text-primary-foreground"
                    : "text-muted-foreground hover:bg-muted hover:text-foreground"
                )}
              >
                {label}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* ============================================================ */}
      {/* TAB 1 : Matrice Compatibilité ASIC & Config Exporteurs       */}
      {/* ============================================================ */}
      {tab === "readiness" && (
        <div className="space-y-4">
          {readiness.error && <ErrorBox error={readiness.error} />}
          {!readiness.data && !readiness.error && <Loading label="Analyse de la compatibilité ASIC NetFlow…" />}

          {readiness.data && (
            <>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <KpiCard
                  title="ASIC supportés (recommandés)"
                  value={readiness.data.summary.supported_asic_count}
                  hint={`${readiness.data.summary.fortigate_count} FortiGate(s) · ${readiness.data.summary.catalyst_9k_count} Catalyst 9200/9300`}
                  icon={ShieldCheck}
                  tone="success"
                />
                <KpiCard
                  title="Exporteurs actifs (24 h)"
                  value={readiness.data.summary.active_exporters_count}
                  hint={`Collecteur UDP ${readiness.data.collector_ip}:${readiness.data.collector_port}`}
                  icon={Radio}
                  tone={readiness.data.summary.active_exporters_count > 0 ? "success" : "default"}
                />
                <KpiCard
                  title="Partiel / risque CPU"
                  value={readiness.data.summary.partial_count + readiness.data.summary.risky_cpu_count}
                  hint={`${readiness.data.summary.partial_count} NetFlow-Lite (2960X) · ${readiness.data.summary.risky_cpu_count} 3560/3750`}
                  icon={AlertTriangle}
                  tone={readiness.data.summary.risky_cpu_count > 0 ? "warning" : "default"}
                />
                <KpiCard
                  title="Non supportés (ASIC L2)"
                  value={readiness.data.summary.unsupported_count}
                  hint="Catalyst 2960 / 2960+ / 2960-S / 2960-L"
                  icon={XCircle}
                  tone="default"
                />
              </div>

              {/* Panneau CLI Exporteur prêt à copier */}
              {activeConfigDevice && activeConfigDevice.cli_config && (
                <div className="rounded-xl border border-emerald-500/30 bg-card p-4 shadow-xs">
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Terminal className="size-4 text-emerald-600 dark:text-emerald-400" />
                      <div>
                        <h3 className="text-sm font-semibold text-foreground">
                          Configuration CLI exporteur — {activeConfigDevice.hostname}
                        </h3>
                        <p className="text-xs text-muted-foreground">
                          {activeConfigDevice.site} · {activeConfigDevice.model} · {activeConfigDevice.protocol} ({activeConfigDevice.cpu_impact})
                        </p>
                      </div>
                    </div>
                    <button
                      onClick={() => handleCopyCli(activeConfigDevice.hostname, activeConfigDevice.cli_config!)}
                      className="inline-flex items-center gap-1.5 rounded-md border border-border bg-muted px-3 py-1.5 text-xs font-medium text-foreground hover:bg-muted/80"
                    >
                      {copiedHost === activeConfigDevice.hostname ? (
                        <>
                          <Check className="size-3.5 text-emerald-500" /> Copié !
                        </>
                      ) : (
                        <>
                          <Copy className="size-3.5" /> Copier la configuration CLI
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="overflow-x-auto rounded-lg border border-border bg-zinc-950 p-3 font-mono text-xs leading-relaxed text-emerald-300">
                    {activeConfigDevice.cli_config}
                  </pre>
                </div>
              )}

              {/* Filtres + Tableau Matrice ASIC */}
              <div className="rounded-xl border border-border bg-card shadow-xs">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border p-3">
                  <div className="relative w-full max-w-xs">
                    <Search className="pointer-events-none absolute left-2.5 top-2.5 size-3.5 text-muted-foreground" />
                    <Input
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      placeholder="Filtrer par hostname, site, modèle…"
                      className="h-8 pl-8 text-xs"
                    />
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {(
                      [
                        ["ALL", "Tous"],
                        ["SUPPORTED_HARDWARE_ASIC", "ASIC recommandés"],
                        ["PARTIAL_NETFLOW_LITE", "2960-X partiel"],
                        ["RISKY_SOFTWARE_CPU", "3560/3750 risque CPU"],
                        ["UNSUPPORTED_HARDWARE", "2960 non supportés"],
                      ] as const
                    ).map(([code, label]) => (
                      <button
                        key={code}
                        onClick={() => setTierFilter(code)}
                        className={cn(
                          "rounded-md border px-2 py-1 text-[11px] font-medium transition-colors",
                          tierFilter === code
                            ? "border-primary bg-primary text-primary-foreground"
                            : "border-border bg-background text-muted-foreground hover:bg-muted"
                        )}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>
                <DataTable
                  columns={READINESS_COLS}
                  rows={filteredDevices}
                  rowKey={(d, i) => `${d.hostname}-${i}`}
                  csvName="naica-netflow-readiness"
                  pageSize={25}
                />
              </div>
            </>
          )}
        </div>
      )}

      {/* ============================================================ */}
      {/* TAB 2 : Top Talkers & Consommation Applicative               */}
      {/* ============================================================ */}
      {tab === "analytics" && (
        <div className="space-y-4">
          {analytics.error && <ErrorBox error={analytics.error} />}
          {!analytics.data && !analytics.error && <Loading label="Chargement des analytiques NetFlow/IPFIX…" />}

          {analytics.data && !analytics.data.has_data && (
            <div className="rounded-xl border border-dashed border-border bg-card p-8 text-center">
              <div className="mx-auto mb-3 flex size-12 items-center justify-center rounded-full border border-border bg-muted">
                <Radio className="size-6 text-muted-foreground" />
              </div>
              <h3 className="text-base font-semibold text-foreground">
                Aucun flux NetFlow / IPFIX reçu ({hours} h)
              </h3>
              <p className="mx-auto mt-1.5 max-w-xl text-sm text-muted-foreground">
                {analytics.data.message ||
                  "La table des flux est vide sur la fenêtre sélectionnée. Conformément au Principe de Vérité NAICA, aucune donnée synthétique n'est générée."}
              </p>
              <div className="mt-4 inline-flex flex-wrap items-center justify-center gap-3 text-xs text-muted-foreground">
                <span className="rounded-md border border-border bg-muted px-2.5 py-1 font-mono">
                  Collecteur UDP : {analytics.data.collector.collector_ip}:{analytics.data.collector.collector_port}
                </span>
                <span
                  title={analytics.data.status}
                  className="rounded-md border border-border bg-muted px-2.5 py-1"
                >
                  Statut : {analytics.data.status === "NO_FLOWS_COLLECTED" ? "Aucun flux collecté" : "Flux collectés"}
                </span>
              </div>
              <div className="mt-5">
                <button
                  onClick={() => setTab("readiness")}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-4 py-2 text-xs font-semibold text-primary-foreground hover:opacity-90"
                >
                  <Terminal className="size-3.5" />
                  Déployer un exporteur FortiGate / Catalyst 9200L
                </button>
              </div>
            </div>
          )}

          {analytics.data && analytics.data.has_data && (
            <>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <KpiCard
                  title={`Volume total (${hours} h)`}
                  value={fmtBytes(analytics.data.summary.total_bytes)}
                  hint={`${analytics.data.summary.total_flows.toLocaleString("fr-FR")} enregistrements`}
                  icon={Activity}
                  tone="default"
                />
                <KpiCard
                  title="Top Talkers uniques"
                  value={analytics.data.summary.unique_talkers}
                  hint={`${analytics.data.summary.unique_destinations} destinations distinctes`}
                  icon={Server}
                  tone="default"
                />
                <KpiCard
                  title="Exporteurs actifs"
                  value={analytics.data.summary.active_exporters}
                  hint={
                    analytics.data.summary.last_seen
                      ? `Dernier flux : ${analytics.data.summary.last_seen}`
                      : "Flux actifs"
                  }
                  icon={Radio}
                  tone="success"
                />
                <KpiCard
                  title="Anomalies / exfiltration"
                  value={analytics.data.summary.anomaly_count}
                  hint={
                    analytics.data.summary.anomaly_count > 0
                      ? "Vérification recommandée"
                      : "Aucune anomalie de volume"
                  }
                  icon={ShieldAlert}
                  tone={analytics.data.summary.anomaly_count > 0 ? "danger" : "success"}
                />
              </div>

              {/* Alertes Anomalies / Exfiltration */}
              {analytics.data.anomalies.length > 0 && (
                <div className="rounded-xl border border-red-500/30 bg-red-500/5 p-4 space-y-2">
                  <div className="flex items-center gap-2 text-sm font-semibold text-red-700 dark:text-red-400">
                    <ShieldAlert className="size-4" />
                    Signaux d&apos;anomalie &amp; exfiltration détectés ({analytics.data.anomalies.length})
                  </div>
                  <div className="space-y-2">
                    {analytics.data.anomalies.map((a, idx) => (
                      <div
                        key={`${a.type}-${a.src_ip}-${idx}`}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-red-500/20 bg-card px-3 py-2 text-xs"
                      >
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="rounded border border-red-500/30 bg-red-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-red-700 dark:text-red-400">
                              {a.severity}
                            </span>
                            <span className="font-semibold text-foreground">{a.hostname}</span>
                            <span className="font-mono text-muted-foreground">({a.src_ip} · {a.site})</span>
                          </div>
                          <p className="text-muted-foreground">{a.detail}</p>
                        </div>
                        <span className="font-mono text-xs font-semibold tabular-nums text-foreground">
                          {fmtBytes(a.bytes)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Répartition Applicative */}
              <div className="rounded-xl border border-border bg-card p-4 shadow-xs">
                <h3 className="mb-3 text-sm font-semibold text-foreground">
                  Ventilation par catégorie applicative
                </h3>
                <div className="space-y-2.5">
                  {analytics.data.app_breakdown.map((app) => (
                    <div key={app.category} className="space-y-1">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-medium text-foreground">{app.category}</span>
                        <span className="font-mono tabular-nums text-muted-foreground">
                          {fmtBytes(app.bytes)} ({app.share_pct}%) · {app.flows} flux
                        </span>
                      </div>
                      <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
                        <div
                          className={cn("h-full rounded-full", appBarColor(app.category))}
                          style={{ width: `${Math.max(2, Math.min(100, app.share_pct))}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Top Talkers */}
              <div className="rounded-xl border border-border bg-card shadow-xs">
                <div className="border-b border-border px-4 py-3">
                  <h3 className="text-sm font-semibold text-foreground">
                    Top Talkers (émetteurs enrichis IPAM)
                  </h3>
                </div>
                <DataTable
                  columns={TALKER_COLS}
                  rows={analytics.data.top_talkers}
                  rowKey={(t, i) => `${t.src_ip}-${i}`}
                  csvName="naica-netflow-top-talkers"
                  pageSize={15}
                />
              </div>

              {/* Top Destinations */}
              <div className="rounded-xl border border-border bg-card shadow-xs">
                <div className="border-b border-border px-4 py-3">
                  <h3 className="text-sm font-semibold text-foreground">
                    Top destinations (internes &amp; externes)
                  </h3>
                </div>
                <DataTable
                  columns={DEST_COLS}
                  rows={analytics.data.top_destinations}
                  rowKey={(d, i) => `${d.dst_ip}-${i}`}
                  csvName="naica-netflow-top-destinations"
                  pageSize={15}
                />
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}

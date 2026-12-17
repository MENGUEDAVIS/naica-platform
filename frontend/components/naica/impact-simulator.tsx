"use client";

import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Globe,
  Layers,
  Network,
  Phone,
  Play,
  Router,
  Search,
  Server,
  ShieldAlert,
  Wifi,
  Zap,
} from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import { apiPost } from "@/lib/api";
import { KpiCard } from "./kpi-card";
import { DataTable, type Column } from "./data-table";
import { ErrorBox, Loading } from "./bits";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

// ---------------------------------------------------------------------------
// Interfaces locales (contrat API /api/v1/simulator/*)
// ---------------------------------------------------------------------------

interface SelectableDevice {
  hostname: string;
  site: string;
  role: string;
  ip: string;
}

interface SelectableWanLink {
  site: string;
  firewall: string;
  link: string;
  label: string;
  layer: "UNDERLAY" | "OVERLAY";
  operator: string;
  status: string;
}

interface SimulatorTargetsResponse {
  devices: SelectableDevice[];
  wan_links: SelectableWanLink[];
  sites: string[];
}

interface SpofItem {
  severity: "CRITICAL" | "HIGH" | "WARNING";
  site: string;
  entity: string;
  spof_type: string;
  impact_summary: string;
  recommendation: string;
  details?: Record<string, unknown>;
}

interface SpofsResponse {
  site_filter: string | null;
  summary: {
    total: number;
    critical: number;
    high: number;
    warning: number;
  };
  spofs: SpofItem[];
}

interface ImpactedHost {
  ip: string | null;
  mac: string | null;
  name: string;
  type: string;
  vlan: string | null;
  device: string;
  port: string;
}

interface IsolatedSwitch {
  hostname: string;
  role: string;
  kind: string;
  ip: string;
  attached_hosts_count: number;
}

interface DeviceSimulationResult {
  target: {
    hostname: string;
    site: string;
    role: string;
    kind: string;
    ip: string;
  };
  site_roots: string[];
  remaining_roots: string[];
  blast_radius_severity: "CRITICAL" | "HIGH" | "MEDIUM";
  summary: {
    directly_attached_hosts_count: number;
    total_impacted_hosts_count: number;
    isolated_switches_count: number;
    impacted_aps_count: number;
    impacted_phones_count: number;
    impacted_servers_count: number;
    impacted_vlans_count: number;
  };
  directly_attached_hosts: ImpactedHost[];
  isolated_switches: IsolatedSwitch[];
  impacted_aps: ImpactedHost[];
  impacted_phones: ImpactedHost[];
  impacted_servers: ImpactedHost[];
  impacted_vlans: string[];
  recommendations: string[];
  simulated_at: string;
}

interface HealthyPath {
  layer: "UNDERLAY" | "OVERLAY";
  interface: string;
  operator_or_role: string;
  sdwan_zone: string;
  status: string;
  latency_ms: number | null;
}

interface ImpactedSdwanZone {
  zone: string;
  layer: string;
  previous_preferred: string;
  new_preferred: string;
  remaining_healthy_count: number;
  zone_status: "FAILOVER_OK" | "ISOLATED";
}

interface CascadedTunnel {
  name: string;
  role: string;
  sdwan_zone: string;
  bgp_routes: number;
}

interface WanSimulationResult {
  site: string;
  firewall: string;
  target_link: string;
  target_label: string;
  target_layer: "UNDERLAY" | "OVERLAY";
  failover_outcome: "AUTOMATIC_FAILOVER" | "SITE_ISOLATED";
  blast_radius_severity: "CRITICAL" | "HIGH" | "MEDIUM";
  remaining_healthy_paths: HealthyPath[];
  impacted_sdwan_zones: ImpactedSdwanZone[];
  cascaded_tunnels: CascadedTunnel[];
  impacted_bgp_prefixes: number;
  summary: {
    remaining_healthy_paths_count: number;
    remaining_underlays_count: number;
    impacted_sdwan_zones_count: number;
    cascaded_tunnels_count: number;
    impacted_bgp_prefixes: number;
  };
  recommendations: string[];
  simulated_at: string;
}

type MainTab = "whatif" | "spofs";
type SimMode = "device" | "wan";

function severityStyle(sev: string): { label: string; cls: string } {
  switch ((sev || "").toUpperCase()) {
    case "CRITICAL":
      return {
        label: "Critique",
        cls: "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30",
      };
    case "HIGH":
      return {
        label: "Élevé",
        cls: "bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/30",
      };
    case "WARNING":
      return {
        label: "Avertissement",
        cls: "bg-yellow-500/15 text-yellow-700 dark:text-yellow-400 border-yellow-500/30",
      };
    default:
      return {
        label: "Modéré",
        cls: "bg-blue-500/15 text-blue-600 dark:text-blue-400 border-blue-500/30",
      };
  }
}

function spofTypeLabel(spofType: string): string {
  switch (spofType) {
    case "CRITICAL_ENDPOINT_SINGLE_UPLINK":
      return "Endpoints critiques sans double uplink";
    case "SINGLE_UPLINK_SWITCH":
      return "Switch à uplink unique";
    case "SINGLE_WAN_UNDERLAY":
      return "Lien WAN unique actif";
    case "UNCOLLECTED_WAN_BACKUP":
      return "Secours WAN non collecté";
    case "NO_ACTIVE_WAN_UNDERLAY":
      return "Aucun lien WAN actif";
    default:
      return spofType;
  }
}

export function ImpactSimulator({ selectedSite }: { selectedSite?: string | null }) {
  const [tab, setTab] = useState<MainTab>("whatif");
  const [simMode, setSimMode] = useState<SimMode>("device");

  // Chargement des cibles et des SPOFs
  const {
    data: targets,
    error: targetsError,
    loading: targetsLoading,
  } = useApiGet<SimulatorTargetsResponse>("/api/v1/simulator/targets");

  const spofUrl = selectedSite
    ? `/api/v1/simulator/spofs?site=${encodeURIComponent(selectedSite)}`
    : "/api/v1/simulator/spofs";
  const {
    data: spofsData,
    error: spofsError,
    loading: spofsLoading,
  } = useApiGet<SpofsResponse>(spofUrl);

  // Sélections What-If
  const [siteFilter, setSiteFilter] = useState<string>(selectedSite || "");
  const [selectedDevice, setSelectedDevice] = useState<string>("");
  const [selectedWanSite, setSelectedWanSite] = useState<string>(selectedSite || "");
  const [selectedWanLink, setSelectedWanLink] = useState<string>("");

  // Résultats de simulation
  const [running, setRunning] = useState(false);
  const [simError, setSimError] = useState<string | null>(null);
  const [deviceResult, setDeviceResult] = useState<DeviceSimulationResult | null>(null);
  const [wanResult, setWanResult] = useState<WanSimulationResult | null>(null);

  // Filtre SPOFs
  const [spofQuery, setSpofQuery] = useState("");
  const [spofSevFilter, setSpofSevFilter] = useState<string>("ALL");

  useEffect(() => {
    if (selectedSite) {
      setSiteFilter(selectedSite);
      setSelectedWanSite(selectedSite);
    }
  }, [selectedSite]);

  const filteredDevices = useMemo(() => {
    const list = targets?.devices ?? [];
    if (!siteFilter) return list;
    return list.filter((d) => d.site.toLowerCase() === siteFilter.toLowerCase());
  }, [targets?.devices, siteFilter]);

  const wanSites = useMemo(() => {
    const list = targets?.wan_links ?? [];
    return Array.from(new Set(list.map((w) => w.site))).sort();
  }, [targets?.wan_links]);

  const filteredWanLinks = useMemo(() => {
    const list = targets?.wan_links ?? [];
    if (!selectedWanSite) return list;
    return list.filter((w) => w.site.toLowerCase() === selectedWanSite.toLowerCase());
  }, [targets?.wan_links, selectedWanSite]);

  // Valeurs par défaut automatiques pour les dropdowns
  useEffect(() => {
    if (filteredDevices.length > 0 && !filteredDevices.some((d) => d.hostname === selectedDevice)) {
      setSelectedDevice(filteredDevices[0].hostname);
    }
  }, [filteredDevices, selectedDevice]);

  useEffect(() => {
    if (!selectedWanSite && wanSites.length > 0) {
      setSelectedWanSite(wanSites[0]);
    }
  }, [wanSites, selectedWanSite]);

  useEffect(() => {
    if (filteredWanLinks.length > 0 && !filteredWanLinks.some((w) => w.link === selectedWanLink)) {
      setSelectedWanLink(filteredWanLinks[0].link);
    }
  }, [filteredWanLinks, selectedWanLink]);

  async function runSimulation() {
    setRunning(true);
    setSimError(null);
    try {
      if (simMode === "device") {
        if (!selectedDevice) {
          setSimError("Veuillez sélectionner un équipement à simuler.");
          return;
        }
        const res = await apiPost<DeviceSimulationResult>("/api/v1/simulator/what-if/device", {
          hostname: selectedDevice,
        });
        setDeviceResult(res);
      } else {
        if (!selectedWanSite || !selectedWanLink) {
          setSimError("Veuillez sélectionner un site et un lien WAN ou tunnel IPsec.");
          return;
        }
        const res = await apiPost<WanSimulationResult>("/api/v1/simulator/what-if/wan-link", {
          site: selectedWanSite,
          link: selectedWanLink,
        });
        setWanResult(res);
      }
    } catch (e) {
      setSimError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  }

  const filteredSpofs = useMemo(() => {
    const rows = spofsData?.spofs ?? [];
    const q = spofQuery.trim().toLowerCase();
    return rows.filter((s) => {
      if (spofSevFilter !== "ALL" && s.severity !== spofSevFilter) return false;
      if (!q) return true;
      return [s.site, s.entity, s.spof_type, s.impact_summary, s.recommendation]
        .filter(Boolean)
        .some((v) => v.toLowerCase().includes(q));
    });
  }, [spofsData?.spofs, spofQuery, spofSevFilter]);

  const spofColumns: Column<SpofItem>[] = [
    {
      key: "severity",
      header: "Sévérité",
      sortValue: (s) => (s.severity === "CRITICAL" ? 0 : s.severity === "HIGH" ? 1 : 2),
      csv: (s) => s.severity,
      render: (s) => {
        const badge = severityStyle(s.severity);
        return (
          <span title={s.severity} className={cn("inline-flex rounded-md border px-2 py-0.5 text-[11px] font-semibold", badge.cls)}>
            {badge.label}
          </span>
        );
      },
    },
    {
      key: "site",
      header: "Site",
      sortValue: (s) => s.site,
      csv: (s) => s.site,
      render: (s) => <span className="text-xs font-semibold text-foreground">{s.site}</span>,
    },
    {
      key: "entity",
      header: "Équipement / Entité",
      sortValue: (s) => s.entity,
      csv: (s) => s.entity,
      render: (s) => <span className="font-mono text-xs text-foreground">{s.entity}</span>,
    },
    {
      key: "spof_type",
      header: "Type de SPOF",
      sortValue: (s) => s.spof_type,
      csv: (s) => spofTypeLabel(s.spof_type),
      render: (s) => (
        <span title={s.spof_type} className="inline-flex rounded-md border border-border bg-muted/60 px-2 py-0.5 text-[11px] font-medium text-foreground">
          {spofTypeLabel(s.spof_type)}
        </span>
      ),
    },
    {
      key: "impact_summary",
      header: "Impact potentiel",
      csv: (s) => s.impact_summary,
      render: (s) => <p className="max-w-md text-xs text-muted-foreground">{s.impact_summary}</p>,
    },
    {
      key: "recommendation",
      header: "Recommandation",
      csv: (s) => s.recommendation,
      render: (s) => <p className="max-w-md text-xs text-foreground">{s.recommendation}</p>,
    },
  ];

  const isolatedSwitchColumns: Column<IsolatedSwitch>[] = [
    {
      key: "hostname",
      header: "Switch isolé",
      sortValue: (r) => r.hostname,
      csv: (r) => r.hostname,
      render: (r) => <span className="font-mono text-xs font-semibold text-foreground">{r.hostname}</span>,
    },
    {
      key: "role",
      header: "Rôle",
      sortValue: (r) => r.role,
      csv: (r) => r.role,
      render: (r) => <span className="text-xs capitalize text-muted-foreground">{r.role}</span>,
    },
    {
      key: "ip",
      header: "IP de gestion",
      sortValue: (r) => r.ip,
      csv: (r) => r.ip,
      render: (r) => <span className="font-mono text-xs text-muted-foreground">{r.ip}</span>,
    },
    {
      key: "attached_hosts_count",
      header: "Hôtes impactés",
      align: "right",
      sortValue: (r) => r.attached_hosts_count,
      csv: (r) => r.attached_hosts_count,
      render: (r) => <span className="font-mono text-xs font-semibold text-foreground">{r.attached_hosts_count}</span>,
    },
  ];

  const hostColumns: Column<ImpactedHost>[] = [
    {
      key: "name",
      header: "Hôte / Endpoint",
      sortValue: (h) => h.name,
      csv: (h) => h.name,
      render: (h) => <span className="text-xs font-medium text-foreground">{h.name}</span>,
    },
    {
      key: "type",
      header: "Type",
      sortValue: (h) => h.type,
      csv: (h) => h.type,
      render: (h) => (
        <span className="inline-flex rounded border border-border bg-muted px-1.5 py-0.5 text-[11px] text-foreground">
          {h.type}
        </span>
      ),
    },
    {
      key: "ip",
      header: "Adresse IP",
      sortValue: (h) => h.ip || "",
      csv: (h) => h.ip || "—",
      render: (h) => <span className="font-mono text-xs text-muted-foreground">{h.ip || "—"}</span>,
    },
    {
      key: "device",
      header: "Switch / Port",
      sortValue: (h) => `${h.device}:${h.port}`,
      csv: (h) => `${h.device} (${h.port})`,
      render: (h) => (
        <span className="font-mono text-xs text-muted-foreground">
          {h.device} · {h.port}
        </span>
      ),
    },
    {
      key: "vlan",
      header: "VLAN",
      sortValue: (h) => h.vlan || "",
      csv: (h) => h.vlan || "—",
      render: (h) => <span className="font-mono text-xs text-muted-foreground">{h.vlan ? `VLAN ${h.vlan}` : "—"}</span>,
    },
  ];

  const zoneColumns: Column<ImpactedSdwanZone>[] = [
    {
      key: "zone",
      header: "Zone SD-WAN",
      sortValue: (z) => z.zone,
      csv: (z) => z.zone,
      render: (z) => <span className="font-mono text-xs font-semibold text-foreground">{z.zone}</span>,
    },
    {
      key: "layer",
      header: "Couche",
      sortValue: (z) => z.layer,
      csv: (z) => z.layer,
      render: (z) => <span className="text-xs text-muted-foreground">{z.layer}</span>,
    },
    {
      key: "previous_preferred",
      header: "Chemin avant panne",
      csv: (z) => z.previous_preferred,
      render: (z) => <span className="font-mono text-xs text-muted-foreground">{z.previous_preferred}</span>,
    },
    {
      key: "new_preferred",
      header: "Chemin après basculement",
      csv: (z) => z.new_preferred,
      render: (z) => <span className="font-mono text-xs font-medium text-foreground">{z.new_preferred}</span>,
    },
    {
      key: "zone_status",
      header: "Statut",
      sortValue: (z) => z.zone_status,
      csv: (z) => z.zone_status,
      render: (z) =>
        z.zone_status === "FAILOVER_OK" ? (
          <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/15 px-2 py-0.5 text-[11px] font-semibold text-emerald-600 dark:text-emerald-400">
            <CheckCircle2 className="size-3" /> Basculement OK
          </span>
        ) : (
          <span className="inline-flex items-center gap-1 rounded-md border border-red-500/30 bg-red-500/15 px-2 py-0.5 text-[11px] font-semibold text-red-600 dark:text-red-400">
            <AlertTriangle className="size-3" /> Zone isolée
          </span>
        ),
    },
  ];

  return (
    <div className="space-y-6">
      {/* En-tête + Onglets principaux */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-foreground">
            <Zap className="size-5 text-primary" />
            Simulation d&apos;impact &amp; points de défaillance uniques
          </h2>
          <p className="text-xs text-muted-foreground">
            Jumeau numérique léger : anticipez le périmètre d&apos;impact d&apos;une panne switch ou WAN et identifiez les SPOF avant incident.
          </p>
        </div>

        <div className="inline-flex rounded-lg border border-border bg-muted/40 p-1">
          <button
            type="button"
            onClick={() => setTab("whatif")}
            className={cn(
              "rounded-md px-3 py-1.5 text-xs font-medium transition-colors",
              tab === "whatif"
                ? "bg-card text-foreground shadow-xs"
                : "text-muted-foreground hover:text-foreground"
            )}
          >
            Simulation de panne (switch / lien WAN)
          </button>
          <button
            type="button"
            onClick={() => setTab("spofs")}
            className={cn(
              "rounded-md px-3 py-1.5 text-xs font-medium transition-colors",
              tab === "spofs"
                ? "bg-card text-foreground shadow-xs"
                : "text-muted-foreground hover:text-foreground"
            )}
          >
            Détection des SPOF (points de défaillance uniques)
            {spofsData && spofsData.summary.critical > 0 && (
              <span className="ml-1.5 inline-flex items-center justify-center rounded-full bg-red-500/20 px-1.5 py-0.2 text-[10px] font-semibold text-red-600 dark:text-red-400">
                {spofsData.summary.critical}
              </span>
            )}
          </button>
        </div>
      </div>

      {/* ================================================================= */}
      {/* ONGLET 1 : SIMULATEUR WHAT-IF                                     */}
      {/* ================================================================= */}
      {tab === "whatif" && (
        <div className="space-y-6">
          {targetsError && <ErrorBox error={targetsError} />}
          {targetsLoading && !targets && <Loading label="Chargement des cibles de simulation…" />}

          {targets && (
            <div className="rounded-xl border border-border bg-card p-5 shadow-xs space-y-4">
              {/* Sélecteur de scénario */}
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="inline-flex rounded-lg border border-border bg-muted/40 p-1">
                  <button
                    type="button"
                    onClick={() => {
                      setSimMode("device");
                      setSimError(null);
                    }}
                    className={cn(
                      "inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors",
                      simMode === "device"
                        ? "bg-card text-foreground shadow-xs"
                        : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    <Network className="size-3.5" /> Panne switch / équipement
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setSimMode("wan");
                      setSimError(null);
                    }}
                    className={cn(
                      "inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors",
                      simMode === "wan"
                        ? "bg-card text-foreground shadow-xs"
                        : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    <Globe className="size-3.5" /> Coupure lien WAN / tunnel IPsec
                  </button>
                </div>

                <button
                  type="button"
                  onClick={runSimulation}
                  disabled={running}
                  className="inline-flex items-center gap-2 rounded-lg bg-primary px-4 py-2 text-xs font-semibold text-primary-foreground shadow-xs transition-opacity hover:opacity-90 disabled:opacity-50"
                >
                  <Play className="size-3.5" />
                  {running ? "Simulation en cours…" : "Lancer la simulation"}
                </button>
              </div>

              {/* Contrôles dropdown */}
              {simMode === "device" ? (
                <div className="grid gap-4 sm:grid-cols-2">
                  <label className="space-y-1.5">
                    <span className="text-xs font-medium text-muted-foreground">Filtrer par site</span>
                    <select
                      value={siteFilter}
                      onChange={(e) => setSiteFilter(e.target.value)}
                      className="w-full rounded-md border border-border bg-background px-3 py-2 text-xs text-foreground"
                    >
                      <option value="">Tous les sites ({targets.devices.length} équipements)</option>
                      {targets.sites.map((s) => (
                        <option key={s} value={s}>
                          {s}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="space-y-1.5">
                    <span className="text-xs font-medium text-muted-foreground">
                      Équipement cible à mettre hors service
                    </span>
                    <select
                      value={selectedDevice}
                      onChange={(e) => setSelectedDevice(e.target.value)}
                      className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-xs text-foreground"
                    >
                      {filteredDevices.map((d) => (
                        <option key={d.hostname} value={d.hostname}>
                          {d.hostname} — {d.site} ({d.role} · {d.ip})
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
              ) : (
                <div className="grid gap-4 sm:grid-cols-2">
                  <label className="space-y-1.5">
                    <span className="text-xs font-medium text-muted-foreground">Site WAN</span>
                    <select
                      value={selectedWanSite}
                      onChange={(e) => setSelectedWanSite(e.target.value)}
                      className="w-full rounded-md border border-border bg-background px-3 py-2 text-xs text-foreground"
                    >
                      {wanSites.map((s) => (
                        <option key={s} value={s}>
                          {s}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="space-y-1.5">
                    <span className="text-xs font-medium text-muted-foreground">
                      Lien WAN Underlay ou Tunnel IPsec à couper
                    </span>
                    <select
                      value={selectedWanLink}
                      onChange={(e) => setSelectedWanLink(e.target.value)}
                      className="w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-xs text-foreground"
                    >
                      {filteredWanLinks.map((w) => (
                        <option key={`${w.site}-${w.link}`} value={w.link}>
                          [{w.layer}] {w.label} ({w.status})
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
              )}

              {simError && <ErrorBox error={simError} />}
            </div>
          )}

          {/* Résultats : Panne Équipement */}
          {simMode === "device" && deviceResult && (
            <div className="space-y-5">
              {/* Bannière rayon d'impact */}
              <div className="flex flex-col gap-3 rounded-xl border border-border bg-card p-4 sm:flex-row sm:items-center sm:justify-between">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-semibold text-foreground">
                      Panne simulée : {deviceResult.target.hostname}
                    </span>
                    <span
                      title={deviceResult.blast_radius_severity}
                      className={cn(
                        "inline-flex rounded-md border px-2 py-0.5 text-[11px] font-semibold",
                        severityStyle(deviceResult.blast_radius_severity).cls
                      )}
                    >
                      Périmètre d&apos;impact : {severityStyle(deviceResult.blast_radius_severity).label}
                    </span>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    Site <strong className="text-foreground">{deviceResult.target.site}</strong> · Rôle :{" "}
                    {deviceResult.target.role} · IP : {deviceResult.target.ip} · Racine(s) site :{" "}
                    {deviceResult.site_roots.length > 0 ? deviceResult.site_roots.join(", ") : "Aucune détectée"}
                  </p>
                </div>
                <span className="text-[11px] text-muted-foreground">Simulé le {deviceResult.simulated_at}</span>
              </div>

              {/* KPI Blast Radius */}
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
                <KpiCard
                  title="Switches aval isolés"
                  value={deviceResult.summary.isolated_switches_count}
                  hint="Perte d'accès au cœur/FW"
                  icon={Router}
                  tone={deviceResult.summary.isolated_switches_count > 0 ? "danger" : "success"}
                />
                <KpiCard
                  title="Hôtes impactés"
                  value={deviceResult.summary.total_impacted_hosts_count}
                  hint={`${deviceResult.summary.directly_attached_hosts_count} directs`}
                  icon={Cpu}
                  tone={deviceResult.summary.total_impacted_hosts_count >= 20 ? "danger" : "warning"}
                />
                <KpiCard
                  title="Points d'accès Wi-Fi"
                  value={deviceResult.summary.impacted_aps_count}
                  hint={`${deviceResult.summary.impacted_phones_count} téléphone(s) IP`}
                  icon={Wifi}
                  tone={deviceResult.summary.impacted_aps_count > 0 ? "warning" : "default"}
                />
                <KpiCard
                  title="Serveurs impactés"
                  value={deviceResult.summary.impacted_servers_count}
                  hint="Services critiques"
                  icon={Server}
                  tone={deviceResult.summary.impacted_servers_count > 0 ? "danger" : "success"}
                />
                <KpiCard
                  title="VLANs impactés"
                  value={deviceResult.summary.impacted_vlans_count}
                  hint="Segments L2 touchés"
                  icon={Layers}
                  tone="default"
                />
              </div>

              {/* VLANs & Recommandations */}
              <div className="grid gap-4 lg:grid-cols-2">
                <div className="rounded-xl border border-border bg-card p-4 space-y-2">
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                    VLANs traversant le périmètre impacté
                  </h3>
                  {deviceResult.impacted_vlans.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5">
                      {deviceResult.impacted_vlans.map((v) => (
                        <span
                          key={v}
                          className="rounded-md border border-border bg-muted px-2 py-0.5 font-mono text-xs text-foreground"
                        >
                          VLAN {v}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-muted-foreground">Aucun VLAN observé sur cet équipement.</p>
                  )}
                </div>

                <div className="rounded-xl border border-border bg-card p-4 space-y-2">
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                    Recommandations de résilience
                  </h3>
                  <ul className="space-y-1.5 text-xs text-foreground">
                    {deviceResult.recommendations.map((rec, idx) => (
                      <li key={idx} className="flex items-start gap-2">
                        <ShieldAlert className="mt-0.5 size-3.5 shrink-0 text-amber-500" />
                        <span>{rec}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              {/* Switches aval isolés */}
              {deviceResult.isolated_switches.length > 0 && (
                <div className="rounded-xl border border-border bg-card">
                  <div className="border-b border-border px-4 py-3">
                    <h3 className="text-sm font-semibold text-foreground">
                      Switches aval isolés ({deviceResult.isolated_switches.length})
                    </h3>
                  </div>
                  <DataTable
                    columns={isolatedSwitchColumns}
                    rows={deviceResult.isolated_switches}
                    rowKey={(r) => r.hostname}
                    csvName={`naica-whatif-switches-${deviceResult.target.hostname}`}
                  />
                </div>
              )}

              {/* Serveurs & APs critiques */}
              {(deviceResult.impacted_servers.length > 0 || deviceResult.impacted_aps.length > 0) && (
                <div className="rounded-xl border border-border bg-card">
                  <div className="border-b border-border px-4 py-3">
                    <h3 className="text-sm font-semibold text-foreground">
                      Endpoints critiques impactés (serveurs &amp; points d&apos;accès)
                    </h3>
                  </div>
                  <DataTable
                    columns={hostColumns}
                    rows={[...deviceResult.impacted_servers, ...deviceResult.impacted_aps]}
                    rowKey={(h, i) => `${h.device}-${h.port}-${h.mac || h.ip || h.name}-${i}`}
                    csvName={`naica-whatif-critiques-${deviceResult.target.hostname}`}
                  />
                </div>
              )}

              {/* Hôtes directement rattachés */}
              <div className="rounded-xl border border-border bg-card">
                <div className="border-b border-border px-4 py-3 flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-foreground">
                    Hôtes directement rattachés à {deviceResult.target.hostname} ({deviceResult.directly_attached_hosts.length})
                  </h3>
                  {deviceResult.summary.impacted_phones_count > 0 && (
                    <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
                      <Phone className="size-3.5" /> {deviceResult.summary.impacted_phones_count} téléphone(s) IP détecté(s)
                    </span>
                  )}
                </div>
                <DataTable
                  columns={hostColumns}
                  rows={deviceResult.directly_attached_hosts}
                  rowKey={(h, i) => `${h.device}-${h.port}-${h.mac || h.ip || i}`}
                  csvName={`naica-whatif-hosts-${deviceResult.target.hostname}`}
                />
              </div>
            </div>
          )}

          {/* Résultats : Coupure WAN / IPsec */}
          {simMode === "wan" && wanResult && (
            <div className="space-y-5">
              {/* Bannière résultat failover */}
              <div
                className={cn(
                  "flex flex-col gap-3 rounded-xl border p-4 sm:flex-row sm:items-center sm:justify-between",
                  wanResult.failover_outcome === "AUTOMATIC_FAILOVER"
                    ? "border-emerald-500/30 bg-emerald-500/10"
                    : "border-red-500/30 bg-red-500/10"
                )}
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    {wanResult.failover_outcome === "AUTOMATIC_FAILOVER" ? (
                      <CheckCircle2 className="size-4 text-emerald-600 dark:text-emerald-400" />
                    ) : (
                      <AlertTriangle className="size-4 text-red-600 dark:text-red-400" />
                    )}
                    <span title={wanResult.failover_outcome} className="text-sm font-semibold text-foreground">
                      {wanResult.failover_outcome === "AUTOMATIC_FAILOVER"
                        ? "Basculement automatique SD-WAN"
                        : "Site isolé — perte totale de connectivité"}
                    </span>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    Site <strong className="text-foreground">{wanResult.site}</strong> ({wanResult.firewall}) · Coupure simulée :{" "}
                    <span className="font-mono text-foreground">{wanResult.target_label}</span> [{wanResult.target_layer}]
                  </p>
                </div>
                <span className="text-[11px] text-muted-foreground">Simulé le {wanResult.simulated_at}</span>
              </div>

              {/* KPI WAN */}
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <KpiCard
                  title="Résultat bascule"
                  value={wanResult.failover_outcome === "AUTOMATIC_FAILOVER" ? "Automatique" : "Site isolé"}
                  hint={wanResult.failover_outcome === "AUTOMATIC_FAILOVER" ? "Basculement SD-WAN" : "Perte de connectivité"}
                  icon={Activity}
                  tone={wanResult.failover_outcome === "AUTOMATIC_FAILOVER" ? "success" : "danger"}
                />
                <KpiCard
                  title="Chemins sains restants"
                  value={wanResult.summary.remaining_healthy_paths_count}
                  hint={`${wanResult.summary.remaining_underlays_count} underlay(s) actif(s)`}
                  icon={Globe}
                  tone={wanResult.summary.remaining_healthy_paths_count > 0 ? "success" : "danger"}
                />
                <KpiCard
                  title="Zones SD-WAN impactées"
                  value={wanResult.summary.impacted_sdwan_zones_count}
                  hint={`${wanResult.summary.cascaded_tunnels_count} tunnel(s) impacté(s)`}
                  icon={Layers}
                  tone={wanResult.summary.impacted_sdwan_zones_count > 0 ? "warning" : "default"}
                />
                <KpiCard
                  title="Préfixes BGP impactés"
                  value={wanResult.impacted_bgp_prefixes}
                  hint="Routes dynamiques à reconverger"
                  icon={Network}
                  tone={wanResult.impacted_bgp_prefixes > 0 ? "warning" : "default"}
                />
              </div>

              {/* Zones SD-WAN impactées */}
              {wanResult.impacted_sdwan_zones.length > 0 && (
                <div className="rounded-xl border border-border bg-card">
                  <div className="border-b border-border px-4 py-3">
                    <h3 className="text-sm font-semibold text-foreground">
                      Comportement des zones SD-WAN ({wanResult.impacted_sdwan_zones.length})
                    </h3>
                  </div>
                  <DataTable
                    columns={zoneColumns}
                    rows={wanResult.impacted_sdwan_zones}
                    rowKey={(z) => z.zone}
                    csvName={`naica-whatif-wan-zones-${wanResult.site}`}
                  />
                </div>
              )}

              {/* Chemins restants + Recommandations */}
              <div className="grid gap-4 lg:grid-cols-2">
                <div className="rounded-xl border border-border bg-card p-4 space-y-2">
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                    Chemins sains restants ({wanResult.remaining_healthy_paths.length})
                  </h3>
                  {wanResult.remaining_healthy_paths.length > 0 ? (
                    <ul className="space-y-1.5 text-xs">
                      {wanResult.remaining_healthy_paths.map((p, idx) => (
                        <li
                          key={`${p.interface}-${idx}`}
                          className="flex items-center justify-between rounded-md border border-border bg-muted/30 px-3 py-1.5"
                        >
                          <span className="font-mono font-medium text-foreground">
                            [{p.layer}] {p.interface} — {p.operator_or_role}
                          </span>
                          <span className="text-[11px] text-emerald-600 dark:text-emerald-400">
                            {p.status}
                            {p.latency_ms !== null ? ` · ${p.latency_ms} ms` : ""}
                          </span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-xs text-red-600 dark:text-red-400">
                      Aucun chemin sain restant disponible sur ce site.
                    </p>
                  )}
                </div>

                <div className="rounded-xl border border-border bg-card p-4 space-y-2">
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                    Recommandations
                  </h3>
                  <ul className="space-y-1.5 text-xs text-foreground">
                    {wanResult.recommendations.map((rec, idx) => (
                      <li key={idx} className="flex items-start gap-2">
                        <ShieldAlert className="mt-0.5 size-3.5 shrink-0 text-amber-500" />
                        <span>{rec}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ================================================================= */}
      {/* ONGLET 2 : DÉTECTION DES SPOF                                     */}
      {/* ================================================================= */}
      {tab === "spofs" && (
        <div className="space-y-6">
          {spofsError && <ErrorBox error={spofsError} />}
          {spofsLoading && !spofsData && <Loading label="Analyse des points de défaillance uniques (SPOF)…" />}

          {spofsData && (
            <>
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <KpiCard
                  title="Total SPOF détectés"
                  value={spofsData.summary.total}
                  hint={selectedSite ? `Site ${selectedSite}` : "Tous les sites"}
                  icon={ShieldAlert}
                  tone={spofsData.summary.total > 0 ? "warning" : "success"}
                />
                <KpiCard
                  title="SPOF critiques"
                  value={spofsData.summary.critical}
                  hint="WAN unique ou endpoints critiques"
                  icon={AlertTriangle}
                  tone={spofsData.summary.critical > 0 ? "danger" : "success"}
                />
                <KpiCard
                  title="SPOF élevés"
                  value={spofsData.summary.high}
                  hint="Distribution / secours non collecté"
                  icon={Network}
                  tone={spofsData.summary.high > 0 ? "warning" : "default"}
                />
                <KpiCard
                  title="Avertissements"
                  value={spofsData.summary.warning}
                  hint="Switches d'accès à uplink unique"
                  icon={Activity}
                  tone="default"
                />
              </div>

              <div className="rounded-xl border border-border bg-card">
                <div className="flex flex-col gap-3 border-b border-border p-4 sm:flex-row sm:items-center sm:justify-between">
                  <div className="relative flex-1 max-w-sm">
                    <Search className="pointer-events-none absolute left-2.5 top-2.5 size-3.5 text-muted-foreground" />
                    <Input
                      value={spofQuery}
                      onChange={(e) => setSpofQuery(e.target.value)}
                      placeholder="Rechercher un site, switch, pare-feu…"
                      className="pl-8 text-xs"
                    />
                  </div>
                  <div className="inline-flex rounded-lg border border-border bg-muted/40 p-0.5 text-xs">
                    {(["ALL", "CRITICAL", "HIGH", "WARNING"] as const).map((sev) => (
                      <button
                        key={sev}
                        type="button"
                        onClick={() => setSpofSevFilter(sev)}
                        className={cn(
                          "rounded-md px-2.5 py-1 font-medium transition-colors",
                          spofSevFilter === sev
                            ? "bg-card text-foreground shadow-xs"
                            : "text-muted-foreground hover:text-foreground"
                        )}
                      >
                        {sev === "ALL" ? "Tous" : severityStyle(sev).label}
                      </button>
                    ))}
                  </div>
                </div>

                <DataTable
                  columns={spofColumns}
                  rows={filteredSpofs}
                  rowKey={(s, i) => `${s.site}-${s.entity}-${s.spof_type}-${i}`}
                  csvName="naica-spofs"
                />
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}

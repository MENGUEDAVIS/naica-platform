"use client";

import { useMemo, useState } from "react";
import {
  AlertTriangle,
  Archive,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  GitCompare,
  History,
  Lock,
  Play,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
} from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import { apiGet, apiPost, getUsername, hasRole, getAccess } from "@/lib/api";
import { KpiCard } from "./kpi-card";
import { DataTable, type Column } from "./data-table";
import { EmptyState, ErrorBox, Loading, Timestamp } from "./bits";

// ---- Interfaces locales (miroir de backend/api/change_vault_routes.py) ----

interface VaultDevice {
  device_id: number;
  hostname: string;
  ip: string;
  site: string | null;
  model: string | null;
  role: string | null;
  ios_version: string | null;
  version_count: number;
  latest_config_id: number | null;
  latest_checksum: string | null;
  latest_collected_at: string | null;
  latest_size_bytes: number;
}

interface VaultDevicesResponse {
  devices: VaultDevice[];
  total: number;
  with_configs: number;
  without_configs: number;
  total_versions: number;
  sites: string[];
}

interface ConfigVersion {
  id: number;
  device_id: number;
  collected_at: string;
  checksum: string | null;
  size_bytes: number;
  line_count: number;
}

interface ConfigVersionsResponse {
  device_id: number;
  total: number;
  versions: ConfigVersion[];
}

interface ConfigDiffResponse {
  device_id: number;
  hostname: string;
  site: string | null;
  from_id: number;
  to_id: number;
  from_collected_at: string;
  to_collected_at: string;
  from_checksum: string | null;
  to_checksum: string | null;
  added_lines: number;
  removed_lines: number;
  has_changes: boolean;
  diff_text: string;
}

interface ExportRestoreResponse {
  device_id: number;
  hostname: string;
  ip: string;
  site: string | null;
  model: string | null;
  ios_version: string | null;
  serial: string | null;
  version_id: number;
  collected_at: string;
  checksum: string | null;
  size_bytes: number;
  filename: string;
  config_text: string;
  restore_instructions: string;
}

interface DryRunResult {
  ok: boolean;
  checked_at: string;
  found_devices: { id: number; hostname: string; ip: string; site: string | null; model: string | null }[];
  missing_devices: string[];
  blocking_issues: string[];
  warnings: string[];
  command_count: number;
}

interface ChangeRequest {
  id: number;
  title: string;
  site: string | null;
  target_devices: string[];
  commands_text: string;
  rollback_commands_text: string;
  dry_run_result: DryRunResult | null;
  status: "DRAFT" | "DRY_RUN_OK" | "APPROVED" | "EXECUTED" | "ROLLED_BACK" | "REJECTED";
  created_by: string;
  approved_by: string | null;
  created_at: string;
  updated_at: string;
}

interface ChangesListResponse {
  changes: ChangeRequest[];
  counts: {
    total: number;
    DRAFT: number;
    DRY_RUN_OK: number;
    APPROVED: number;
    EXECUTED: number;
    ROLLED_BACK: number;
    REJECTED: number;
  };
}

// ---- Helpers d'affichage ----

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 o";
  if (bytes < 1024) return `${bytes} o`;
  return `${(bytes / 1024).toFixed(1)} Ko`;
}

const STATUS_BADGE: Record<string, { label: string; cls: string }> = {
  DRAFT: {
    label: "Brouillon (DRAFT)",
    cls: "border-slate-500/30 bg-slate-500/10 text-slate-700 dark:text-slate-300",
  },
  DRY_RUN_OK: {
    label: "Simulé",
    cls: "border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-400",
  },
  APPROVED: {
    label: "Approuvé (double validation)",
    cls: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
  },
  EXECUTED: {
    label: "Exécuté",
    cls: "border-emerald-600/30 bg-emerald-600/10 text-emerald-800 dark:text-emerald-300",
  },
  ROLLED_BACK: {
    label: "Rollback effectué",
    cls: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-400",
  },
  REJECTED: {
    label: "Rejeté",
    cls: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400",
  },
};

function StatusPill({ status }: { status: string }) {
  const info = STATUS_BADGE[status] ?? {
    label: status,
    cls: "border-border bg-muted text-muted-foreground",
  };
  return (
    <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium ${info.cls}`}>
      {info.label}
    </span>
  );
}

// ---- Composant principal ----

export function NetopsVault({
  defaultTab = "vault",
  hideTabs = false,
}: {
  defaultTab?: "vault" | "cab";
  hideTabs?: boolean;
} = {}) {
  const [activeTab, setActiveTab] = useState<"vault" | "cab">(defaultTab);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-foreground">
            {hideTabs
              ? activeTab === "vault"
                ? "Archive des configurations"
                : "Demandes de changement"
              : "Archive des configurations & demandes de changement"}
          </h1>
          <p className="text-sm text-muted-foreground">
            {hideTabs && activeTab === "cab"
              ? "Simulation avant exécution, double validation et plan de retour arrière."
              : "Archivage des configurations, comparaison de versions, export de restauration matériel et gouvernance à double validation."}
          </p>
        </div>
      </div>

      {/* Onglets */}
      {!hideTabs && (
        <div className="flex flex-wrap gap-2 border-b border-border pb-2" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "vault"}
            onClick={() => setActiveTab("vault")}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors ${
              activeTab === "vault"
                ? "bg-primary text-primary-foreground shadow-xs"
                : "bg-muted/50 text-muted-foreground hover:bg-muted hover:text-foreground"
            }`}
          >
            <Archive className="size-4" />
            Archive des configurations
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "cab"}
            onClick={() => setActiveTab("cab")}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors ${
              activeTab === "cab"
                ? "bg-primary text-primary-foreground shadow-xs"
                : "bg-muted/50 text-muted-foreground hover:bg-muted hover:text-foreground"
            }`}
          >
            <ShieldCheck className="size-4" />
            Demandes de changement
          </button>
        </div>
      )}

      {activeTab === "vault" ? <ConfigVaultTab /> : <CabChangesTab />}
    </div>
  );
}

// =====================================================================
// Onglet 1 : Coffre-fort Config Vault & Diff
// =====================================================================

function ConfigVaultTab() {
  const { data, error, loading, refresh } = useApiGet<VaultDevicesResponse>("/api/v1/netops/vault/devices");
  const [siteFilter, setSiteFilter] = useState<string>("");
  const [search, setSearch] = useState<string>("");

  const [selectedDevice, setSelectedDevice] = useState<VaultDevice | null>(null);
  const [versions, setVersions] = useState<ConfigVersion[]>([]);
  const [versionsLoading, setVersionsLoading] = useState(false);
  const [versionsError, setVersionsError] = useState<string | null>(null);

  const [fromId, setFromId] = useState<number | "">("");
  const [toId, setToId] = useState<number | "">("");
  const [diffResult, setDiffResult] = useState<ConfigDiffResponse | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffError, setDiffError] = useState<string | null>(null);

  const [exportResult, setExportResult] = useState<ExportRestoreResponse | null>(null);
  const [exportLoading, setExportLoading] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const filteredDevices = useMemo(() => {
    if (!data?.devices) return [];
    const q = search.trim().toLowerCase();
    return data.devices.filter((d) => {
      if (siteFilter && (d.site ?? "") !== siteFilter) return false;
      if (!q) return true;
      return (
        d.hostname.toLowerCase().includes(q) ||
        (d.ip ?? "").toLowerCase().includes(q) ||
        (d.model ?? "").toLowerCase().includes(q) ||
        (d.site ?? "").toLowerCase().includes(q)
      );
    });
  }, [data, siteFilter, search]);

  async function selectDevice(dev: VaultDevice) {
    setSelectedDevice(dev);
    setVersions([]);
    setVersionsError(null);
    setDiffResult(null);
    setDiffError(null);
    setExportResult(null);
    setExportError(null);
    setFromId("");
    setToId("");
    setVersionsLoading(true);
    try {
      const res = await apiGet<ConfigVersionsResponse>(`/api/v1/netops/vault/${dev.device_id}/versions`, {
        fresh: true,
      });
      setVersions(res.versions);
      if (res.versions.length >= 2) {
        setToId(res.versions[0].id);
        setFromId(res.versions[1].id);
      } else if (res.versions.length === 1) {
        setToId(res.versions[0].id);
        setFromId(res.versions[0].id);
      }
    } catch (e) {
      setVersionsError(String(e));
    } finally {
      setVersionsLoading(false);
    }
  }

  async function handleComputeDiff() {
    if (!selectedDevice || !fromId || !toId) return;
    setDiffLoading(true);
    setDiffError(null);
    try {
      const res = await apiGet<ConfigDiffResponse>(
        `/api/v1/netops/vault/${selectedDevice.device_id}/diff?from_id=${fromId}&to_id=${toId}`,
        { fresh: true }
      );
      setDiffResult(res);
    } catch (e) {
      setDiffError(String(e));
    } finally {
      setDiffLoading(false);
    }
  }

  async function handleExport(versionId?: number) {
    if (!selectedDevice) return;
    setExportLoading(true);
    setExportError(null);
    try {
      const qs = versionId ? `?version_id=${versionId}` : "";
      const res = await apiGet<ExportRestoreResponse>(
        `/api/v1/netops/vault/${selectedDevice.device_id}/export${qs}`,
        { fresh: true }
      );
      setExportResult(res);
    } catch (e) {
      setExportError(String(e));
    } finally {
      setExportLoading(false);
    }
  }

  function handleCopyExport() {
    if (!exportResult) return;
    const payload = `${exportResult.restore_instructions}\n${exportResult.config_text}`;
    navigator.clipboard.writeText(payload).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  }

  function handleDownloadExport() {
    if (!exportResult) return;
    const payload = `${exportResult.restore_instructions}\n${exportResult.config_text}`;
    const blob = new Blob([payload], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = exportResult.filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  const columns: Column<VaultDevice>[] = [
    {
      key: "hostname",
      header: "Équipement",
      sortValue: (r) => r.hostname,
      csv: (r) => r.hostname,
      render: (r) => (
        <div>
          <p className="font-medium text-foreground">{r.hostname}</p>
          <p className="font-mono text-xs text-muted-foreground">{r.ip}</p>
        </div>
      ),
    },
    {
      key: "site",
      header: "Site",
      sortValue: (r) => r.site ?? "",
      csv: (r) => r.site ?? "",
      render: (r) => <span className="text-sm">{r.site || "—"}</span>,
    },
    {
      key: "model",
      header: "Modèle / IOS",
      sortValue: (r) => r.model ?? "",
      csv: (r) => r.model ?? "",
      render: (r) => (
        <div>
          <p className="text-sm">{r.model || "Non renseigné"}</p>
          {r.ios_version && <p className="text-xs text-muted-foreground">{r.ios_version}</p>}
        </div>
      ),
    },
    {
      key: "version_count",
      header: "Versions",
      align: "right",
      sortValue: (r) => r.version_count,
      csv: (r) => r.version_count,
      render: (r) => (
        <span
          className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium tabular-nums ${
            r.version_count > 0
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
              : "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-400"
          }`}
        >
          {r.version_count}
        </span>
      ),
    },
    {
      key: "latest_collected_at",
      header: "Dernière archive",
      sortValue: (r) => r.latest_collected_at ?? "",
      csv: (r) => r.latest_collected_at ?? "",
      render: (r) => <Timestamp value={r.latest_collected_at} className="text-xs" />,
    },
    {
      key: "latest_checksum",
      header: "Empreinte SHA256",
      render: (r) =>
        r.latest_checksum ? (
          <span className="font-mono text-xs text-muted-foreground" title={r.latest_checksum}>
            {r.latest_checksum.slice(0, 12)}…
          </span>
        ) : (
          <span className="text-xs text-muted-foreground">—</span>
        ),
    },
    {
      key: "actions",
      header: "Actions",
      align: "right",
      render: (r) => (
        <button
          type="button"
          onClick={() => selectDevice(r)}
          className="inline-flex items-center gap-1.5 rounded-md border border-border bg-card px-2.5 py-1 text-xs font-medium text-foreground hover:bg-muted"
        >
          <History className="size-3.5" /> Explorer
        </button>
      ),
    },
  ];

  if (loading && !data) return <Loading label="Chargement du coffre-fort de configurations…" />;
  if (error) return <ErrorBox error={error} onRetry={() => refresh(true)} />;
  if (!data) return null;

  return (
    <div className="space-y-6">
      {/* KPIs */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <KpiCard title="Équipements inventoriés" value={data.total} icon={Server} />
        <KpiCard
          title="Équipements sauvegardés"
          value={data.with_configs}
          hint={data.total > 0 ? `${Math.round((data.with_configs / data.total) * 100)} % du parc` : undefined}
          icon={Archive}
          tone="success"
        />
        <KpiCard title="Versions archivées" value={data.total_versions} icon={History} />
        <KpiCard
          title="Sans sauvegarde"
          value={data.without_configs}
          icon={AlertTriangle}
          tone={data.without_configs > 0 ? "warning" : "default"}
        />
      </div>

      {/* Filtres */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-border bg-card p-3">
        <input
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Rechercher un équipement, IP, modèle…"
          className="h-9 min-w-[220px] flex-1 rounded-md border border-border bg-background px-3 text-sm text-foreground placeholder:text-muted-foreground"
        />
        <select
          value={siteFilter}
          onChange={(e) => setSiteFilter(e.target.value)}
          className="h-9 rounded-md border border-border bg-background px-3 text-sm text-foreground"
        >
          <option value="">Tous les sites</option>
          {data.sites.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <button
          type="button"
          onClick={() => refresh(true)}
          className="inline-flex h-9 items-center gap-1.5 rounded-md border border-border bg-background px-3 text-xs font-medium text-foreground hover:bg-muted"
        >
          <RefreshCw className="size-3.5" /> Actualiser
        </button>
      </div>

      {/* Tableau */}
      <div className="rounded-xl border border-border bg-card">
        {filteredDevices.length === 0 ? (
          <div className="p-6">
            <EmptyState
              kind={data.total === 0 ? "no_data" : "filtered"}
              subject="équipement dans le coffre-fort"
            />
          </div>
        ) : (
          <DataTable
            columns={columns}
            rows={filteredDevices}
            rowKey={(r) => r.device_id}
            csvName="naica-config-vault"
            pageSize={15}
          />
        )}
      </div>

      {/* Panneau de détail : Versions, Diff & Export de restauration */}
      {selectedDevice && (
        <div className="space-y-4 rounded-xl border border-border bg-card p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3">
            <div>
              <h2 className="text-base font-semibold text-foreground">
                Archives de {selectedDevice.hostname}
              </h2>
              <p className="text-xs text-muted-foreground">
                {selectedDevice.site || "Site non renseigné"} · {selectedDevice.ip} ·{" "}
                {selectedDevice.model || "Modèle inconnu"}
              </p>
            </div>
            <button
              type="button"
              onClick={() => handleExport()}
              disabled={exportLoading || versions.length === 0}
              className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:opacity-90 disabled:opacity-50"
            >
              <FileCode2 className="size-3.5" />
              {exportLoading ? "Export en cours…" : "Exporter dernière config (remplacement)"}
            </button>
          </div>

          {versionsLoading && <Loading label="Chargement des versions archivées…" />}
          {versionsError && <ErrorBox error={versionsError} />}

          {!versionsLoading && !versionsError && versions.length === 0 && (
            <EmptyState kind="no_data" subject="version de configuration archivée" />
          )}

          {!versionsLoading && versions.length > 0 && (
            <div className="space-y-5">
              {/* Liste des versions */}
              <div className="overflow-x-auto rounded-lg border border-border">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border bg-muted/40 text-muted-foreground">
                    <tr>
                      <th className="px-3 py-2">Version</th>
                      <th className="px-3 py-2">Date de collecte</th>
                      <th className="px-3 py-2">Empreinte SHA256</th>
                      <th className="px-3 py-2 text-right">Taille</th>
                      <th className="px-3 py-2 text-right">Lignes</th>
                      <th className="px-3 py-2 text-right">Restauration</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {versions.map((v) => (
                      <tr key={v.id} className="hover:bg-muted/30">
                        <td className="px-3 py-2 font-mono font-medium">v{v.id}</td>
                        <td className="px-3 py-2">
                          <Timestamp value={v.collected_at} />
                        </td>
                        <td className="px-3 py-2 font-mono text-muted-foreground">
                          {v.checksum ? `${v.checksum.slice(0, 16)}…` : "—"}
                        </td>
                        <td className="px-3 py-2 text-right tabular-nums">{formatBytes(v.size_bytes)}</td>
                        <td className="px-3 py-2 text-right tabular-nums">{v.line_count}</td>
                        <td className="px-3 py-2 text-right">
                          <button
                            type="button"
                            onClick={() => handleExport(v.id)}
                            className="inline-flex items-center gap-1 rounded border border-border px-2 py-0.5 text-[11px] hover:bg-muted"
                          >
                            <Download className="size-3" /> Exporter v{v.id}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* Comparateur Diff */}
              <div className="space-y-3 rounded-lg border border-border bg-muted/20 p-4">
                <div className="flex flex-wrap items-end gap-3">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-muted-foreground">
                      Version source (avant)
                    </label>
                    <select
                      value={fromId}
                      onChange={(e) => setFromId(Number(e.target.value))}
                      className="h-9 rounded-md border border-border bg-background px-2.5 text-xs"
                    >
                      {versions.map((v) => (
                        <option key={v.id} value={v.id}>
                          v{v.id} — {v.collected_at}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-muted-foreground">
                      Version cible (après)
                    </label>
                    <select
                      value={toId}
                      onChange={(e) => setToId(Number(e.target.value))}
                      className="h-9 rounded-md border border-border bg-background px-2.5 text-xs"
                    >
                      {versions.map((v) => (
                        <option key={v.id} value={v.id}>
                          v{v.id} — {v.collected_at}
                        </option>
                      ))}
                    </select>
                  </div>
                  <button
                    type="button"
                    onClick={handleComputeDiff}
                    disabled={diffLoading || !fromId || !toId}
                    className="inline-flex h-9 items-center gap-1.5 rounded-md bg-primary px-3 text-xs font-medium text-primary-foreground hover:opacity-90 disabled:opacity-50"
                  >
                    <GitCompare className="size-3.5" />
                    {diffLoading ? "Calcul du diff…" : "Comparer (Diff unifié)"}
                  </button>
                </div>

                {diffError && <ErrorBox error={diffError} />}

                {diffResult && (
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center gap-3 text-xs">
                      <span className="font-medium text-foreground">
                        v{diffResult.from_id} → v{diffResult.to_id}
                      </span>
                      <span className="text-emerald-600 dark:text-emerald-400">
                        +{diffResult.added_lines} ajout(s)
                      </span>
                      <span className="text-red-600 dark:text-red-400">
                        -{diffResult.removed_lines} suppression(s)
                      </span>
                    </div>
                    {!diffResult.has_changes ? (
                      <p className="rounded-md border border-border bg-background p-3 text-xs text-muted-foreground">
                        Aucune différence entre ces deux versions.
                      </p>
                    ) : (
                      <pre className="max-h-96 overflow-auto rounded-md border border-border bg-slate-950 p-3 font-mono text-xs leading-relaxed text-slate-100">
                        {diffResult.diff_text.split("\n").map((line, i) => {
                          let cls = "text-slate-200";
                          if (line.startsWith("+") && !line.startsWith("+++")) cls = "bg-emerald-950/70 text-emerald-300";
                          else if (line.startsWith("-") && !line.startsWith("---")) cls = "bg-red-950/70 text-red-300";
                          else if (line.startsWith("@@")) cls = "text-cyan-400";
                          return (
                            <div key={i} className={cls}>
                              {line || " "}
                            </div>
                          );
                        })}
                      </pre>
                    )}
                  </div>
                )}
              </div>

              {/* Export de restauration */}
              {exportError && <ErrorBox error={exportError} />}
              {exportResult && (
                <div className="space-y-2 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-foreground">
                        Configuration prête pour restauration — {exportResult.filename}
                      </h3>
                      <p className="text-xs text-muted-foreground">
                        Version v{exportResult.version_id} ({exportResult.collected_at}) ·{" "}
                        {formatBytes(exportResult.size_bytes)}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={handleCopyExport}
                        className="inline-flex items-center gap-1.5 rounded-md border border-border bg-background px-2.5 py-1 text-xs font-medium hover:bg-muted"
                      >
                        {copied ? <Check className="size-3.5 text-emerald-500" /> : <Copy className="size-3.5" />}
                        {copied ? "Copié" : "Copier"}
                      </button>
                      <button
                        type="button"
                        onClick={handleDownloadExport}
                        className="inline-flex items-center gap-1.5 rounded-md bg-primary px-2.5 py-1 text-xs font-medium text-primary-foreground hover:opacity-90"
                      >
                        <Download className="size-3.5" /> Télécharger .cfg
                      </button>
                    </div>
                  </div>
                  <pre className="max-h-72 overflow-auto rounded-md border border-border bg-slate-950 p-3 font-mono text-xs text-slate-100">
                    {exportResult.restore_instructions}
                    {"\n"}
                    {exportResult.config_text}
                  </pre>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// =====================================================================
// Onglet 2 : Changements CAB (4-yeux & Rollback)
// =====================================================================

function CabChangesTab() {
  const { data, error, loading, refresh } = useApiGet<ChangesListResponse>("/api/v1/netops/changes");
  const { data: vaultData } = useApiGet<VaultDevicesResponse>("/api/v1/netops/vault/devices");

  const [statusFilter, setStatusFilter] = useState<string>("");
  const [showForm, setShowForm] = useState(false);

  // Formulaire de création
  const [title, setTitle] = useState("");
  const [site, setSite] = useState("");
  const [targetsText, setTargetsText] = useState("");
  const [commands, setCommands] = useState("");
  const [creating, setCreating] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  // Actions par demande
  const [busyId, setBusyId] = useState<number | null>(null);
  const [actionMsg, setActionMsg] = useState<{ id: number; tone: "ok" | "err"; text: string } | null>(null);
  const [overrideMap, setOverrideMap] = useState<Record<number, boolean>>({});

  const canOperate = hasRole("operator");
  // Même règle que le serveur : administrateur, ou droit « approbation des changements » sur le compte.
  const access = getAccess();
  const canApprove = hasRole("admin") || Boolean(access?.restricted && access.views.approbation_changements === "write");
  const currentUser = getUsername() ?? "";

  const filteredChanges = useMemo(() => {
    if (!data?.changes) return [];
    if (!statusFilter) return data.changes;
    return data.changes.filter((c) => c.status === statusFilter);
  }, [data, statusFilter]);

  function addDeviceToTargets(hostname: string) {
    const existing = targetsText
      .split(/[,\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (!existing.includes(hostname)) {
      setTargetsText([...existing, hostname].join(", "));
    }
  }

  async function handleCreateChange(e: React.FormEvent) {
    e.preventDefault();
    setFormError(null);
    const target_hostnames = targetsText
      .split(/[,\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (!title.trim() || target_hostnames.length === 0 || !commands.trim()) {
      setFormError("Veuillez renseigner un titre, au moins un équipement cible et des commandes CLI.");
      return;
    }
    setCreating(true);
    try {
      await apiPost<ChangeRequest>("/api/v1/netops/changes", {
        title: title.trim(),
        site: site.trim() || null,
        target_hostnames,
        commands: commands.trim(),
      });
      setTitle("");
      setSite("");
      setTargetsText("");
      setCommands("");
      setShowForm(false);
      await refresh(true);
    } catch (err) {
      setFormError(String(err));
    } finally {
      setCreating(false);
    }
  }

  async function handleDryRun(changeId: number) {
    setBusyId(changeId);
    setActionMsg(null);
    try {
      const res = await apiPost<{ change: ChangeRequest; dry_run: DryRunResult }>(
        `/api/v1/netops/changes/${changeId}/dry-run`,
        {}
      );
      setActionMsg({
        id: changeId,
        tone: res.dry_run.ok ? "ok" : "err",
        text: res.dry_run.ok
          ? "Simulation sans blocage — prêt pour approbation CAB (double validation)."
          : `Dry-Run bloqué (${res.dry_run.blocking_issues.length} problème(s) bloquant(s)).`,
      });
      await refresh(true);
    } catch (err) {
      setActionMsg({ id: changeId, tone: "err", text: String(err) });
    } finally {
      setBusyId(null);
    }
  }

  async function handleExecute(changeId: number) {
    if (!confirm("Appliquer réellement la demande approuvée sur les équipements visés ? Retour arrière automatique si le contrôle échoue ; rien n'est enregistré par write memory.")) return;
    setBusyId(changeId);
    setActionMsg(null);
    try {
      const res = await apiPost<{ jobs: Array<{ hostname: string; job_id: number }> }>(`/api/v1/netops/changes/${changeId}/execute`, {});
      setActionMsg({ id: changeId, tone: "ok", text: `Exécution mise en file : ${res.jobs.map((j) => `${j.hostname} (travail #${j.job_id})`).join(", ")}. Actualisez pour suivre le statut.` });
      await refresh(true);
    } catch (err) {
      setActionMsg({ id: changeId, tone: "err", text: `Exécution refusée : ${String(err)} (verrou de déploiement, droits ou demande non approuvée).` });
    } finally {
      setBusyId(null);
    }
  }

  async function handleApprove(changeId: number) {
    setBusyId(changeId);
    setActionMsg(null);
    try {
      await apiPost<ChangeRequest>(`/api/v1/netops/changes/${changeId}/approve`, {
        single_admin_override: Boolean(overrideMap[changeId]),
      });
      setActionMsg({
        id: changeId,
        tone: "ok",
        text: "Demande approuvée CAB (statut APPROVED).",
      });
      await refresh(true);
    } catch (err) {
      setActionMsg({ id: changeId, tone: "err", text: String(err) });
    } finally {
      setBusyId(null);
    }
  }

  if (loading && !data) return <Loading label="Chargement des demandes de changement CAB…" />;
  if (error) return <ErrorBox error={error} onRetry={() => refresh(true)} />;
  if (!data) return null;

  return (
    <div className="space-y-6">
      {/* KPIs CAB */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <KpiCard title="Demandes CAB" value={data.counts.total} icon={ShieldCheck} />
        <KpiCard title="Brouillons (DRAFT)" value={data.counts.DRAFT} icon={FileCode2} />
        <KpiCard
          title="Simulés"
          value={data.counts.DRY_RUN_OK}
          hint="En attente de validation 4-yeux"
          icon={Play}
          tone={data.counts.DRY_RUN_OK > 0 ? "warning" : "default"}
        />
        <KpiCard
          title="Approuvés (double validation)"
          value={data.counts.APPROVED}
          icon={CheckCircle2}
          tone="success"
        />
      </div>

      {/* Barre d'actions */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-card p-3">
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="h-9 rounded-md border border-border bg-background px-3 text-sm text-foreground"
          >
            <option value="">Tous les statuts</option>
            <option value="DRAFT">Brouillon</option>
            <option value="DRY_RUN_OK">Simulé</option>
            <option value="APPROVED">Approuvé</option>
            <option value="EXECUTED">Exécuté</option>
            <option value="ROLLED_BACK">Annulé par rollback</option>
            <option value="REJECTED">Rejeté</option>
          </select>
          <button
            type="button"
            onClick={() => refresh(true)}
            className="inline-flex h-9 items-center gap-1.5 rounded-md border border-border bg-background px-3 text-xs font-medium hover:bg-muted"
          >
            <RefreshCw className="size-3.5" /> Actualiser
          </button>
        </div>

        {canOperate && (
          <button
            type="button"
            onClick={() => setShowForm((v) => !v)}
            className="inline-flex h-9 items-center gap-1.5 rounded-md bg-primary px-3.5 text-xs font-medium text-primary-foreground hover:opacity-90"
          >
            <Plus className="size-4" />
            {showForm ? "Fermer le formulaire" : "Nouvelle demande de changement"}
          </button>
        )}
      </div>

      {/* Formulaire de création */}
      {showForm && canOperate && (
        <form onSubmit={handleCreateChange} className="space-y-4 rounded-xl border border-border bg-card p-5">
          <h2 className="text-sm font-semibold text-foreground">
            Créer une demande de changement CAB (plan de rollback Cisco généré automatiquement)
          </h2>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-muted-foreground">Titre du changement *</label>
              <input
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Ex. Déploiement VLAN 40 VoIP — Douala"
                className="h-9 w-full rounded-md border border-border bg-background px-3 text-sm"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-muted-foreground">Site (optionnel)</label>
              <input
                type="text"
                value={site}
                onChange={(e) => setSite(e.target.value)}
                placeholder="Ex. DOUALA"
                className="h-9 w-full rounded-md border border-border bg-background px-3 text-sm"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-muted-foreground">
              Équipements cibles * (séparés par virgule ou retour à la ligne)
            </label>
            <input
              type="text"
              required
              value={targetsText}
              onChange={(e) => setTargetsText(e.target.value)}
              placeholder="SW-CORE-DLA, SW-DIST-DLA"
              className="h-9 w-full rounded-md border border-border bg-background px-3 font-mono text-xs"
            />
            {vaultData && vaultData.devices.length > 0 && (
              <div className="flex flex-wrap gap-1.5 pt-1">
                {vaultData.devices.slice(0, 12).map((d) => (
                  <button
                    key={d.device_id}
                    type="button"
                    onClick={() => addDeviceToTargets(d.hostname)}
                    className="rounded border border-border bg-muted/50 px-2 py-0.5 font-mono text-[11px] text-muted-foreground hover:bg-muted hover:text-foreground"
                  >
                    + {d.hostname}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-muted-foreground">
              Commandes Cisco CLI à appliquer *
            </label>
            <textarea
              required
              rows={5}
              value={commands}
              onChange={(e) => setCommands(e.target.value)}
              placeholder={"vlan 40\n name VOIP\nexit"}
              className="w-full rounded-md border border-border bg-background p-3 font-mono text-xs"
            />
          </div>

          {formError && (
            <p className="rounded-md border border-red-500/30 bg-red-500/10 p-2.5 text-xs text-red-700 dark:text-red-300">
              {formError}
            </p>
          )}

          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowForm(false)}
              className="rounded-md border border-border px-3 py-1.5 text-xs font-medium hover:bg-muted"
            >
              Annuler
            </button>
            <button
              type="submit"
              disabled={creating}
              className="rounded-md bg-primary px-4 py-1.5 text-xs font-medium text-primary-foreground hover:opacity-90 disabled:opacity-50"
            >
              {creating ? "Création…" : "Créer en brouillon (DRAFT)"}
            </button>
          </div>
        </form>
      )}

      {/* Liste des demandes */}
      {filteredChanges.length === 0 ? (
        <EmptyState
          kind={data.counts.total === 0 ? "none_yet" : "filtered"}
          subject="demande de changement CAB"
        />
      ) : (
        <div className="space-y-4">
          {filteredChanges.map((cr) => {
            const isSameUser =
              currentUser && cr.created_by.toLowerCase() === currentUser.toLowerCase();
            const isBusy = busyId === cr.id;

            return (
              <div key={cr.id} className="space-y-3 rounded-xl border border-border bg-card p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs text-muted-foreground">CHG-{cr.id}</span>
                      <h3 className="text-sm font-semibold text-foreground">{cr.title}</h3>
                      <StatusPill status={cr.status} />
                    </div>
                    <p className="text-xs text-muted-foreground">
                      Site : <strong>{cr.site || "Non précisé"}</strong> · Créé par{" "}
                      <strong>{cr.created_by}</strong> le <Timestamp value={cr.created_at} />
                      {cr.approved_by && (
                        <>
                          {" "}
                          · Approuvé par <strong>{cr.approved_by}</strong>
                        </>
                      )}
                    </p>
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {cr.target_devices.map((host) => (
                        <span
                          key={host}
                          className="rounded border border-border bg-muted/50 px-2 py-0.5 font-mono text-[11px]"
                        >
                          {host}
                        </span>
                      ))}
                    </div>
                  </div>

                  {/* Boutons d'action */}
                  <div className="flex flex-wrap items-center gap-2">
                    {canOperate && (cr.status === "DRAFT" || cr.status === "DRY_RUN_OK") && (
                      <button
                        type="button"
                        onClick={() => handleDryRun(cr.id)}
                        disabled={isBusy}
                        className="inline-flex items-center gap-1.5 rounded-md border border-border bg-background px-3 py-1.5 text-xs font-medium hover:bg-muted disabled:opacity-50"
                      >
                        <Play className="size-3.5" />
                        {isBusy ? "Validation…" : "Lancer Dry-Run"}
                      </button>
                    )}

                    {canOperate && cr.status === "APPROVED" && (
                      <button
                        type="button"
                        onClick={() => handleExecute(cr.id)}
                        disabled={isBusy}
                        className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground disabled:opacity-50"
                      >
                        <Play className="size-3.5" /> Exécuter
                      </button>
                    )}

                    {canApprove && cr.status === "DRY_RUN_OK" && (
                      <div className="flex flex-wrap items-center gap-2">
                        {isSameUser && (
                          <label className="inline-flex items-center gap-1.5 text-[11px] text-amber-700 dark:text-amber-400">
                            <input
                              type="checkbox"
                              checked={Boolean(overrideMap[cr.id])}
                              onChange={(e) =>
                                setOverrideMap((prev) => ({ ...prev, [cr.id]: e.target.checked }))
                              }
                            />
                            Override admin unique
                          </label>
                        )}
                        <button
                          type="button"
                          onClick={() => handleApprove(cr.id)}
                          disabled={isBusy || (Boolean(isSameUser) && !overrideMap[cr.id])}
                          title={
                            isSameUser && !overrideMap[cr.id]
                              ? "Règle des 4 yeux : un second administrateur doit approuver (ou cochez l'override admin unique)."
                              : "Approuver la demande"
                          }
                          className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                        >
                          <Lock className="size-3.5" /> Approuver (double validation)
                        </button>
                      </div>
                    )}
                  </div>
                </div>

                {actionMsg && actionMsg.id === cr.id && (
                  <p
                    className={`rounded-md border p-2.5 text-xs ${
                      actionMsg.tone === "ok"
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300"
                        : "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-300"
                    }`}
                  >
                    {actionMsg.text}
                  </p>
                )}

                {/* Rapport Dry-Run */}
                {cr.dry_run_result && (
                  <div
                    className={`space-y-1.5 rounded-lg border p-3 text-xs ${
                      cr.dry_run_result.ok
                        ? "border-emerald-500/30 bg-emerald-500/5"
                        : "border-red-500/30 bg-red-500/5"
                    }`}
                  >
                    <p className="font-semibold">
                      Rapport Dry-Run (<Timestamp value={cr.dry_run_result.checked_at} />) :{" "}
                      {cr.dry_run_result.ok ? "VALIDE" : "BLOQUÉ"} — {cr.dry_run_result.found_devices.length}{" "}
                      équipement(s) trouvé(s), {cr.dry_run_result.command_count} commande(s)
                    </p>
                    {cr.dry_run_result.blocking_issues.length > 0 && (
                      <ul className="list-disc space-y-0.5 pl-5 text-red-700 dark:text-red-300">
                        {cr.dry_run_result.blocking_issues.map((issue, idx) => (
                          <li key={idx}>{issue}</li>
                        ))}
                      </ul>
                    )}
                    {cr.dry_run_result.warnings.length > 0 && (
                      <ul className="list-disc space-y-0.5 pl-5 text-amber-800 dark:text-amber-300">
                        {cr.dry_run_result.warnings.map((w, idx) => (
                          <li key={idx}>{w}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}

                {/* Commandes & Plan de Rollback */}
                <div className="grid gap-3 lg:grid-cols-2">
                  <div>
                    <p className="mb-1 text-xs font-medium text-muted-foreground">Commandes à appliquer</p>
                    <pre className="max-h-48 overflow-auto rounded-md border border-border bg-slate-950 p-2.5 font-mono text-[11px] text-slate-100">
                      {cr.commands_text}
                    </pre>
                  </div>
                  <div>
                    <p className="mb-1 text-xs font-medium text-muted-foreground">
                      Plan de rollback Cisco généré (reload in 10 / configure replace)
                    </p>
                    <pre className="max-h-48 overflow-auto rounded-md border border-border bg-slate-950 p-2.5 font-mono text-[11px] text-emerald-200">
                      {cr.rollback_commands_text}
                    </pre>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

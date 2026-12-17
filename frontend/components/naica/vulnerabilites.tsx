"use client";

import { useEffect, useMemo, useState } from "react";
import {
  ShieldAlert,
  Server,
  Layers,
  List,
  Search,
  Info,
  X,
} from "lucide-react";
import { apiGet, type CvesResponse, type CveRow, type Severity } from "@/lib/api";
import { KpiCard } from "./kpi-card";
import { SeverityBadge, Loading, ErrorBox } from "./bits";
import { DataTable, type Column } from "./data-table";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

interface GroupedCveRow {
  cve_id: string;
  cvss_score: number | null;
  severity: Severity;
  advisory_url: string | null;
  description: string | null;
  devices: string[];
  sites: string[];
  occurrences: number;
}

type ViewMode = "grouped" | "occurrences";

const OCCURRENCE_COLUMNS: Column<CveRow>[] = [
  {
    key: "cve_id",
    header: "CVE",
    sortValue: (c) => c.cve_id,
    csv: (c) => c.cve_id,
    render: (c) =>
      c.advisory_url ? (
        <a
          href={c.advisory_url}
          target="_blank"
          rel="noreferrer"
          className="font-mono text-xs font-medium text-primary hover:underline"
        >
          {c.cve_id}
        </a>
      ) : (
        <span className="font-mono text-xs font-medium">{c.cve_id}</span>
      ),
  },
  {
    key: "cvss",
    header: "CVSS",
    align: "right",
    sortValue: (c) => c.cvss_score ?? 0,
    csv: (c) => c.cvss_score ?? 0,
    render: (c) => <span className="font-mono text-xs tabular-nums">{c.cvss_score ?? "—"}</span>,
  },
  {
    key: "sev",
    header: "Sévérité",
    sortValue: (c) => c.severity,
    csv: (c) => c.severity,
    render: (c) => <SeverityBadge severity={c.severity} />,
  },
  {
    key: "host",
    header: "Actif concerné",
    sortValue: (c) => c.hostname,
    csv: (c) => `${c.hostname}${c.site ? ` (${c.site})` : ""}`,
    render: (c) => (
      <span className="text-xs text-foreground">
        {c.hostname}
        <span className="ml-1 text-muted-foreground">· {c.site ?? "—"}</span>
      </span>
    ),
  },
  {
    key: "ver",
    header: "Version",
    sortValue: (c) => c.ios_version ?? "",
    csv: (c) => c.ios_version ?? "",
    render: (c) => <span className="font-mono text-xs text-muted-foreground">{c.ios_version ?? "—"}</span>,
  },
];

const GROUPED_COLUMNS: Column<GroupedCveRow>[] = [
  {
    key: "cve_id",
    header: "CVE distincte",
    sortValue: (g) => g.cve_id,
    csv: (g) => g.cve_id,
    render: (g) =>
      g.advisory_url ? (
        <a
          href={g.advisory_url}
          target="_blank"
          rel="noreferrer"
          className="font-mono text-xs font-semibold text-primary hover:underline"
        >
          {g.cve_id}
        </a>
      ) : (
        <span className="font-mono text-xs font-semibold">{g.cve_id}</span>
      ),
  },
  {
    key: "cvss",
    header: "CVSS max",
    align: "right",
    sortValue: (g) => g.cvss_score ?? 0,
    csv: (g) => g.cvss_score ?? 0,
    render: (g) => <span className="font-mono text-xs font-semibold tabular-nums">{g.cvss_score ?? "—"}</span>,
  },
  {
    key: "sev",
    header: "Sévérité",
    sortValue: (g) => g.severity,
    csv: (g) => g.severity,
    render: (g) => <SeverityBadge severity={g.severity} />,
  },
  {
    key: "devices",
    header: "Actifs concernés",
    sortValue: (g) => g.devices.length,
    csv: (g) => `${g.devices.length} (${g.devices.join("; ")})`,
    render: (g) => (
      <div className="flex flex-wrap items-center gap-1">
        <span className="rounded border border-border bg-muted/60 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-foreground tabular-nums">
          {g.devices.length} actif{g.devices.length > 1 ? "s" : ""}
        </span>
        {g.devices.slice(0, 3).map((d) => (
          <span key={d} className="font-mono text-[11px] text-muted-foreground">
            {d}
          </span>
        ))}
        {g.devices.length > 3 && (
          <span className="text-[11px] text-muted-foreground" title={g.devices.join(", ")}>
            +{g.devices.length - 3}
          </span>
        )}
      </div>
    ),
  },
  {
    key: "sites",
    header: "Sites",
    sortValue: (g) => g.sites.length,
    csv: (g) => g.sites.join("; "),
    render: (g) => (
      <span className="text-xs text-muted-foreground" title={g.sites.join(", ")}>
        {g.sites.length === 0
          ? "—"
          : g.sites.length <= 2
            ? g.sites.join(", ")
            : `${g.sites.slice(0, 2).join(", ")} +${g.sites.length - 2}`}
      </span>
    ),
  },
  {
    key: "occurrences",
    header: "Occurrences",
    align: "right",
    sortValue: (g) => g.occurrences,
    csv: (g) => g.occurrences,
    render: (g) => <span className="font-mono text-xs tabular-nums">{g.occurrences}</span>,
  },
];

export function VulnerabilitesContent() {
  const [data, setData] = useState<CvesResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<ViewMode>("grouped");
  const [severityFilter, setSeverityFilter] = useState<"ALL" | "CRITICAL" | "HIGH">("ALL");
  const [deviceFilter, setDeviceFilter] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [pageSize, setPageSize] = useState<number>(25);

  useEffect(() => {
    apiGet<CvesResponse>("/api/v1/cves?min_cvss=7")
      .then(setData)
      .catch((e) => setError(String(e)));
  }, []);

  const items = data?.items ?? [];

  // Métriques distinctes calculées sur les lignes chargées + totaux API
  const unitStats = useMemo(() => {
    const distinctCveIds = new Set<string>();
    const criticalCveIds = new Set<string>();
    const highCveIds = new Set<string>();
    const distinctDevices = new Set<string>();

    for (const row of items) {
      distinctCveIds.add(row.cve_id);
      distinctDevices.add(row.hostname);
      if ((row.cvss_score ?? 0) >= 9) criticalCveIds.add(row.cve_id);
      else if ((row.cvss_score ?? 0) >= 7) highCveIds.add(row.cve_id);
    }

    return {
      distinctCves: distinctCveIds.size,
      criticalDistinctCves: criticalCveIds.size,
      highDistinctCves: highCveIds.size,
      distinctDevices: distinctDevices.size,
    };
  }, [items]);

  const filteredOccurrences = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((row) => {
      if (deviceFilter && row.hostname !== deviceFilter) return false;
      if (severityFilter === "CRITICAL" && (row.cvss_score ?? 0) < 9) return false;
      if (severityFilter === "HIGH" && ((row.cvss_score ?? 0) < 7 || (row.cvss_score ?? 0) >= 9)) return false;
      if (!q) return true;
      return [row.cve_id, row.hostname, row.site, row.ios_version, row.severity]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q));
    });
  }, [items, deviceFilter, severityFilter, query]);

  const groupedCves = useMemo<GroupedCveRow[]>(() => {
    const map = new Map<
      string,
      {
        cve_id: string;
        cvss_score: number | null;
        severity: Severity;
        advisory_url: string | null;
        description: string | null;
        devices: Set<string>;
        sites: Set<string>;
        occurrences: number;
      }
    >();

    for (const row of filteredOccurrences) {
      const existing = map.get(row.cve_id);
      if (!existing) {
        map.set(row.cve_id, {
          cve_id: row.cve_id,
          cvss_score: row.cvss_score,
          severity: row.severity,
          advisory_url: row.advisory_url,
          description: row.description,
          devices: new Set([row.hostname]),
          sites: new Set(row.site ? [row.site] : []),
          occurrences: 1,
        });
      } else {
        existing.occurrences += 1;
        existing.devices.add(row.hostname);
        if (row.site) existing.sites.add(row.site);
        if ((row.cvss_score ?? -1) > (existing.cvss_score ?? -1)) {
          existing.cvss_score = row.cvss_score;
          existing.severity = row.severity;
        }
        if (!existing.advisory_url && row.advisory_url) existing.advisory_url = row.advisory_url;
      }
    }

    return Array.from(map.values())
      .map((entry) => ({
        cve_id: entry.cve_id,
        cvss_score: entry.cvss_score,
        severity: entry.severity,
        advisory_url: entry.advisory_url,
        description: entry.description,
        devices: Array.from(entry.devices).sort(),
        sites: Array.from(entry.sites).sort(),
        occurrences: entry.occurrences,
      }))
      .sort((a, b) => (b.cvss_score ?? 0) - (a.cvss_score ?? 0) || b.devices.length - a.devices.length);
  }, [filteredOccurrences]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  const isCapped = data.items.length < data.count;

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-5">
        {/* 3 unités explicitement séparées : CVE distinctes · Actifs concernés · Occurrences (CVE × actif) */}
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <KpiCard
            title="CVE distinctes (CVSS ≥ 7)"
            value={unitStats.distinctCves.toLocaleString("fr-FR")}
            hint={`${unitStats.criticalDistinctCves} critiques (≥ 9) · ${unitStats.highDistinctCves} hautes (7–9)${isCapped ? " (sur l'échantillon chargé)" : ""}`}
            icon={ShieldAlert}
            tone={unitStats.criticalDistinctCves > 0 ? "danger" : "warning"}
          />
          <KpiCard
            title="Actifs concernés"
            value={unitStats.distinctDevices.toLocaleString("fr-FR")}
            hint={`Équipements distincts affectés par au moins une CVE (CVSS ≥ 7)`}
            icon={Server}
            tone={unitStats.distinctDevices > 0 ? "warning" : "default"}
          />
          <KpiCard
            title="Occurrences (couples CVE × actif)"
            value={data.count.toLocaleString("fr-FR")}
            hint={`${data.summary.critical.toLocaleString("fr-FR")} critiques (≥ 9) · ${data.summary.high.toLocaleString("fr-FR")} hautes (7–9)`}
            icon={Layers}
            tone={data.summary.critical > 0 ? "danger" : "default"}
          />
        </div>

        {/* Bannière explicite lorsque les résultats chargés sont plafonnés */}
        {isCapped && (
          <div className="flex flex-wrap items-start gap-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-foreground">
            <Info className="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400" />
            <div className="space-y-0.5">
              <p className="font-medium">
                Affichage de {filteredOccurrences.length.toLocaleString("fr-FR")} sur{" "}
                {data.count.toLocaleString("fr-FR")} occurrences CVE-actif (fenêtre API de{" "}
                {data.items.length.toLocaleString("fr-FR")} lignes chargées) — utilisez les filtres ou la pagination.
              </p>
              <p className="text-[11px] text-muted-foreground">
                Passez en vue <strong>« Groupé par CVE distincte »</strong> pour inspecter les{" "}
                {unitStats.distinctCves.toLocaleString("fr-FR")} CVE uniques sans parcourir les lignes répétées par actif.
              </p>
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          {/* Panneau latéral : Équipements les plus exposés (cliquable pour filtrer) */}
          <div className="rounded-xl border border-border bg-card lg:col-span-1">
            <div className="flex items-center justify-between border-b border-border px-4 py-3">
              <div>
                <h3 className="text-sm font-medium">Actifs les plus exposés</h3>
                <p className="text-[11px] text-muted-foreground">
                  Cliquez un équipement pour filtrer ses occurrences
                </p>
              </div>
              {deviceFilter && (
                <button
                  type="button"
                  onClick={() => setDeviceFilter(null)}
                  className="inline-flex items-center gap-1 rounded border border-border bg-muted px-2 py-0.5 text-[11px] text-foreground hover:bg-muted/80"
                >
                  <X className="size-3" />
                  Réinitialiser
                </button>
              )}
            </div>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Actif</TableHead>
                  <TableHead className="text-right">Occurrences (CVE × actif)</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.top_devices.map((d) => {
                  const active = deviceFilter === d.hostname;
                  return (
                    <TableRow
                      key={d.hostname}
                      onClick={() => setDeviceFilter(active ? null : d.hostname)}
                      className={cn(
                        "cursor-pointer transition-colors",
                        active ? "bg-primary/10 font-semibold" : "hover:bg-muted/50"
                      )}
                    >
                      <TableCell className="font-mono text-xs font-medium">{d.hostname}</TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums">{d.count}</TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>

          {/* Table principale avec bascule Groupé par CVE distincte / Par occurrence */}
          <div className="rounded-xl border border-border bg-card lg:col-span-2">
            <div className="space-y-3 border-b border-border px-4 py-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-medium">
                    {viewMode === "grouped"
                      ? "Vulnérabilités groupées par CVE distincte"
                      : "Occurrences détaillées (couples CVE × actif)"}
                  </h3>
                  <p className="text-[11px] text-muted-foreground">
                    {groupedCves.length.toLocaleString("fr-FR")} CVE distincte(s) ·{" "}
                    {filteredOccurrences.length.toLocaleString("fr-FR")} occurrence(s) filtrée(s)
                    {isCapped ? ` sur ${data.count.toLocaleString("fr-FR")} au total` : ""}
                    {deviceFilter ? ` · Actif : ${deviceFilter}` : ""}
                  </p>
                </div>

                {/* Bascule de vue */}
                <div className="flex items-center rounded-md border border-border bg-muted/40 p-0.5">
                  <button
                    type="button"
                    onClick={() => setViewMode("grouped")}
                    className={cn(
                      "inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors",
                      viewMode === "grouped"
                        ? "bg-primary text-primary-foreground shadow-xs"
                        : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    <Layers className="size-3.5" />
                    Groupé par CVE ({groupedCves.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setViewMode("occurrences")}
                    className={cn(
                      "inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors",
                      viewMode === "occurrences"
                        ? "bg-primary text-primary-foreground shadow-xs"
                        : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    <List className="size-3.5" />
                    Par occurrence ({filteredOccurrences.length})
                  </button>
                </div>
              </div>

              {/* Filtres rapides + taille de page */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-1">
                    {(
                      [
                        ["ALL", "Toutes"],
                        ["CRITICAL", "Critiques (≥ 9)"],
                        ["HIGH", "Hautes (7–9)"],
                      ] as const
                    ).map(([k, label]) => (
                      <button
                        key={k}
                        type="button"
                        onClick={() => setSeverityFilter(k)}
                        className={cn(
                          "rounded-md border px-2 py-1 text-xs font-medium transition-colors",
                          severityFilter === k
                            ? "border-primary bg-primary/10 text-primary"
                            : "border-border bg-background text-muted-foreground hover:text-foreground"
                        )}
                      >
                        {label}
                      </button>
                    ))}
                  </div>

                  <div className="relative w-56">
                    <Search className="pointer-events-none absolute left-2.5 top-2 size-3.5 text-muted-foreground" />
                    <Input
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      placeholder="Filtrer CVE, actif, site, IOS…"
                      className="h-7 pl-8 text-xs"
                    />
                  </div>
                </div>

                <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                  <span>Par page :</span>
                  <select
                    aria-label="Nombre de lignes par page"
                    value={pageSize}
                    onChange={(e) => setPageSize(Number(e.target.value))}
                    className="rounded-md border border-border bg-card px-2 py-0.5 text-xs font-medium text-foreground"
                  >
                    <option value={25}>25</option>
                    <option value={50}>50</option>
                    <option value={100}>100</option>
                  </select>
                </div>
              </div>
            </div>

            {viewMode === "grouped" ? (
              <DataTable<GroupedCveRow>
                key={`grouped-${pageSize}`}
                rows={groupedCves}
                rowKey={(g) => g.cve_id}
                csvName="naica-cves-distinctes"
                columns={GROUPED_COLUMNS}
                pageSize={pageSize}
              />
            ) : (
              <DataTable<CveRow>
                key={`occ-${pageSize}`}
                rows={filteredOccurrences}
                rowKey={(c) => c.id}
                csvName="naica-cves-occurrences"
                columns={OCCURRENCE_COLUMNS}
                pageSize={pageSize}
              />
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import {
  ShieldAlert,
  ShieldCheck,
  Server,
  AlertTriangle,
  RefreshCw,
  Search,
  CheckCircle2,
  Copy,
  Check,
  Radio,
  Layers,
  MapPin,
  Flame,
  ArrowRightLeft,
  Terminal,
  Activity,
  Cpu,
} from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import {
  type DhcpFullStatusResponse,
  type DhcpLease,
  type DhcpScope,
  type DhcpSwitchAudit,
} from "@/lib/api";
import { KpiCard } from "./kpi-card";
import { DataTable, type Column } from "./data-table";
import { Input } from "@/components/ui/input";
import { Loading, ErrorBox } from "./bits";
import { cn } from "@/lib/utils";

interface DhcpTrackerProps {
  selectedSite: string | null;
}

type DhcpTab = "leases" | "scopes" | "conflicts" | "security";

export function DhcpTracker({ selectedSite }: DhcpTrackerProps) {
  const { data, error, refresh } = useApiGet<DhcpFullStatusResponse>("/api/v1/ipam/dhcp");
  const [activeTab, setActiveTab] = useState<DhcpTab>("leases");
  const [searchQuery, setSearchQuery] = useState("");
  const [leaseTypeFilter, setLeaseTypeFilter] = useState<string | null>(null);
  const [selectedAuditSwitch, setSelectedAuditSwitch] = useState<DhcpSwitchAudit | null>(null);
  const [copiedCli, setCopiedCli] = useState(false);
  const [isRescanning, setIsRescanning] = useState(false);

  // Filtered scopes by site
  const filteredScopes = useMemo(() => {
    if (!data?.scopes) return [];
    if (!selectedSite) return data.scopes;
    return data.scopes.filter(
      (s) => s.site.toLowerCase() === selectedSite.toLowerCase()
    );
  }, [data?.scopes, selectedSite]);

  // Filtered leases by site, type, and search query
  const filteredLeases = useMemo(() => {
    if (!data?.leases) return [];
    const q = searchQuery.trim().toLowerCase();
    return data.leases.filter((l) => {
      if (selectedSite && l.site.toLowerCase() !== selectedSite.toLowerCase()) {
        return false;
      }
      if (leaseTypeFilter && l.lease_type !== leaseTypeFilter) {
        return false;
      }
      if (!q) return true;
      return [
        l.ip,
        l.mac,
        l.hostname,
        l.device,
        l.port,
        l.vlan,
        l.vendor,
        l.scope_interface,
        l.server_ip,
      ]
        .filter(Boolean)
        .some((val) => String(val).toLowerCase().includes(q));
    });
  }, [data?.leases, selectedSite, leaseTypeFilter, searchQuery]);

  // Filtered switch audits by site
  const filteredSwitchAudits = useMemo(() => {
    if (!data?.security_audit?.switch_audits) return [];
    if (!selectedSite) return data.security_audit.switch_audits;
    return data.security_audit.switch_audits.filter(
      (s) => s.site.toLowerCase() === selectedSite.toLowerCase()
    );
  }, [data?.security_audit?.switch_audits, selectedSite]);

  const handleRescan = async () => {
    setIsRescanning(true);
    try {
      await fetch("/api/v1/ipam/dhcp/rescan", { method: "POST" });
      if (refresh) await refresh();
    } catch (err) {
      console.error("Rescan failed", err);
    } finally {
      setIsRescanning(false);
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedCli(true);
    setTimeout(() => setCopiedCli(false), 2000);
  };

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  const { summary, security_audit, conflicts } = data;

  // Colonnes pour la table des baux
  const LEASE_COLUMNS: Column<DhcpLease>[] = [
    {
      key: "ip",
      header: "Adresse IP",
      sortValue: (l) => l.ip,
      csv: (l) => l.ip,
      render: (l) => (
        <span className="font-mono font-semibold text-foreground">{l.ip}</span>
      ),
    },
    {
      key: "mac",
      header: "Adresse MAC",
      sortValue: (l) => l.mac,
      csv: (l) => l.mac,
      render: (l) => (
        <span className="font-mono text-xs text-muted-foreground">{l.mac}</span>
      ),
    },
    {
      key: "hostname",
      header: "Hôte / Équipement",
      sortValue: (l) => l.hostname,
      csv: (l) => l.hostname,
      render: (l) => (
        <div className="flex flex-col">
          <span className="text-xs font-medium text-foreground">{l.hostname}</span>
          <span className="text-[11px] text-muted-foreground">{l.vendor}</span>
        </div>
      ),
    },
    {
      key: "lease_type",
      header: "Type d'allocation",
      sortValue: (l) => l.lease_type,
      csv: (l) => l.lease_type,
      render: (l) => (
        <span
          title={l.lease_type}
          className={cn(
            "inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-semibold",
            l.lease_type === "DYNAMIC"
              ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20"
              : "bg-blue-500/10 text-blue-600 dark:text-blue-400 border border-blue-500/20"
          )}
        >
          {l.lease_type === "DYNAMIC" ? "DHCP dynamique" : "Statique / fixe"}
        </span>
      ),
    },
    {
      key: "site",
      header: "Site",
      sortValue: (l) => l.site,
      csv: (l) => l.site,
      render: (l) => (
        <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
          <MapPin className="size-3 text-primary" />
          {l.site}
        </span>
      ),
    },
    {
      key: "location",
      header: "Switch · Port · VLAN",
      sortValue: (l) => `${l.device}:${l.port}`,
      csv: (l) => `${l.device} ${l.port} VLAN ${l.vlan}`,
      render: (l) => (
        <div className="flex flex-col text-xs font-mono">
          <span className="font-medium text-foreground">{l.device}</span>
          <span className="text-muted-foreground">
            {l.port} · VLAN {l.vlan}
          </span>
        </div>
      ),
    },
    {
      key: "scope_interface",
      header: "Passerelle / Interface",
      sortValue: (l) => l.scope_interface,
      csv: (l) => `${l.server_ip} (${l.scope_interface})`,
      render: (l) => (
        <span className="text-xs text-muted-foreground font-mono">
          {l.scope_interface}
          {l.server_ip !== "—" && ` (${l.server_ip})`}
        </span>
      ),
    },
    {
      key: "churn",
      header: "Réattributions fréquentes",
      sortValue: (l) => l.churn_count,
      csv: (l) => String(l.churn_count),
      render: (l) =>
        l.churn_count > 0 ? (
          <span
            title="Flapping (Churn)"
            className="inline-flex items-center gap-1 rounded bg-amber-500/10 px-1.5 py-0.5 text-xs font-bold text-amber-600 dark:text-amber-400"
          >
            <ArrowRightLeft className="size-3" />
            {l.churn_count} réattribution{l.churn_count > 1 ? "s" : ""}
          </span>
        ) : (
          <span className="text-xs text-muted-foreground/60">0</span>
        ),
    },
    {
      key: "status",
      header: "Statut",
      sortValue: (l) => l.status,
      csv: (l) => l.status,
      render: (l) => (
        <span
          title={l.status}
          className={cn(
            "rounded-md px-2 py-0.5 text-xs font-semibold",
            l.status === "ACTIVE"
              ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
              : "bg-red-500/15 text-red-600 dark:text-red-400"
          )}
        >
          {l.status === "ACTIVE" ? "Actif" : "En conflit"}
        </span>
      ),
    },
  ];

  // Colonnes pour la table des Scopes
  const SCOPE_COLUMNS: Column<DhcpScope>[] = [
    {
      key: "site",
      header: "Site",
      sortValue: (s) => s.site,
      csv: (s) => s.site,
      render: (s) => (
        <span className="font-medium text-foreground">{s.site}</span>
      ),
    },
    {
      key: "server",
      header: "Serveur FortiGate",
      sortValue: (s) => s.server_hostname,
      csv: (s) => s.server_hostname,
      render: (s) => (
        <div className="flex flex-col">
          <span className="font-mono text-xs font-semibold text-foreground">
            {s.server_hostname}
          </span>
          <span className="text-[11px] text-muted-foreground font-mono">
            {s.interface}
          </span>
        </div>
      ),
    },
    {
      key: "router",
      header: "Passerelle (Default GW)",
      sortValue: (s) => s.default_router,
      csv: (s) => s.default_router,
      render: (s) => (
        <span className="font-mono text-xs font-medium text-foreground">
          {s.default_router}
        </span>
      ),
    },
    {
      key: "ranges",
      header: "Plage DHCP dynamique",
      sortValue: (s) => s.ranges.join(", "),
      csv: (s) => s.ranges.join(" ; "),
      render: (s) => (
        <div className="flex flex-wrap gap-1">
          {s.ranges.map((r, i) => (
            <span
              key={i}
              className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground"
            >
              {r}
            </span>
          ))}
        </div>
      ),
    },
    {
      key: "capacity",
      header: "Capacité",
      sortValue: (s) => s.total_dynamic_capacity,
      csv: (s) => String(s.total_dynamic_capacity),
      render: (s) => (
        <span className="font-mono text-xs font-semibold text-foreground">
          {s.total_dynamic_capacity} adresses
        </span>
      ),
    },
    {
      key: "active",
      header: "Baux actifs",
      sortValue: (s) => s.active_leases_count,
      csv: (s) => String(s.active_leases_count),
      render: (s) => (
        <span className="font-mono text-xs text-foreground">
          {s.active_leases_count}
        </span>
      ),
    },
    {
      key: "utilization",
      header: "Occupation",
      sortValue: (s) => s.utilization_pct,
      csv: (s) => `${s.utilization_pct}%`,
      render: (s) => (
        <div className="flex items-center gap-2">
          <div className="h-2 w-20 rounded-full bg-muted overflow-hidden">
            <div
              className={cn(
                "h-full rounded-full transition-all",
                s.utilization_pct > 85
                  ? "bg-red-500"
                  : s.utilization_pct > 65
                  ? "bg-amber-500"
                  : "bg-emerald-500"
              )}
              style={{ width: `${Math.min(s.utilization_pct, 100)}%` }}
            />
          </div>
          <span className="font-mono text-xs text-muted-foreground">
            {s.utilization_pct}%
          </span>
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      {/* KPI Cards DHCP */}
      <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
        <KpiCard
          title="Scopes DHCP déclarés"
          value={summary.total_scopes}
          icon={Server}
          hint="Sur l'ensemble des FortiGate"
        />
        <KpiCard
          title="Baux DHCP dynamiques"
          value={summary.dynamic_leases}
          icon={Activity}
          tone="default"
          hint={`Sur ${summary.total_leases} adresses suivies`}
        />
        <KpiCard
          title="Conflits d'IP actifs"
          value={summary.active_conflicts}
          icon={AlertTriangle}
          tone={summary.active_conflicts > 0 ? "danger" : "success"}
          hint={summary.active_conflicts > 0 ? "IP réclamées par 2+ MAC" : "Aucun conflit ARP"}
        />
        <KpiCard
          title="Switchs non protégés"
          value={summary.unprotected_switches}
          icon={ShieldAlert}
          tone="warning"
          hint="DHCP Snooping désactivé"
        />
        <KpiCard
          title="Conformité DHCP Snooping"
          value={`${summary.snooping_compliance_pct}%`}
          icon={ShieldCheck}
          tone={summary.snooping_compliance_pct === 100 ? "success" : "warning"}
          hint="Protection serveurs DHCP non autorisés (rogue)"
        />
      </div>

      {/* Barre d'action et sous-onglets */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border-b border-border pb-3">
        <div className="flex flex-wrap items-center gap-2">
          {[
            { id: "leases", label: "Baux DHCP actifs", count: filteredLeases.length },
            { id: "scopes", label: "Scopes & plages dynamiques", count: filteredScopes.length },
            { id: "conflicts", label: "Conflits d'IP & réattributions fréquentes", count: conflicts.duplicate_ips_count + conflicts.high_churn_count },
            { id: "security", label: "Posture switchs & serveurs DHCP non autorisés (rogue)", count: filteredSwitchAudits.length },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id as DhcpTab)}
              className={cn(
                "inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-semibold transition-all",
                activeTab === tab.id
                  ? "bg-primary text-primary-foreground shadow-sm"
                  : "bg-muted/40 text-muted-foreground hover:bg-muted hover:text-foreground"
              )}
            >
              <span>{tab.label}</span>
              <span
                className={cn(
                  "rounded-full px-1.5 py-0.2 text-[10px]",
                  activeTab === tab.id
                    ? "bg-primary-foreground/20 text-primary-foreground"
                    : "bg-muted-foreground/20 text-muted-foreground"
                )}
              >
                {tab.count}
              </span>
            </button>
          ))}
        </div>

        <button
          onClick={handleRescan}
          disabled={isRescanning}
          className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-card px-3 py-1.5 text-xs font-medium text-foreground hover:bg-muted disabled:opacity-50 self-start sm:self-auto"
        >
          <RefreshCw className={cn("size-3.5", isRescanning && "animate-spin")} />
          <span>{isRescanning ? "Recalcul en cours..." : "Actualiser les baux"}</span>
        </button>
      </div>

      {/* ONGLET 1 : BAUX EN DIRECT */}
      {activeTab === "leases" && (
        <div className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="relative flex-1 max-w-md">
              <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                placeholder="Rechercher par IP, MAC, hôte, constructeur, switch, port..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-9 h-9 text-xs"
              />
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs text-muted-foreground">Filtre :</span>
              <button
                onClick={() => setLeaseTypeFilter(null)}
                className={cn(
                  "rounded-md px-2.5 py-1 text-xs font-medium transition-colors",
                  leaseTypeFilter === null
                    ? "bg-primary text-primary-foreground"
                    : "bg-muted text-muted-foreground hover:text-foreground"
                )}
              >
                Tous ({data.leases.length})
              </button>
              <button
                onClick={() => setLeaseTypeFilter("DYNAMIC")}
                className={cn(
                  "rounded-md px-2.5 py-1 text-xs font-medium transition-colors",
                  leaseTypeFilter === "DYNAMIC"
                    ? "bg-emerald-600 text-white"
                    : "bg-muted text-muted-foreground hover:text-foreground"
                )}
              >
                DHCP dynamique ({summary.dynamic_leases})
              </button>
              <button
                onClick={() => setLeaseTypeFilter("STATIC_IN_SUBNET")}
                className={cn(
                  "rounded-md px-2.5 py-1 text-xs font-medium transition-colors",
                  leaseTypeFilter === "STATIC_IN_SUBNET"
                    ? "bg-blue-600 text-white"
                    : "bg-muted text-muted-foreground hover:text-foreground"
                )}
              >
                Statique ({summary.static_allocations})
              </button>
            </div>
          </div>

          <DataTable<DhcpLease>
            columns={LEASE_COLUMNS}
            rows={filteredLeases}
            rowKey={(l, i) => `${l.ip}-${i}`}
            pageSize={15}
            csvName="baux_dhcp_naica"
          />
        </div>
      )}

      {/* ONGLET 2 : SCOPES & PLAGES */}
      {activeTab === "scopes" && (
        <div className="space-y-4">
          <div className="rounded-lg border border-border bg-card p-4">
            <h3 className="text-sm font-semibold text-foreground">
              Étendues DHCP actives sur les passerelles FortiGate
            </h3>
            <p className="text-xs text-muted-foreground">
              Les FortiGates centralisent la distribution DHCP des sites CFAO. Le tableau ci-dessous indique
              la plage dynamique assignée, la capacité et le nombre de baux actuellement observés.
            </p>
          </div>
          <DataTable<DhcpScope>
            columns={SCOPE_COLUMNS}
            rows={filteredScopes}
            rowKey={(s, i) => `${s.id}-${i}`}
            pageSize={10}
            csvName="scopes_dhcp_fortigate"
          />
        </div>
      )}

      {/* ONGLET 3 : CONFLITS D'IP & FLAPPING */}
      {activeTab === "conflicts" && (
        <div className="space-y-6">
          {/* Conflits d'IP dupliquées */}
          <div className="rounded-xl border border-border bg-card p-5 shadow-sm space-y-4">
            <div className="flex items-center gap-2">
              <AlertTriangle className="size-5 text-red-500" />
              <div>
                <h3 className="text-base font-semibold text-foreground">
                  Conflits d&apos;IP dupliquées (collision ARP)
                </h3>
                <p className="text-xs text-muted-foreground">
                  Une même adresse IP revendiquée par plusieurs adresses MAC distinctes sur le réseau.
                </p>
              </div>
            </div>

            {conflicts.duplicate_ips.length === 0 ? (
              <div className="flex items-center gap-2 rounded-lg border border-emerald-500/20 bg-emerald-500/10 p-4 text-xs font-medium text-emerald-600 dark:text-emerald-400">
                <CheckCircle2 className="size-4" />
                Aucun conflit d&apos;IP dupliquée détecté sur le périmètre scanné.
              </div>
            ) : (
              <div className="grid gap-3">
                {conflicts.duplicate_ips.map((c, idx) => (
                  <div
                    key={idx}
                    className="rounded-lg border border-red-500/30 bg-red-500/5 p-4 space-y-3"
                  >
                    <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
                      <div className="flex items-center gap-2">
                        <span className="rounded bg-red-600 px-2 py-0.5 font-mono text-xs font-bold text-white">
                          CONFLIT : {c.ip}
                        </span>
                        <span className="text-xs font-semibold text-foreground">
                          {c.mac_count} cartes réseau en collision
                        </span>
                      </div>
                      <span className="text-xs font-medium text-red-600 dark:text-red-400">
                        {c.severity}
                      </span>
                    </div>

                    <div className="grid gap-2 sm:grid-cols-2">
                      {c.hosts.map((h, hIdx) => (
                        <div
                          key={hIdx}
                          className="rounded border border-border bg-card/60 p-2.5 text-xs font-mono space-y-1"
                        >
                          <div className="font-semibold text-foreground">
                            MAC : {h.mac}
                          </div>
                          <div className="text-muted-foreground">
                            Hôte : {h.name || h.vendor_short || "Inconnu"}
                          </div>
                          <div className="text-muted-foreground">
                            Emplacement : {h.device} ({h.port}) · VLAN {h.vlan}
                          </div>
                        </div>
                      ))}
                    </div>

                    <p className="text-xs text-muted-foreground bg-muted/40 p-2 rounded border border-border/40">
                      <strong>Recommandation NAICA :</strong> {c.recommendation}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Flapping d'adresses IP (Churn) */}
          <div className="rounded-xl border border-border bg-card p-5 shadow-sm space-y-4">
            <div className="flex items-center gap-2">
              <ArrowRightLeft className="size-5 text-amber-500" />
              <div>
                <h3 className="text-base font-semibold text-foreground">
                  Instabilité &amp; réattributions fréquentes d&apos;adresses IP
                </h3>
                <p className="text-xs text-muted-foreground">
                  Adresses IP ayant changé de MAC à plusieurs reprises. Indique un bail trop court, un conflit non résolu ou une machine débranchée/rebranchée avec un dongle USB.
                </p>
              </div>
            </div>

            {conflicts.high_churn_leases.length === 0 ? (
              <div className="flex items-center gap-2 rounded-lg border border-border bg-muted/20 p-4 text-xs text-muted-foreground">
                <CheckCircle2 className="size-4 text-emerald-500" />
                Aucun flapping anormal d&apos;IP observé.
              </div>
            ) : (
              <div className="grid gap-2">
                {conflicts.high_churn_leases.map((ch, idx) => (
                  <div
                    key={idx}
                    className="flex flex-col gap-2 rounded-lg border border-border bg-card p-3 sm:flex-row sm:items-center sm:justify-between text-xs"
                  >
                    <div className="flex items-center gap-3">
                      <span className="font-mono font-bold text-foreground">
                        {ch.ip}
                      </span>
                      <span className="text-muted-foreground font-mono">
                        {ch.mac}
                      </span>
                      <span className="rounded bg-muted px-1.5 py-0.5 text-[11px]">
                        {ch.device} ({ch.port})
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="rounded bg-amber-500/10 px-2 py-0.5 font-semibold text-amber-600 dark:text-amber-400">
                        {ch.churn_count} changements de MAC
                      </span>
                      <span className="text-muted-foreground text-[11px]">
                        Dernier vu : {ch.last_seen}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ONGLET 4 : SÉCURITÉ SWITCHS & ROGUE DHCP */}
      {activeTab === "security" && (
        <div className="space-y-6">
          {/* Passerelles officielles observées */}
          <div className="rounded-xl border border-border bg-card p-5 shadow-sm space-y-3">
            <h3 className="text-sm font-semibold text-foreground flex items-center gap-2">
              <ShieldCheck className="size-4 text-emerald-500" />
              Passerelles FortiGate &amp; serveurs DHCP légitimes observés
            </h3>
            <p className="text-xs text-muted-foreground">
              Adresses MAC et ports d&apos;attachement certifiés conformes (OUI constructeur Fortinet validé sans usurpation) :
            </p>
            <div className="grid gap-2 sm:grid-cols-2 md:grid-cols-3">
              {security_audit.legitimate_gateways_observed.map((gw, idx) => (
                <div
                  key={idx}
                  className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3 text-xs font-mono space-y-1"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-foreground">{gw.ip}</span>
                    <span className="text-[10px] bg-emerald-500/20 text-emerald-600 dark:text-emerald-400 px-1.5 py-0.2 rounded font-sans">
                      LÉGITIME
                    </span>
                  </div>
                  <div className="text-muted-foreground">MAC : {gw.mac}</div>
                  <div className="text-muted-foreground">
                    Attachement : {gw.connected_on_device} ({gw.connected_on_port})
                  </div>
                  <div className="text-[11px] text-foreground font-sans">
                    Serveur : {gw.server_hostname} ({gw.site})
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Renvoi centralisé vers Sécurité des ports (L2) — évite tout doublon */}
          <div className="rounded-xl border border-border bg-card p-5 shadow-sm flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="space-y-1">
              <h3 className="text-sm font-semibold text-foreground flex items-center gap-2">
                <Terminal className="size-4 text-primary" />
                Audit DHCP Snooping &amp; durcissement des switchs ({summary.unprotected_switches} switchs non protégés)
              </h3>
              <p className="text-xs text-muted-foreground">
                L&apos;audit complet de sécurité des ports L2 (DHCP Snooping, Port-Security, BPDU Guard, Storm-Control, 802.1X) et les scripts de durcissement Cisco sont centralisés dans l&apos;écran dédié.
              </p>
            </div>
            <Link
              href="/securite-l2"
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-primary px-3.5 py-2 text-xs font-semibold text-primary-foreground hover:bg-primary/90"
            >
              Ouvrir Sécurité des ports (L2) →
            </Link>
          </div>
        </div>
      )}
    </div>
  );
}

"use client";

import { useMemo, useState } from "react";
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Link2,
  Network,
  PlusCircle,
  RefreshCw,
  Server,
  ServerOff,
  ShieldCheck,
} from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import { apiPost } from "@/lib/api";
import { KpiCard } from "./kpi-card";
import { DataTable, type Column } from "./data-table";
import { Loading, ErrorBox } from "./bits";
import { cn } from "@/lib/utils";

// ---------------------------------------------------------------------------
// Interfaces TypeScript locales
// ---------------------------------------------------------------------------

interface ServerNicItem {
  ip: string | null;
  mac: string | null;
  vendor: string | null;
  switch: string | null;
  port: string | null;
  vlan: string | null;
  in_inventory: boolean;
  role: string | null;
}

interface MultiNicCluster {
  cluster_id: string;
  primary_hostname: string;
  primary_ip: string | null;
  site: string | null;
  detection_reason:
    | "CONSECUTIVE_MAC_DUAL_PORT"
    | "SAME_IP_MULTI_MAC_TEAMING"
    | "MANUAL_BINDING"
    | string;
  redundant_switches: boolean;
  nics: ServerNicItem[];
  confirmed: boolean;
}

interface UnregisteredServerCandidate {
  ip: string;
  mac: string | null;
  suggested_hostname: string;
  name: string | null;
  vendor: string | null;
  switch: string | null;
  port: string | null;
  vlan: string | null;
  site: string | null;
  type: string | null;
  related_server: string | null;
  reasons: string[];
  reason: string;
}

interface StaleServerItem {
  id: number;
  hostname: string;
  ip: string | null;
  site: string | null;
  role: string | null;
  is_online: boolean;
  arp_seen: boolean;
  last_ping: string | null;
  last_seen: string | null;
  note: string | null;
  recommendation: string;
}

interface ActiveServerItem {
  id: number;
  hostname: string;
  ip: string | null;
  site: string | null;
  role: string | null;
  is_online: boolean | null;
  snmp_enabled: boolean;
  arp_seen: boolean;
  mac: string | null;
  switch: string | null;
  port: string | null;
  vlan: string | null;
  last_ping: string | null;
}

interface InventoryCorrectionOverview {
  generated_at: string;
  multi_nic_clusters: MultiNicCluster[];
  unregistered_server_candidates: UnregisteredServerCandidate[];
  stale_or_offline_servers: StaleServerItem[];
  active_servers: ActiveServerItem[];
  summary: {
    active_servers: number;
    stale_servers: number;
    multi_nic_clusters: number;
    unregistered_candidates: number;
    confirmed_clusters: number;
    redundant_clusters: number;
  };
}

interface PromoteFormState {
  hostname: string;
  site: string;
  snmp_enabled: boolean;
  snmp_community: string;
}

type TabKey = "multi-nic" | "unregistered" | "stale";

// ---------------------------------------------------------------------------
// Helpers d'affichage
// ---------------------------------------------------------------------------

function detectionReasonLabel(reason: string): string {
  switch (reason) {
    case "CONSECUTIVE_MAC_DUAL_PORT":
      return "MACs consécutives (Dual-Port)";
    case "SAME_IP_MULTI_MAC_TEAMING":
      return "NIC Teaming (Même IP / Multi-MAC)";
    case "MANUAL_BINDING":
      return "Association manuelle";
    default:
      return reason;
  }
}

function detectionReasonBadgeClass(reason: string): string {
  switch (reason) {
    case "SAME_IP_MULTI_MAC_TEAMING":
      return "border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-400";
    case "CONSECUTIVE_MAC_DUAL_PORT":
      return "border-purple-500/30 bg-purple-500/10 text-purple-700 dark:text-purple-400";
    default:
      return "border-border bg-muted text-muted-foreground";
  }
}

// ---------------------------------------------------------------------------
// Composant principal
// ---------------------------------------------------------------------------

export function InventoryCorrectionView() {
  const { data, error, loading, refresh } = useApiGet<InventoryCorrectionOverview>(
    "/api/v1/inventory-correction/overview"
  );

  const [tab, setTab] = useState<TabKey>("multi-nic");
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ tone: "ok" | "err"; text: string } | null>(null);
  const [promoteForms, setPromoteForms] = useState<Record<string, PromoteFormState>>({});
  const [retireReasons, setRetireReasons] = useState<Record<number, string>>({});

  function getFormFor(cand: UnregisteredServerCandidate): PromoteFormState {
    return (
      promoteForms[cand.ip] ?? {
        hostname: cand.suggested_hostname || `SRV-${cand.ip.split(".").pop()}`,
        site: cand.site || "Bonaberi",
        snmp_enabled: true,
        snmp_community: "",
      }
    );
  }

  function updateForm(cand: UnregisteredServerCandidate, patch: Partial<PromoteFormState>) {
    setPromoteForms((prev) => ({
      ...prev,
      [cand.ip]: { ...getFormFor(cand), ...patch },
    }));
  }

  async function handleConfirmCluster(cluster: MultiNicCluster) {
    const key = `link:${cluster.cluster_id}`;
    setBusyKey(key);
    setFeedback(null);
    try {
      await apiPost("/api/v1/inventory-correction/link-nics", {
        server_hostname: cluster.primary_hostname,
        primary_ip: cluster.primary_ip,
        nics: cluster.nics.map((n) => ({
          ip: n.ip,
          mac: n.mac,
          vendor: n.vendor,
          switch: n.switch,
          port: n.port,
          vlan: n.vlan,
          detected_via: cluster.detection_reason,
        })),
      });
      setFeedback({
        tone: "ok",
        text: `Association Multi-NIC confirmée pour ${cluster.primary_hostname} (${cluster.nics.length} interfaces).`,
      });
      await refresh(true);
    } catch (e) {
      setFeedback({
        tone: "err",
        text: `Impossible de confirmer l'association pour ${cluster.primary_hostname} : ${String(e)}`,
      });
    } finally {
      setBusyKey(null);
    }
  }

  async function handlePromoteCandidate(cand: UnregisteredServerCandidate) {
    const form = getFormFor(cand);
    const key = `promote:${cand.ip}`;
    setBusyKey(key);
    setFeedback(null);
    try {
      await apiPost("/api/v1/inventory-correction/promote-server", {
        ip: cand.ip,
        hostname: form.hostname.trim(),
        site: form.site.trim() || "Bonaberi",
        snmp_enabled: form.snmp_enabled,
        snmp_community: form.snmp_community.trim() || null,
        note: `Promu depuis IPAM (${cand.reason})`,
      });
      setFeedback({
        tone: "ok",
        text: `Hôte ${cand.ip} ajouté à l'inventaire comme serveur « ${form.hostname.trim()} »${form.snmp_enabled ? " (+ SNMP)" : ""}.`,
      });
      await refresh(true);
    } catch (e) {
      setFeedback({
        tone: "err",
        text: `Erreur lors de l'ajout de ${cand.ip} : ${String(e)}`,
      });
    } finally {
      setBusyKey(null);
    }
  }

  async function handleRetireServer(srv: StaleServerItem) {
    const key = `retire:${srv.id}`;
    setBusyKey(key);
    setFeedback(null);
    try {
      const reason = (retireReasons[srv.id] || "Retiré de l'inventaire actif").trim();
      await apiPost("/api/v1/inventory-correction/retire-device", {
        device_id: srv.id,
        reason,
      });
      setFeedback({
        tone: "ok",
        text: `Serveur « ${srv.hostname} » archivé (role=retired). Historique conservé.`,
      });
      await refresh(true);
    } catch (e) {
      setFeedback({
        tone: "err",
        text: `Impossible d'archiver ${srv.hostname} : ${String(e)}`,
      });
    } finally {
      setBusyKey(null);
    }
  }

  const nicColumns = useMemo<Column<ServerNicItem>[]>(
    () => [
      {
        key: "ip",
        header: "IP",
        sortValue: (r) => r.ip ?? "",
        render: (r) => <span className="font-mono text-xs">{r.ip || "—"}</span>,
      },
      {
        key: "mac",
        header: "Adresse MAC",
        sortValue: (r) => r.mac ?? "",
        render: (r) => <span className="font-mono text-xs">{r.mac || "—"}</span>,
      },
      {
        key: "switch",
        header: "Switch / Port",
        sortValue: (r) => `${r.switch ?? ""} ${r.port ?? ""}`,
        render: (r) => (
          <span className="text-xs">
            <span className="font-medium">{r.switch || "—"}</span>
            {r.port ? <span className="ml-1 font-mono text-muted-foreground">{r.port}</span> : null}
          </span>
        ),
      },
      {
        key: "vlan",
        header: "VLAN",
        sortValue: (r) => r.vlan ?? "",
        render: (r) => <span className="font-mono text-xs">{r.vlan || "—"}</span>,
      },
      {
        key: "vendor",
        header: "Constructeur",
        sortValue: (r) => r.vendor ?? "",
        render: (r) => <span className="text-xs text-muted-foreground">{r.vendor || "—"}</span>,
      },
      {
        key: "in_inventory",
        header: "Inventaire",
        sortValue: (r) => (r.in_inventory ? 1 : 0),
        render: (r) =>
          r.in_inventory ? (
            <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
              <CheckCircle2 className="size-3" /> {r.role || "Inventorié"}
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-800 dark:text-amber-400">
              <AlertTriangle className="size-3" /> Hors inventaire
            </span>
          ),
      },
    ],
    []
  );

  const staleColumns = useMemo<Column<StaleServerItem>[]>(
    () => [
      {
        key: "hostname",
        header: "Serveur",
        sortValue: (r) => r.hostname,
        csv: (r) => r.hostname,
        render: (r) => (
          <div>
            <div className="font-medium">{r.hostname}</div>
            <div className="text-[11px] text-muted-foreground">{r.site || "Site non défini"}</div>
          </div>
        ),
      },
      {
        key: "ip",
        header: "Adresse IP",
        sortValue: (r) => r.ip ?? "",
        csv: (r) => r.ip ?? "",
        render: (r) => <span className="font-mono text-xs">{r.ip || "—"}</span>,
      },
      {
        key: "status",
        header: "État réseau",
        sortValue: () => 0,
        render: () => (
          <span className="inline-flex items-center gap-1 rounded-full border border-red-500/30 bg-red-500/10 px-2 py-0.5 text-[11px] font-medium text-red-700 dark:text-red-400">
            <ServerOff className="size-3" /> Hors ligne · Aucun ARP/MAC
          </span>
        ),
      },
      {
        key: "recommendation",
        header: "Recommandation",
        sortValue: (r) => r.recommendation,
        render: (r) => <p className="max-w-md text-xs text-muted-foreground">{r.recommendation}</p>,
      },
      {
        key: "action",
        header: "Action",
        align: "right",
        render: (r) => {
          const isBusy = busyKey === `retire:${r.id}`;
          return (
            <div className="flex items-center justify-end gap-2">
              <input
                type="text"
                value={retireReasons[r.id] ?? ""}
                onChange={(e) =>
                  setRetireReasons((prev) => ({ ...prev, [r.id]: e.target.value }))
                }
                placeholder="Motif (optionnel)"
                className="w-40 rounded-md border border-border bg-background px-2 py-1 text-xs"
              />
              <button
                type="button"
                disabled={isBusy}
                onClick={() => handleRetireServer(r)}
                className="inline-flex items-center gap-1.5 rounded-md border border-red-500/40 bg-red-500/10 px-2.5 py-1 text-xs font-medium text-red-700 hover:bg-red-500/20 disabled:opacity-50 dark:text-red-300"
              >
                <Archive className="size-3.5" />
                {isBusy ? "Décommissionnement…" : "Décommissionner"}
              </button>
            </div>
          );
        },
      },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [busyKey, retireReasons]
  );

  if (loading && !data) {
    return <Loading label="Analyse de l'hygiène d'inventaire et détection Multi-NIC…" />;
  }
  if (error && !data) {
    return <ErrorBox error={error} onRetry={() => refresh(true)} />;
  }
  if (!data) {
    return null;
  }

  const { summary, multi_nic_clusters, unregistered_server_candidates, stale_or_offline_servers } =
    data;

  return (
    <div className="space-y-6">
      {/* Barre d'actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">
            Correction d&apos;Inventaire &amp; Serveurs Multi-NIC
          </h2>
          <p className="text-xs text-muted-foreground">
            Détection automatique des interfaces redondantes, serveurs hors inventaire et machines
            inactives à nettoyer.
          </p>
        </div>
        <button
          type="button"
          onClick={() => refresh(true)}
          className="inline-flex items-center gap-1.5 rounded-md border border-border bg-card px-3 py-1.5 text-xs font-medium hover:bg-muted"
        >
          <RefreshCw className="size-3.5" /> Actualiser
        </button>
      </div>

      {/* Bandeau feedback action */}
      {feedback && (
        <div
          role={feedback.tone === "err" ? "alert" : "status"}
          className={cn(
            "flex items-center justify-between rounded-lg border px-4 py-2.5 text-xs font-medium",
            feedback.tone === "ok"
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300"
              : "border-red-500/30 bg-red-500/10 text-red-800 dark:text-red-300"
          )}
        >
          <span>{feedback.text}</span>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="ml-4 text-xs opacity-70 hover:opacity-100"
          >
            Fermer
          </button>
        </div>
      )}

      {/* KPIs */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <KpiCard
          title="Serveurs Actifs"
          value={summary.active_servers}
          hint="En ligne ou vus en ARP/MAC"
          icon={Server}
          tone="success"
        />
        <KpiCard
          title="Serveurs Multi-NIC"
          value={summary.multi_nic_clusters}
          hint={`${summary.redundant_clusters} redondants (2 switches) · ${summary.confirmed_clusters} confirmés`}
          icon={Network}
          tone="default"
        />
        <KpiCard
          title="Détectés Hors Inventaire"
          value={summary.unregistered_candidates}
          hint="Candidats serveurs à promouvoir"
          icon={PlusCircle}
          tone={summary.unregistered_candidates > 0 ? "warning" : "success"}
        />
        <KpiCard
          title="Serveurs Inactifs / À Nettoyer"
          value={summary.stale_servers}
          hint="Hors ligne sans trace ARP/MAC"
          icon={ServerOff}
          tone={summary.stale_servers > 0 ? "danger" : "success"}
        />
      </div>

      {/* Onglets */}
      <div className="flex flex-wrap gap-2 border-b border-border pb-2">
        <button
          type="button"
          onClick={() => setTab("multi-nic")}
          className={cn(
            "inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors",
            tab === "multi-nic"
              ? "bg-primary text-primary-foreground"
              : "bg-muted/60 text-muted-foreground hover:bg-muted"
          )}
        >
          <Network className="size-3.5" />
          Serveurs Multi-Interfaces (Multi-NIC)
          <span className="rounded-full bg-background/20 px-1.5 py-0.5 text-[10px]">
            {multi_nic_clusters.length}
          </span>
        </button>

        <button
          type="button"
          onClick={() => setTab("unregistered")}
          className={cn(
            "inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors",
            tab === "unregistered"
              ? "bg-primary text-primary-foreground"
              : "bg-muted/60 text-muted-foreground hover:bg-muted"
          )}
        >
          <PlusCircle className="size-3.5" />
          Serveurs Détectés Hors Inventaire
          <span className="rounded-full bg-background/20 px-1.5 py-0.5 text-[10px]">
            {unregistered_server_candidates.length}
          </span>
        </button>

        <button
          type="button"
          onClick={() => setTab("stale")}
          className={cn(
            "inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors",
            tab === "stale"
              ? "bg-primary text-primary-foreground"
              : "bg-muted/60 text-muted-foreground hover:bg-muted"
          )}
        >
          <ServerOff className="size-3.5" />
          Serveurs Inactifs / À Nettoyer
          <span className="rounded-full bg-background/20 px-1.5 py-0.5 text-[10px]">
            {stale_or_offline_servers.length}
          </span>
        </button>
      </div>

      {/* Onglet 1 : Serveurs Multi-Interfaces (Multi-NIC) */}
      {tab === "multi-nic" && (
        <div className="space-y-4">
          {multi_nic_clusters.length === 0 ? (
            <div className="rounded-xl border border-dashed border-border bg-muted/20 p-8 text-center text-sm text-muted-foreground">
              Aucun serveur multi-interfaces détecté dans la collecte IPAM courante.
            </div>
          ) : (
            multi_nic_clusters.map((cluster) => {
              const isBusy = busyKey === `link:${cluster.cluster_id}`;
              return (
                <div
                  key={cluster.cluster_id}
                  className="overflow-hidden rounded-xl border border-border bg-card shadow-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-muted/30 px-4 py-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <Server className="size-4 text-primary" />
                      <span className="font-semibold">{cluster.primary_hostname}</span>
                      {cluster.primary_ip && (
                        <span className="font-mono text-xs text-muted-foreground">
                          ({cluster.primary_ip})
                        </span>
                      )}
                      {cluster.site && (
                        <span className="rounded-md border border-border bg-background px-1.5 py-0.5 text-[11px] text-muted-foreground">
                          {cluster.site}
                        </span>
                      )}
                      <span
                        className={cn(
                          "rounded-full border px-2 py-0.5 text-[11px] font-medium",
                          detectionReasonBadgeClass(cluster.detection_reason)
                        )}
                      >
                        {detectionReasonLabel(cluster.detection_reason)}
                      </span>
                      {cluster.redundant_switches ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
                          <ShieldCheck className="size-3" /> Redondance 2 switches
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-800 dark:text-amber-400">
                          <AlertTriangle className="size-3" /> Switch unique
                        </span>
                      )}
                    </div>

                    <div className="flex items-center gap-2">
                      {cluster.confirmed ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                          <CheckCircle2 className="size-3.5" /> Association confirmée
                        </span>
                      ) : (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => handleConfirmCluster(cluster)}
                          className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
                        >
                          <Link2 className="size-3.5" />
                          {isBusy ? "Enregistrement…" : "Confirmer l'association Multi-NIC"}
                        </button>
                      )}
                    </div>
                  </div>

                  <DataTable
                    columns={nicColumns}
                    rows={cluster.nics}
                    pageSize={10}
                    rowKey={(row, idx) => `${cluster.cluster_id}-${row.mac ?? row.ip ?? idx}`}
                  />
                </div>
              );
            })
          )}
        </div>
      )}

      {/* Onglet 2 : Serveurs Détectés Hors Inventaire */}
      {tab === "unregistered" && (
        <div className="space-y-3">
          {unregistered_server_candidates.length === 0 ? (
            <div className="rounded-xl border border-dashed border-border bg-muted/20 p-8 text-center text-sm text-muted-foreground">
              Aucun serveur hors inventaire détecté. Tous les candidats identifiés sont déjà
              enregistrés.
            </div>
          ) : (
            unregistered_server_candidates.map((cand) => {
              const form = getFormFor(cand);
              const isBusy = busyKey === `promote:${cand.ip}`;
              return (
                <div
                  key={cand.ip}
                  className="rounded-xl border border-border bg-card p-4 shadow-xs"
                >
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-sm font-semibold">{cand.ip}</span>
                        {cand.mac && (
                          <span className="font-mono text-xs text-muted-foreground">
                            {cand.mac}
                          </span>
                        )}
                        {cand.vendor && (
                          <span className="rounded-md border border-border bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">
                            {cand.vendor}
                          </span>
                        )}
                        {cand.switch && (
                          <span className="text-xs text-muted-foreground">
                            {cand.switch}
                            {cand.port ? ` · ${cand.port}` : ""}
                            {cand.vlan ? ` (VLAN ${cand.vlan})` : ""}
                          </span>
                        )}
                      </div>
                      <p className="text-xs text-amber-800 dark:text-amber-300">{cand.reason}</p>
                    </div>

                    <div className="flex flex-wrap items-end gap-2">
                      <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
                        Hostname
                        <input
                          type="text"
                          value={form.hostname}
                          onChange={(e) => updateForm(cand, { hostname: e.target.value })}
                          className="w-44 rounded-md border border-border bg-background px-2 py-1 text-xs text-foreground"
                        />
                      </label>
                      <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
                        Site
                        <input
                          type="text"
                          value={form.site}
                          onChange={(e) => updateForm(cand, { site: e.target.value })}
                          className="w-28 rounded-md border border-border bg-background px-2 py-1 text-xs text-foreground"
                        />
                      </label>
                      <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
                        Communauté SNMP
                        <input
                          type="text"
                          value={form.snmp_community}
                          onChange={(e) => updateForm(cand, { snmp_community: e.target.value })}
                          placeholder="Défaut"
                          className="w-28 rounded-md border border-border bg-background px-2 py-1 text-xs text-foreground"
                        />
                      </label>
                      <label className="flex items-center gap-1.5 pb-1.5 text-xs">
                        <input
                          type="checkbox"
                          checked={form.snmp_enabled}
                          onChange={(e) => updateForm(cand, { snmp_enabled: e.target.checked })}
                        />
                        SNMP
                      </label>
                      <button
                        type="button"
                        disabled={isBusy || !form.hostname.trim()}
                        onClick={() => handlePromoteCandidate(cand)}
                        className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
                      >
                        <PlusCircle className="size-3.5" />
                        {isBusy ? "Ajout…" : "Ajouter comme Serveur (+ SNMP)"}
                      </button>
                    </div>
                  </div>
                </div>
              );
            })
          )}
        </div>
      )}

      {/* Onglet 3 : Serveurs Inactifs / À Nettoyer */}
      {tab === "stale" && (
        <div className="overflow-hidden rounded-xl border border-border bg-card shadow-xs">
          {stale_or_offline_servers.length === 0 ? (
            <div className="p-8 text-center text-sm text-muted-foreground">
              Aucun serveur inactif sans trace ARP/MAC détecté. L&apos;inventaire actif est propre.
            </div>
          ) : (
            <DataTable
              columns={staleColumns}
              rows={stale_or_offline_servers}
              pageSize={25}
              csvName="naica-serveurs-inactifs"
              rowKey={(r) => r.id}
            />
          )}
        </div>
      )}
    </div>
  );
}

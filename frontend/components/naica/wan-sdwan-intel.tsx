"use client";

import { useMemo, useState } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  Network,
  Globe,
  Lock,
  Activity,
  Search,
  Layers,
  CheckCircle2,
  AlertTriangle,
  HelpCircle,
} from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import {
  type WanSdwanIntelResponse,
  type WanOverlayTunnel,
  type WanUnderlayLink,
} from "@/lib/api";
import { KpiCard } from "./kpi-card";
import { DataTable, type Column } from "./data-table";
import { Input } from "@/components/ui/input";
import { Loading, ErrorBox } from "./bits";
import { cn } from "@/lib/utils";

type SubTab = "steering" | "tunnels" | "underlays";

function cryptoBadge(grade: WanOverlayTunnel["crypto"]["grade"]) {
  switch (grade) {
    case "STRONG":
      return {
        label: "Robuste",
        cls: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
      };
    case "ACCEPTABLE":
      return {
        label: "Acceptable",
        cls: "bg-blue-500/15 text-blue-600 dark:text-blue-400 border-blue-500/30",
      };
    case "WEAK":
      return {
        label: "Faible",
        cls: "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30",
      };
    default:
      return {
        label: "Non collecté",
        cls: "bg-muted text-muted-foreground border-border",
      };
  }
}

function failoverBadge(status: string) {
  switch (status) {
    case "REDUNDANT_READY":
      return {
        label: "Redondant (prêt)",
        cls: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
      };
    case "SINGLE_PATH_RISK":
      return {
        label: "Chemin unique (risque)",
        cls: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30",
      };
    case "CRITICAL_NO_HEALTHY_PATH":
      return {
        label: "Critique (aucun lien sain)",
        cls: "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30",
      };
    default:
      return {
        label: "Inconnu (non collecté)",
        cls: "bg-muted text-muted-foreground border-border",
      };
  }
}

export function WanSdwanIntel({ selectedSite }: { selectedSite?: string | null }) {
  const { data, error } = useApiGet<WanSdwanIntelResponse>("/api/v1/wan/sdwan-intel");
  const [tab, setTab] = useState<SubTab>("steering");
  const [q, setQ] = useState("");

  const filteredSteering = useMemo(() => {
    if (!data?.steering) return [];
    return data.steering.filter(
      (s) => !selectedSite || s.site.toLowerCase() === selectedSite.toLowerCase()
    );
  }, [data?.steering, selectedSite]);

  const filteredTunnels = useMemo(() => {
    if (!data?.tunnels) return [];
    const query = q.trim().toLowerCase();
    return data.tunnels.filter((t) => {
      if (selectedSite && t.site.toLowerCase() !== selectedSite.toLowerCase()) return false;
      if (!query) return true;
      return [t.site, t.firewall, t.name, t.role, t.sdwan_zone, t.tunnel_ip, t.crypto.grade]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(query));
    });
  }, [data?.tunnels, selectedSite, q]);

  const filteredUnderlays = useMemo(() => {
    if (!data?.underlays) return [];
    return data.underlays.filter(
      (u) => !selectedSite || u.site.toLowerCase() === selectedSite.toLowerCase()
    );
  }, [data?.underlays, selectedSite]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  const { summary } = data;

  const TUNNEL_COLS: Column<WanOverlayTunnel>[] = [
    {
      key: "site",
      header: "Site / Pare-feu",
      sortValue: (t) => `${t.site}-${t.firewall}`,
      csv: (t) => `${t.site} (${t.firewall})`,
      render: (t) => (
        <div className="flex flex-col">
          <span className="text-xs font-semibold text-foreground">{t.site}</span>
          <span className="font-mono text-[11px] text-muted-foreground">{t.firewall}</span>
        </div>
      ),
    },
    {
      key: "name",
      header: "Tunnel overlay",
      sortValue: (t) => t.name,
      csv: (t) => t.name,
      render: (t) => (
        <div className="flex flex-col">
          <span className="font-mono text-xs font-semibold text-foreground">{t.name}</span>
          <span className="text-[11px] text-muted-foreground">{t.role}</span>
        </div>
      ),
    },
    {
      key: "zone",
      header: "Zone SD-WAN",
      sortValue: (t) => t.sdwan_zone,
      csv: (t) => t.sdwan_zone,
      render: (t) => (
        <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">
          {t.sdwan_zone}
        </span>
      ),
    },
    {
      key: "state",
      header: "État opérationnel",
      sortValue: (t) => t.operational_state,
      csv: (t) => t.operational_state,
      render: (t) => (
        <span
          title={t.operational_state}
          className={cn(
            "rounded-md border px-2 py-0.5 text-[11px] font-semibold",
            t.operational_state === "UP" || t.operational_state === "ACTIVE_IN_RIB"
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
              : t.operational_state === "DOWN"
              ? "border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400"
              : "border-border bg-muted text-muted-foreground"
          )}
        >
          {t.operational_state === "ACTIVE_IN_RIB"
            ? "Actif (RIB BGP)"
            : t.operational_state === "ADMIN_UP_NO_ROUTES"
            ? "Admin UP (0 route)"
            : t.operational_state === "UP"
            ? "Actif"
            : t.operational_state === "DOWN"
            ? "Hors service"
            : t.operational_state}
        </span>
      ),
    },
    {
      key: "bgp",
      header: "Routes BGP",
      sortValue: (t) => t.bgp_routes,
      csv: (t) => String(t.bgp_routes),
      render: (t) => (
        <span className="font-mono text-xs font-semibold text-foreground">
          {t.bgp_routes} <span className="font-normal text-muted-foreground">/ {t.routes_total}</span>
        </span>
      ),
    },
    {
      key: "crypto",
      header: "Audit crypto (P1/P2)",
      sortValue: (t) => t.crypto.grade,
      csv: (t) => `${t.crypto.grade} (${t.crypto.proposal})`,
      render: (t) => {
        const cb = cryptoBadge(t.crypto.grade);
        return (
          <div className="flex flex-col gap-0.5">
            <span
              title={t.crypto.grade}
              className={cn(
                "inline-flex w-fit items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-semibold",
                cb.cls
              )}
            >
              <Lock className="size-3" />
              {cb.label}
            </span>
            {t.crypto.proposal !== "Non collecté" && (
              <span className="font-mono text-[10px] text-muted-foreground">
                {t.crypto.proposal} · DH{t.crypto.dh_group} · {t.crypto.ike_version}
              </span>
            )}
          </div>
        );
      },
    },
    {
      key: "evidence",
      header: "Preuve",
      sortValue: (t) => t.evidence_state,
      csv: (t) => t.evidence_state,
      render: (t) => (
        <span className="font-mono text-[10px] uppercase text-muted-foreground">
          {t.evidence_state}
        </span>
      ),
    },
  ];

  const UNDERLAY_COLS: Column<WanUnderlayLink>[] = [
    {
      key: "site",
      header: "Site",
      sortValue: (u) => u.site,
      csv: (u) => u.site,
      render: (u) => <span className="text-xs font-semibold">{u.site}</span>,
    },
    {
      key: "operator",
      header: "Opérateur",
      sortValue: (u) => u.operator,
      csv: (u) => u.operator,
      render: (u) => (
        <span className="rounded bg-primary/10 px-2 py-0.5 text-xs font-semibold text-primary">
          {u.operator}
        </span>
      ),
    },
    {
      key: "interface",
      header: "Interface / Passerelle",
      sortValue: (u) => u.interface,
      csv: (u) => `${u.interface} (${u.gateway})`,
      render: (u) => (
        <div className="flex flex-col font-mono text-xs">
          <span className="font-medium text-foreground">{u.interface}</span>
          <span className="text-[11px] text-muted-foreground">GW: {u.gateway}</span>
        </div>
      ),
    },
    {
      key: "zone",
      header: "Zone SD-WAN",
      sortValue: (u) => u.sdwan_zone,
      csv: (u) => u.sdwan_zone,
      render: (u) => <span className="font-mono text-xs text-muted-foreground">{u.sdwan_zone}</span>,
    },
    {
      key: "metrics",
      header: "Latence / Perte",
      sortValue: (u) => u.latency_ms ?? 9999,
      csv: (u) => `${u.latency_ms ?? "—"} ms / ${u.loss_pct ?? "—"}%`,
      render: (u) => (
        <span className="font-mono text-xs text-foreground">
          {u.latency_ms != null ? `${u.latency_ms.toFixed(1)} ms` : "—"} ·{" "}
          {u.loss_pct != null ? `${u.loss_pct}% perte` : "—"}
        </span>
      ),
    },
    {
      key: "status",
      header: "Statut",
      sortValue: (u) => u.status,
      csv: (u) => u.status,
      render: (u) => (
        <span
          title={u.status}
          className={cn(
            "rounded px-2 py-0.5 text-xs font-semibold",
            u.status === "UP" || u.status === "OK" || u.status === "CONFIGURED_UP"
              ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
              : u.status === "DOWN"
              ? "bg-red-500/15 text-red-600 dark:text-red-400"
              : "bg-muted text-muted-foreground"
          )}
        >
          {u.status === "CONFIGURED_UP"
            ? "Configuré (UP)"
            : u.status === "UP" || u.status === "OK"
            ? "Actif"
            : u.status === "DOWN"
            ? "Hors service"
            : u.status}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      {/* KPI Cards */}
      <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
        <KpiCard
          title="Sites WAN collectés"
          value={`${summary.sites_collected}/${summary.sites_total}`}
          icon={Globe}
          tone={summary.sites_uncollected > 0 ? "warning" : "success"}
          hint={
            summary.sites_uncollected > 0
              ? `${summary.sites_uncollected} pare-feu(x) sans collecte`
              : "Couverture complète"
          }
        />
        <KpiCard
          title="Liens physiques opérateurs"
          value={summary.underlay_links_total}
          icon={Network}
          hint="MTN / Orange / Camtel"
        />
        <KpiCard
          title="Tunnels overlay IPsec"
          value={summary.overlay_tunnels_total}
          icon={Lock}
          hint={`${summary.overlay_tunnels_active} actifs dans la RIB`}
        />
        <KpiCard
          title="Zones SD-WAN redondantes"
          value={`${summary.sdwan_zones_redundant}/${summary.sdwan_zones_total}`}
          icon={Activity}
          tone={summary.sdwan_zones_redundant === summary.sdwan_zones_total ? "success" : "warning"}
          hint="Bascule automatique prête"
        />
        <KpiCard
          title="Alertes crypto IPsec"
          value={summary.crypto_weak_count}
          icon={summary.crypto_weak_count > 0 ? ShieldAlert : ShieldCheck}
          tone={summary.crypto_weak_count > 0 ? "danger" : "default"}
          hint={
            summary.crypto_uncollected_count > 0
              ? `${summary.crypto_uncollected_count} P1/P2 non encore audités`
              : "Audit crypto complet"
          }
        />
      </div>

      {/* Sub-tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-border pb-3">
        {(
          [
            ["steering", "Sélection de chemin SD-WAN & bascule", filteredSteering.length],
            ["tunnels", "Tunnels overlay IPsec & audit crypto", filteredTunnels.length],
            ["underlays", "Liens physiques opérateurs", filteredUnderlays.length],
          ] as [SubTab, string, number][]
        ).map(([id, label, count]) => (
          <button
            key={id}
            onClick={() => setTab(id)}
            className={cn(
              "inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-semibold transition-all",
              tab === id
                ? "bg-primary text-primary-foreground shadow-sm"
                : "bg-muted/40 text-muted-foreground hover:bg-muted hover:text-foreground"
            )}
          >
            <span>{label}</span>
            <span className="rounded-full bg-background/20 px-1.5 text-[10px]">{count}</span>
          </button>
        ))}
      </div>

      {/* TAB 1 : SD-WAN STEERING */}
      {tab === "steering" && (
        <div className="grid gap-4 md:grid-cols-2">
          {filteredSteering.map((z, idx) => {
            const fb = failoverBadge(z.failover_status);
            return (
              <div
                key={`${z.site}-${z.zone}-${idx}`}
                className="rounded-xl border border-border bg-card p-4 shadow-sm space-y-3"
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-bold text-foreground">{z.site}</span>
                      <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] font-semibold">
                        {z.layer}
                      </span>
                    </div>
                    <p className="font-mono text-xs text-muted-foreground">
                      {z.firewall} · {z.zone}
                    </p>
                  </div>
                  <span title={z.failover_status} className={cn("rounded-md border px-2 py-0.5 text-[11px] font-semibold", fb.cls)}>
                    {fb.label}
                  </span>
                </div>

                <div className="grid grid-cols-2 gap-2 rounded-lg bg-muted/30 p-2.5 text-xs">
                  <div>
                    <span className="text-[10px] uppercase text-muted-foreground">Chemin actif (primaire)</span>
                    <div className="font-mono font-semibold text-foreground">{z.preferred_path}</div>
                    <div className="text-[11px] text-muted-foreground">{z.preferred_operator}</div>
                  </div>
                  <div>
                    <span className="text-[10px] uppercase text-muted-foreground">Secours (bascule)</span>
                    <div className="font-mono font-semibold text-foreground">{z.backup_path}</div>
                    <div className="text-[11px] text-muted-foreground">
                      {z.healthy_members_count}/{z.members_count} membre(s) sain(s)
                    </div>
                  </div>
                </div>

                <div className="space-y-1">
                  {z.members.map((m, mi) => (
                    <div
                      key={mi}
                      className="flex items-center justify-between rounded border border-border/60 px-2.5 py-1.5 text-xs"
                    >
                      <div className="flex items-center gap-2">
                        {m.is_healthy ? (
                          <CheckCircle2 className="size-3.5 text-emerald-500" />
                        ) : m.status === "UNKNOWN" ? (
                          <HelpCircle className="size-3.5 text-muted-foreground" />
                        ) : (
                          <AlertTriangle className="size-3.5 text-amber-500" />
                        )}
                        <span className="font-mono font-medium">{m.interface}</span>
                        <span className="text-[11px] text-muted-foreground">({m.operator_or_role})</span>
                      </div>
                      <div className="font-mono text-[11px] text-muted-foreground">
                        Prio {m.priority} · {m.routes_count} routes
                        {m.latency_ms != null ? ` · ${m.latency_ms.toFixed(1)}ms` : ""}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* TAB 2 : OVERLAY TUNNELS & CRYPTO */}
      {tab === "tunnels" && (
        <div className="space-y-4">
          <div className="relative max-w-md">
            <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder="Filtrer par site, tunnel (NTLC, HQ1…), zone, grade crypto…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              className="h-9 pl-9 text-xs"
            />
          </div>
          <DataTable<WanOverlayTunnel>
            columns={TUNNEL_COLS}
            rows={filteredTunnels}
            rowKey={(t, i) => `${t.id}-${i}`}
            pageSize={15}
            csvName="naica_ipsec_overlay_audit"
          />
        </div>
      )}

      {/* TAB 3 : UNDERLAY OPERATORS */}
      {tab === "underlays" && (
        <DataTable<WanUnderlayLink>
          columns={UNDERLAY_COLS}
          rows={filteredUnderlays}
          rowKey={(u, i) => `${u.site}-${u.interface}-${i}`}
          pageSize={15}
          csvName="naica_wan_underlays"
        />
      )}
    </div>
  );
}

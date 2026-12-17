"use client";

import { useState } from "react";
import { useApiGet } from "@/hooks/use-api";
import { Wifi, Zap, Server, ShieldCheck, Activity, Search, RefreshCw } from "lucide-react";
import { Loading, ErrorBox } from "./bits";
import { cn } from "@/lib/utils";

interface WifiAP {
  ap_name: string;
  hostname: string;
  ip_address: string;
  mac_address: string;
  site: string;
  connected_switch: string;
  connected_port: string;
  poe_status: string;
  power_watts: number;
  model: string;
  status: string;
  ssids_broadcast: string[];
}

interface WifiSummary {
  total_aps: number;
  online_aps: number;
  offline_aps: number;
  degraded_aps: number;
  total_poe_switches: number;
  total_power_watts: number;
  by_site: Record<string, {
    site: string;
    total_aps: number;
    online_aps: number;
    offline_aps: number;
    poe_switches_count: number;
    poe_switches: string[];
    ssids: string[];
    status: string;
    power_consumption_watts: number;
  }>;
  models_breakdown: Record<string, number>;
}

interface WifiInfraResponse {
  total_aps: number;
  access_points: WifiAP[];
  poe_switches_count: number;
}

export function WifiContent() {
  const { data: summary, error: sumErr, refresh: refreshSummary } = useApiGet<WifiSummary>("/api/v1/wifi/summary");
  const { data: infra, error: infraErr, refresh: refreshInfra } = useApiGet<WifiInfraResponse>("/api/v1/wifi/infrastructure");

  const [siteFilter, setSiteFilter] = useState<string>("ALL");
  const [search, setSearch] = useState<string>("");

  if (sumErr || infraErr) return <ErrorBox error={String(sumErr || infraErr)} />;
  if (!summary || !infra) return <Loading />;

  const sites = Object.keys(summary.by_site || {});

  const aps = (infra.access_points || []).filter((ap) => {
    if (siteFilter !== "ALL" && ap.site !== siteFilter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        ap.ap_name.toLowerCase().includes(q) ||
        ap.connected_switch.toLowerCase().includes(q) ||
        ap.connected_port.toLowerCase().includes(q) ||
        ap.site.toLowerCase().includes(q) ||
        ap.ip_address.toLowerCase().includes(q) ||
        ap.ssids_broadcast.some((s) => s.toLowerCase().includes(q))
      );
    }
    return true;
  });

  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto max-w-6xl space-y-5 p-4 lg:p-6">
        {/* Titre & Refresh */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-bold tracking-tight">Infrastructure Wi-Fi & Bornes d&apos;Accès (APs)</h1>
            <p className="text-xs text-muted-foreground">
              Cartographie dynamique des bornes sans-fil, switchs PoE d&apos;alimentation et SSIDs par site.
            </p>
          </div>
          <button
            onClick={() => { refreshSummary(); refreshInfra(); }}
            className="flex items-center gap-1.5 rounded-md border bg-card px-2.5 py-1.5 text-xs font-medium hover:bg-muted"
          >
            <RefreshCw className="size-3.5" /> Actualiser
          </button>
        </div>

        {/* Cartes KPI */}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-xl border bg-card p-3.5 shadow-sm">
            <div className="flex items-center justify-between text-muted-foreground">
              <span className="text-xs font-medium">Bornes Wi-Fi actives</span>
              <Wifi className="size-4 text-sky-500" />
            </div>
            <div className="mt-2 text-2xl font-bold tracking-tight text-foreground">
              {summary.online_aps} <span className="text-xs font-normal text-muted-foreground">/ {summary.total_aps}</span>
            </div>
            <p className="mt-1 text-[11px] text-emerald-600 dark:text-emerald-400">
              {summary.offline_aps === 0 ? "100% opérationnelles" : `${summary.offline_aps} hors ligne`}
            </p>
          </div>

          <div className="rounded-xl border bg-card p-3.5 shadow-sm">
            <div className="flex items-center justify-between text-muted-foreground">
              <span className="text-xs font-medium">Switchs PoE dédiés</span>
              <Server className="size-4 text-indigo-500" />
            </div>
            <div className="mt-2 text-2xl font-bold tracking-tight text-foreground">
              {summary.total_poe_switches}
            </div>
            <p className="mt-1 text-[11px] text-muted-foreground">
              Campus & succursales
            </p>
          </div>

          <div className="rounded-xl border bg-card p-3.5 shadow-sm">
            <div className="flex items-center justify-between text-muted-foreground">
              <span className="text-xs font-medium">Puissance PoE totale</span>
              <Zap className="size-4 text-amber-500" />
            </div>
            <div className="mt-2 text-2xl font-bold tracking-tight text-foreground">
              {summary.total_power_watts.toFixed(1)} <span className="text-xs font-normal text-muted-foreground">Watts</span>
            </div>
            <p className="mt-1 text-[11px] text-muted-foreground">
              Alimentation 802.3at / af
            </p>
          </div>

          <div className="rounded-xl border bg-card p-3.5 shadow-sm">
            <div className="flex items-center justify-between text-muted-foreground">
              <span className="text-xs font-medium">Modèle de référence</span>
              <ShieldCheck className="size-4 text-emerald-500" />
            </div>
            <div className="mt-2 text-xl font-bold tracking-tight text-foreground">
              FortiAP 231F
            </div>
            <p className="mt-1 text-[11px] text-muted-foreground">
              Wi-Fi 6 double radio
            </p>
          </div>
        </div>

        {/* Filtres par site & recherche */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <button
              onClick={() => setSiteFilter("ALL")}
              className={cn(
                "rounded-md border px-2.5 py-1 transition-colors",
                siteFilter === "ALL" ? "bg-primary text-primary-foreground border-primary" : "bg-card hover:bg-muted"
              )}
            >
              Tous les sites ({summary.total_aps})
            </button>
            {sites.map((s) => {
              const count = summary.by_site[s]?.total_aps || 0;
              return (
                <button
                  key={s}
                  onClick={() => setSiteFilter(s)}
                  className={cn(
                    "rounded-md border px-2.5 py-1 transition-colors",
                    siteFilter === s ? "bg-primary text-primary-foreground border-primary" : "bg-card hover:bg-muted"
                  )}
                >
                  {s} ({count})
                </button>
              );
            })}
          </div>

          <div className="relative min-w-[220px]">
            <Search className="absolute left-2.5 top-2.5 size-3.5 text-muted-foreground" />
            <input
              type="text"
              placeholder="Filtrer (AP, switch, port, SSID)..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full rounded-md border bg-card pl-8 pr-3 py-1.5 text-xs outline-none focus:ring-1 focus:ring-primary"
            />
          </div>
        </div>

        {/* Tableau des Bornes */}
        <div className="rounded-xl border bg-card shadow-sm overflow-hidden">
          <div className="border-b px-4 py-3 bg-muted/30">
            <h2 className="text-xs font-semibold text-foreground uppercase tracking-wider">
              Bornes d&apos;Accès Détectées ({aps.length})
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b bg-muted/20 font-medium text-muted-foreground">
                <tr>
                  <th className="py-2.5 px-3">Borne Wi-Fi</th>
                  <th className="py-2.5 px-3">Site</th>
                  <th className="py-2.5 px-3">Switch PoE de tête</th>
                  <th className="py-2.5 px-3">Port</th>
                  <th className="py-2.5 px-3">Alimentation</th>
                  <th className="py-2.5 px-3">Statut</th>
                  <th className="py-2.5 px-3">SSIDs Diffusés</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {aps.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-muted-foreground">
                      Aucune borne trouvée correspondant aux critères.
                    </td>
                  </tr>
                ) : (
                  aps.map((ap) => (
                    <tr key={`${ap.ap_name}-${ap.connected_switch}-${ap.connected_port}`} className="hover:bg-muted/40 transition-colors">
                      <td className="py-2.5 px-3 font-medium">
                        <div className="flex items-center gap-2">
                          <Wifi className="size-3.5 text-sky-500 shrink-0" />
                          <div>
                            <div className="text-foreground">{ap.ap_name}</div>
                            <div className="font-mono text-[10px] text-muted-foreground">{ap.ip_address}</div>
                          </div>
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-muted-foreground font-medium">
                        {ap.site}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-foreground">
                        {ap.connected_switch}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-muted-foreground">
                        {ap.connected_port}
                      </td>
                      <td className="py-2.5 px-3">
                        <span className="inline-flex items-center gap-1 rounded bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-400">
                          <Zap className="size-3" /> {ap.power_watts > 0 ? `${ap.power_watts} W` : "PoE"}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-400">
                          <span className="size-1.5 rounded-full bg-emerald-500" />
                          {ap.status}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="flex flex-wrap gap-1">
                          {ap.ssids_broadcast.map((ssid) => (
                            <span
                              key={ssid}
                              className="rounded border border-border bg-muted/60 px-1.5 py-0.2 text-[9px] font-mono text-muted-foreground"
                            >
                              {ssid}
                            </span>
                          ))}
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

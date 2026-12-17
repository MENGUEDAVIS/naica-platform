"use client";

import { Server, CircleDot, CircleOff, Cpu, MemoryStick, AlertTriangle, HardDrive, RefreshCw } from "lucide-react";
import { useState } from "react";
import { type ServersResponse, type ServerItem, type ServerMapInfo, apiPost, apiPut, getRole } from "@/lib/api";
import { canEditServer, decommissionError, networkTraceLabel } from "@/lib/outage";
import { useApiGet } from "@/hooks/use-api";
import { KpiCard } from "./kpi-card";
import { Loading, ErrorBox, DeviceStatusBadge } from "./bits";
import { cn } from "@/lib/utils";
import { InventoryCorrectionView } from "./inventory-correction";

function Bar({ value, label, icon: Icon }: { value: number | null; label: string; icon: typeof Cpu }) {
  const v = value ?? null;
  const tone = v === null ? "bg-muted" : v >= 90 ? "bg-red-500" : v >= 70 ? "bg-amber-500" : "bg-emerald-500";
  return (
    <div>
      <div className="mb-0.5 flex items-center justify-between text-[11px] text-muted-foreground">
        <span className="flex items-center gap-1"><Icon className="size-3" /> {label}</span>
        <span className="tabular-nums">{v === null ? "—" : `${v}%`}</span>
      </div>
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
        <div className={cn("h-full rounded-full", tone)} style={{ width: `${v ?? 0}%` }} />
      </div>
    </div>
  );
}

type ServerDiskItem = {
  mount: string;
  total_gb: number;
  used_gb: number;
  used_pct: number;
  collected_at: string;
};

type ServerDisksResponse = {
  disks_by_device: Record<string, ServerDiskItem[]>;
};

function formatDiskLabel(mount: string): string {
  const m = mount.trim();
  const winMatch = m.match(/^([A-Za-z]:[\\/])\s*(?:Label:([^\r\n]*?))?(?:\s+Serial Number\b.*)?$/i);
  if (winMatch) {
    const drive = winMatch[1];
    const label = (winMatch[2] ?? "").trim();
    return label ? `${drive} ${label}` : drive;
  }
  return m;
}

function formatGb(gb: number): string {
  if (!Number.isFinite(gb)) return "—";
  return gb >= 100 ? `${Math.round(gb)}` : `${Math.round(gb * 10) / 10}`;
}

function DiskBar({ disk }: { disk: ServerDiskItem }) {
  const v = disk.used_pct;
  const tone = v >= 90 ? "bg-red-500" : v >= 70 ? "bg-amber-500" : "bg-emerald-500";
  const label = formatDiskLabel(disk.mount);
  return (
    <div title={disk.mount}>
      <div className="mb-0.5 flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
        <span className="flex min-w-0 items-center gap-1 truncate">
          <HardDrive className="size-3 shrink-0" />
          <span className="truncate">{label}</span>
        </span>
        <span className="shrink-0 tabular-nums">
          {formatGb(disk.used_gb)}/{formatGb(disk.total_gb)} Go ({v}%)
        </span>
      </div>
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
        <div className={cn("h-full rounded-full", tone)} style={{ width: `${Math.min(100, Math.max(0, v))}%` }} />
      </div>
    </div>
  );
}

function ServerEditor({ s, onDone }: { s: ServerItem & ServerMapInfo; onDone: () => void }) {
  const [f, setF] = useState({ os: s.profile.os ?? "", os_version: s.profile.os_version ?? "", kind: s.profile.kind ?? "unknown", function: s.profile.function ?? "", owner: s.profile.owner ?? "" });
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  async function save(status?: "DECOMMISSIONED" | "ACTIVE") {
    if (status === "DECOMMISSIONED") {
      const bad = decommissionError(reason);
      if (bad) return setMsg(bad);
      if (!window.confirm(`Déclarer ${s.hostname} retiré ? Il ne sera plus signalé comme absent.`)) return;
    }
    try {
      await apiPut(`/api/v1/servers/${encodeURIComponent(s.hostname)}/profile`, { ...f, ...(status ? { status, reason: reason || undefined } : {}) });
      setMsg(null);
      onDone();
    } catch (e) {
      setMsg(`Échec : ${String(e)}`);
    }
  }
  const field = (k: keyof typeof f, label: string) => (
    <label className="block text-[11px] text-muted-foreground">{label}
      <input className="mt-0.5 w-full rounded border bg-background p-1 text-xs text-foreground" value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} />
    </label>
  );
  return (
    <div className="mt-3 space-y-2 border-t pt-3">
      <div className="grid grid-cols-2 gap-2">{field("os", "Système")}{field("os_version", "Version")}{field("function", "Fonction")}{field("owner", "Responsable")}</div>
      <label className="block text-[11px] text-muted-foreground">Type
        <select className="mt-0.5 w-full rounded border bg-background p-1 text-xs text-foreground" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}>
          <option value="unknown">Inconnu</option><option value="physical">Physique</option><option value="vm">Machine virtuelle</option>
        </select>
      </label>
      <div className="flex flex-wrap items-center gap-2">
        <button className="rounded bg-primary px-2 py-1 text-xs text-primary-foreground" onClick={() => save()}>Enregistrer la fiche</button>
        {s.lifecycle.status === "DECOMMISSIONED"
          ? <button className="rounded border px-2 py-1 text-xs" onClick={() => save("ACTIVE")}>Remettre en service</button>
          : <>
              <input className="min-w-0 flex-1 rounded border bg-background p-1 text-xs" placeholder="Motif du retrait" value={reason} onChange={(e) => setReason(e.target.value)} />
              <button className="rounded border border-red-500/50 px-2 py-1 text-xs text-red-600" onClick={() => save("DECOMMISSIONED")}>Déclarer retiré</button>
            </>}
      </div>
      {msg && <p role="status" className="text-xs text-red-600">{msg}</p>}
    </div>
  );
}

export function ServersContent() {
  const [tab, setTab] = useState<"map" | "correction">("map");
  const { data, error, refresh } = useApiGet<ServersResponse>("/api/v1/servers");
  const { data: disksData, refresh: refreshDisks } = useApiGet<ServerDisksResponse>("/api/v1/servers/snmp/disks");
  const [editing, setEditing] = useState<number | null>(null);
  const [pollingId, setPollingId] = useState<number | null>(null);
  const [pollStatus, setPollStatus] = useState<Record<number, { ok: boolean; msg: string }>>({});
  const canEdit = canEditServer(getRole());

  async function pollServerSnmp(deviceId: number) {
    setPollingId(deviceId);
    setPollStatus((prev) => {
      const next = { ...prev };
      delete next[deviceId];
      return next;
    });
    try {
      const res = await apiPost<{ ok: boolean; error?: string | null }>(`/api/v1/servers/snmp/poll/${deviceId}`, {});
      if (res.ok) {
        setPollStatus((prev) => ({ ...prev, [deviceId]: { ok: true, msg: "SNMP mis à jour" } }));
      } else {
        setPollStatus((prev) => ({ ...prev, [deviceId]: { ok: false, msg: res.error || "Aucune réponse SNMP" } }));
      }
      refresh();
      refreshDisks();
    } catch (e) {
      setPollStatus((prev) => ({ ...prev, [deviceId]: { ok: false, msg: `Échec SNMP : ${String(e)}` } }));
    } finally {
      setPollingId((cur) => (cur === deviceId ? null : cur));
    }
  }

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  const online = data.servers.filter((s) => s.is_online === true).length;
  const unknown = data.servers.filter((s) => s.is_online === null || s.is_online === undefined).length;
  const offline = data.servers.filter((s) => s.is_online === false).length;
  const consoleDown = data.servers.filter(
    (s) => s.is_online === true && s.is_reachable === false
  ).length;

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-4">
        <div className="flex flex-wrap items-center gap-2 border-b border-border pb-2.5">
          <button
            onClick={() => setTab("map")}
            className={cn(
              "rounded-lg px-3.5 py-2 text-xs font-semibold transition-all",
              tab === "map"
                ? "bg-foreground text-background shadow-sm"
                : "bg-muted/40 text-muted-foreground hover:bg-muted hover:text-foreground"
            )}
          >
            Cartographie des serveurs
          </button>
          <button
            onClick={() => setTab("correction")}
            className={cn(
              "rounded-lg px-3.5 py-2 text-xs font-semibold transition-all",
              tab === "correction"
                ? "bg-foreground text-background shadow-sm"
                : "bg-muted/40 text-muted-foreground hover:bg-muted hover:text-foreground"
            )}
          >
            Correction d&apos;inventaire &amp; Multi-NIC
          </button>
        </div>

        {tab === "correction" && <InventoryCorrectionView />}

        {tab === "map" && (
          <>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-5">
          <KpiCard title="Serveurs" value={data.count} icon={Server} />
          <KpiCard title="En ligne (ping)" value={online} hint={`${offline} hors ligne${unknown > 0 ? ` · ${unknown} non mesuré(s)` : ""}`} icon={CircleDot} tone="success" />
          <KpiCard title="Hors ligne (ping)" value={offline} icon={CircleOff} tone={offline > 0 ? "danger" : "default"} />
          <KpiCard title="Accès SSH indisponible" value={consoleDown} hint="en ligne, SSH/Telnet injoignable" icon={AlertTriangle} tone={consoleDown > 0 ? "warning" : "default"} />
          <KpiCard title="Métriques SNMP actives" value={data.monitored} icon={Cpu} tone={data.monitored > 0 ? "success" : "warning"} />
        </div>

        {data.monitored === 0 && (
          <div className="rounded-xl border border-amber-500/20 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-400">
            Aucun serveur ne remonte de métriques SNMP. Activez SNMP (CPU/mémoire) sur les serveurs, ou déployez un
            agent (Node Exporter) pour un suivi détaillé (disque, uptime). La joignabilité reste supervisée.
          </div>
        )}

        <div className="rounded-xl border bg-card p-3 text-xs text-muted-foreground">
          {data.traced_on_network} serveur(s) sur {data.count} retrouvé(s) dans les tables ARP/MAC des commutateurs ; les autres ne sont vérifiés que par ping. {data.note}
          {data.unregistered.length > 0 && (
            <p className="mt-2 text-amber-700 dark:text-amber-400">Vus sur le réseau mais non inventoriés : {data.unregistered.map((u) => `${u.name ?? u.ip} (${u.ip})`).join(", ")}</p>
          )}
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {data.servers.map((s) => {
            const disks = disksData?.disks_by_device?.[String(s.id)] ?? [];
            const isPolling = pollingId === s.id;
            const statusMsg = pollStatus[s.id];
            return (
            <div key={s.id} className={cn("rounded-xl border bg-card p-4", s.suspected_gone ? "border-amber-500/60" : "border-border", s.lifecycle.status === "DECOMMISSIONED" && "opacity-60")}>
              <div className="mb-3 flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-semibold">{s.hostname}</h3>
                  <p className="text-[11px] text-muted-foreground">{s.ip} · {s.site}</p>
                </div>
                <DeviceStatusBadge
                  isOnline={s.is_online}
                  isReachable={s.is_reachable ?? s.reachable}
                  status={s.status}
                  freshness={s.freshness}
                  ageSeconds={s.observation_age_seconds}
                  pingLatency={s.ping_latency_ms}
                />
              </div>
              <div className="space-y-2">
                <Bar value={s.cpu} label="CPU" icon={Cpu} />
                <Bar value={s.mem} label="Mémoire" icon={MemoryStick} />
                {disks.length > 0 && (
                  <div className="space-y-1.5 border-t border-border/50 pt-2">
                    {disks.map((d) => (
                      <DiskBar key={d.mount} disk={d} />
                    ))}
                  </div>
                )}
              </div>
              {s.last_metric_at && (
                <p className="mt-2 text-[10px] text-muted-foreground">Dernière métrique : {s.last_metric_at}</p>
              )}
              {s.lifecycle.status === "DECOMMISSIONED" && (
                <p className="mt-2 text-xs font-medium">Retiré le {s.lifecycle.decommissioned_at} par {s.lifecycle.decommissioned_by} — {s.lifecycle.reason}</p>
              )}
              {s.suspected_gone && (
                <p className="mt-2 rounded bg-amber-500/10 p-2 text-xs text-amber-700 dark:text-amber-400">
                  Hors ligne depuis {s.availability.offline_since ?? s.availability.journal_since} (dernier signe de vie : {s.availability.last_alive ?? "jamais observé"}).
                  Peut-être retiré : à confirmer par un administrateur.
                </p>
              )}
              <dl className="mt-3 space-y-1 text-[11px]">
                <div className="flex gap-1.5"><dt className="shrink-0 whitespace-nowrap text-muted-foreground">Réseau :</dt><dd className="min-w-0 break-words">{s.network ? `${s.network.switch} ${s.network.port ?? ""} · VLAN ${s.network.vlan ?? "?"} · ${s.network.mac}${s.network.vendor ? ` (${s.network.vendor})` : ""}` : networkTraceLabel(s.evidence)}</dd></div>
                <div className="flex gap-1.5"><dt className="shrink-0 whitespace-nowrap text-muted-foreground">Fiche :</dt><dd className="min-w-0 break-words">{[s.profile.os && `${s.profile.os} ${s.profile.os_version ?? ""}`.trim(), s.profile.kind && s.profile.kind !== "unknown" && (s.profile.kind === "vm" ? "VM" : "physique"), s.profile.function, s.profile.owner && `resp. ${s.profile.owner}`].filter(Boolean).join(" · ") || (s.declared_note ?? "—")}</dd></div>
                {s.gaps.length > 0 && <div className="flex gap-1.5"><dt className="shrink-0 whitespace-nowrap text-muted-foreground">À renseigner :</dt><dd className="min-w-0 break-words text-amber-700 dark:text-amber-400">{s.gaps.join(", ")}</dd></div>}
              </dl>
              {canEdit && (
                <div className="mt-2.5 flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={isPolling}
                    onClick={() => pollServerSnmp(s.id)}
                    className="inline-flex items-center gap-1 rounded border border-border bg-muted/40 px-2 py-0.5 text-[11px] font-medium text-foreground transition-colors hover:bg-muted disabled:opacity-50"
                  >
                    <RefreshCw className={cn("size-3", isPolling && "animate-spin")} />
                    {isPolling ? "Interrogation…" : "Interroger en SNMP"}
                  </button>
                  <button
                    type="button"
                    className="text-[11px] underline"
                    onClick={() => setEditing(editing === s.id ? null : s.id)}
                  >
                    {editing === s.id ? "Fermer" : "Compléter / retirer"}
                  </button>
                </div>
              )}
              {statusMsg && (
                <p role="status" className={cn("mt-1.5 text-[11px]", statusMsg.ok ? "text-emerald-600 dark:text-emerald-400" : "text-red-600 dark:text-red-400")}>
                  {statusMsg.msg}
                </p>
              )}
              {canEdit && editing === s.id && <ServerEditor s={s} onDone={() => { setEditing(null); refresh(); }} />}
            </div>
            );
          })}
        </div>
          </>
        )}
      </div>
    </div>
  );
}

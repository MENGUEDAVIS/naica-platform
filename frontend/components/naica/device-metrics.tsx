"use client";

import { useEffect, useState } from "react";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from "recharts";
import { apiGet, type DeviceMetrics } from "@/lib/api";
import { Loading, ErrorBox } from "./bits";

function fmtBps(v: number): string {
  if (v >= 1e9) return `${(v / 1e9).toFixed(1)} Gb/s`;
  if (v >= 1e6) return `${(v / 1e6).toFixed(1)} Mb/s`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(0)} kb/s`;
  return `${v} b/s`;
}
function fmtTime(t: string): string {
  return t?.slice(11, 16) ?? t;
}

// Palette catégorielle (ordre fixe ; identité par couleur + légende). Au-delà de 12
// interfaces, on recycle — c'est une vue d'ensemble, le détail par interface est plus bas.
const IFACE_COLORS = [
  "#6366f1", "#10b981", "#f59e0b", "#ef4444", "#0ea5e9", "#a855f7",
  "#ec4899", "#14b8a6", "#84cc16", "#f97316", "#3b82f6", "#eab308",
];

function TrafficOverview({ title, rows, ifaces, dir }: {
  title: string; rows: Record<string, number | string>[]; ifaces: string[]; dir: "in" | "out";
}) {
  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <h3 className="mb-3 text-sm font-medium">{title}</h3>
      <ResponsiveContainer width="100%" height={260}>
        <LineChart data={rows}>
          <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
          <XAxis dataKey="label" tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} tickLine={false} axisLine={false} minTickGap={24} />
          <YAxis tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} tickLine={false} axisLine={false} tickFormatter={fmtBps} width={70} />
          <Tooltip
            contentStyle={{ background: "var(--card)", border: "1px solid var(--border)", borderRadius: 8, fontSize: 12 }}
            formatter={(v: number) => fmtBps(v)}
          />
          <Legend wrapperStyle={{ fontSize: 11 }} />
          {ifaces.map((name, i) => (
            <Line
              key={name}
              type="monotone"
              dataKey={(d: Record<string, unknown>) => d[`${dir}::${name}`] as number}
              name={name}
              stroke={IFACE_COLORS[i % IFACE_COLORS.length]}
              dot={false}
              strokeWidth={1.5}
              connectNulls
              isAnimationActive={false}
            />
          ))}
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export function DeviceMetricsTab({ hostname }: { hostname: string }) {
  const [data, setData] = useState<DeviceMetrics | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [hours, setHours] = useState(24);

  useEffect(() => {
    setData(null);
    apiGet<DeviceMetrics>(`/api/v1/device/${hostname}/metrics?hours=${hours}`)
      .then(setData)
      .catch((e) => setError(String(e)));
  }, [hostname, hours]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  const interfaces = Object.entries(data.interfaces);
  const hasData = interfaces.length > 0 || data.system.length > 0;

  // Vue « généraliste » : superpose toutes les interfaces ayant du trafic sur deux
  // tracés (entrant / sortant), agrégées par horodatage. N'affecte pas les courbes
  // par interface (détail, plus bas).
  const activeIfaces = interfaces
    .filter(([, pts]) => pts.some((p) => (p.in_bps || 0) > 0 || (p.out_bps || 0) > 0))
    .map(([name]) => name);
  const mergedByT = new Map<string, Record<string, number | string>>();
  for (const [name, pts] of interfaces) {
    if (!activeIfaces.includes(name)) continue;
    for (const p of pts) {
      let row = mergedByT.get(p.t);
      if (!row) { row = { t: p.t, label: fmtTime(p.t) }; mergedByT.set(p.t, row); }
      row[`in::${name}`] = p.in_bps;
      row[`out::${name}`] = p.out_bps;
    }
  }
  const merged = [...mergedByT.values()].sort((a, b) => (String(a.t) < String(b.t) ? -1 : 1));

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-1">
        {[6, 24, 72, 168].map((h) => (
          <button
            key={h}
            onClick={() => setHours(h)}
            className={`rounded-md border px-2.5 py-1 text-xs ${
              hours === h
                ? "border-primary bg-primary text-primary-foreground"
                : "border-border bg-card text-muted-foreground hover:bg-muted"
            }`}
          >
            {h < 24 ? `${h} h` : `${h / 24} j`}
          </button>
        ))}
      </div>

      {/* Vue d'ensemble : toutes les interfaces/VLAN, entrant puis sortant */}
      {activeIfaces.length > 0 && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          <TrafficOverview title="Trafic entrant — toutes les interfaces / VLAN" rows={merged} ifaces={activeIfaces} dir="in" />
          <TrafficOverview title="Trafic sortant — toutes les interfaces / VLAN" rows={merged} ifaces={activeIfaces} dir="out" />
        </div>
      )}

      {!hasData && (
        <div className="rounded-xl border border-border bg-card p-8 text-center text-sm text-muted-foreground">
          Aucune métrique SNMP sur la période. Le collecteur SNMP doit être activé et avoir tourné
          (flux `snmp` dans la configuration).
        </div>
      )}

      {data.system.length > 0 && (
        <div className="rounded-xl border border-border bg-card p-4">
          <h3 className="mb-3 text-sm font-medium">CPU / Mémoire (%)</h3>
          <ResponsiveContainer width="100%" height={220}>
            <LineChart data={data.system.map((p) => ({ ...p, label: fmtTime(p.t) }))}>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
              <XAxis dataKey="label" tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} tickLine={false} axisLine={false} />
              <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} tickLine={false} axisLine={false} />
              <Tooltip contentStyle={{ background: "var(--card)", border: "1px solid var(--border)", borderRadius: 8, fontSize: 12 }} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Line type="monotone" dataKey="cpu" name="CPU" stroke="#ef4444" dot={false} strokeWidth={1.5} />
              <Line type="monotone" dataKey="mem" name="Mémoire" stroke="#3b82f6" dot={false} strokeWidth={1.5} />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}

      {interfaces.length > 0 && (
        <h3 className="pt-1 text-sm font-medium text-muted-foreground">Détail par interface</h3>
      )}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {interfaces.map(([name, points]) => (
          <div key={name} className="rounded-xl border border-border bg-card p-4">
            <h3 className="mb-3 text-sm font-medium">{name}</h3>
            <ResponsiveContainer width="100%" height={200}>
              <LineChart data={points.map((p) => ({ ...p, label: fmtTime(p.t) }))}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                <XAxis dataKey="label" tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} tickLine={false} axisLine={false} />
                <YAxis tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} tickLine={false} axisLine={false} tickFormatter={fmtBps} width={70} />
                <Tooltip
                  contentStyle={{ background: "var(--card)", border: "1px solid var(--border)", borderRadius: 8, fontSize: 12 }}
                  formatter={(v: number) => fmtBps(v)}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Line type="monotone" dataKey="in_bps" name="Entrant" stroke="#10b981" dot={false} strokeWidth={1.5} />
                <Line type="monotone" dataKey="out_bps" name="Sortant" stroke="#f59e0b" dot={false} strokeWidth={1.5} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        ))}
      </div>
    </div>
  );
}

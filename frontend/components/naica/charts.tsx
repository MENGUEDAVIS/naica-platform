"use client";

import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Cell as PieCell,
} from "recharts";
import type { SiteScore, Severity } from "@/lib/api";

export const SEVERITY_COLORS: Record<Severity, string> = {
  CRITIQUE: "#ef4444",
  CRITICAL: "#ef4444",
  HAUTE: "#f59e0b",
  HIGH: "#f59e0b",
  MOYENNE: "#3b82f6",
  MEDIUM: "#3b82f6",
  BASSE: "#64748b",
  LOW: "#64748b",
  INFO: "#94a3b8",
};

function scoreColor(score: number) {
  if (score >= 80) return "#10b981"; // vert
  if (score >= 50) return "#f59e0b"; // ambre
  return "#ef4444"; // rouge
}

export function SiteScoresChart({ data }: { data: SiteScore[] }) {
  return (
    <div className="rounded-xl border border-border bg-card p-6">
      <div className="mb-4">
        <h3 className="text-sm font-medium">Score de conformité par site</h3>
        <p className="text-xs text-muted-foreground">Moyenne sur 7 jours (%)</p>
      </div>
      <ResponsiveContainer width="100%" height={280}>
        <BarChart data={data} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
          <XAxis
            dataKey="site"
            tick={{ fontSize: 11, fill: "var(--muted-foreground)" }}
            tickLine={false}
            axisLine={false}
            interval={0}
            angle={-30}
            textAnchor="end"
            height={50}
          />
          <YAxis
            domain={[0, 100]}
            tick={{ fontSize: 11, fill: "var(--muted-foreground)" }}
            tickLine={false}
            axisLine={false}
          />
          <Tooltip
            contentStyle={{
              background: "var(--card)",
              border: "1px solid var(--border)",
              borderRadius: 8,
              fontSize: 12,
            }}
            formatter={(v: number) => [`${v}%`, "Score"]}
          />
          <Bar dataKey="score" radius={[4, 4, 0, 0]}>
            {data.map((d) => (
              <Cell key={d.site} fill={scoreColor(d.score)} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function SeverityDonut({ data }: { data: Record<Severity, number> }) {
  const pie = (Object.keys(data) as Severity[]).map((k) => ({
    name: k,
    value: data[k],
  }));
  const total = pie.reduce((s, p) => s + p.value, 0);

  return (
    <div className="rounded-xl border border-border bg-card p-6">
      <div className="mb-4">
        <h3 className="text-sm font-medium">Non-conformités par sévérité</h3>
        <p className="text-xs text-muted-foreground">{total} constats actifs</p>
      </div>
      <ResponsiveContainer width="100%" height={280}>
        <PieChart>
          <Pie
            data={pie}
            dataKey="value"
            nameKey="name"
            innerRadius={60}
            outerRadius={95}
            paddingAngle={2}
          >
            {pie.map((p) => (
              <PieCell key={p.name} fill={SEVERITY_COLORS[p.name as Severity]} />
            ))}
          </Pie>
          <Tooltip
            contentStyle={{
              background: "var(--card)",
              border: "1px solid var(--border)",
              borderRadius: 8,
              fontSize: 12,
            }}
          />
        </PieChart>
      </ResponsiveContainer>
      <div className="mt-2 flex items-center justify-center gap-4">
        {pie.map((p) => (
          <div key={p.name} className="flex items-center gap-1.5">
            <span
              className="size-2.5 rounded-full"
              style={{ background: SEVERITY_COLORS[p.name as Severity] }}
            />
            <span className="text-xs text-muted-foreground">
              {p.name} · {p.value}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

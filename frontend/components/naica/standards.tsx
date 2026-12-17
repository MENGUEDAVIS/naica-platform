"use client";

import { useState } from "react";
import Link from "next/link";
import { ShieldCheck, Layers, FileDown, Copy, Check } from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import { downloadPost, type BaselinesResponse, type TypeBaseline, type DeviceConformity } from "@/lib/api";
import { KpiCard } from "./kpi-card";
import { DataTable, type Column } from "./data-table";
import { SeverityBadge, Loading, ErrorBox } from "./bits";
import { cn } from "@/lib/utils";

function confTone(pct: number) {
  return pct >= 80 ? "text-emerald-500" : pct >= 50 ? "text-amber-500" : "text-red-500";
}
function barTone(pct: number) {
  return pct >= 80 ? "bg-emerald-500" : pct >= 50 ? "bg-amber-500" : "bg-red-500";
}

function typeMarkdown(t: TypeBaseline): string {
  const rows = t.rules.map((r) => `| ${r.rule_id} — ${r.rule_name} | ${r.severity} |`).join("\n");
  return `# Configuration standardisée — ${t.label}\n\n| Règle | Sévérité |\n|---|---|\n${rows}\n\n\`\`\`\n${t.template}\n\`\`\`\n`;
}

const CONF_COLUMNS: Column<DeviceConformity>[] = [
  {
    key: "host", header: "Équipement", sortValue: (c) => c.hostname, csv: (c) => c.hostname,
    render: (c) => <Link href={`/device/${encodeURIComponent(c.hostname)}`} className="font-medium hover:underline">{c.hostname}</Link>,
  },
  { key: "site", header: "Site", sortValue: (c) => c.site ?? "", csv: (c) => c.site ?? "", render: (c) => <span className="text-muted-foreground">{c.site ?? "—"}</span> },
  { key: "role", header: "Type", sortValue: (c) => c.role, csv: (c) => c.role, render: (c) => <span className="text-muted-foreground">{c.role}</span> },
  { key: "gaps", header: "Règles en écart", align: "right", sortValue: (c) => c.failed, csv: (c) => `${c.failed}/${c.applicable}`, render: (c) => <span className="tabular-nums">{c.failed}/{c.applicable}</span> },
  {
    key: "conf", header: "Conformité", align: "right", sortValue: (c) => c.conformity, csv: (c) => c.conformity,
    render: (c) => <span className={cn("font-medium tabular-nums", confTone(c.conformity))}>{c.conformity}%</span>,
  },
];

export function StandardsContent() {
  const { data, error } = useApiGet<BaselinesResponse>("/api/v1/baselines");
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-4">
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <KpiCard title="Conformité moyenne au standard" value={data.avg_conformity !== null ? `${data.avg_conformity}%` : "—"} icon={ShieldCheck} tone={(data.avg_conformity ?? 0) >= 80 ? "success" : (data.avg_conformity ?? 0) >= 50 ? "warning" : "danger"} />
          <KpiCard title="Types standardisés" value={data.types.length} icon={Layers} />
          <KpiCard title="Hors baseline IOS" value={data.other_roles.join(", ") || "—"} icon={Layers} />
        </div>

        {/* Templates par type */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {data.types.map((t) => <TypeCard key={t.role} t={t} />)}
        </div>

        {/* Écart par équipement */}
        <div className="rounded-xl border border-border bg-card">
          <div className="border-b border-border px-4 py-3 text-sm font-medium">
            Écart de chaque équipement à son standard de type
          </div>
          <DataTable<DeviceConformity> rows={data.conformity} rowKey={(c) => c.hostname} csvName="naica-conformite-type" pageSize={20} columns={CONF_COLUMNS} />
        </div>
      </div>
    </div>
  );
}

function TypeCard({ t }: { t: TypeBaseline }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(t.template);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch { /* ignore */ }
  }
  return (
    <div className="rounded-xl border border-border bg-card">
      <div className="flex items-center justify-between border-b border-border px-4 py-3">
        <div>
          <h3 className="text-sm font-medium">{t.label}</h3>
          <p className="text-[11px] text-muted-foreground">{t.device_count} équipements · {t.rules.length} règles applicables</p>
        </div>
        <div className="flex items-center gap-1">
          <button onClick={copy} className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-1 text-xs hover:bg-muted" title="Copier le template">
            {copied ? <Check className="size-3.5 text-emerald-500" /> : <Copy className="size-3.5" />}
          </button>
          <button onClick={() => downloadPost("/api/v1/assistant/pdf", { content: typeMarkdown(t) }, `NAICA_standard_${t.role}.pdf`)} className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-1 text-xs hover:bg-muted">
            <FileDown className="size-3.5" /> PDF
          </button>
        </div>
      </div>
      <div className="flex flex-wrap gap-1 px-4 py-2">
        {t.rules.map((r) => (
          <span key={r.rule_id} className="inline-flex items-center gap-1 rounded-md border border-border bg-muted/40 px-1.5 py-0.5 text-[10px]">
            <SeverityBadge severity={r.severity} /> {r.rule_id}
          </span>
        ))}
      </div>
      <pre className="max-h-72 overflow-auto rounded-b-xl bg-zinc-950 p-3 font-mono text-[11px] leading-relaxed text-emerald-300">
        {t.template}
      </pre>
    </div>
  );
}

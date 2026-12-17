import Link from "next/link";
import type { SiteTopology } from "@/lib/api";
import { PostureLabel, RoleBadge, WanPill } from "../topology/status";
import { DeviceIcon, KIND_LABEL } from "../topology/device-icon";
import { cn } from "@/lib/utils";
import { Unknown } from "./section";

const STATUS: Record<string, { label: string; cls: string }> = {
  ok: { label: "Opérationnel", cls: "text-emerald-700 dark:text-emerald-400" },
  degraded: { label: "Dégradé", cls: "text-amber-700 dark:text-amber-400" },
  down: { label: "Hors service", cls: "text-red-700 dark:text-red-400" },
  unknown: { label: "Inconnu (non mesuré)", cls: "text-muted-foreground" },
};

/** Posture du site : l'essentiel d'abord (état, conformité, incidents, WAN, couverture de connaissance). */
export function SitePostureBar({ data }: { data: SiteTopology }) {
  const p = data.posture;
  const kinds = Object.entries(data.summary.by_kind);
  const cov = data.coverage;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <h2 className="text-lg font-semibold">{data.site}</h2>
        <RoleBadge role={data.role} />
        <WanPill
          state={data.wan.state}
          title={data.wan.links.length ? `Opérateurs : ${data.wan.links.map((l) => l.operator ?? l.local_interface ?? "?").join(", ")}` : "Aucune mesure WAN"}
        />
        <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
          {kinds.map(([k, n]) => (
            <span key={k} className="inline-flex items-center gap-1" title={KIND_LABEL[k as keyof typeof KIND_LABEL] ?? k}>
              <DeviceIcon kind={k as never} className="size-4" /> {n}
            </span>
          ))}
        </div>
        <span className="ml-auto text-[11px] text-muted-foreground">généré le {data.generated_at}</span>
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="État">
          {p ? (
            <span className={cn("text-sm font-semibold", STATUS[p.status]?.cls)}>
              {STATUS[p.status]?.label ?? p.status}
            </span>
          ) : <Unknown />}
          {p && <p className="text-[11px] text-muted-foreground">{p.online}/{p.devices} en ligne{(p.unknown ?? 0) > 0 ? ` · ${p.unknown} non mesuré(s)` : ""} · {p.unreachable} console injoignable</p>}
        </Stat>
        <Stat label="Conformité">
          {p ? <><PostureLabel posture={p.compliance.posture} />
            <p className="text-[11px] text-muted-foreground">
              {p.compliance.score != null ? `score ${p.compliance.score}% · ` : ""}{p.compliance.findings_critical} critique(s) · {p.compliance.cve_critical} CVE crit.
            </p></> : <Unknown />}
        </Stat>
        <Stat label="Incidents importants">
          <span className={cn("text-sm font-semibold", p && p.incidents.important > 0 ? "text-red-500" : "")}>{p ? p.incidents.important : "—"}</span>
          {p && <p className="text-[11px] text-muted-foreground">{p.incidents.critical} critique(s) · {p.incidents.high} haute(s)</p>}
          <Link href="/incidents" className="text-[11px] text-primary hover:underline">Voir les incidents</Link>
        </Stat>
        <Stat label="Network Knowledge Coverage" title={cov.caveat}>
          <div className="flex items-baseline gap-1.5">
            <span className="text-sm font-semibold tabular-nums">{cov.score != null ? `${cov.score} %` : "—"}</span>
            {cov.applicable_coverage != null && cov.applicable_coverage !== cov.score && (
              <span className="text-[10px] text-muted-foreground" title="Couverture applicable sur le périmètre réduit">
                (applicable: {cov.applicable_coverage}%)
              </span>
            )}
          </div>
          <p className="text-[11px] text-muted-foreground">
            couverture des faits collectés, <b>pas</b> exactitude · {data.summary.knowledge_gaps} lacune(s)
          </p>
          {cov.unresolved_expected_infrastructure && cov.unresolved_expected_infrastructure.length > 0 && (
            <div className="mt-1 flex flex-wrap gap-1">
              {cov.unresolved_expected_infrastructure.map((u) => (
                <span key={u} className="rounded bg-amber-500/10 px-1 py-0.5 text-[9px] font-medium text-amber-700 dark:text-amber-400">
                  {u.replace(/_/g, " ")}
                </span>
              ))}
            </div>
          )}
          <a href="#lacunes" className="text-[11px] text-primary hover:underline">Comment c&apos;est calculé</a>
        </Stat>
      </div>
    </div>
  );
}

function Stat({ label, children, title }: { label: string; children: React.ReactNode; title?: string }) {
  return (
    <div title={title} className="rounded-lg border border-border bg-card px-3 py-2">
      <p className="text-[10.5px] font-medium uppercase tracking-wide text-muted-foreground">{label}</p>
      <div className="mt-0.5 space-y-0.5">{children}</div>
    </div>
  );
}

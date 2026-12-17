import Link from "next/link";
import { ArrowDownRight, ArrowRight, ArrowUpRight } from "lucide-react";
import type { ComplianceFamily } from "@/lib/api";
import { SeverityBadge } from "../bits";
import { CountsBar } from "./bits";
import { cn } from "@/lib/utils";

const FW_LABEL: Record<string, string> = { "ISO-27001-2022": "ISO 27001:2022", "CIS-IOS": "CIS IOS", ANSSI: "ANSSI" };

function Trend({ t }: { t: ComplianceFamily["trend"] }) {
  const Icon = t.direction === "up" ? ArrowUpRight : t.direction === "down" ? ArrowDownRight : ArrowRight;
  return (
    <span title={`Écarts il y a ${t.days} j : ${t.fail_before} → aujourd'hui : ${t.fail_now}`}
      className={cn("inline-flex items-center gap-0.5 text-[11px] font-medium", t.direction === "up" ? "text-red-500" : t.direction === "down" ? "text-emerald-500" : "text-muted-foreground")}>
      <Icon className="size-3.5" /> {t.delta > 0 ? `+${t.delta}` : t.delta} / {t.days} j
    </span>
  );
}

/** Familles de contrôles systémiques : on ne démarre pas par des centaines de lignes. */
export function FamilyCards({ families }: { families: ComplianceFamily[] }) {
  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      {families.map((f) => {
        const ts = Object.entries(f.treatment_status);
        return (
          <section key={f.id} className="rounded-xl border border-border bg-card">
            <div className="flex items-start justify-between gap-2 border-b border-border px-4 py-3">
              <div>
                <h3 className="text-sm font-semibold">{f.title}</h3>
                <p className="mt-0.5 text-[11px] text-muted-foreground">{f.objective}</p>
              </div>
              {f.severity && <SeverityBadge severity={f.severity} />}
            </div>
            <div className="space-y-3 px-4 py-3 text-xs">
              {f.policy_count === 0 ? (
                <p className="text-muted-foreground">Aucune politique active : <b>absence de constat ≠ conformité</b>.</p>
              ) : (
                <>
                  <CountsBar counts={f.counts} />
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                    <span><b>{f.affected_devices}</b> équipement(s) en écart</span>
                    <span title={f.affected_sites.join(", ")}><b>{f.affected_sites.length}</b> site(s)</span>
                    <Trend t={f.trend} />
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {Object.entries(f.framework_mappings).map(([fw, m]) => (
                      <Link key={fw} href={`/conformite?framework=${fw}`} title={[...m.controls, ...m.topics].join(" · ")}
                        className="rounded-md border border-border bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground hover:bg-accent">
                        {FW_LABEL[fw] ?? fw} · {m.policies}
                      </Link>
                    ))}
                  </div>
                  <p className="text-muted-foreground">
                    Traitements : {ts.length ? ts.map(([s, n]) => `${n} ${s}`).join(" · ") : "aucun suivi"}
                    {f.governance.accepted_exceptions > 0 && ` · ${f.governance.accepted_exceptions} exception(s) acceptée(s)`}
                    {f.governance.expired_exceptions > 0 && <span className="text-red-500"> · {f.governance.expired_exceptions} exception(s) expirée(s)</span>}
                  </p>
                  <ul className="divide-y divide-border/50 rounded-lg border border-border">
                    {f.policies.map((p) => (
                      <li key={p.id}>
                        <Link href={`/conformite/policy/${encodeURIComponent(p.id)}`} className="flex items-center justify-between gap-2 px-2.5 py-1.5 hover:bg-muted/40">
                          <span className="truncate"><span className="font-mono text-[10px] text-muted-foreground">{p.id}</span> {p.title}</span>
                          <span className="shrink-0 tabular-nums text-muted-foreground">
                            {p.counts.FAIL > 0 ? <b className="text-red-500">{p.counts.FAIL} écart</b> : `${p.counts.PASS} ok`}
                            {p.counts.UNKNOWN > 0 && ` · ${p.counts.UNKNOWN} ?`}
                          </span>
                        </Link>
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </div>
          </section>
        );
      })}
    </div>
  );
}

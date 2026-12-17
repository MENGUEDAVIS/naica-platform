import type { EvalCounts, EvalState, GovernanceStatus } from "@/lib/api";
import { cn } from "@/lib/utils";

export const STATE_META: Record<EvalState, { label: string; cls: string; hint: string }> = {
  PASS: { label: "Conforme", cls: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400", hint: "Preuve examinée, exigence satisfaite" },
  FAIL: { label: "Écart", cls: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400", hint: "Preuve examinée, exigence non satisfaite" },
  UNKNOWN: { label: "Inconnu", cls: "border-dashed border-muted-foreground/50 bg-transparent text-muted-foreground", hint: "Preuve absente, ancienne ou ambiguë — n'est jamais compté conforme" },
  NOT_APPLICABLE: { label: "Sans objet", cls: "border-border bg-muted/40 text-muted-foreground", hint: "La politique ne s'applique pas à cet équipement" },
  ERROR: { label: "Erreur", cls: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400", hint: "Erreur technique de l'évaluateur (≠ non-conformité)" },
};

export function StateBadge({ state }: { state: EvalState }) {
  const m = STATE_META[state];
  return <span title={m.hint} className={cn("inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium", m.cls)}>{m.label}</span>;
}

export function GovernanceBadge({ status, title }: { status: GovernanceStatus; title?: string }) {
  if (status === "NONE") return null;
  return (
    <span title={title} className={cn("ml-1 inline-flex items-center rounded-full border px-1.5 py-0.5 text-[10px] font-medium",
      status === "ACCEPTED_EXCEPTION" ? "border-indigo-500/30 bg-indigo-500/10 text-indigo-600 dark:text-indigo-400" : "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-400")}>
      {status === "ACCEPTED_EXCEPTION" ? "Exception acceptée" : "Exception expirée"}
    </span>
  );
}

const BAR: Record<EvalState, string> = { PASS: "bg-emerald-500", FAIL: "bg-red-500", UNKNOWN: "bg-slate-400", NOT_APPLICABLE: "bg-slate-200 dark:bg-slate-700", ERROR: "bg-amber-500" };

/** Répartition des états : les INCONNUS sont montrés comme une part à part entière (jamais fondus dans « conforme »). */
export function CountsBar({ counts }: { counts: EvalCounts }) {
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  if (!total) return <p className="text-[11px] text-muted-foreground">aucune évaluation</p>;
  return (
    <div>
      <div className="flex h-2 overflow-hidden rounded-full bg-muted">
        {(Object.keys(BAR) as EvalState[]).map((s) => counts[s] ? <div key={s} className={BAR[s]} style={{ width: `${(100 * counts[s]) / total}%` }} title={`${STATE_META[s].label} : ${counts[s]}`} /> : null)}
      </div>
      <p className="mt-1 text-[11px] text-muted-foreground">
        {(Object.keys(BAR) as EvalState[]).filter((s) => counts[s]).map((s) => `${counts[s]} ${STATE_META[s].label.toLowerCase()}`).join(" · ")}
      </p>
    </div>
  );
}

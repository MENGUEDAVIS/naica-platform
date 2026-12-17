"use client";

import Link from "next/link";
import { cn } from "@/lib/utils";
import {
  type ExecutiveWatch, type WatchSignal, CLASS_LABEL, DECISION_TYPE_LABEL, businessImpactLabel, confidenceLabel, priorityLabel, watchBlockView,
} from "@/lib/watch";

const CLASS_STYLE: Record<WatchSignal["classification"], string> = {
  DECIDE: "text-red-700 dark:text-red-400 border-red-500/30 bg-red-500/10",
  MONITOR: "text-amber-800 dark:text-amber-400 border-amber-500/30 bg-amber-500/10",
  INFORM: "text-muted-foreground border-border bg-muted/40",
};

function SignalCard({ s }: { s: WatchSignal }) {
  return (
    <article className="rounded-lg border bg-card p-4" data-signal-class={s.classification}>
      <div className="mb-1 flex flex-wrap items-center gap-2 text-xs">
        <span className={cn("rounded-md border px-1.5 py-0.5 font-medium", CLASS_STYLE[s.classification])}>{CLASS_LABEL[s.classification]}</span>
        {s.kev && <span className="rounded-md border px-1.5 py-0.5 text-red-700 dark:text-red-400">Exploitée (CISA KEV)</span>}
        {s.decision_type && <span className="text-muted-foreground">{DECISION_TYPE_LABEL[s.decision_type] ?? s.decision_type}</span>}
      </div>
      <h3 className="text-sm font-medium">{s.title}</h3>
      <p className="mt-1 text-xs text-muted-foreground">{s.executive_summary}</p>
      {s.classification !== "INFORM" && (
        <p className="mt-1 text-xs">
          Priorité technique : <b>{priorityLabel(s.highest_technical_priority)}</b> · exécutive : <b>{priorityLabel(s.executive_priority)}</b> · impact métier : <b>{businessImpactLabel(s.business_impact)}</b>
        </p>
      )}
      <p className="mt-1 text-xs">{s.recommended_action}</p>
      {s.deadline && <p className="mt-1 text-[11px] text-muted-foreground">Référence {s.deadline.date} — {s.deadline.scope}</p>}
      <p className="mt-1 text-[11px] text-muted-foreground">
        {confidenceLabel(s.confidence)} · publié {s.freshness.published_at?.slice(0, 10) ?? "?"} · veille mise à jour {s.freshness.watch_last_success?.slice(0, 16) ?? "jamais"}
      </p>
    </article>
  );
}

/** Bloc « Signaux externes pertinents » : 3 à 5 signaux maximum, triés par pertinence exécutive, jamais une page de news. */
export function WatchSignalsBlock({ watch }: { watch: ExecutiveWatch | null | undefined }) {
  const v = watchBlockView(watch);
  if (v.status !== "ready") {
    return <p className="rounded-lg border bg-card p-4 text-sm text-muted-foreground" data-watch-state={v.status}>{v.message}</p>;
  }
  return (
    <div className="space-y-2" data-watch-state="ready">
      <p className="text-xs text-muted-foreground">{v.caption}</p>
      <div className="grid gap-3 md:grid-cols-2">{v.signals.map((s) => <SignalCard key={s.id} s={s} />)}</div>
      <p className="text-xs">
        {v.hidden > 0 && <span className="text-muted-foreground">{v.hidden} autre(s) signal(aux) non affiché(s). </span>}
        <Link href="/veille" className="text-primary hover:underline">Vue technique de la veille</Link>
      </p>
    </div>
  );
}

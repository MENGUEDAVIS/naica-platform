import type { Evidence, EvidenceState } from "@/lib/api";
import { cn } from "@/lib/utils";

/**
 * Langage visuel de la preuve — partagé par la vue Sites, le drill-down et (plus tard)
 * toute vue qui affiche une relation réseau. Une relation n'est jamais dessinée sans état.
 */
export const EVIDENCE_META: Record<
  EvidenceState,
  { label: string; hint: string; stroke: string; dash: string | undefined; width: number; badge: string }
> = {
  confirmed: {
    label: "Mesuré",
    hint: "Observé par un protocole (CDP/LLDP…) lors d'une collecte",
    stroke: "#64748b",
    dash: undefined,
    width: 1.8,
    badge: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
  },
  inferred: {
    label: "Déduit",
    hint: "Déduit d'indices (ex. ARP + table MAC) — à vérifier",
    stroke: "#d97706",
    dash: "6 4",
    width: 1.6,
    badge: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-400",
  },
  declared: {
    label: "Déclaré",
    hint: "Non observé sur le réseau (saisi ou configuré manuellement)",
    stroke: "#0ea5e9",
    dash: "2 4",
    width: 1.8,
    badge: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-400",
  },
  unknown: {
    label: "Inconnu",
    hint: "Aucune preuve collectée",
    stroke: "#94a3b8",
    dash: "1 5",
    width: 1.4,
    badge: "border-border bg-muted/40 text-muted-foreground",
  },
};

export function evidenceSummary(e: Evidence): string {
  const m = EVIDENCE_META[e.state] ?? EVIDENCE_META.unknown;
  const parts = [m.label];
  if (e.source && e.source !== "none") parts.push(`source ${e.source}`);
  if (e.confidence !== null && e.confidence !== undefined) parts.push(`confiance ${Math.round(e.confidence * 100)}%`);
  if (e.observed_at) parts.push(`observé ${e.observed_at}`);
  if (e.detail) parts.push(e.detail);
  return parts.join(" · ");
}

export function EvidenceBadge({ evidence, className }: { evidence: Evidence; className?: string }) {
  const m = EVIDENCE_META[evidence.state] ?? EVIDENCE_META.unknown;
  return (
    <span
      title={evidenceSummary(evidence)}
      className={cn("inline-flex items-center rounded-full border px-1.5 py-0.5 text-[10px] font-medium", m.badge, className)}
    >
      {m.label}
    </span>
  );
}

export function EvidenceLegend({ states = ["confirmed", "inferred", "declared"] as EvidenceState[] }) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
      {states.map((s) => {
        const m = EVIDENCE_META[s];
        return (
          <span key={s} className="flex items-center gap-1.5" title={m.hint}>
            <svg width="26" height="8" aria-hidden="true">
              <line x1="1" y1="4" x2="25" y2="4" stroke={m.stroke} strokeWidth={m.width} strokeDasharray={m.dash} strokeLinecap="round" />
            </svg>
            {m.label}
          </span>
        );
      })}
    </div>
  );
}

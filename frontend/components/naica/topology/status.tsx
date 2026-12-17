import type { Posture, SiteRole, WanState } from "@/lib/api";
import { cn } from "@/lib/utils";
import { evidenceSummary } from "./evidence";

const WAN: Record<WanState, { label: string; cls: string }> = {
  ok: { label: "Liens OK", cls: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400" },
  degraded: { label: "Dégradé", cls: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400" },
  down: { label: "Hors service", cls: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400" },
  unknown: { label: "Non mesuré", cls: "border-border bg-muted/40 text-muted-foreground" },
};

export function WanPill({ state, title }: { state: WanState; title?: string }) {
  const m = WAN[state] ?? WAN.unknown;
  return (
    <span title={title} className={cn("inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium", m.cls)}>
      {m.label}
    </span>
  );
}

const POSTURE: Record<Posture, { label: string; cls: string }> = {
  ok: { label: "Conforme", cls: "text-emerald-700 dark:text-emerald-400" },
  watch: { label: "À surveiller", cls: "text-amber-700 dark:text-amber-400" },
  critical: { label: "Critique", cls: "text-red-700 dark:text-red-400" },
  unknown: { label: "Non évalué", cls: "text-muted-foreground" },
};

export function PostureLabel({ posture }: { posture: Posture }) {
  const m = POSTURE[posture] ?? POSTURE.unknown;
  return <span className={cn("text-xs font-medium", m.cls)}>{m.label}</span>;
}

/** Rôle du site : affiché seulement s'il est connu ; l'origine de l'info reste en infobulle. */
export function RoleBadge({ role }: { role: SiteRole }) {
  if (!role.value) return null;
  const label = role.value.toUpperCase() === "HQ" ? "Siège · HQ" : role.value;
  return (
    <span
      title={evidenceSummary(role.evidence)}
      className="inline-flex items-center rounded-md border border-primary/30 bg-primary/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-primary"
    >
      {label}
      {role.evidence.state !== "declared" && <span className="ml-1 opacity-70">?</span>}
    </span>
  );
}

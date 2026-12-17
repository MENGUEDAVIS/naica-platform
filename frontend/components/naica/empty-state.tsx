import type { ComponentType, ReactNode } from "react";
import { Inbox } from "lucide-react";
import { cn } from "@/lib/utils";

export interface StandardEmptyStateProps {
  /** Constat factuel (ex. « Aucune alerte active »). */
  title: string;
  /** Raison explicite expliquant pourquoi la vue est vide. */
  reason: string;
  /** Libellé d'action optionnel. */
  actionLabel?: string;
  /** Callback déclenché au clic sur le bouton d'action. */
  onAction?: () => void;
  /** Code technique conservé uniquement en info-bulle (jamais affiché brut en texte principal). */
  technicalCode?: string | null;
  /** Icône optionnelle (par défaut : Inbox). */
  icon?: ComponentType<{ className?: string }>;
  /** Ton visuel optionnel : neutral par défaut, warn pour lacune/inconnu. */
  tone?: "neutral" | "warn";
  className?: string;
  children?: ReactNode;
}

/**
 * État vide normalisé NAICA :
 * - Constat (`title`)
 * - Raison (`reason`)
 * - Action optionnelle (`actionLabel` + `onAction`)
 * - `technicalCode` uniquement en attribut `title` (info-bulle), jamais en texte brut visible.
 */
export function StandardEmptyState({
  title,
  reason,
  actionLabel,
  onAction,
  technicalCode,
  icon: Icon = Inbox,
  tone = "neutral",
  className,
  children,
}: StandardEmptyStateProps) {
  return (
    <div
      role="status"
      title={technicalCode ? `Référence technique : ${technicalCode}` : undefined}
      className={cn(
        "flex flex-col items-center gap-1.5 rounded-xl border border-dashed p-6 text-center",
        tone === "warn" ? "border-amber-500/30 bg-amber-500/5" : "border-border bg-muted/20",
        className
      )}
    >
      <Icon className="size-5 text-muted-foreground" aria-hidden="true" />
      <p className="text-sm font-medium text-foreground">{title}</p>
      <p className="max-w-md text-xs text-muted-foreground">{reason}</p>
      {actionLabel && onAction && (
        <button
          type="button"
          onClick={onAction}
          className="mt-2 inline-flex items-center gap-1.5 rounded-md border border-border bg-background px-3 py-1.5 text-xs font-medium text-foreground transition-colors hover:bg-muted"
        >
          {actionLabel}
        </button>
      )}
      {children}
    </div>
  );
}

import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/** Section de la page Site : titre ancré, sous-titre « d'où vient l'info », contenu. */
export function Section({
  id, title, hint, right, children,
}: { id: string; title: string; hint?: string; right?: ReactNode; children: ReactNode }) {
  return (
    <section id={id} className="scroll-mt-16 rounded-xl border border-border bg-card">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-border px-4 py-3">
        <div>
          <h3 className="text-sm font-medium">{title}</h3>
          {hint && <p className="mt-0.5 text-[11px] text-muted-foreground">{hint}</p>}
        </div>
        {right}
      </div>
      {children}
    </section>
  );
}

/** L'inconnu est montré aussi nettement que le connu : pastille pointillée, jamais un tiret discret. */
export function Unknown({ children = "inconnu", title, className }: { children?: ReactNode; title?: string; className?: string }) {
  return (
    <span
      title={title}
      className={cn("inline-flex items-center rounded border border-dashed border-muted-foreground/50 px-1.5 py-px text-[10.5px] italic text-muted-foreground", className)}
    >
      {children}
    </span>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="p-4 text-sm text-muted-foreground">{children}</p>;
}

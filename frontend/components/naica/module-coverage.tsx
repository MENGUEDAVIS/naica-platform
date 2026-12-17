"use client";

import { AlertTriangle, RefreshCw } from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import { fieldCoverageLabel } from "@/lib/commissioning";

interface Response {
  code_source: string;
  modules: Array<{
    module: string;
    code: string;
    covered: number | null;
    total: number | null;
    field_pct: number | null;
    unit: string;
  }>;
}

/** Deux mesures distinctes par module : avancement du code (déclaré) et couverture terrain (mesurée). Jamais fusionnées. */
export function ModuleCoverage() {
  const { data, error, loading, refresh } = useApiGet<Response>("/api/v1/module-coverage");

  if (error || (!loading && !data)) {
    return (
      <section className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-4 text-xs" aria-label="Avancement par module">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <AlertTriangle className="size-4 text-amber-600 dark:text-amber-400 shrink-0" />
            <div>
              <h2 className="text-sm font-semibold text-foreground">Couverture par module indisponible</h2>
              <p className="text-muted-foreground mt-0.5">
                Les mesures de couverture terrain n&apos;ont pas pu être chargées ({error || "réponse vide"}). Aucun pourcentage n&apos;est estimé.
              </p>
            </div>
          </div>
          <button
            onClick={() => refresh()}
            className="inline-flex items-center gap-1.5 rounded-md border border-border bg-background px-2.5 py-1 text-xs font-medium hover:bg-muted"
          >
            <RefreshCw className="size-3" /> Réessayer
          </button>
        </div>
      </section>
    );
  }

  if (!data) {
    return <p className="text-sm text-muted-foreground">Chargement de la couverture par module…</p>;
  }

  const unmeasuredCount = data.modules.filter(
    (m) => m.field_pct === null || m.covered === null || m.total === null
  ).length;

  return (
    <section className="rounded-xl border border-border bg-card p-4" aria-label="Avancement par module">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold">Avancement par module</h2>
          <p className="text-[11px] text-muted-foreground">
            Avancement du code (déclaré) et couverture terrain (mesurée) sont affichés séparément et jamais fusionnés.
          </p>
        </div>
        {unmeasuredCount > 0 && (
          <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-800 dark:text-amber-300">
            {unmeasuredCount} module{unmeasuredCount > 1 ? "s" : ""} non évalué{unmeasuredCount > 1 ? "s" : ""} sur le terrain
          </span>
        )}
      </div>
      <div className="mt-3 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-border text-muted-foreground">
              <th className="py-1.5 pr-3 font-medium">Module</th>
              <th className="py-1.5 pr-3 font-medium" title={data.code_source}>Code (déclaré)</th>
              <th className="py-1.5 font-medium">Couverture terrain (mesurée)</th>
            </tr>
          </thead>
          <tbody>
            {data.modules.map((m) => {
              const isUnmeasured = m.field_pct === null || m.covered === null || m.total === null;
              return (
                <tr key={m.module} className="border-t border-border/60">
                  <td className="py-1.5 pr-3 font-medium">{m.module}</td>
                  <td className="py-1.5 pr-3 text-muted-foreground">{m.code}</td>
                  <td className="py-1.5">
                    {isUnmeasured ? (
                      <span className="inline-flex items-center gap-1.5">
                        <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800 dark:text-amber-300">
                          Non évalué
                        </span>
                        <span className="text-muted-foreground">{fieldCoverageLabel(m)}</span>
                      </span>
                    ) : (
                      <span className="font-medium tabular-nums text-foreground">{fieldCoverageLabel(m)}</span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-[11px] text-muted-foreground">{data.code_source}</p>
    </section>
  );
}

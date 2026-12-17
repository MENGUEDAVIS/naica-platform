"use client";

import Link from "next/link";
import { useState } from "react";
import { useApiGet } from "@/hooks/use-api";
import { StandardEmptyState } from "./empty-state";
import { IMPACT_TONE, sourcesFailedMessage, type Situation } from "@/lib/situations";
import { cn } from "@/lib/utils";

interface Indicator { id: string; label: string; value: number; detail: Array<Record<string, unknown>> }
interface Pilotage { indicateurs: Indicator[]; sources_failed: string[]; note: string }

interface ChangeItem {
  id: number;
  title: string | null;
  status: string;
  created_by: string | null;
  next: string;
}

interface WorkQueueSubset {
  situations: Situation[];
  demandes_de_changement: ChangeItem[];
  sources_failed: string[];
}

function rowText(r: Record<string, unknown>): string {
  return Object.entries(r).map(([k, v]) => `${k} : ${Array.isArray(v) ? v.join(", ") : String(v ?? "—")}`).join(" · ");
}

function summarizeObservations(s: Situation): string {
  const parts: string[] = [];
  if (s.contexte.incidents > 0) parts.push(`${s.contexte.incidents} incident(s)`);
  if (s.contexte.pannes_suivies > 0) parts.push(`${s.contexte.pannes_suivies} panne(s)`);
  if (s.contexte.alertes_actives > 0) parts.push(`${s.contexte.alertes_actives} alerte(s)`);
  const firstObs = s.observations.find((o) => o.text)?.text;
  if (parts.length > 0 && firstObs) return `${parts.join(" · ")} — ${firstObs}`;
  if (firstObs) return firstObs;
  if (parts.length > 0) return parts.join(" · ");
  return "Observation non détaillée";
}

function formatChangeStatus(status: string): string {
  const norm = status.toLowerCase();
  if (norm === "draft" || norm === "pending") return "En attente";
  if (norm === "simulated") return "Simulé";
  if (norm === "approved") return "Approuvé";
  if (norm === "rejected") return "Refusé";
  if (norm === "applied" || norm === "executed") return "Appliqué";
  return status;
}

/** Tableau de bord Responsable IT : indicateurs dépliables + tableaux de pilotage immédiatement exploitables. */
export function PilotageItContent() {
  const { data, error } = useApiGet<Pilotage>("/api/v1/pilotage-it");
  const { data: queue, error: queueError, loading: queueLoading } = useApiGet<WorkQueueSubset>("/api/v1/work-queue");
  const [open, setOpen] = useState<string | null>(null);

  if (error) return <StandardEmptyState title="Pilotage indisponible" reason="Le service n'a pas répondu ; aucun indicateur n'est affirmé." tone="warn" technicalCode={String(error)} />;
  if (!data) return <p className="p-4 text-sm text-muted-foreground">Chargement…</p>;

  const partial = sourcesFailedMessage(data.sources_failed);
  const queuePartial = queue ? sourcesFailedMessage(queue.sources_failed) : null;
  const changes = queue?.demandes_de_changement ?? [];
  const situations = queue?.situations ?? [];

  return (
    <div className="space-y-5">
      {partial && <p className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs">{partial}</p>}

      {/* 5 indicateurs clés dépliables */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {data.indicateurs.map((i) => (
          <button
            key={i.id}
            type="button"
            onClick={() => setOpen(open === i.id ? null : i.id)}
            aria-expanded={open === i.id}
            className={cn(
              "rounded-xl border bg-card p-4 text-left transition-colors hover:bg-muted/40",
              open === i.id ? "border-primary/60 bg-muted/30" : "border-border",
            )}
          >
            <div className="text-2xl font-semibold tabular-nums">{i.value}</div>
            <div className="text-xs text-muted-foreground">{i.label}</div>
          </button>
        ))}
      </div>

      {data.indicateurs.filter((i) => i.id === open).map((i) => (
        <section key={i.id} className="rounded-xl border border-border bg-card p-4" aria-label={i.label}>
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold">{i.label}</h2>
            <button type="button" onClick={() => setOpen(null)} className="text-xs text-muted-foreground hover:text-foreground">Fermer</button>
          </div>
          {i.detail.length === 0 ? (
            <p className="mt-2 text-xs text-muted-foreground">Aucun élément concerné.</p>
          ) : (
            <ul className="mt-2 space-y-1 text-xs">{i.detail.map((r, k) => <li key={k}>{rowText(r)}</li>)}</ul>
          )}
        </section>
      ))}

      {queuePartial && <p className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs">{queuePartial}</p>}

      {/* Tableau 1 : Demandes de changement en attente de validation / simulation */}
      <section className="rounded-xl border border-border bg-card" aria-label="Demandes de changement en attente">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
          <div>
            <h2 className="text-sm font-semibold">
              Demandes de changement en attente de validation / simulation
              {queue && <span className="ml-1.5 text-xs font-normal text-muted-foreground">({changes.length})</span>}
            </h2>
            <p className="text-xs text-muted-foreground">Changements réseau nécessitant simulation, arbitrage ou approbation.</p>
          </div>
          <Link href="/changements" className="text-xs font-medium text-primary hover:underline">
            Ouvrir les changements →
          </Link>
        </div>

        <div className="p-4">
          {queueError ? (
            <p className="text-xs text-amber-700 dark:text-amber-400">
              Liste des changements indisponible pour le moment — aucun chiffre n&apos;est affirmé.
            </p>
          ) : queueLoading && !queue ? (
            <p className="text-xs text-muted-foreground">Chargement des demandes de changement…</p>
          ) : changes.length === 0 ? (
            <p className="text-xs text-muted-foreground">Aucune demande de changement en attente.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-border text-left text-muted-foreground">
                    <th className="py-2 pr-3 font-medium">#</th>
                    <th className="py-2 pr-3 font-medium">Titre</th>
                    <th className="py-2 pr-3 font-medium">Statut</th>
                    <th className="py-2 pr-3 font-medium">Prochaine étape</th>
                    <th className="py-2 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {changes.map((c) => (
                    <tr key={c.id} className="hover:bg-muted/30">
                      <td className="py-2 pr-3 font-medium tabular-nums">#{c.id}</td>
                      <td className="py-2 pr-3">
                        <span className="font-medium text-foreground">{c.title ?? "(sans titre)"}</span>
                        {c.created_by && <span className="ml-1.5 text-muted-foreground">· {c.created_by}</span>}
                      </td>
                      <td className="py-2 pr-3">
                        <span className="inline-block rounded-md border border-border bg-muted/50 px-2 py-0.5 text-[11px]">
                          {formatChangeStatus(c.status)}
                        </span>
                      </td>
                      <td className="py-2 pr-3 text-muted-foreground">{c.next}</td>
                      <td className="py-2 text-right">
                        <Link href="/changements" className="font-medium text-primary hover:underline">
                          Examiner →
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      {/* Tableau 2 : Priorités transversales par site */}
      <section className="rounded-xl border border-border bg-card" aria-label="Priorités transversales par site">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
          <div>
            <h2 className="text-sm font-semibold">
              Priorités transversales par site
              {queue && <span className="ml-1.5 text-xs font-normal text-muted-foreground">({situations.length})</span>}
            </h2>
            <p className="text-xs text-muted-foreground">Situations ouvertes classées par impact métier puis ancienneté.</p>
          </div>
          <Link href="/situations" className="text-xs font-medium text-primary hover:underline">
            Voir toutes les situations →
          </Link>
        </div>

        <div className="p-4">
          {queueError ? (
            <p className="text-xs text-amber-700 dark:text-amber-400">
              Situations par site indisponibles pour le moment — aucun état n&apos;est affirmé.
            </p>
          ) : queueLoading && !queue ? (
            <p className="text-xs text-muted-foreground">Chargement des priorités par site…</p>
          ) : situations.length === 0 ? (
            <p className="text-xs text-muted-foreground">Aucune priorité transversale ouverte sur le périmètre mesuré.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-border text-left text-muted-foreground">
                    <th className="py-2 pr-3 font-medium">Site</th>
                    <th className="py-2 pr-3 font-medium">Impact</th>
                    <th className="py-2 pr-3 font-medium">Synthèse des observations</th>
                    <th className="py-2 pr-3 font-medium">Prochaine étape</th>
                    <th className="py-2 text-right font-medium">Dossier</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {situations.map((s) => (
                    <tr key={s.id} className="hover:bg-muted/30">
                      <td className="py-2 pr-3 font-medium whitespace-nowrap">
                        <Link href={`/sites/${encodeURIComponent(s.site)}`} className="hover:underline">
                          {s.site}
                        </Link>
                      </td>
                      <td className="py-2 pr-3 whitespace-nowrap">
                        <span className={cn("inline-block rounded-md border px-2 py-0.5 text-[11px] font-medium", IMPACT_TONE[s.impact] ?? IMPACT_TONE[0])}>
                          {s.impact_label}
                        </span>
                      </td>
                      <td className="py-2 pr-3 max-w-md truncate text-muted-foreground" title={summarizeObservations(s)}>
                        {summarizeObservations(s)}
                      </td>
                      <td className="py-2 pr-3 text-foreground">{s.action_proposee}</td>
                      <td className="py-2 text-right whitespace-nowrap">
                        <Link
                          href={s.site ? `/sites/${encodeURIComponent(s.site)}` : "/situations"}
                          className="font-medium text-primary hover:underline"
                        >
                          Ouvrir →
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      <p className="text-[11px] text-muted-foreground">{data.note}</p>
    </div>
  );
}

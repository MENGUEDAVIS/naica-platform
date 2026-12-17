"use client";

import Link from "next/link";
import { useApiGet } from "@/hooks/use-api";
import { StandardEmptyState } from "./empty-state";
import { useSiteFilter } from "./site-context";
import { IMPACT_TONE, causeLabel, filterBySite, sourcesFailedMessage, type Situation } from "@/lib/situations";
import { cn } from "@/lib/utils";

export interface SituationsResponse { count: number; situations: Situation[]; sources_failed: string[] }

export function SituationCard({ s }: { s: Situation }) {
  return (
    <article className="rounded-xl border border-border bg-card p-4" aria-label={`Situation ${s.site}`}>
      <header className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold">{s.site}</h3>
        <span className={cn("rounded-md border px-2 py-0.5 text-[11px] font-medium", IMPACT_TONE[s.impact] ?? IMPACT_TONE[0])}>Impact : {s.impact_label}</span>
      </header>
      <p className="mt-1 text-[11px] text-muted-foreground">Depuis {s.since ?? "date inconnue"} · {s.contexte.alertes_actives} alerte(s) · {s.contexte.incidents} incident(s) · {s.contexte.pannes_suivies} panne(s) suivie(s)</p>
      <dl className="mt-3 grid gap-3 text-xs md:grid-cols-2">
        <div><dt className="font-semibold">Observations</dt>
          <dd><ul className="mt-1 space-y-0.5">{s.observations.slice(0, 8).map((o, i) => (
            <li key={i}><span className="text-muted-foreground">[{o.kind}{o.evidence ? ` · ${o.evidence}` : ""}]</span> {o.text}</li>))}</ul></dd></div>
        <div><dt className="font-semibold">Évaluation</dt><dd className="mt-1">{causeLabel(s.evaluation)}</dd>
          <dt className="mt-2 font-semibold">Veille</dt><dd className="mt-1 text-muted-foreground" title={s.veille.state}>{s.veille.message}</dd></div>
      </dl>
      <p className="mt-3 rounded-md bg-muted/50 p-2 text-xs"><b>Action proposée :</b> {s.action_proposee}</p>
    </article>
  );
}

/** Situations ouvertes : un objet par site qui regroupe incidents, pannes et alertes. Lecture seule. */
export function SituationsContent() {
  const { selectedSite } = useSiteFilter();
  const { data, error } = useApiGet<SituationsResponse>("/api/v1/situations");
  if (error) return <StandardEmptyState title="Situations indisponibles" reason="Le service n'a pas répondu ; aucune situation n'est affirmée." tone="warn" technicalCode={String(error)} />;
  if (!data) return <p className="p-4 text-sm text-muted-foreground">Chargement…</p>;
  const items = filterBySite(data.situations, selectedSite);
  const partial = sourcesFailedMessage(data.sources_failed);
  return (
    <div className="h-full overflow-y-auto p-4 space-y-3">
      {partial && <p className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs">{partial}</p>}
      {items.length === 0
        ? <StandardEmptyState title="Aucune situation ouverte" reason="Aucun incident, aucune panne suivie et aucune alerte active sur le périmètre choisi." />
        : items.map((s) => <SituationCard key={s.id} s={s} />)}
      <p className="text-[11px] text-muted-foreground">Détail d'un incident : <Link className="underline" href="/incidents">Incidents & pannes</Link></p>
    </div>
  );
}

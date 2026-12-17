"use client";

import { useState } from "react";
import { useApiGet } from "@/hooks/use-api";
import type { DevicesResponse } from "@/lib/api";
import { formatHeadline, outageStateLabel, rootCauseLabel, sortFlapping } from "@/lib/outage";

interface Analysis { site: string; evaluated_at: string; counts: { UP: number; DOWN: number; UNKNOWN: number; total: number }; state: string; headline?: string;
  domains: Array<{ root_candidates?: Array<{ id: string }>; confidence?: string; isolated_count?: number; effective_isolated_count?: number; alive_despite_cut?: string[]; [k: string]: unknown }>; unverified: string[] }
interface Spof { count: number; caveat: string; spof: Array<{ id: string; tier: number; kind: string; isolates: number; isolates_by_kind: Record<string, number> }>; already_disconnected_from_root: string[] }
interface History { hours: number; count: number; flapping: Array<{ hostname: string; transitions: number }>; events: Array<{ id: number; hostname: string; state: string; previous_state: string | null; changed_at: string; latency_ms: number | null; source: string }> }
interface Active { count: number; state: string; outages: Array<Record<string, unknown>> }

const TONE: Record<string, string> = { ok: "text-emerald-600", warn: "text-amber-600", bad: "text-red-600", muted: "text-muted-foreground" };

/** Pannes localisées, points uniques de défaillance, historique d'état. Lecture seule : rien n'est modifié ni notifié d'ici. */
export function PannesContent() {
  const devices = useApiGet<DevicesResponse>("/api/v1/devices");
  const sites = [...(devices.data?.sites ?? [])].sort();
  const [picked, setPicked] = useState<string>("");
  const site = picked || sites[0] || "";
  const q = encodeURIComponent(site);
  const analysis = useApiGet<Analysis>(site ? `/api/v1/sites/${q}/outage-analysis` : "");
  const spof = useApiGet<Spof>(site ? `/api/v1/sites/${q}/single-points-of-failure` : "");
  const history = useApiGet<History>(site ? `/api/v1/sites/${q}/state-history?hours=24` : "");
  const active = useApiGet<Active>("/api/v1/outages/active");
  const st = analysis.data ? outageStateLabel(analysis.data.state) : null;

  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto max-w-6xl space-y-6 p-4 lg:p-6">
        <section className="rounded-lg border bg-card p-4" aria-label="Pannes suivies">
          <h2 className="text-sm font-semibold">Pannes suivies (toutes zones)</h2>
          <p className="mt-1 text-sm text-muted-foreground">
            {active.error ? "Indisponible." : active.data ? (active.data.count ? `${active.data.count} panne(s) localisée(s) en cours de suivi.` : "Aucune panne localisée en cours.") : "Chargement…"}
          </p>
        </section>

        <div className="flex items-center gap-3">
          <label className="text-sm" htmlFor="site">Site</label>
          <select id="site" className="rounded border bg-background p-2 text-sm" value={site} onChange={(e) => setPicked(e.target.value)}>
            {sites.map((s) => <option key={s}>{s}</option>)}
          </select>
        </div>

        <section className="rounded-lg border bg-card p-4" aria-label="Analyse de panne">
          <h2 className="text-sm font-semibold">Analyse de la situation</h2>
          {analysis.error ? <p className="text-sm text-red-600">Analyse indisponible.</p> : !analysis.data ? <p className="text-sm text-muted-foreground">Chargement…</p> : (
            <div className="mt-2 space-y-2 text-sm">
              <p className={`font-medium ${TONE[st!.tone]}`}>{st!.label} — {formatHeadline(analysis.data.headline, analysis.data.state)}</p>
              <p className="text-muted-foreground">
                {analysis.data.counts.UP} en ligne · {analysis.data.counts.DOWN} injoignable(s) · {analysis.data.counts.UNKNOWN} sans mesure récente (sur {analysis.data.counts.total}). Évalué {analysis.data.evaluated_at}.
              </p>
              {analysis.data.domains.length > 0 && (
                <ul className="list-disc pl-5">
                  {analysis.data.domains.map((d, i) => (
                    <li key={i}>
                      Cause probable : <b>{rootCauseLabel(d)}</b> — {d.effective_isolated_count ?? d.isolated_count ?? 0} équipement(s) isolé(s) ou non vérifiables
                      {d.alive_despite_cut?.length ? ` (${d.alive_despite_cut.length} répondent pourtant au ping : non comptés)` : ""}
                    </li>
                  ))}
                </ul>
              )}
              {analysis.data.unverified.length > 0 && <p className="text-xs text-muted-foreground">Non vérifiables : {analysis.data.unverified.slice(0, 8).join(", ")}{analysis.data.unverified.length > 8 ? "…" : ""}</p>}
            </div>
          )}
        </section>

        <section className="rounded-lg border bg-card p-4" aria-label="Points uniques de défaillance">
          <h2 className="text-sm font-semibold">Points uniques de défaillance</h2>
          {!spof.data ? <p className="text-sm text-muted-foreground">{spof.error ? "Indisponible." : "Chargement…"}</p> : (
            <>
              <p className="mt-1 text-xs text-muted-foreground">{spof.data.caveat}</p>
              <table className="mt-2 w-full text-left text-sm">
                <thead><tr className="text-xs text-muted-foreground"><th className="py-1">Équipement</th><th>Rôle</th><th>Isolerait</th><th>Détail</th></tr></thead>
                <tbody>
                  {spof.data.spof.slice(0, 25).map((s) => (
                    <tr key={s.id} className="border-t">
                      <td className="py-1 font-medium">{s.id}</td><td>{s.kind} (niv. {s.tier})</td><td>{s.isolates}</td>
                      <td className="text-xs text-muted-foreground">{Object.entries(s.isolates_by_kind).map(([k, v]) => `${v} ${k}`).join(" · ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {spof.data.already_disconnected_from_root.length > 0 && <p className="mt-2 text-xs text-muted-foreground">Déjà déconnectés de la racine dans la topologie observée : {spof.data.already_disconnected_from_root.join(", ")}</p>}
            </>
          )}
        </section>

        <section className="rounded-lg border bg-card p-4" aria-label="Historique d'état">
          <h2 className="text-sm font-semibold">Historique d'état (24 h)</h2>
          {!history.data ? <p className="text-sm text-muted-foreground">{history.error ? "Indisponible." : "Chargement…"}</p> : (
            <div className="mt-2 space-y-2 text-sm">
              {history.data.flapping.length > 0 && <p className="text-amber-600">Instables : {sortFlapping(history.data.flapping).map((f) => `${f.hostname} (${f.transitions})`).join(", ")}</p>}
              {history.data.events.length === 0 ? <p className="text-muted-foreground">Aucun changement d'état.</p> : (
                <ul className="divide-y">
                  {history.data.events.map((e) => (
                    <li key={e.id} className="flex justify-between py-1">
                      <span><b>{e.hostname}</b> : {e.previous_state ?? "?"} → {e.state}</span>
                      <span className="text-xs text-muted-foreground">{e.changed_at}{e.latency_ms != null ? ` · ${e.latency_ms} ms` : ""}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

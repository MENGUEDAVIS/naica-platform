"use client";

import { ShieldCheck, AlertCircle, Info, Radio, Layers, Network, Clock, Database } from "lucide-react";
import type { SiteAssuranceResponse, SiteTrustState } from "@/lib/api";
import { HelpHint } from "@/components/naica/help-hint";
import { TrustBadge } from "@/components/naica/bits";

const TRUST_CONFIG: Record<SiteTrustState, { label: string; badgeClass: string; desc: string }> = {
  AUTHORITATIVE: {
    label: "Mesuré en direct",
    badgeClass: "bg-emerald-500/15 text-emerald-700 border-emerald-500/30 dark:text-emerald-400",
    desc: "Découverte live actuelle, structure validée, aucune preuve de cœur obsolète.",
  },
  PARTIAL: {
    label: "Partielle",
    badgeClass: "bg-amber-500/15 text-amber-700 border-amber-500/30 dark:text-amber-400",
    desc: "Topologie exploitable mais reposant sur des observations de cœur obsolètes (> 48h) ou des écarts structurels.",
  },
  LIMITED: {
    label: "Restreinte",
    badgeClass: "bg-blue-500/15 text-blue-700 border-blue-500/30 dark:text-blue-400",
    desc: "Seul un petit sous-ensemble de l'infrastructure est observé ; commutateurs ou VLANs non résolus.",
  },
  UNKNOWN: {
    label: "Indéterminée",
    badgeClass: "bg-muted text-muted-foreground border-border",
    desc: "Données d'observation insuffisantes pour reconstruire le site.",
  },
};

export function AssuranceHeader({ data }: { data: SiteAssuranceResponse }) {
  const trust = TRUST_CONFIG[data.trust_state] ?? TRUST_CONFIG.UNKNOWN;
  const c = data.counters;
  const cov = data.knowledge_coverage;

  return (
    <div className="space-y-3">
      {/* Fleet Authority Banner (Fleet level, not an alarm) */}
      {!data.fleet_authoritative && (
        <div className="flex items-center justify-between rounded-lg border border-border/80 bg-muted/40 px-3.5 py-2 text-[11px] text-muted-foreground">
          <div className="flex items-center gap-2">
            <Info className="size-4 shrink-0 text-primary/80" />
            <span>
              <strong className="font-semibold text-foreground">Cartographie multi-sites en consolidation conservatrice</strong>
              {" — "}
              Statut flotte d&apos;entreprise : autorité conservatrice appliquée tant que des sites critiques reposent sur des preuves partielles ou obsolètes.
            </span>
          </div>
          <span className="shrink-0 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
            Gouvernance Cartographie CFAO
          </span>
        </div>
      )}

      {/* Insufficient Topology Knowledge Banner (GAP-028/H) */}
      {data.operations?.campus_topology_state === "insufficient_knowledge" && (
        <div className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-800 dark:text-amber-300">
          <AlertCircle className="size-4 shrink-0 text-amber-700 dark:text-amber-400" />
          <span>
            <strong>Connaissance topologique insuffisante :</strong> l&apos;absence d&apos;alerte ne signifie pas que le campus est sain. Une découverte réseau (session de lecture seule) est requise pour cartographier les commutateurs et liens d&apos;accès.
          </span>
        </div>
      )}

      {/* Main Assurance Card */}
      <div className="rounded-xl border border-border bg-card p-4 shadow-xs">
        <div className="flex flex-wrap items-start justify-between gap-4">
          {/* Site & Trust Badge */}
          <div className="space-y-1">
            <div className="flex items-center gap-2.5">
              <h1 className="text-xl font-bold tracking-tight text-foreground">{data.site}</h1>
              <TrustBadge level={data.trust_state} reason={data.trust_reason} className="px-2.5 text-xs" />
              <HelpHint term="trust" />
            </div>
            <p className="text-xs text-muted-foreground max-w-2xl">{data.trust_reason}</p>
            <p className="text-[11px] text-muted-foreground italic max-w-2xl pt-0.5">
              Définition opérationnelle : {trust.desc}
            </p>
          </div>

          {/* Governing Coverage Metric */}
          <div className="flex items-center gap-3 rounded-lg border border-border/60 bg-muted/20 px-3 py-2">
            <div className="text-right">
              <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Couverture Gouvernante</p>
              <div className="flex items-baseline justify-end gap-1">
                <span className="text-2xl font-bold tracking-tight text-foreground">{cov.governing_score}%</span>
                <span className="text-[10px] text-muted-foreground">/ 100%</span>
              </div>
            </div>
            <div className="h-8 w-px bg-border/80" />
            <div className="text-[10px] text-muted-foreground space-y-0.5">
              <p>Périmètre connu : <strong className="text-foreground">{cov.known_scope_coverage}%</strong></p>
              <p>Applicable : <strong className="text-foreground">{cov.applicable_coverage}%</strong></p>
            </div>
          </div>
        </div>

        {/* Provenance & Sessions Bar */}
        <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-border/60 pt-3 text-[11px] text-muted-foreground">
          <div className="flex items-center gap-1.5">
            <Clock className="size-3.5 text-primary/70" />
            <span>Dernière collecte :</span>
            <strong className="text-foreground font-mono">
              {data.provenance.latest_live_collection_at ?? "Non collecté live"}
            </strong>
          </div>
          <div className="flex items-center gap-1.5">
            <Database className="size-3.5 text-primary/70" />
            <span>Session de référence :</span>
            <strong className="text-foreground font-mono">
              {data.provenance.latest_discovery_session_id ?? "Session inconnue"}
            </strong>
          </div>
          {data.provenance.evidence_sessions.length > 1 && (
            <div className="flex items-center gap-1">
              <span>({data.provenance.evidence_sessions.length} sessions agrégées :</span>
              <span className="font-mono text-[10px] text-foreground">
                {data.provenance.evidence_sessions.join(", ")}
              </span>
              <span>)</span>
            </div>
          )}
        </div>

        {/* Explicit Counters Bar */}
        <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4 border-t border-border/60 pt-3 text-xs">
          {/* Équipements */}
          <div className="space-y-0.5">
            <p className="text-[11px] font-medium text-muted-foreground flex items-center gap-1">
              <Radio className="size-3" /> Équipements ({c.known_devices} connus)
            </p>
            <p className="text-foreground">
              <strong className="font-semibold text-emerald-700 dark:text-emerald-400">{c.live_collected_devices}</strong> live
              {" · "}
              <strong className="font-semibold text-foreground">{c.indirectly_observed_devices}</strong> indirects
              {c.stale_only_devices > 0 && (
                <>
                  {" · "}
                  <strong className="font-semibold text-amber-700 dark:text-amber-400">{c.stale_only_devices}</strong> obsolètes
                </>
              )}
            </p>
          </div>

          {/* Liens Confirmés */}
          <div className="space-y-0.5">
            <p className="text-[11px] font-medium text-muted-foreground flex items-center gap-1">
              <Network className="size-3" /> Liens confirmés ({c.confirmed_links})
            </p>
            <p className="text-foreground">
              <strong className="font-semibold text-emerald-700 dark:text-emerald-400">{c.fresh_confirmed_links}</strong> frais
              {c.stale_confirmed_links > 0 && (
                <>
                  {" · "}
                  <strong className="font-semibold text-amber-700 dark:text-amber-400">{c.stale_confirmed_links}</strong> obsolètes
                </>
              )}
            </p>
          </div>

          {/* Liens Inférés */}
          <div className="space-y-0.5">
            <p className="text-[11px] font-medium text-muted-foreground flex items-center gap-1">
              <Layers className="size-3" /> Liens inférés ({c.inferred_links})
            </p>
            <p className="text-foreground">
              <strong className="font-semibold text-foreground">{c.fresh_inferred_links}</strong> frais
              {c.stale_inferred_links > 0 && (
                <>
                  {" · "}
                  <strong className="font-semibold text-amber-700 dark:text-amber-400">{c.stale_inferred_links}</strong> obsolètes
                </>
              )}
            </p>
          </div>

          {/* Total & Fraîcheur globale */}
          <div className="space-y-0.5">
            <p className="text-[11px] font-medium text-muted-foreground">Total relations topo</p>
            <p className="text-foreground font-mono">
              <strong className="font-bold text-foreground">{c.total_links}</strong> liens (
              <span className={c.stale_links > 0 ? "text-amber-700 dark:text-amber-400 font-semibold" : "text-emerald-700 dark:text-emerald-400 font-semibold"}>
                {c.total_fresh_links} frais
              </span>
              {c.stale_links > 0 && `, ${c.stale_links} obsolètes`})
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

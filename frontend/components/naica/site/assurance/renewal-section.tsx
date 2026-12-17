"use client";

import { useState } from "react";
import { TrendingUp, AlertTriangle, Search, ExternalLink, Info, Shield, Layers } from "lucide-react";
import type { SiteAssuranceRenewalAsset } from "@/lib/api";
import type { DrawerEvidenceData } from "./evidence-drawer";

interface RenewalSectionProps {
  summary: {
    total: number;
    by_horizon: Record<string, number>;
    priority_may_be_underestimated?: number;
  };
  assets: SiteAssuranceRenewalAsset[];
  onInspectEvidence: (data: DrawerEvidenceData) => void;
}

const HORIZON_BADGES: Record<string, { label: string; className: string }> = {
  immediate: {
    label: "Immédiat",
    className: "bg-red-500/15 text-red-700 border-red-500/30 dark:text-red-400 font-bold",
  },
  "0-6 months": {
    label: "0 à 6 mois",
    className: "bg-orange-500/15 text-orange-700 border-orange-500/30 dark:text-orange-400 font-medium",
  },
  "6-12 months": {
    label: "6 à 12 mois",
    className: "bg-amber-500/15 text-amber-700 border-amber-500/30 dark:text-amber-400",
  },
  "12-24 months": {
    label: "12 à 24 mois",
    className: "bg-blue-500/15 text-blue-700 border-blue-500/30 dark:text-blue-400",
  },
  monitor: {
    label: "À surveiller",
    className: "bg-muted text-muted-foreground border-border",
  },
};

export function RenewalSection({ summary, assets, onInspectEvidence }: RenewalSectionProps) {
  const [filterHorizon, setFilterHorizon] = useState<string>("ALL");
  const [search, setSearch] = useState<string>("");

  const filtered = assets.filter((a) => {
    if (filterHorizon !== "ALL" && a.horizon !== filterHorizon) return false;
    if (search) {
      const q = search.toLowerCase();
      return (
        a.hostname.toLowerCase().includes(q) ||
        a.role.toLowerCase().includes(q)
      );
    }
    return true;
  });

  return (
    <section id="renewal" className="scroll-mt-16 rounded-xl border border-border bg-card p-4 space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3">
        <div>
          <div className="flex items-center gap-2">
            <TrendingUp className="size-5 text-indigo-500" />
            <h2 className="text-base font-semibold">Plan de Renouvellement & Horizons de Priorité</h2>
            <span className="rounded bg-muted px-2 py-0.5 text-[10px] font-mono text-muted-foreground">
              {assets.length} actifs scorés
            </span>
          </div>
          <p className="mt-1 text-xs text-muted-foreground">
            Modèle transparent à composantes visibles : pondération stricte par rôle réseau (cœur prioritaire sur distribution et accès).
          </p>
        </div>

        {/* Horizon Badges Filter */}
        <div className="flex items-center gap-1.5 text-xs">
          {[
            { id: "ALL", label: `Tous (${assets.length})` },
            { id: "immediate", label: `Immédiat (${summary.by_horizon?.immediate ?? 0})` },
            { id: "0-6 months", label: `0-6m (${summary.by_horizon?.["0-6 months"] ?? 0})` },
            { id: "6-12 months", label: `6-12m (${summary.by_horizon?.["6-12 months"] ?? 0})` },
            { id: "monitor", label: `Monitor (${summary.by_horizon?.monitor ?? 0})` },
          ].map((h) => (
            <button
              key={h.id}
              onClick={() => setFilterHorizon(h.id)}
              className={`rounded-lg px-2.5 py-1 text-[11px] font-medium transition-colors ${
                filterHorizon === h.id
                  ? "bg-primary text-primary-foreground"
                  : "bg-muted text-muted-foreground hover:bg-muted/80"
              }`}
            >
              {h.label}
            </button>
          ))}
        </div>
      </div>

      {/* Role Weighting Topology Invariant Banner */}
      <div className="flex items-start gap-2.5 rounded-lg border border-border bg-muted/30 p-3 text-xs text-muted-foreground">
        <Layers className="size-4 shrink-0 text-primary mt-0.5" />
        <div>
          <strong className="text-foreground">Respect de l&apos;architecture réseau :</strong> Un équipement de cœur (<span className="font-mono text-foreground font-semibold">core / firewall</span>, poids rôle = 8.0) atteint un score de priorité plus élevé qu&apos;un commutateur d&apos;accès (<span className="font-mono text-foreground">access</span>, poids rôle = 2.4) pour des obsolescences matérielles identiques. Zéro risque arbitraire inventé sur composante inconnue.
        </div>
      </div>

      {/* Search Input */}
      <div className="flex items-center gap-2">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-2.5 size-3.5 text-muted-foreground" />
          <input
            type="text"
            placeholder="Rechercher un équipement ou un rôle..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full rounded-lg border border-border bg-background py-1.5 pl-8 pr-3 text-xs placeholder:text-muted-foreground focus:outline-hidden focus:ring-1 focus:ring-primary"
          />
        </div>
        <span className="text-[11px] text-muted-foreground whitespace-nowrap">
          {filtered.length} affiché(s) sur {assets.length}
        </span>
      </div>

      {/* Table */}
      <div className="overflow-x-auto rounded-lg border border-border">
        <table className="w-full text-left text-xs">
          <thead className="bg-muted/50 text-[11px] text-muted-foreground">
            <tr>
              <th className="py-2 px-3">Équipement</th>
              <th className="py-2 px-3">Rôle Topo</th>
              <th className="py-2 px-3">Score Priorité</th>
              <th className="py-2 px-3">Horizon Attribué</th>
              <th className="py-2 px-3">Composantes Clés</th>
              <th className="py-2 px-3">Inconnus</th>
              <th className="py-2 px-3 text-right">Détails</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-8 text-center text-muted-foreground">
                  Aucun actif ne correspond aux critères sélectionnés.
                </td>
              </tr>
            ) : (
              filtered.map((a) => {
                const badge = HORIZON_BADGES[a.horizon] ?? HORIZON_BADGES.monitor;

                return (
                  <tr key={a.hostname} className="hover:bg-muted/20 transition-colors">
                    <td className="py-2.5 px-3">
                      <div className="font-mono font-medium text-foreground">{a.hostname}</div>
                    </td>
                    <td className="py-2.5 px-3">
                      <span className="rounded bg-muted/80 px-2 py-0.5 text-[10px] font-medium uppercase text-muted-foreground">
                        {a.role}
                      </span>
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono font-bold text-foreground text-sm">{a.score.toFixed(1)}</span>
                        <span className="text-[10px] text-muted-foreground">/ 100</span>
                      </div>
                      <div className="text-[10px] text-muted-foreground">
                        Borne : [{a.score_range[0].toFixed(0)} - {a.score_range[1].toFixed(0)}]
                      </div>
                    </td>
                    <td className="py-2.5 px-3">
                      <span className={`inline-flex rounded border px-2 py-0.5 text-[10px] ${badge.className}`}>
                        {badge.label}
                      </span>
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="flex flex-wrap gap-1 max-w-xs">
                        {a.components?.slice(0, 3).map((c) => (
                          <span
                            key={c.id}
                            className={`rounded px-1.5 py-0.5 text-[10px] ${
                              c.points > 0 ? "bg-primary/10 text-primary font-medium" : "bg-muted text-muted-foreground"
                            }`}
                          >
                            {c.id.replace("lifecycle_", "").replace("vulnerability_", "")}: +{c.points}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-muted-foreground">
                      {a.unknown_components.length > 0 ? (
                        <span className="text-amber-700 dark:text-amber-400 text-[10px]">
                          {a.unknown_components.length} composante(s)
                        </span>
                      ) : (
                        <span className="text-emerald-700 dark:text-emerald-400 text-[10px]">Complet</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        onClick={() =>
                          onInspectEvidence({
                            title: `Priorité de renouvellement : ${a.hostname}`,
                            category: "Plan de Renouvellement",
                            device: a.hostname,
                            role: a.role,
                            source: "Calcul transparent score = Σ poids × fraction",
                            sessionId: null,
                            observedAt: null,
                            stale: null,
                            confidence: null,
                            note: a.horizon_basis ? a.horizon_basis.join(" ; ") : "Basé sur les composantes de cycle de vie et rôle réseau.",
                            rawSafeText: `Score: ${a.score} (borne: ${a.score_range[0]}-${a.score_range[1]})\nHorizon: ${a.horizon}\nComposantes:\n${(a.components || []).map((c) => `  - ${c.label}: ${c.points} pts (known: ${c.known})`).join("\n")}`,
                          })
                        }
                        className="inline-flex items-center gap-1 rounded bg-muted/60 px-2 py-1 text-[11px] text-muted-foreground hover:bg-primary/10 hover:text-primary transition-colors"
                      >
                        <ExternalLink className="size-3" /> Inspecter
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

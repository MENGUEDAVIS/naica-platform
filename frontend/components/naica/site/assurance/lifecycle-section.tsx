"use client";

import { useState } from "react";
import { Clock, Shield, Search, ExternalLink, Info, CheckCircle2, AlertTriangle, HelpCircle } from "lucide-react";
import type { SiteAssuranceLifecycleAsset } from "@/lib/api";
import type { DrawerEvidenceData } from "./evidence-drawer";

interface LifecycleSectionProps {
  summary: {
    past_eol: number;
    past_eos: number;
    approaching_eos: number;
    supported: number;
    unknown: number;
  };
  assets: SiteAssuranceLifecycleAsset[];
  onInspectEvidence: (data: DrawerEvidenceData) => void;
}

const STATUS_BADGES: Record<string, { label: string; className: string }> = {
  end_of_support: {
    label: "End-of-Support (EoL)",
    className: "bg-red-500/15 text-red-700 border-red-500/30 dark:text-red-400 font-bold",
  },
  end_of_security_support: {
    label: "Fin Support Sécurité",
    className: "bg-orange-500/15 text-orange-700 border-orange-500/30 dark:text-orange-400 font-medium",
  },
  end_of_maintenance: {
    label: "Fin Maintenance SW",
    className: "bg-amber-500/15 text-amber-700 border-amber-500/30 dark:text-amber-400",
  },
  end_of_sale: {
    label: "Fin de Vente",
    className: "bg-amber-500/10 text-amber-700 dark:text-amber-400 border-border",
  },
  approaching_end_of_support: {
    label: "Fin Support Proche",
    className: "bg-amber-500/15 text-amber-700 border-amber-500/30 dark:text-amber-400",
  },
  supported: {
    label: "Supporté",
    className: "bg-emerald-500/15 text-emerald-700 border-emerald-500/30 dark:text-emerald-400 font-medium",
  },
  in_sale: {
    label: "En Vente",
    className: "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/20",
  },
  unknown: {
    label: "Inconnu (Non Daté)",
    className: "bg-muted text-muted-foreground border-border",
  },
};

export function LifecycleSection({ summary, assets, onInspectEvidence }: LifecycleSectionProps) {
  const [search, setSearch] = useState<string>("");

  const filtered = assets.filter((a) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      a.hostname.toLowerCase().includes(q) ||
      a.pid.toLowerCase().includes(q) ||
      a.role.toLowerCase().includes(q)
    );
  });

  return (
    <section id="lifecycle" className="scroll-mt-16 rounded-xl border border-border bg-card p-4 space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3">
        <div>
          <div className="flex items-center gap-2">
            <Clock className="size-5 text-orange-500" />
            <h2 className="text-base font-semibold">Cycle de Vie Matériel & Logiciel (Dynamic EoX)</h2>
            <span className="rounded bg-muted px-2 py-0.5 text-[10px] font-mono text-muted-foreground">
              {assets.length} actifs inventoriés
            </span>
          </div>
          <p className="mt-1 text-xs text-muted-foreground">
            Statuts calculés dynamiquement à l&apos;affichage par rapport à la date du jour. Zéro estimation arbitraire d&apos;âge.
          </p>
        </div>

        {/* Status Count Badges */}
        <div className="flex items-center gap-1.5 text-[11px]">
          {summary.past_eol > 0 && (
            <span className="rounded bg-red-500/15 px-2 py-0.5 font-bold text-red-700 dark:text-red-400">
              {summary.past_eol} EoL dépassé
            </span>
          )}
          {summary.past_eos > 0 && (
            <span className="rounded bg-amber-500/15 px-2 py-0.5 font-medium text-amber-700 dark:text-amber-400">
              {summary.past_eos} Fin de support
            </span>
          )}
          <span className="rounded bg-muted px-2 py-0.5 text-muted-foreground">
            {summary.unknown} inconnu(s)
          </span>
        </div>
      </div>

      {/* Dynamic Date Invariant Notice */}
      <div className="flex items-start gap-2.5 rounded-lg border border-border bg-muted/30 p-3 text-xs text-muted-foreground">
        <Info className="size-4 shrink-0 text-primary mt-0.5" />
        <div>
          <strong className="text-foreground">Règle de traçabilité des jalons :</strong> Les statuts de cycle de vie reposent exclusivement sur des jalons constructeur officiels datés (API Cisco EoX, export client ou table curée). En l&apos;absence de bulletin officiel, le statut est maintenu à <span className="font-semibold text-foreground">INCONNU</span> : aucune date de fin de vie n&apos;est déduite de l&apos;ancienneté d&apos;une version logicielle ou d&apos;un produit.
        </div>
      </div>

      {/* Search Input */}
      <div className="flex items-center gap-2">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-2.5 size-3.5 text-muted-foreground" />
          <input
            type="text"
            placeholder="Rechercher par équipement, modèle PID ou rôle..."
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
              <th className="py-2 px-3">PID / Modèle exact</th>
              <th className="py-2 px-3">Statut Consolidé</th>
              <th className="py-2 px-3">Fin de vente</th>
              <th className="py-2 px-3">Fin support sécurité</th>
              <th className="py-2 px-3">Fin de support (EoS)</th>
              <th className="py-2 px-3 text-right">Preuve</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-8 text-center text-muted-foreground">
                  Aucun équipement ne correspond aux critères.
                </td>
              </tr>
            ) : (
              filtered.map((a) => {
                const badge = STATUS_BADGES[a.overall_status] ?? STATUS_BADGES.unknown;
                const eosDate = a.milestones.end_of_sale?.date;
                const secDate = a.milestones.security_support_end?.date;
                const ldDate = a.milestones.end_of_support?.date;

                return (
                  <tr key={a.hostname} className="hover:bg-muted/20 transition-colors">
                    <td className="py-2.5 px-3">
                      <div className="font-mono font-medium text-foreground">{a.hostname}</div>
                      <div className="text-[10px] uppercase text-muted-foreground">{a.role} ({a.tier})</div>
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="font-mono font-semibold">{a.pid}</div>
                      <div className="text-[10px] text-muted-foreground">
                        {a.pid_state === "confirmed" ? "PID Confirmé" : "PID Déclaré/Incertain"}
                      </div>
                    </td>
                    <td className="py-2.5 px-3">
                      <span className={`inline-flex rounded border px-2 py-0.5 text-[10px] ${badge.className}`}>
                        {badge.label}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-muted-foreground">
                      {eosDate ?? <span className="text-muted-foreground/50">Inconnu</span>}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-muted-foreground">
                      {secDate ?? <span className="text-muted-foreground/50">Inconnu</span>}
                    </td>
                    <td className="py-2.5 px-3 font-mono font-medium">
                      {ldDate ? (
                        <span className="text-foreground">{ldDate}</span>
                      ) : (
                        <span className="text-muted-foreground/50">Inconnu</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        onClick={() =>
                          onInspectEvidence({
                            title: `Cycle de vie : ${a.hostname} (${a.pid})`,
                            category: "Cycle de Vie Constructeur",
                            device: a.hostname,
                            role: a.role,
                            source: "show inventory / show version & Cisco EoX",
                            sessionId: null,
                            observedAt: null,
                            stale: a.stale ?? null,
                            confidence: null,
                            note: a.notes ?? "Jalons constructeur officiels.",
                            rawSafeText: `Fiabilité de la source: ${a.reliability ?? "inconnue"}
PID: ${a.pid} (state: ${a.pid_state})\nNuméro de série: ${a.serial}\nStatut matériel: ${a.hardware_status}\nStatut logiciel: ${a.software_status}\nJalons inconnus: ${a.unknown_milestones.join(", ")}`,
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

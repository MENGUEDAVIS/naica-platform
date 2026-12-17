"use client";

import { useState } from "react";
import {
  AlertTriangle,
  ShieldAlert,
  Search,
  ExternalLink,
  Info,
  CheckCircle2,
  HelpCircle,
} from "lucide-react";
import type { SiteAssuranceVulnerability, Severity } from "@/lib/api";
import type { DrawerEvidenceData } from "./evidence-drawer";
import { HelpHint } from "@/components/naica/help-hint";

interface VulnerabilitiesSectionProps {
  summary: {
    total_advisories: number;
    confirmed_exposures: number;
    possible_exposures: number;
    critical_exposures: number;
    not_applicable: number;
    unknown: number;
  };
  items: SiteAssuranceVulnerability[];
  onInspectEvidence: (data: DrawerEvidenceData) => void;
}

const SEV_BADGES: Record<Severity, string> = {
  CRITIQUE: "bg-red-500/15 text-red-700 border-red-500/30 dark:text-red-400 font-bold",
  CRITICAL: "bg-red-500/15 text-red-700 border-red-500/30 dark:text-red-400 font-bold",
  HAUTE: "bg-amber-500/15 text-amber-700 border-amber-500/30 dark:text-amber-400",
  HIGH: "bg-amber-500/15 text-amber-700 border-amber-500/30 dark:text-amber-400",
  MOYENNE: "bg-blue-500/15 text-blue-700 border-blue-500/30 dark:text-blue-400",
  MEDIUM: "bg-blue-500/15 text-blue-700 border-blue-500/30 dark:text-blue-400",
  BASSE: "bg-slate-500/15 text-slate-600 border-slate-500/30 dark:text-slate-400",
  LOW: "bg-slate-500/15 text-slate-600 border-slate-500/30 dark:text-slate-400",
  INFO: "bg-slate-500/10 text-slate-500 border-slate-500/20",
};

export function VulnerabilitiesSection({
  summary,
  items,
  onInspectEvidence,
}: VulnerabilitiesSectionProps) {
  const [filterState, setFilterState] = useState<string>("ALL");
  const [search, setSearch] = useState<string>("");

  const filtered = items.filter((v) => {
    if (filterState === "CONFIRMED" && v.applicability_state !== "confirmed") return false;
    if (filterState === "POSSIBLE" && v.applicability_state !== "possible") return false;
    if (filterState === "CRITICAL" && v.cvss_score < 9.0) return false;
    if (search) {
      const q = search.toLowerCase();
      return (
        v.cve_id.toLowerCase().includes(q) ||
        v.title.toLowerCase().includes(q) ||
        v.affected_devices.some((d) => d.hostname.toLowerCase().includes(q))
      );
    }
    return true;
  });

  return (
    <section id="vulnerabilities" className="scroll-mt-16 rounded-xl border border-border bg-card p-4 space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3">
        <div>
          <div className="flex items-center gap-2">
            <ShieldAlert className="size-5 text-red-500" />
            <h2 className="text-base font-semibold">Vulnérabilités & Applicabilité PSIRT</h2>
            <span className="rounded bg-muted px-2 py-0.5 text-[10px] font-mono text-muted-foreground">
              {summary.total_advisories} avis identifiés
            </span>
          </div>
          <p className="mt-1 text-xs text-muted-foreground">
            Distinction rigoureuse entre version de catalogue listée et exposition confirmée par les fonctions activées. <HelpHint term="confirmed-cve" /> <HelpHint term="possible-cve" />
          </p>
        </div>

        {/* Filters */}
        <div className="flex items-center gap-1.5 text-xs">
          {[
            { id: "ALL", label: `Tous (${items.length})` },
            { id: "CONFIRMED", label: `Confirmées (${summary.confirmed_exposures})` },
            { id: "POSSIBLE", label: `Possibles (${summary.possible_exposures})` },
            { id: "CRITICAL", label: "CVSS ≥ 9.0" },
          ].map((btn) => (
            <button
              key={btn.id}
              onClick={() => setFilterState(btn.id)}
              className={`rounded-lg px-2.5 py-1 text-[11px] font-medium transition-colors ${
                filterState === btn.id
                  ? "bg-primary text-primary-foreground"
                  : "bg-muted text-muted-foreground hover:bg-muted/80"
              }`}
            >
              {btn.label}
            </button>
          ))}
        </div>
      </div>

      {/* Applicability Invariant Notice */}
      <div className="flex items-start gap-2.5 rounded-lg border border-border bg-muted/30 p-3 text-xs text-muted-foreground">
        <Info className="size-4 shrink-0 text-primary mt-0.5" />
        <div>
          <strong className="text-foreground">Règle de rigueur d&apos;applicabilité :</strong> Un équipement dont la version d&apos;OS est listée par le constructeur mais dont la fonction exigée n&apos;est pas observée comme explicitement activée est classé à l&apos;état <span className="font-semibold text-amber-700 dark:text-amber-400">POSSIBLE</span>. Les alertes critiques opérationnelles sont réservées aux seules expositions <span className="font-semibold text-emerald-700 dark:text-emerald-400">CONFIRMÉES</span> ({summary.critical_exposures} actuellement).
        </div>
      </div>

      {/* Search Input */}
      <div className="flex items-center gap-2">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-2.5 size-3.5 text-muted-foreground" />
          <input
            type="text"
            placeholder="Rechercher un CVE, titre ou équipement affecté..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full rounded-lg border border-border bg-background py-1.5 pl-8 pr-3 text-xs placeholder:text-muted-foreground focus:outline-hidden focus:ring-1 focus:ring-primary"
          />
        </div>
        <span className="text-[11px] text-muted-foreground whitespace-nowrap">
          {filtered.length} affiché(s) sur {items.length}
        </span>
      </div>

      {/* Table */}
      <div className="overflow-x-auto rounded-lg border border-border">
        <table className="w-full text-left text-xs">
          <thead className="bg-muted/50 text-[11px] text-muted-foreground">
            <tr>
              <th className="py-2 px-3">Identifiant CVE / Avis</th>
              <th className="py-2 px-3">Sévérité / CVSS</th>
              <th className="py-2 px-3">Applicabilité</th>
              <th className="py-2 px-3">Équipements affectés</th>
              <th className="py-2 px-3">Correctif / Contournement</th>
              <th className="py-2 px-3 text-right">Preuve</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-8 text-center text-muted-foreground">
                  Aucun avis de vulnérabilité ne correspond aux critères.
                </td>
              </tr>
            ) : (
              filtered.map((v) => {
                const isConfirmed = v.applicability_state === "confirmed";

                return (
                  <tr key={v.cve_id} className="hover:bg-muted/20 transition-colors">
                    <td className="py-2.5 px-3">
                      <div className="font-mono font-semibold text-foreground">{v.cve_id}</div>
                      <div className="text-[11px] text-muted-foreground line-clamp-1 max-w-md">{v.title}</div>
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="flex items-center gap-1.5">
                        <span className={`inline-flex rounded border px-1.5 py-0.5 text-[10px] font-semibold ${SEV_BADGES[v.severity] ?? ""}`}>
                          {v.severity}
                        </span>
                        <span className="font-mono text-[11px] font-medium">{v.cvss_score.toFixed(1)}</span>
                      </div>
                    </td>
                    <td className="py-2.5 px-3">
                      {isConfirmed ? (
                        <span className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-bold text-emerald-700 dark:text-emerald-400">
                          <CheckCircle2 className="size-3" /> CONFIRMÉE
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-400">
                          <HelpCircle className="size-3" /> POSSIBLE
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="flex flex-wrap gap-1 max-w-xs">
                        {v.affected_devices.slice(0, 4).map((d) => (
                          <span
                            key={d.hostname}
                            className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-foreground"
                          >
                            {d.hostname}
                          </span>
                        ))}
                        {v.affected_devices.length > 4 && (
                          <span className="rounded bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground">
                            +{v.affected_devices.length - 4}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-muted-foreground">
                      <div>{v.first_fixed ? `Fix: ${v.first_fixed}` : "Voir avis constructeur"}</div>
                      <div className="text-[10px]">
                        {v.workaround_available ? "Contournement documenté" : "Aucun contournement"}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        onClick={() =>
                          onInspectEvidence({
                            title: `${v.cve_id} : ${v.title}`,
                            category: "Applicabilité Vulnérabilité",
                            device: v.affected_devices[0]?.hostname,
                            role: v.affected_devices[0]?.role,
                            source: "Cisco PSIRT API & show running-config",
                            sessionId: null,
                            observedAt: null,
                            stale: null,
                            // Heuristique d'applicabilité (voir backend) : jamais présentée comme confiance de preuve observée.
                            confidence: null,
                            note: isConfirmed
                              ? "Exposition confirmée : release affectée selon constructeur et fonction activée observée dans running-config."
                              : "Exposition possible : la release d'OS est listée par l'avis constructeur mais la fonction requise n'a pas été confirmée activée.",
                            rawSafeText: `CVE: ${v.cve_id}\nCVSS: ${v.cvss_score}\nConfiance d'applicabilité (heuristique dérivée de l'état « ${v.applicability_state} », pas une mesure de preuve): ${v.applicability_confidence ?? v.confidence ?? "n/d"}\nAdvisory URL: ${v.advisory_url}\nÉquipements: ${v.affected_devices.map((d) => d.hostname).join(", ")}`,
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

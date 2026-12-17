"use client";

import { useState, Fragment } from "react";
import {
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  HelpCircle,
  MinusCircle,
  Clock,
  Search,
  ExternalLink,
  ChevronDown,
  ChevronRight,
} from "lucide-react";
import type {
  SiteAssuranceComplianceFinding,
  Severity,
} from "@/lib/api";
import type { DrawerEvidenceData } from "./evidence-drawer";
import { ContextualExplainer } from "@/components/naica/contextual-explainer";

interface ComplianceSectionProps {
  findings: SiteAssuranceComplianceFinding[];
  catalogVersion: string;
  counts: Record<string, number>;
  severities: Record<string, number>;
  staleCount: number;
  onInspectEvidence: (data: DrawerEvidenceData) => void;
}

const STATE_BADGES: Record<string, { label: string; icon: any; className: string }> = {
  PASS: {
    label: "PASS",
    icon: CheckCircle2,
    className: "bg-emerald-500/15 text-emerald-700 border-emerald-500/30 dark:text-emerald-400",
  },
  FAIL: {
    label: "FAIL",
    icon: XCircle,
    className: "bg-red-500/15 text-red-700 border-red-500/30 dark:text-red-400",
  },
  UNKNOWN: {
    label: "UNKNOWN",
    icon: HelpCircle,
    className: "bg-amber-500/15 text-amber-700 border-amber-500/30 dark:text-amber-400",
  },
  NOT_APPLICABLE: {
    label: "N/A",
    icon: MinusCircle,
    className: "bg-muted text-muted-foreground border-border",
  },
};

const SEV_BADGES: Record<Severity, string> = {
  CRITIQUE: "bg-red-500/15 text-red-700 border-red-500/30 dark:text-red-400",
  CRITICAL: "bg-red-500/15 text-red-700 border-red-500/30 dark:text-red-400",
  HAUTE: "bg-amber-500/15 text-amber-700 border-amber-500/30 dark:text-amber-400",
  HIGH: "bg-amber-500/15 text-amber-700 border-amber-500/30 dark:text-amber-400",
  MOYENNE: "bg-blue-500/15 text-blue-700 border-blue-500/30 dark:text-blue-400",
  MEDIUM: "bg-blue-500/15 text-blue-700 border-blue-500/30 dark:text-blue-400",
  BASSE: "bg-slate-500/15 text-slate-600 border-slate-500/30 dark:text-slate-400",
  LOW: "bg-slate-500/15 text-slate-600 border-slate-500/30 dark:text-slate-400",
  INFO: "bg-slate-500/10 text-slate-500 border-slate-500/20",
};

export function ComplianceSection({
  findings,
  catalogVersion,
  counts,
  severities,
  staleCount,
  onInspectEvidence,
}: ComplianceSectionProps) {
  const [filterState, setFilterState] = useState<string>("ALL");
  const [search, setSearch] = useState<string>("");
  const [expandedId, setExpandedId] = useState<string | null>(null);
  // Rendu par tranches : un grand site compte des centaines de lignes (≈ 12 000 nœuds DOM) ; les filtres portent sur tout.
  const PAGE = 50;
  const [limit, setLimit] = useState<number>(PAGE);

  const filtered = findings.filter((f) => {
    if (filterState !== "ALL" && f.state !== filterState) return false;
    if (search) {
      const q = search.toLowerCase();
      return (
        f.policy_id.toLowerCase().includes(q) ||
        f.title.toLowerCase().includes(q) ||
        f.hostname.toLowerCase().includes(q) ||
        f.role.toLowerCase().includes(q)
      );
    }
    return true;
  });

  return (
    <section id="compliance" className="scroll-mt-16 rounded-xl border border-border bg-card p-4 space-y-4">
      {/* Section Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3">
        <div>
          <div className="flex items-center gap-2">
            <ShieldCheck className="size-5 text-emerald-500" />
            <h2 className="text-base font-semibold">Conformité Technique & Politiques d&apos;Architecture</h2>
            <span className="rounded bg-muted px-2 py-0.5 text-[10px] font-mono text-muted-foreground">
              Catalogue v{catalogVersion}
            </span>
          </div>
          <p className="mt-1 text-xs text-muted-foreground">
            Évaluations déterministes v3 croisées au rôle réseau (cœur vs accès) et dégradées en UNKNOWN en cas de preuve obsolète (&gt; 48h).
          </p>
        </div>

        {/* Filter Badges */}
        <div className="flex items-center gap-1.5 text-xs">
          {["ALL", "FAIL", "UNKNOWN", "PASS", "NOT_APPLICABLE"].map((st) => (
            <button
              key={st}
              onClick={() => setFilterState(st)}
              className={`rounded-lg px-2.5 py-1 text-[11px] font-medium transition-colors ${
                filterState === st
                  ? "bg-primary text-primary-foreground"
                  : "bg-muted text-muted-foreground hover:bg-muted/80"
              }`}
            >
              {st === "ALL" ? `Tous (${findings.length})` : `${st} (${counts[st] ?? 0})`}
            </button>
          ))}
        </div>
      </div>

      {/* Degradation notice banner if stale findings exist */}
      {staleCount > 0 && (
        <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-400">
          <Clock className="size-4 shrink-0 mt-0.5" />
          <div>
            <strong className="font-semibold">Principe de Prudence & Dégradation d&apos;Évidence :</strong>{" "}
            {staleCount} évaluation(s) sur ce site reposent sur des observations de plus de 48h. Les règles conformes (PASS) sur preuves obsolètes sont automatiquement converties en <span className="font-mono font-bold">UNKNOWN</span> (&laquo; Preuve trop ancienne &raquo;) pour éviter tout faux sentiment de sécurité.
          </div>
        </div>
      )}

      {/* Search Input */}
      <div className="flex items-center gap-2">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-2.5 size-3.5 text-muted-foreground" />
          <input
            type="text"
            placeholder="Filtrer par politique, équipement ou rôle..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full rounded-lg border border-border bg-background py-1.5 pl-8 pr-3 text-xs placeholder:text-muted-foreground focus:outline-hidden focus:ring-1 focus:ring-primary"
          />
        </div>
        <span className="text-[11px] text-muted-foreground whitespace-nowrap">
          {Math.min(limit, filtered.length)} affiché(s) sur {filtered.length} correspondant(s) ({findings.length} au total)
        </span>
      </div>

      {/* Findings Table */}
      <div className="overflow-x-auto rounded-lg border border-border">
        <table className="w-full text-left text-xs">
          <thead className="bg-muted/50 text-[11px] text-muted-foreground">
            <tr>
              <th className="py-2 px-3 w-8"><span className="sr-only">Détail</span></th>
              <th className="py-2 px-3">Politique</th>
              <th className="py-2 px-3">Sévérité</th>
              <th className="py-2 px-3">État</th>
              <th className="py-2 px-3">Équipement cible</th>
              <th className="py-2 px-3">Rôle Topo</th>
              <th className="py-2 px-3">Fraîcheur</th>
              <th className="py-2 px-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-8 text-center text-muted-foreground">
                  Aucun constat ne correspond aux critères sélectionnés.
                </td>
              </tr>
            ) : (
              filtered.slice(0, limit).map((f, idx) => {
                const key = `${f.policy_id}-${f.hostname}-${idx}`;
                const isExpanded = expandedId === key;
                const badge = STATE_BADGES[f.state] ?? STATE_BADGES.UNKNOWN;
                const Icon = badge.icon;

                return (
                  <Fragment key={key}>
                  <tr className="group hover:bg-muted/20 transition-colors">
                    <td className="py-2.5 px-3">
                      <button
                        type="button"
                        onClick={() => setExpandedId(isExpanded ? null : key)}
                        aria-expanded={isExpanded}
                        aria-label={`${isExpanded ? "Replier" : "Déplier"} le détail de ${f.policy_id}`}
                        className="text-muted-foreground hover:text-foreground"
                      >
                        {isExpanded ? <ChevronDown className="size-3.5" aria-hidden="true" /> : <ChevronRight className="size-3.5" aria-hidden="true" />}
                      </button>
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="font-mono font-medium text-foreground">{f.policy_id}</div>
                      <div className="text-[11px] text-muted-foreground line-clamp-1">{f.title}</div>
                      {f.alert_id && (
                        <div className="mt-0.5 flex items-center gap-1">
                          <a
                            href="#operations"
                            className="inline-flex items-center gap-1 rounded bg-red-500/10 px-1.5 py-0.2 text-[9px] font-mono font-semibold text-red-700 dark:text-red-400 hover:underline"
                            title={`Alerte opérationnelle associée : ${f.alert_id} (${f.alert_status})`}
                          >
                            ⚠️ Alerte {f.alert_id} ({f.alert_status})
                          </a>
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 px-3">
                      <span className={`inline-flex rounded border px-1.5 py-0.5 text-[10px] font-semibold ${SEV_BADGES[f.severity] ?? ""}`}>
                        {f.severity}
                      </span>
                    </td>
                    <td className="py-2.5 px-3">
                      <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[10px] font-bold ${badge.className}`}>
                        <Icon className="size-3" />
                        {badge.label}
                      </span>
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="font-mono font-medium">{f.hostname}</div>
                    </td>
                    <td className="py-2.5 px-3">
                      <span className="rounded bg-muted/80 px-1.5 py-0.5 text-[10px] font-medium uppercase text-muted-foreground">
                        {f.role}
                      </span>
                    </td>
                    <td className="py-2.5 px-3">
                      {f.stale ? (
                        <span className="inline-flex items-center gap-1 text-[11px] text-amber-700 dark:text-amber-400">
                          <Clock className="size-3" /> Obsolète (&gt; 48h)
                        </span>
                      ) : (
                        f.evaluated_at ? (
                          <span className="text-[11px] text-emerald-700 dark:text-emerald-400">Fraîche</span>
                        ) : (
                          <span className="text-[11px] text-muted-foreground">Inconnue</span>
                        )
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        onClick={() =>
                          onInspectEvidence({
                            title: `${f.policy_id} : ${f.title}`,
                            category: "Conformité Technique",
                            device: f.hostname,
                            role: f.role,
                            source: "running-config & show commands",
                            sessionId: null, // l'évaluation de conformité n'expose pas de session de découverte
                            observedAt: f.evaluated_at ?? null,
                            stale: f.evaluated_at ? f.stale : null,
                            confidence: null,
                            note: f.reason,
                            excerpts: f.evidence_items.flatMap((e) => e.excerpt),
                            rawSafeText: f.evidence_items.map((e) => `[${e.kind}] ${e.summary}`).join("\n"),
                          })
                        }
                        className="inline-flex items-center gap-1 rounded bg-muted/60 px-2 py-1 text-[11px] text-muted-foreground hover:bg-primary/10 hover:text-primary transition-colors"
                      >
                        <ExternalLink className="size-3" /> Inspecter
                      </button>
                    </td>
                  </tr>
                  {isExpanded && (
                    <tr key={`${key}-expanded`} className="bg-muted/15 border-b border-border/80">
                      <td colSpan={8} className="p-3 pl-10 space-y-2">
                        <div className="text-xs text-muted-foreground">
                          <strong className="text-foreground">Motif du constat :</strong> {f.reason}
                        </div>
                        <ContextualExplainer
                          endpoint="/api/v1/compliance/explain"
                          body={{ hostname: f.hostname, policy_id: f.policy_id }}
                          title={`Explication de la politique ${f.policy_id}`}
                          initialDeterministicText={f.reason}
                          deterministicHeader={`État NAICA : ${f.state} — Évaluateur certifié`}
                        />
                      </td>
                    </tr>
                  )}
                </Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
      {filtered.length > limit && (
        <div className="flex justify-center">
          <button
            type="button"
            onClick={() => setLimit((l) => l + PAGE)}
            className="rounded-md border border-border bg-background px-3 py-1.5 text-xs font-medium hover:bg-muted"
          >
            Afficher {Math.min(PAGE, filtered.length - limit)} de plus ({filtered.length - limit} restant(s))
          </button>
        </div>
      )}
    </section>
  );
}

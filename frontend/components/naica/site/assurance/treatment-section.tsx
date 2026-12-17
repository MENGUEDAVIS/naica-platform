"use client";

import { useState } from "react";
import {
  Wrench,
  ShieldAlert,
  CheckCircle2,
  XCircle,
  HelpCircle,
  Terminal,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Lock,
  FileCode,
  Sparkles,
  UserCheck,
} from "lucide-react";
import {
  apiPost,
  type SiteAssuranceTreatmentPlan,
  type SiteAssuranceTreatmentOption,
  type TreatmentPlanT,
} from "@/lib/api";
import { canPerformAction } from "@/lib/truth";
import { ContextualExplainer } from "@/components/naica/contextual-explainer";
import type { DrawerEvidenceData } from "./evidence-drawer";
import { HelpHint } from "@/components/naica/help-hint";

interface TreatmentSectionProps {
  summary: {
    total_plans: number;
    total_options: number;
    ready_count: number;
    blocked_count: number;
    approval_required_count: number;
    assisted_count: number;
    advisory_count: number;
    submittable_count: number;
  };
  plans: SiteAssuranceTreatmentPlan[];
  onInspectEvidence: (data: DrawerEvidenceData) => void;
}

const AUTO_BADGES: Record<string, { label: string; className: string }> = {
  advisory: {
    label: "Avis (Non exécutable)",
    className: "bg-muted text-muted-foreground border-border",
  },
  assisted: {
    label: "Assisté (Validation requise)",
    className: "bg-blue-500/15 text-blue-700 border-blue-500/30 dark:text-blue-400",
  },
  approval_required: {
    label: "Approbation explicite requise",
    className: "bg-purple-500/15 text-purple-600 border-purple-500/30 dark:text-purple-400 font-medium",
  },
};

export function TreatmentSection({ summary, plans, onInspectEvidence }: TreatmentSectionProps) {
  const [expandedOptionKey, setExpandedOptionKey] = useState<string | null>(null);
  const [detailsByPlan, setDetailsByPlan] = useState<Record<string, Record<string, Partial<SiteAssuranceTreatmentOption>>>>({});

  async function ensurePlanDetails(hostname: string, policyId: string): Promise<Record<string, Partial<SiteAssuranceTreatmentOption>>> {
    const planKey = `${policyId}:${hostname}`;
    if (detailsByPlan[planKey]) return detailsByPlan[planKey];
    try {
      const tp = await apiPost<TreatmentPlanT>("/api/v1/compliance/treatments/plan", {
        hostname,
        policy_id: policyId,
      });
      const map: Record<string, Partial<SiteAssuranceTreatmentOption>> = {};
      for (const o of tp.options ?? []) {
        map[o.id] = {
          objective: o.objective,
          operational_impact: o.operational_impact,
          prerequisites: o.prerequisites,
          commands: o.commands,
          guardrails: o.guardrails,
        };
      }
      setDetailsByPlan((prev) => ({ ...prev, [planKey]: map }));
      return map;
    } catch {
      return {};
    }
  }

  return (
    <section id="treatment" className="scroll-mt-16 rounded-xl border border-border bg-card p-4 space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3">
        <div>
          <div className="flex items-center gap-2">
            <Wrench className="size-5 text-teal-500" />
            <h2 className="text-base font-semibold">Préparation aux Traitements & Gating de Sécurité</h2>
            <HelpHint term="treatment" />
            <span className="rounded bg-muted px-2 py-0.5 text-[10px] font-mono text-muted-foreground">
              {summary.total_options} options analysées
            </span>
          </div>
          <p className="mt-1 text-xs text-muted-foreground">
            Aucune remédiation aveugle : soumission bloquée dès qu&apos;un prérequis est inconnu, un paramètre ouvert, ou une preuve obsolète.
          </p>
        </div>

        {/* Counter Summary Badges */}
        <div className="flex items-center gap-1.5 text-xs">
          <span className="rounded bg-emerald-500/15 px-2 py-0.5 font-bold text-emerald-700 dark:text-emerald-400">
            {summary.submittable_count} soumettable(s)
          </span>
          <span className="rounded bg-amber-500/15 px-2 py-0.5 font-medium text-amber-700 dark:text-amber-400">
            {summary.blocked_count} bloquée(s) par sécurité
          </span>
          <span className="rounded bg-muted px-2 py-0.5 text-muted-foreground">
            {summary.advisory_count} avis pur(s)
          </span>
        </div>
      </div>

      {/* Safety Gating Banner */}
      <div className="flex items-start gap-2.5 rounded-lg border border-teal-500/30 bg-teal-500/10 p-3 text-xs text-teal-800 dark:text-teal-300">
        <Lock className="size-4 shrink-0 mt-0.5" />
        <div>
          <strong className="font-semibold">Garde-fous stricts de non-régression opérationnelle :</strong> Une option de traitement est strictement <em>non soumettable</em> (<span className="font-mono">submittable = false</span>) si : (1) au moins un prérequis réseau n&apos;est pas satisfait ou est inconnu, (2) des paramètres &lt;PARAM&gt; restent ouverts, (3) l&apos;identité matérielle (PID) n&apos;est pas confirmée, ou (4) les preuves live de l&apos;équipement sont obsolètes (&gt; 48h) ou l&apos;équipement injoignable.
        </div>
      </div>

      {/* Plans List */}
      <div className="space-y-4">
        {plans.length === 0 ? (
          <div className="rounded-lg border border-border p-8 text-center text-xs text-muted-foreground">
            Aucun plan de traitement applicable sur ce site.
          </div>
        ) : (
          plans.map((p) => {
            const planKey = `${p.policy_id}:${p.target_device}`;
            const loadedPlanDetails = detailsByPlan[planKey] ?? {};

            return (
              <div key={`${p.policy_id}-${p.target_device}`} className="rounded-lg border border-border bg-card p-4 space-y-3">
                {/* Plan Target Header */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 pb-2.5">
                  <div className="flex items-center gap-2">
                    <Terminal className="size-4 text-primary" />
                    <span className="font-mono font-bold text-foreground">{p.policy_id}</span>
                    <span className="text-muted-foreground">→</span>
                    <span className="font-medium text-foreground">{p.policy_title}</span>
                  </div>
                  <div className="flex items-center gap-2 text-xs">
                    <span className="font-mono font-semibold text-foreground">{p.target_device}</span>
                    <span className="rounded bg-muted px-1.5 py-0.5 text-[10px] uppercase text-muted-foreground">
                      {p.role} ({p.tier})
                    </span>
                  </div>
                </div>

                {/* Options Cards */}
                <div className="space-y-2">
                  {p.options.map((rawOpt) => {
                    const opt: SiteAssuranceTreatmentOption = {
                      ...rawOpt,
                      ...(loadedPlanDetails[rawOpt.id] ?? {}),
                    };
                    const optKey = opt.treatment_id ?? `${p.policy_id}:${p.target_device}:${opt.id}`;
                    const isExpanded = expandedOptionKey === optKey;
                    const autoBadge = AUTO_BADGES[opt.automation_level] ?? AUTO_BADGES.advisory;
                    const prereqs = opt.prerequisites ?? [];
                    const cmdBlocks = opt.commands ?? [];

                    return (
                      <div
                        key={opt.id}
                        className={`rounded-lg border transition-colors ${
                          opt.submittable
                            ? "border-emerald-500/40 bg-emerald-500/5"
                            : opt.status === "advisory"
                            ? "border-border bg-muted/20"
                            : "border-amber-500/40 bg-amber-500/5"
                        }`}
                      >
                        {/* Option Header Row */}
                        <div className="flex flex-wrap items-center justify-between gap-3 p-3">
                          <div className="flex items-center gap-2.5 flex-1 min-w-[280px]">
                            <button
                              onClick={() => {
                                const next = isExpanded ? null : optKey;
                                setExpandedOptionKey(next);
                                if (next && (!rawOpt.prerequisites || !rawOpt.commands)) {
                                  void ensurePlanDetails(p.target_device, p.policy_id);
                                }
                              }}
                              type="button"
                              aria-expanded={isExpanded}
                              aria-label={`${isExpanded ? "Replier" : "Déplier"} le plan de traitement`}
                              className="text-muted-foreground hover:text-foreground"
                            >
                              {isExpanded ? <ChevronDown className="size-4" aria-hidden="true" /> : <ChevronRight className="size-4" aria-hidden="true" />}
                            </button>
                            <div>
                              <div className="flex items-center gap-2">
                                <span className="text-xs font-semibold text-foreground">{opt.title}</span>
                                <span className={`inline-flex rounded border px-2 py-0.5 text-[10px] ${autoBadge.className}`}>
                                  {autoBadge.label}
                                </span>
                              </div>
                              <p className="mt-0.5 text-[11px] text-muted-foreground line-clamp-1">
                                {opt.objective ?? `Risque : ${opt.risk ?? opt.risk_reduction}`}
                              </p>
                            </div>
                          </div>

                          {/* Status Badges */}
                          <div className="flex items-center gap-2">
                            {opt.submittable ? (
                              <span className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-xs font-bold text-emerald-700 dark:text-emerald-400">
                                <CheckCircle2 className="size-3.5" /> Prêt & Soumettable
                              </span>
                            ) : opt.status === "advisory" ? (
                              <span className="inline-flex items-center gap-1 rounded border border-border bg-muted px-2.5 py-1 text-xs font-medium text-muted-foreground">
                                <HelpCircle className="size-3.5" /> Avis Consultatif
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-xs font-bold text-amber-700 dark:text-amber-400">
                                <XCircle className="size-3.5" /> Soumission Bloquée
                              </span>
                            )}

                            <button
                              onClick={async () => {
                                let merged = opt;
                                if (!opt.prerequisites || !opt.commands) {
                                  const detMap = await ensurePlanDetails(p.target_device, p.policy_id);
                                  merged = { ...opt, ...(detMap[opt.id] ?? {}) };
                                }
                                const mPrereqs = merged.prerequisites ?? [];
                                const mCmds = merged.commands ?? [];
                                onInspectEvidence({
                                  title: `Traitement : ${merged.title} (${p.target_device})`,
                                  category: "Préparation au Traitement",
                                  device: p.target_device,
                                  role: p.role,
                                  source: "Planificateur d'architecture & garde-fous",
                                  sessionId: null,
                                  observedAt: null,
                                  stale: null,
                                  confidence: null,
                                  note: merged.submittable
                                    ? "Tous les prérequis sont vérifiés ; les commandes sont prêtes pour revue humaine."
                                    : `Bloqueurs : ${merged.submission_blockers.join(" ; ")}`,
                                  rawSafeText: `Option: ${merged.id}\nObjectif: ${merged.objective ?? "-"}\nImpact opérationnel: ${merged.operational_impact ?? "-"}\nRéduction de risque: ${merged.risk_reduction}\nPrérequis:\n${mPrereqs.map((pr) => `  - [${pr.status.toUpperCase()}] ${pr.id}: ${pr.description}`).join("\n")}\nCommandes prévues:\n${mCmds.flatMap((cb) => cb.commands).join("\n")}`,
                                });
                              }}
                              className="inline-flex items-center gap-1 rounded bg-muted/80 px-2 py-1 text-[11px] text-muted-foreground hover:bg-primary/10 hover:text-primary transition-colors"
                            >
                              <ExternalLink className="size-3" /> Preuve
                            </button>
                          </div>
                        </div>

                        {/* Expanded Details with 3 Distinct Visual Pillars */}
                        {isExpanded && (
                          <div className="border-t border-border/60 p-4 space-y-4 text-xs bg-background/50">

                            {/* 1. CONTRÔLE DÉTERMINISTE (DETERMINISTIC CONTROL) */}
                            <div className="rounded-lg border border-blue-500/30 bg-blue-500/5 p-3.5 space-y-3">
                              <div className="flex items-center justify-between border-b border-blue-500/20 pb-2">
                                <div className="flex items-center gap-2 text-blue-700 dark:text-blue-300 font-semibold uppercase tracking-wider text-[11px]">
                                  <ShieldAlert className="size-4" />
                                  <span>1. Contrôle Déterministe & Garde-Fous</span>
                                </div>
                                <span className="rounded bg-blue-500/20 px-2 py-0.5 text-[10px] font-mono text-blue-700 dark:text-blue-300 font-medium">
                                  DETERMINISTIC_CONTROL
                                </span>
                              </div>

                              {/* Execution Lock Banner */}
                              <div className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-800 dark:text-amber-300">
                                <Lock className="size-4 shrink-0 mt-0.5" />
                                <div>
                                  <span className="font-semibold">Verrou d&apos;exécution actif (LIVE_CONFIG_APPLY_ENABLED = false) :</span>{" "}
                                  L&apos;application directe sur les équipements est verrouillée par conception. Seul le mode revue / dry-run est autorisé.
                                </div>
                              </div>

                              {/* Objective, Risk & Impact */}
                              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                                <div className="rounded border border-border/60 bg-card p-2.5 space-y-1">
                                  <span className="text-[10px] uppercase font-bold text-muted-foreground">Objectif Recommandé</span>
                                  <p className="text-[11px] font-medium text-foreground">{opt.objective ?? "Alignement de configuration avec le standard de sécurité."}</p>
                                </div>
                                <div className="rounded border border-border/60 bg-card p-2.5 space-y-1">
                                  <span className="text-[10px] uppercase font-bold text-muted-foreground">Réduction de Risque</span>
                                  <p className="text-[11px] font-medium text-foreground">{opt.risk ?? opt.risk_reduction ?? "Non spécifié"}</p>
                                  {opt.risk_reduction_note && <p className="text-[10px] text-muted-foreground">{opt.risk_reduction_note}</p>}
                                </div>
                                <div className="rounded border border-border/60 bg-card p-2.5 space-y-1">
                                  <span className="text-[10px] uppercase font-bold text-muted-foreground">Impact Opérationnel Attendu</span>
                                  <p className="text-[11px] font-medium text-foreground">{opt.operational_impact ?? "Aucune coupure directe hors redémarrage du processus ciblé."}</p>
                                </div>
                              </div>

                              {/* Submission Blockers */}
                              {opt.submission_blockers.length > 0 && (
                                <div className="rounded border border-red-500/30 bg-red-500/10 p-2.5 space-y-1 text-red-700 dark:text-red-300">
                                  <p className="font-semibold text-xs flex items-center gap-1.5">
                                    <XCircle className="size-4" /> Motifs stricts de blocage de soumission :
                                  </p>
                                  <ul className="list-disc pl-5 space-y-0.5 text-[11px]">
                                    {opt.submission_blockers.map((b, i) => (
                                      <li key={i}>{b}</li>
                                    ))}
                                  </ul>
                                </div>
                              )}

                              {/* Prerequisites & Missing Evidence */}
                              {prereqs.length > 0 && (
                                <div className="space-y-1.5">
                                  <div className="flex items-center justify-between">
                                    <p className="font-semibold text-muted-foreground text-[11px]">Contrôle des prérequis & Preuves associées :</p>
                                    <span className="text-[10px] text-muted-foreground">
                                      {prereqs.filter((pr) => pr.status === "met").length}/{prereqs.length} satisfait(s)
                                    </span>
                                  </div>
                                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                                    {prereqs.map((pr) => {
                                      const isMet = pr.status === "met";
                                      const isUnknown = pr.status === "unknown";

                                      return (
                                        <div
                                          key={pr.id}
                                          className={`rounded border p-2 text-[11px] flex items-start gap-2 ${
                                            isMet
                                              ? "border-emerald-500/30 bg-emerald-500/5 text-foreground"
                                              : isUnknown
                                              ? "border-amber-500/30 bg-amber-500/5 text-amber-700 dark:text-amber-400"
                                              : "border-red-500/30 bg-red-500/5 text-red-700 dark:text-red-400"
                                          }`}
                                        >
                                          {isMet ? (
                                            <CheckCircle2 className="size-3.5 shrink-0 text-emerald-500 mt-0.5" />
                                          ) : isUnknown ? (
                                            <HelpCircle className="size-3.5 shrink-0 text-amber-500 mt-0.5" />
                                          ) : (
                                            <XCircle className="size-3.5 shrink-0 text-red-500 mt-0.5" />
                                          )}
                                          <div className="space-y-0.5 flex-1 min-w-0">
                                            <div className="flex items-center justify-between gap-1">
                                              <span className="font-mono font-semibold">{pr.id}</span>
                                              <span className="uppercase text-[9px] font-bold px-1 rounded bg-muted/60">
                                                {isMet ? "Prouvé" : isUnknown ? "Preuve manquante" : "Non satisfait"}
                                              </span>
                                            </div>
                                            <div>{pr.description}</div>
                                            {pr.how_to_establish && (
                                              <div className="text-[10px] text-muted-foreground italic">
                                                Résolution : {pr.how_to_establish}
                                              </div>
                                            )}
                                          </div>
                                        </div>
                                      );
                                    })}
                                  </div>
                                </div>
                              )}

                              {/* Rollback Strategy */}
                              <div className="rounded border border-border/60 bg-card p-2.5 text-[11px] space-y-0.5">
                                <span className="text-[10px] uppercase font-bold text-muted-foreground">Disponibilité du Retour Arrière (Rollback) :</span>
                                <p className="text-muted-foreground">
                                  {opt.rollback_strategy ?? "Procédure manuelle requise — sauvegardez la running-config avant toute application sur l'équipement."}
                                </p>
                              </div>

                              {/* Commands Preview (Dry-Run) */}
                              {cmdBlocks.length > 0 && (
                                <div className="space-y-1.5">
                                  <p className="font-semibold text-muted-foreground text-[11px] flex items-center gap-1.5">
                                    <FileCode className="size-3.5" /> Commandes générées (Mode dry-run / Revue) :
                                  </p>
                                  <div className="rounded-lg border border-border bg-black/90 p-3 font-mono text-[11px] text-emerald-400 space-y-2 overflow-x-auto">
                                    {cmdBlocks.map((cb, idx) => (
                                      <div key={idx}>
                                        {cb.note && <div className="text-muted-foreground/60">! {cb.note}</div>}
                                        {cb.commands.map((cmd, ci) => (
                                          <div key={ci} className="flex gap-2">
                                            <span className="select-none text-muted-foreground/40">{ci + 1}</span>
                                            <span>{cmd}</span>
                                          </div>
                                        ))}
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}
                            </div>

                            {/* 2. EXPLICATION CONTEXTUELLE IA (AI EXPLANATION) */}
                            <div className="rounded-lg border border-purple-500/30 bg-purple-500/5 p-3.5 space-y-2.5">
                              <div className="flex items-center justify-between border-b border-purple-500/20 pb-2">
                                <div className="flex items-center gap-2 text-purple-700 dark:text-purple-300 font-semibold uppercase tracking-wider text-[11px]">
                                  <Sparkles className="size-4" />
                                  <span>2. Explication Contextuelle IA (Aide à la Décision)</span>
                                </div>
                                <span className="rounded bg-purple-500/20 px-2 py-0.5 text-[10px] font-mono text-purple-700 dark:text-purple-300 font-medium">
                                  AI_EXPLANATION
                                </span>
                              </div>
                              <ContextualExplainer
                                endpoint="/api/v1/compliance/explain"
                                body={{ hostname: p.target_device, policy_id: p.policy_id }}
                                title="Diagnostic IA du plan de traitement"
                                initialDeterministicText={
                                  opt.submission_blockers.length > 0
                                    ? `Le traitement "${opt.title}" sur l'équipement ${p.target_device} est bloqué par les garde-fous déterministes :\n- ${opt.submission_blockers.join("\n- ")}\n\nRecommandation opérationnelle : Vérifier les prérequis manquants avant d'envisager une quelconque action.`
                                    : `Le traitement "${opt.title}" dispose de tous les prérequis validés déterministement. L'application reste soumise à validation humaine préalable.`
                                }
                                deterministicHeader="DIAGNOSTIC_DÉTERMINISTE_TREATMENT"
                              />
                            </div>

                            {/* 3. DÉCISION HUMAINE & APPROBATION (HUMAN DECISION) */}
                            <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3.5 space-y-3">
                              <div className="flex items-center justify-between border-b border-amber-500/20 pb-2">
                                <div className="flex items-center gap-2 text-amber-700 dark:text-amber-300 font-semibold uppercase tracking-wider text-[11px]">
                                  <UserCheck className="size-4" />
                                  <span>3. Décision Humaine & Approbation Opérateur</span>
                                </div>
                                <span className="rounded bg-amber-500/20 px-2 py-0.5 text-[10px] font-mono text-amber-700 dark:text-amber-300 font-medium">
                                  HUMAN_DECISION
                                </span>
                              </div>

                              <div className="space-y-2 text-xs">
                                <div className="flex items-center justify-between">
                                  <span className="font-medium text-foreground">Statut d&apos;approbation requis :</span>
                                  <span className="font-semibold text-amber-700 dark:text-amber-400">
                                    {opt.automation_level === "approval_required"
                                      ? "Approbation explicite requise d'un ingénieur réseau"
                                      : opt.automation_level === "assisted"
                                      ? "Revue assistée par un opérateur"
                                      : "Avis consultatif uniquement"}
                                  </span>
                                </div>
                                <p className="text-[11px] text-muted-foreground leading-relaxed">
                                  <strong>Principe de souveraineté humaine :</strong> NAICA ne modifie jamais la configuration d&apos;un routeur ou d&apos;un commutateur de façon autonome. Toute application doit faire l&apos;objet d&apos;une fenêtre de travaux planifiée (RFC) et être validée par un opérateur habilité.
                                </p>

                                <div className="pt-2 flex flex-wrap items-center gap-2 border-t border-amber-500/20">
                                  <button
                                    disabled={!canPerformAction("operator", "export_treatment")}
                                    className="rounded border border-border bg-card px-3 py-1.5 text-xs font-medium hover:bg-muted disabled:opacity-50 transition-colors"
                                    onClick={() => alert(`Copie du plan de remédiation pour ${p.target_device} dans le presse-papier.`)}
                                  >
                                    Copier le plan pour RFC / Maintenance
                                  </button>
                                  <span className="text-[10px] text-muted-foreground italic">
                                    Exécution en direct désactivée par politique système.
                                  </span>
                                </div>
                              </div>
                            </div>

                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}

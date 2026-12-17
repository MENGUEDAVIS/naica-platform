"use client";

import { useEffect, useState } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Cpu,
  HelpCircle,
  ListChecks,
  Loader2,
  Lock,
  Search,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { apiPost } from "@/lib/api";

export interface InvestigationStep {
  tool: string;
  label: string;
  view_required: string;
  status: "OK" | "EMPTY" | "RESTRICTED_BY_RBAC" | "ERROR";
  proof_state: "MEASURED" | "DEDUCED" | "DECLARED" | "UNKNOWN";
  duration_ms: number;
  summary: string;
}

export interface InvestigationFact {
  text: string;
  proof_state: "MEASURED" | "DEDUCED" | "DECLARED" | "UNKNOWN";
  source_tool: string;
}

export interface InvestigationHypothesis {
  text: string;
  confidence: "HIGH" | "MEDIUM" | "LOW";
  basis: string;
}

export interface InvestigationUnknown {
  text: string;
  reason: string;
}

export interface InvestigationCheck {
  action: string;
  target: string;
  command_hint?: string;
}

export interface InvestigationReport {
  target: string;
  question: string;
  resolved_kind: "device" | "site" | "fleet" | "unknown";
  resolved_name: string | null;
  site: string | null;
  started_at: string;
  duration_ms: number;
  read_only: boolean;
  orchestration_mode?: "deterministic" | "llm_tools" | "deterministic_fallback" | string;
  steps: InvestigationStep[];
  facts: InvestigationFact[];
  hypotheses: InvestigationHypothesis[];
  unknowns: InvestigationUnknown[];
  recommended_checks: InvestigationCheck[];
  executive_summary: string;
  llm_synthesis?: {
    text: string;
    model: string;
    grounding_state: string;
    provider_mode: string;
  } | null;
}

const QUICK_PROMPTS = [
  "Où y a-t-il des problèmes en ce moment ?",
  "Quels sites ont le plus d'alertes ?",
  "Équipements critiques exposés",
] as const;

const PROOF_BADGE: Record<string, { label: string; cls: string }> = {
  MEASURED: { label: "Mesuré", cls: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30" },
  DEDUCED: { label: "Déduit", cls: "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30" },
  DECLARED: { label: "Déclaré", cls: "bg-violet-500/15 text-violet-700 dark:text-violet-300 border-violet-500/30" },
  UNKNOWN: { label: "Inconnu", cls: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30" },
};

const STEP_STATUS_BADGE: Record<string, { label: string; cls: string }> = {
  OK: { label: "OK", cls: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" },
  EMPTY: { label: "Vide", cls: "bg-muted text-muted-foreground" },
  RESTRICTED_BY_RBAC: { label: "Restreint RBAC", cls: "bg-amber-500/15 text-amber-700 dark:text-amber-300" },
  ERROR: { label: "Erreur", cls: "bg-destructive/15 text-destructive" },
};

const CONFIDENCE_BADGE: Record<string, { label: string; cls: string }> = {
  HIGH: { label: "Confiance élevée", cls: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30" },
  MEDIUM: { label: "Confiance moyenne", cls: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30" },
  LOW: { label: "Confiance faible", cls: "bg-muted text-muted-foreground border-border" },
};

export function InvestigationPanel({
  initialTarget = "",
  compact = false,
}: {
  initialTarget?: string;
  compact?: boolean;
}) {
  const [target, setTarget] = useState(initialTarget);
  const [dirty, setDirty] = useState(false);
  const [question, setQuestion] = useState("");
  const [useLlm, setUseLlm] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<InvestigationReport | null>(null);
  const [stepsOpen, setStepsOpen] = useState(false);

  useEffect(() => {
    if (!dirty && initialTarget) {
      setTarget(initialTarget);
    }
  }, [initialTarget, dirty]);

  async function executeInvestigation(targetVal: string, questionVal: string) {
    const cleanedTarget = targetVal.trim();
    const cleanedQuestion = questionVal.trim();
    if ((!cleanedTarget && !cleanedQuestion) || loading) return;
    setLoading(true);
    setError(null);
    try {
      const res = await apiPost<InvestigationReport>("/api/v1/investigate", {
        target: cleanedTarget,
        question: cleanedQuestion,
        use_llm: useLlm,
      });
      setReport(res);
      setStepsOpen(false);
    } catch (err) {
      setError(
        err instanceof Error
          ? `Impossible de lancer l'investigation : ${err.message}`
          : "Impossible de lancer l'investigation."
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleRun(e: React.FormEvent) {
    e.preventDefault();
    await executeInvestigation(target, question);
  }

  function handleQuickPrompt(promptText: string) {
    setQuestion(promptText);
    void executeInvestigation(target, promptText);
  }

  const canSubmit = !loading && Boolean(target.trim() || question.trim());
  const isLlmMode = report?.orchestration_mode === "llm_tools";

  return (
    <div className={`flex h-full flex-col overflow-hidden ${compact ? "text-xs" : "text-sm"}`}>
      <form onSubmit={handleRun} className="space-y-2 border-b border-border bg-muted/20 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
            <ShieldCheck className="size-3" aria-hidden="true" />
            Lecture seule · Traçable
          </span>
          <span className="text-[11px] text-muted-foreground">7 outils lecture seule</span>
        </div>

        <div className="space-y-1.5">
          <Input
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Posez votre question (ex. Où y a-t-il un problème en ce moment ?)"
            aria-label="Question d'investigation"
            className="h-8 text-xs"
            disabled={loading}
          />
          <Input
            value={target}
            onChange={(e) => {
              setTarget(e.target.value);
              setDirty(true);
            }}
            placeholder="Cible optionnelle (hostname, IP, site — laisser vide pour tout le parc)"
            aria-label="Cible d'investigation optionnelle"
            className="h-8 text-xs"
            disabled={loading}
          />
        </div>

        {!question.trim() && !loading && (
          <div className="flex flex-wrap gap-1.5 pt-0.5">
            {QUICK_PROMPTS.map((chip) => (
              <button
                key={chip}
                type="button"
                onClick={() => handleQuickPrompt(chip)}
                className="rounded-full border border-border bg-background px-2 py-0.5 text-[10px] text-muted-foreground transition-colors hover:border-primary/40 hover:bg-muted/60 hover:text-foreground"
              >
                {chip}
              </button>
            ))}
          </div>
        )}

        <div className="flex items-center justify-between gap-2 pt-0.5">
          <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] text-muted-foreground select-none">
            <input
              type="checkbox"
              checked={useLlm}
              onChange={(e) => setUseLlm(e.target.checked)}
              disabled={loading}
              className="size-3.5 rounded border-border accent-primary"
            />
            <Sparkles className="size-3 text-primary" aria-hidden="true" />
            <span>Agent IA (choix autonome d&apos;outils)</span>
          </label>
        </div>

        <Button type="submit" size="sm" className="w-full gap-1.5 text-xs" disabled={!canSubmit}>
          {loading ? (
            <>
              <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
              Investigation en cours…
            </>
          ) : (
            <>
              <Search className="size-3.5" aria-hidden="true" />
              Lancer l&apos;investigation
            </>
          )}
        </Button>

        {error && (
          <p className="rounded-md border border-destructive/30 bg-destructive/10 px-2.5 py-1.5 text-[11px] text-destructive">
            {error}
          </p>
        )}
      </form>

      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-3">
        {!report && !loading && (
          <div className="rounded-lg border border-dashed border-border p-4 text-center text-xs text-muted-foreground">
            Posez une question ouverte sur le parc (ex.{" "}
            <span className="font-medium text-foreground">Où y a-t-il un problème en ce moment ?</span>) ou indiquez
            un équipement / site précis pour exécuter un diagnostic lecture seule respectant vos vues RBAC.
          </div>
        )}

        {report && (
          <>
            {/* Synthèse Agent IA (si boucle d'outils LLM active) */}
            {report.llm_synthesis?.text && (
              <section className="rounded-lg border border-primary/30 bg-primary/5 p-3 shadow-xs">
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-1.5">
                  <span className="inline-flex items-center gap-1.5 font-semibold text-foreground">
                    <Bot className="size-3.5 text-primary" aria-hidden="true" />
                    Synthèse Agent IA
                  </span>
                  <span className="rounded bg-background/80 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                    {report.llm_synthesis.model}
                  </span>
                </div>
                <p className="whitespace-pre-line leading-relaxed text-foreground/95">{report.llm_synthesis.text}</p>
              </section>
            )}

            {/* Synthèse structurée */}
            <section className="rounded-lg border border-border bg-card p-3 shadow-xs">
              <div className="mb-1.5 flex flex-wrap items-center justify-between gap-1.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-semibold text-foreground">Synthèse</span>
                  <span
                    className={`inline-flex items-center gap-1 rounded-full border px-1.5 py-0.5 text-[10px] font-medium ${
                      isLlmMode
                        ? "border-primary/30 bg-primary/10 text-primary"
                        : "border-border bg-muted text-muted-foreground"
                    }`}
                  >
                    {isLlmMode ? (
                      <>
                        <Bot className="size-2.5" aria-hidden="true" />
                        Agent IA + outils
                      </>
                    ) : (
                      <>
                        <Cpu className="size-2.5" aria-hidden="true" />
                        Harnais déterministe
                      </>
                    )}
                  </span>
                  <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                    {report.resolved_kind === "device"
                      ? `Équipement · ${report.resolved_name}`
                      : report.resolved_kind === "site"
                        ? `Site · ${report.resolved_name}`
                        : report.resolved_kind === "fleet"
                          ? "Parc complet"
                          : "Cible non résolue"}
                  </span>
                </div>
                <span className="inline-flex items-center gap-1 text-[10px] text-muted-foreground">
                  <Clock className="size-3" aria-hidden="true" />
                  {report.duration_ms} ms
                </span>
              </div>
              <p className="leading-relaxed text-foreground/90">{report.executive_summary}</p>
            </section>

            {/* Accordéon des étapes d'investigation */}
            <section className="rounded-lg border border-border bg-card">
              <button
                type="button"
                onClick={() => setStepsOpen((v) => !v)}
                className="flex w-full items-center justify-between px-3 py-2 text-left text-xs font-medium hover:bg-muted/40"
                aria-expanded={stepsOpen}
              >
                <span className="flex items-center gap-1.5">
                  {stepsOpen ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
                  Étapes d&apos;investigation ({report.steps.length})
                </span>
                <span className="text-[10px] text-muted-foreground">
                  {report.steps.filter((s) => s.status === "RESTRICTED_BY_RBAC").length > 0
                    ? `${report.steps.filter((s) => s.status === "RESTRICTED_BY_RBAC").length} restreinte(s) RBAC`
                    : `${report.steps.filter((s) => s.status === "OK").length} OK`}
                </span>
              </button>
              {stepsOpen && (
                <div className="divide-y divide-border border-t border-border">
                  {report.steps.map((s, idx) => {
                    const st = STEP_STATUS_BADGE[s.status] ?? STEP_STATUS_BADGE.EMPTY;
                    const pr = PROOF_BADGE[s.proof_state] ?? PROOF_BADGE.UNKNOWN;
                    return (
                      <div key={`${s.tool}-${idx}`} className="space-y-1 px-3 py-2">
                        <div className="flex flex-wrap items-center justify-between gap-1">
                          <span className="font-medium text-foreground">{s.label}</span>
                          <div className="flex items-center gap-1">
                            <span className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${st.cls}`}>
                              {s.status === "RESTRICTED_BY_RBAC" && (
                                <Lock className="mr-0.5 inline size-2.5" aria-hidden="true" />
                              )}
                              {st.label}
                            </span>
                            <span className={`rounded border px-1.5 py-0.5 text-[10px] ${pr.cls}`}>{pr.label}</span>
                            <span className="font-mono text-[10px] text-muted-foreground">{s.duration_ms} ms</span>
                          </div>
                        </div>
                        <p className="text-[11px] text-muted-foreground">{s.summary}</p>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            {/* Faits établis */}
            <section className="space-y-1.5">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                <CheckCircle2 className="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                Faits établis ({report.facts.length})
              </h3>
              {report.facts.length === 0 ? (
                <p className="text-[11px] text-muted-foreground">Aucun fait mesuré ou déclaré sur ce périmètre.</p>
              ) : (
                <ul className="space-y-1.5">
                  {report.facts.map((f, idx) => {
                    const pr = PROOF_BADGE[f.proof_state] ?? PROOF_BADGE.UNKNOWN;
                    return (
                      <li key={idx} className="rounded-md border border-border bg-card p-2">
                        <p className="text-foreground/95">{f.text}</p>
                        <div className="mt-1 flex items-center gap-1.5 text-[10px] text-muted-foreground">
                          <span className={`rounded border px-1.5 py-0.25 ${pr.cls}`}>{pr.label}</span>
                          <span className="font-mono">{f.source_tool}</span>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>

            {/* Hypothèses (à confirmer) */}
            <section className="space-y-1.5">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                <AlertTriangle className="size-3.5 text-amber-600 dark:text-amber-400" aria-hidden="true" />
                Hypothèses (à confirmer) ({report.hypotheses.length})
              </h3>
              {report.hypotheses.length === 0 ? (
                <p className="text-[11px] text-muted-foreground">Aucune hypothèse d&apos;incident formulée.</p>
              ) : (
                <ul className="space-y-1.5">
                  {report.hypotheses.map((h, idx) => {
                    const cf = CONFIDENCE_BADGE[h.confidence] ?? CONFIDENCE_BADGE.LOW;
                    return (
                      <li key={idx} className="rounded-md border border-amber-500/30 bg-amber-500/5 p-2">
                        <p className="text-foreground/95">{h.text}</p>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[10px] text-muted-foreground">
                          <span className={`rounded border px-1.5 py-0.25 ${cf.cls}`}>{cf.label}</span>
                          <span>Base : {h.basis}</span>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>

            {/* Zones d'inconnu */}
            <section className="space-y-1.5">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                <HelpCircle className="size-3.5 text-muted-foreground" aria-hidden="true" />
                Zones d&apos;inconnu ({report.unknowns.length})
              </h3>
              {report.unknowns.length === 0 ? (
                <p className="text-[11px] text-muted-foreground">Aucune zone d&apos;inconnu signalée.</p>
              ) : (
                <ul className="space-y-1.5">
                  {report.unknowns.map((u, idx) => (
                    <li key={idx} className="rounded-md border border-border bg-muted/30 p-2">
                      <p className="text-foreground/90">{u.text}</p>
                      <p className="mt-0.5 font-mono text-[10px] text-muted-foreground">{u.reason}</p>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            {/* Vérifications recommandées */}
            <section className="space-y-1.5">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                <ListChecks className="size-3.5 text-sky-600 dark:text-sky-400" aria-hidden="true" />
                Vérifications recommandées ({report.recommended_checks.length})
              </h3>
              {report.recommended_checks.length === 0 ? (
                <p className="text-[11px] text-muted-foreground">Aucune vérification supplémentaire requise.</p>
              ) : (
                <ul className="space-y-1.5">
                  {report.recommended_checks.map((c, idx) => (
                    <li key={idx} className="rounded-md border border-border bg-card p-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-foreground">{c.action}</span>
                        <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                          {c.target}
                        </span>
                      </div>
                      {c.command_hint && (
                        <div className="mt-1.5 flex items-center gap-1.5 rounded bg-muted/60 px-2 py-1 font-mono text-[11px] text-foreground">
                          <Terminal className="size-3 shrink-0 text-muted-foreground" aria-hidden="true" />
                          <span className="truncate">{c.command_hint}</span>
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </>
        )}
      </div>
    </div>
  );
}

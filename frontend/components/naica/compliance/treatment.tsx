"use client";

import { useState } from "react";
import {
  apiPost,
  type TreatmentOptionT,
  type TreatmentPlanT,
  type TreatmentPrerequisite,
} from "@/lib/api";
import {
  ShieldAlert,
  CheckCircle2,
  XCircle,
  HelpCircle,
  Lock,
  Sparkles,
  UserCheck,
  FileCode,
} from "lucide-react";
import { cn } from "@/lib/utils";

const PREREQ: Record<TreatmentPrerequisite["status"], { icon: string; cls: string }> = {
  met: { icon: "✓", cls: "text-emerald-700 dark:text-emerald-400" },
  unmet: { icon: "✗", cls: "text-red-500" },
  unknown: { icon: "?", cls: "text-muted-foreground" },
};

const LEVEL: Record<TreatmentOptionT["automation_level"], string> = {
  advisory: "Conseil (non exécutable)",
  assisted: "Assisté (dry-run + validation)",
  approval_required: "Approbation explicite requise",
};

function OptionCard({ o }: { o: TreatmentOptionT }) {
  return (
    <div
      className={cn(
        "rounded-xl border p-4 text-xs space-y-4",
        o.recommended ? "border-primary/50 bg-primary/5" : "border-border bg-card"
      )}
    >
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 pb-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold">{o.title}</span>
          {o.recommended && (
            <span className="rounded bg-primary px-1.5 py-0.5 text-[10px] font-semibold text-primary-foreground">
              Recommandée
            </span>
          )}
          <span className="rounded border border-border px-1.5 py-0.5 text-[10px] text-muted-foreground">
            {LEVEL[o.automation_level]}
          </span>
        </div>
        <span
          className={cn(
            "rounded px-2 py-0.5 text-[10px] font-medium",
            o.ready
              ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 font-bold"
              : "bg-amber-500/15 text-amber-700 dark:text-amber-400 font-medium"
          )}
        >
          {o.ready ? "Prête pour revue" : `${o.blockers.length} prérequis non établi(s)`}
        </span>
      </div>

      {/* ========================================================= */}
      {/* 1. DETERMINISTIC CONTROL (Contrôle Déterministe)          */}
      {/* ========================================================= */}
      <div className="rounded-lg border border-blue-500/30 bg-blue-500/5 p-3 space-y-2.5">
        <div className="flex items-center justify-between border-b border-blue-500/20 pb-1.5">
          <div className="flex items-center gap-1.5 text-blue-700 dark:text-blue-300 font-semibold uppercase tracking-wider text-[10px]">
            <ShieldAlert className="size-3.5" />
            <span>1. Contrôle Déterministe & Garde-Fous</span>
          </div>
          <span className="rounded bg-blue-500/20 px-1.5 py-0.5 text-[9px] font-mono text-blue-700 dark:text-blue-300">
            DETERMINISTIC_CONTROL
          </span>
        </div>

        {/* Execution Lock */}
        <div className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 p-2 text-[11px] text-amber-800 dark:text-amber-300">
          <Lock className="size-3.5 shrink-0 mt-0.5" />
          <div>
            <strong>Verrou d&apos;exécution actif (LIVE_CONFIG_APPLY_ENABLED = false) :</strong> L&apos;application directe sur les équipements est verrouillée. Mode revue déterministe uniquement.
          </div>
        </div>

        {/* Objective & Impact */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
          <div className="rounded border border-border/50 bg-background/60 p-2 space-y-0.5">
            <span className="text-[10px] font-bold text-muted-foreground uppercase">Objectif</span>
            <p className="text-[11px] font-medium">{o.objective}</p>
          </div>
          <div className="rounded border border-border/50 bg-background/60 p-2 space-y-0.5">
            <span className="text-[10px] font-bold text-muted-foreground uppercase">Réduction Risque</span>
            <p className="text-[11px] font-medium">{o.risk_reduction} — {o.risk_reduction_note}</p>
          </div>
          <div className="rounded border border-border/50 bg-background/60 p-2 space-y-0.5">
            <span className="text-[10px] font-bold text-muted-foreground uppercase">Impact Opérationnel</span>
            <p className="text-[11px] font-medium">{o.operational_impact}</p>
          </div>
        </div>

        {/* Prerequisites */}
        <details className="mt-1" open>
          <summary className="cursor-pointer select-none font-medium text-[11px] text-muted-foreground hover:text-foreground">
            Prérequis ({o.prerequisites.filter((p) => p.status === "met").length}/{o.prerequisites.length} validés)
          </summary>
          <ul className="mt-1 space-y-1">
            {o.prerequisites.map((p) => (
              <li key={p.id} className="flex gap-2 rounded border border-border/40 bg-background/40 p-1.5 text-[11px]">
                <span className={cn("w-3 shrink-0 font-bold", PREREQ[p.status].cls)}>{PREREQ[p.status].icon}</span>
                <div className="flex-1">
                  <div className="font-semibold">{p.description}</div>
                  {p.evidence.map((e, i) => (
                    <span key={i} className="block text-[10px] text-muted-foreground">Preuve : {e}</span>
                  ))}
                  {p.status !== "met" && p.how_to_establish && (
                    <span className="block text-[10px] italic text-amber-700 dark:text-amber-400">Pour l&apos;établir : {p.how_to_establish}</span>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </details>

        {/* Commands Preview (Dry-Run) */}
        {o.commands.some((b) => b.commands.length) && (
          <details className="mt-1">
            <summary className="cursor-pointer select-none font-medium text-[11px] text-muted-foreground hover:text-foreground flex items-center gap-1">
              <FileCode className="size-3" /> Commandes générées ({o.commands.filter((b) => b.commands.length).length} étape(s) en mode dry-run)
            </summary>
            {o.commands.filter((b) => b.commands.length).map((b, i) => (
              <div key={i} className="mt-1.5">
                <p className="text-muted-foreground text-[10px]">{i + 1}. {b.note ?? "Appliquer"} <span className="uppercase">[{b.phase}]</span> sur {b.device}</p>
                <pre className="overflow-x-auto rounded-md border border-border bg-black/90 p-2 font-mono text-[10px] text-emerald-300">{b.commands.join("\n")}</pre>
              </div>
            ))}
            {o.guardrails && (
              <p className={cn("mt-1 text-[11px]", o.guardrails.submittable ? "text-emerald-700 dark:text-emerald-400" : "text-amber-700 dark:text-amber-400")}>
                Garde-fous : {o.guardrails.submittable ? "soumettable (revue d'abord)" : "non soumettable"}
                {o.guardrails.open_parameters.length ? ` — paramètres à renseigner : ${o.guardrails.open_parameters.join(", ")}` : ""}
                {o.guardrails.violations.length ? ` — ${o.guardrails.violations.join(" ; ")}` : ""}
              </p>
            )}
          </details>
        )}

        <div className="flex flex-wrap items-center justify-between text-[11px] text-muted-foreground pt-1 border-t border-border/40">
          <span><b>Validation :</b> {o.validation_steps.join(" → ")}</span>
          <span><b>Retour arrière :</b> {o.rollback_strategy}</span>
        </div>
      </div>

      {/* ========================================================= */}
      {/* 2. AI EXPLANATION (Explication IA Contextuelle)           */}
      {/* ========================================================= */}
      <div className="rounded-lg border border-purple-500/30 bg-purple-500/5 p-3 space-y-2">
        <div className="flex items-center justify-between border-b border-purple-500/20 pb-1.5">
          <div className="flex items-center gap-1.5 text-purple-700 dark:text-purple-300 font-semibold uppercase tracking-wider text-[10px]">
            <Sparkles className="size-3.5" />
            <span>2. Explication Contextuelle IA (Aide à la Décision)</span>
          </div>
          <span className="rounded bg-purple-500/20 px-1.5 py-0.5 text-[9px] font-mono text-purple-700 dark:text-purple-300">
            AI_EXPLANATION
          </span>
        </div>
        <p className="text-[11px] text-muted-foreground">
          {o.why.length > 0 ? o.why.join(" ") : "Option planifiée pour converger vers la baseline cible tout en respectant l'isolation des flux."}
        </p>
        <div className="text-[10px] text-muted-foreground italic">
          Analyse générée à titre consultatif — non opposable aux exigences réseau de production.
        </div>
      </div>

      {/* ========================================================= */}
      {/* 3. HUMAN DECISION (Décision Humaine & Approbation)         */}
      {/* ========================================================= */}
      <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3 space-y-2">
        <div className="flex items-center justify-between border-b border-amber-500/20 pb-1.5">
          <div className="flex items-center gap-1.5 text-amber-700 dark:text-amber-300 font-semibold uppercase tracking-wider text-[10px]">
            <UserCheck className="size-3.5" />
            <span>3. Décision Humaine & Approbation Opérateur</span>
          </div>
          <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[9px] font-mono text-amber-700 dark:text-amber-300">
            HUMAN_DECISION
          </span>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
          <div>
            <span className="font-semibold text-foreground">Gouvernance : </span>
            <span className="text-muted-foreground">Toute application en production nécessite l&apos;approbation explicite de l&apos;équipe d&apos;exploitation en fenêtre RFC.</span>
          </div>
          <span className="text-xs font-mono font-medium text-amber-700 dark:text-amber-400">
            {LEVEL[o.automation_level]}
          </span>
        </div>
      </div>
    </div>
  );
}

const ATTEST_FIELDS: [string, string][] = [
  ["console_fallback", "Accès console / hors-bande disponible (précisez)"],
  ["naica_reachability", "NAICA joint le sous-réseau cible (précisez)"],
  ["target_vlan", "VLAN de gestion cible (n°)"],
  ["new_ip", "Nouvelle adresse allouée"],
];

/** Plan de traitement d'un écart : options comparées, prérequis démontrés ou inconnus, rien n'est exécuté ici. */
export function TreatmentPanel({ hostname, policyId }: { hostname: string; policyId: string }) {
  const [plan, setPlan] = useState<TreatmentPlanT | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [att, setAtt] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(false);

  const load = () => {
    setLoading(true);
    const attestations = Object.fromEntries(Object.entries(att).filter(([, v]) => v.trim()));
    apiPost<TreatmentPlanT>("/api/v1/compliance/treatments/plan", { hostname, policy_id: policyId, attestations })
      .then((p) => {
        setPlan(p);
        setErr(null);
      })
      .catch((e) => setErr(String(e)))
      .finally(() => setLoading(false));
  };

  return (
    <div className="space-y-3">
      <button
        onClick={load}
        disabled={loading}
        className="rounded-md border border-border bg-muted px-2.5 py-1 text-xs font-medium hover:bg-accent"
      >
        {loading ? "Analyse de l'architecture…" : plan ? "Recalculer le plan" : "Analyser les options de traitement"}
      </button>
      {err && <p className="text-xs text-red-500">{err}</p>}
      {plan && (
        <div className="space-y-3">
          <div className="rounded-lg border border-border bg-muted/30 p-3 text-xs">
            <p className="font-medium">Pourquoi cette recommandation ?</p>
            <ul className="mt-1 list-disc space-y-0.5 pl-5 text-muted-foreground">
              {plan.recommendation.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
            {plan.safety && (plan.safety as { immediate_ssh_only?: string }).immediate_ssh_only && (
              <p className="mt-2">
                Passage SSH seul immédiat :{" "}
                <b>{(plan.safety as { immediate_ssh_only: string }).immediate_ssh_only.replace("_", " ")}</b>
              </p>
            )}
          </div>
          {plan.options.map((o) => (
            <OptionCard key={o.id} o={o} />
          ))}
          <details className="rounded-lg border border-border p-3 text-xs">
            <summary className="cursor-pointer select-none font-medium">
              Faits que vous pouvez attester (jamais supposés par NAICA)
            </summary>
            <p className="mt-1 text-muted-foreground">
              Une attestation est tracée à votre nom et débloque le prérequis correspondant ; elle ne remplace pas la validation sur l&apos;équipement.
            </p>
            <div className="mt-2 grid gap-2 md:grid-cols-2">
              {ATTEST_FIELDS.map(([k, label]) => (
                <label key={k} className="space-y-0.5">
                  <span className="text-muted-foreground">{label}</span>
                  <input
                    value={att[k] ?? ""}
                    onChange={(e) => setAtt({ ...att, [k]: e.target.value })}
                    className="w-full rounded-md border border-border bg-background px-2 py-1"
                  />
                </label>
              ))}
            </div>
          </details>
        </div>
      )}
    </div>
  );
}

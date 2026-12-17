"use client";

import { useState } from "react";
import { Sparkles, AlertCircle, ChevronDown, ChevronRight, Terminal, CheckCircle2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { apiPost } from "@/lib/api";
import { AI_DISCLAIMER } from "@/lib/truth";
import { cn } from "@/lib/utils";
import { HelpHint } from "@/components/naica/help-hint";

export interface ContextualAiProps {
  endpoint: string; // ex: `/api/v1/alerts/${id}/explain` ou `/api/v1/incidents/${id}/explain`
  body?: Record<string, unknown>;
  initialDeterministicText?: string;
  deterministicHeader?: string;
  title?: string;
  className?: string;
}

interface ExplainResponse {
  text: string;
  source: "deterministic" | "llm" | string;
  deterministic_header?: string;
  facts_provided?: Record<string, unknown>;
  recommended_verifications?: string[];
  ai_label?: string | null;
  model?: string | null;
  provider_mode?: string | null;
  generated_at?: string;
  grounding_state?: string;
  ai_generated?: boolean;
  ai_requested?: boolean;
  ai_fallback?: boolean;
  ai_fallback_reason?: string | null;
}

export function ContextualExplainer({
  endpoint,
  body = {},
  initialDeterministicText,
  deterministicHeader,
  title = "Explication & Diagnostic IA",
  className,
}: ContextualAiProps) {
  const [data, setData] = useState<ExplainResponse | null>(
    initialDeterministicText
      ? {
          text: initialDeterministicText,
          source: "deterministic",
          deterministic_header: deterministicHeader,
          ai_generated: false,
        }
      : null
  );
  const [loading, setLoading] = useState(false);
  const [showFacts, setShowFacts] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function fetchExplanation(useLlm: boolean) {
    setLoading(true);
    setError(null);
    try {
      const res = await apiPost<ExplainResponse>(endpoint, {
        ...body,
        use_llm: useLlm,
      });
      setData(res);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className={cn("rounded-lg border border-border bg-card p-3 space-y-2.5 text-xs shadow-xs", className)}>
      {/* En-tête de gouvernance stricte */}
      <div className="flex items-center justify-between border-b border-border/60 pb-2">
        <div className="flex items-center gap-2">
          <Sparkles className="size-4 text-primary" />
          <span className="font-semibold text-foreground">{title}</span>
          {data?.deterministic_header && (
            <span className="font-mono text-[10px] text-muted-foreground bg-muted px-1.5 py-0.5 rounded">
              {data.deterministic_header}
            </span>
          )}
        </div>
        <div className="flex items-center gap-1.5">
          {!data || data.source === "deterministic" ? (
            <Button
              variant="outline"
              size="sm"
              disabled={loading}
              onClick={() => fetchExplanation(true)}
              className="h-6 px-2 text-[11px] gap-1 hover:border-primary/50"
            >
              <Sparkles className="size-3 text-primary" />
              {loading ? "Génération..." : "Approfondir avec l'IA"}
            </Button>
          ) : (
            <Button
              variant="ghost"
              size="sm"
              disabled={loading}
              onClick={() => fetchExplanation(false)}
              className="h-6 px-2 text-[10px] text-muted-foreground hover:text-foreground"
            >
              Revenir au mode déterministe
            </Button>
          )}
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded bg-red-500/10 p-2 text-red-700 dark:text-red-400 text-[11px]">
          <AlertCircle className="size-3.5 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Repli visible : l'IA a été demandée mais n'a pas répondu — texte déterministe affiché */}
      {data?.ai_fallback && (
        <div className="flex items-center gap-2 rounded bg-muted px-2.5 py-1 text-[10px] text-muted-foreground border border-border/60">
          <AlertCircle className="size-3 shrink-0" />
          <span>IA indisponible — explication déterministe affichée{data.ai_fallback_reason ? ` (${data.ai_fallback_reason})` : ""}.</span>
        </div>
      )}

      {/* Bannière d'avertissement IA si produit par le modèle */}
      {data?.ai_generated && (
        <div className="flex flex-wrap items-center justify-between gap-1 rounded bg-amber-500/10 px-2.5 py-1 text-[10px] text-amber-700 dark:text-amber-400 border border-amber-500/20">
          <span className="font-medium">
            ✦ {AI_DISCLAIMER} {data.model ? `· Modèle ${data.model}` : ""}{" "}
            {data.provider_mode === "remote" ? "(distant)" : "(local)"} <HelpHint term="ai" />
          </span>
          <span className="font-mono">{data.generated_at}</span>
        </div>
      )}

      {/* Contenu textuel */}
      {data ? (
        <div className="text-foreground/90 leading-relaxed text-xs whitespace-pre-wrap rounded bg-muted/20 p-2.5 border border-border/40">
          {data.text}
        </div>
      ) : (
        <div className="flex items-center justify-between py-1 text-muted-foreground">
          <span>Aucune explication générée pour le moment.</span>
          <Button
            variant="secondary"
            size="sm"
            disabled={loading}
            onClick={() => fetchExplanation(false)}
            className="h-6 px-2 text-[11px]"
          >
            Afficher l&apos;explication standard
          </Button>
        </div>
      )}

      {/* Vérifications recommandées en lecture seule */}
      {data?.recommended_verifications && data.recommended_verifications.length > 0 && (
        <div className="rounded bg-muted/30 p-2 space-y-1.5 border border-border/40">
          <div className="flex items-center gap-1.5 font-semibold text-[11px] text-muted-foreground">
            <Terminal className="size-3 text-primary" />
            <span>Commandes de vérification recommandées (lecture seule) :</span>
          </div>
          <div className="space-y-1">
            {data.recommended_verifications.map((cmd, idx) => (
              <div key={idx} className="flex items-center gap-2 font-mono text-[10px] text-foreground bg-background/80 px-2 py-0.5 rounded border border-border/40">
                <CheckCircle2 className="size-3 text-emerald-500 shrink-0" />
                <code>{cmd}</code>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Volet déroulant d'inspection des faits (Facts Provenance) */}
      {data?.facts_provided && (
        <div className="border-t border-border/40 pt-1.5">
          <button
            type="button"
            onClick={() => setShowFacts(!showFacts)}
            className="flex items-center gap-1 text-[10px] text-muted-foreground hover:text-foreground font-mono"
          >
            {showFacts ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}
            Faits stricts fournis au moteur ({Object.keys(data.facts_provided).length} variables)
          </button>
          {showFacts && (
            <pre className="mt-1.5 max-h-48 overflow-y-auto rounded bg-background p-2 font-mono text-[10px] text-muted-foreground border border-border/60">
              {JSON.stringify(data.facts_provided, null, 2)}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}

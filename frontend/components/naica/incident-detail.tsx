"use client";

import { useState } from "react";
import Link from "next/link";
import { useApiGet } from "@/hooks/use-api";
import { Loading, ErrorBox, SeverityBadge } from "./bits";
import { Button } from "@/components/ui/button";
import { ShieldAlert, Clock, CheckCheck, Layers, Server, Activity, Database } from "lucide-react";
import { cn } from "@/lib/utils";
import { apiPost, hasRole } from "@/lib/api";
import { correlationStateView, rootCauseStatement } from "@/lib/truth";
import { ContextualExplainer } from "./contextual-explainer";
import { TicketPanel } from "./ticket-panel";
import { HelpHint } from "@/components/naica/help-hint";
import { Modal } from "@/components/naica/modal";
import { Timestamp } from "@/components/naica/bits";

interface IncidentScope {
  impacted_devices?: string[];
  impacted_vlans?: number[];
  impact_tiers?: {
    observed?: string[];
    inferred?: string[];
    possible?: string[];
  };
}

interface Detail {
  id: string;
  incident_number?: number;
  site: string;
  title: string;
  kind: string;
  status: string;
  severity: string;
  priority_score?: number;
  primary_device?: string | null;
  created_at?: string;
  updated_at?: string;
  resolved_at?: string | null;
  resolution_reason?: string | null;
  resolution_summary?: string | null;
  correlation_state?: string;
  correlation_confidence?: number | null;
  correlation_reason?: string | null;
  root_cause?: string | null;
  root_cause_state?: string;
  scope?: IncidentScope;
  /** Faits observés (jamais une cause supposée). `llm_summary` est conservé en base pour compatibilité. */
  observed_summary?: string | null;
  llm_summary?: string | null;
  alerts?: { id: string; title?: string; status?: string; finding_type?: string; priority?: string }[] | string[];
  timeline?: {
    timestamp: string;
    source: string;
    event: string;
    state_transition?: string | null;
    evidence?: string | null;
    confidence?: number;
  }[];
}

export function IncidentDetail({ id }: { id: string }) {
  const { data, error, refresh } = useApiGet<Detail>(`/api/v1/incidents/${encodeURIComponent(id)}`);
  const [showResolveModal, setShowResolveModal] = useState(false);
  const canOp = hasRole("operator");

  if (error) return <ErrorBox error={error} onRetry={() => refresh(true)} />;
  if (!data) return <Loading />;

  const isConfirmed = data.correlation_state === "confirmed";
  const isRootCauseConfirmed = data.root_cause_state === "confirmed";
  const isResolved = data.status === "RESOLVED";

  const tiers = data.scope?.impact_tiers;

  return (
    <div className="h-full w-full space-y-4 overflow-y-auto p-4 text-xs">

      {/* En-tête principal de l'incident */}
      <div className="rounded-xl border border-border bg-card p-5 space-y-3 shadow-xs">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-muted-foreground font-semibold">{data.id}</span>
              <Link href={`/sites/${encodeURIComponent(data.site)}`} className="text-sm font-bold text-primary hover:underline">
                {data.site} →
              </Link>
              {data.primary_device && (
                <Link
                  href={`/device/${encodeURIComponent(data.primary_device)}`}
                  className="font-mono text-xs text-primary hover:underline bg-muted px-1.5 py-0.5 rounded"
                  title="Équipement principal concerné"
                >
                  [{data.primary_device}] →
                </Link>
              )}
              <SeverityBadge severity={data.severity} />
              {(() => {
                const cv = correlationStateView(data.correlation_state, data.correlation_confidence);
                return (
                  <span
                    className={cn(
                      "rounded-full border px-2.5 py-0.5 text-[10px] font-semibold",
                      cv.isConfirmed
                        ? "bg-emerald-500/10 text-emerald-700 border-emerald-500/30 dark:text-emerald-400"
                        : "bg-amber-500/10 text-amber-700 border-amber-500/30 dark:text-amber-400"
                    )}
                  >
                    {cv.label}
                    {!cv.isConfirmed && <> <HelpHint term="candidate" /></>}
                  </span>
                );
              })()}
              <span className="rounded bg-muted px-2 py-0.5 text-[10px] font-mono text-muted-foreground uppercase">
                {data.kind}
              </span>
            </div>
            <h1 className="text-lg font-bold text-foreground">{data.title}</h1>
          </div>

          <div className="flex items-center gap-2">
            <span
              className={cn(
                "rounded px-2.5 py-1 text-xs font-mono uppercase tracking-wider font-semibold",
                data.status === "OPEN"
                  ? "bg-red-500/10 text-red-700 dark:text-red-400 border border-red-500/20"
                  : "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20"
              )}
            >
              {data.status}
            </span>
            {canOp && !isResolved && (
              <div className="flex items-center gap-2">
                <Button size="sm" onClick={() => setShowResolveModal(true)} className="text-xs">
                  <CheckCheck className="size-3.5 mr-1" /> Résoudre l&apos;incident
                </Button>
              </div>
            )}
          </div>
        </div>

        {/* Action attendue de l'exploitant */}
        {!isResolved && (
          <div className="rounded-lg border border-primary/25 bg-primary/5 p-2.5 text-xs text-foreground flex flex-wrap items-center justify-between gap-2">
            <div>
              <strong className="text-foreground">Action attendue :</strong>{" "}
              <span className="text-muted-foreground">
                Qualifier l&apos;impact topologique (tiers 1-3), vérifier la connectivité console/ping de l&apos;équipement principal, et transmettre au Helpdesk si intervention requise.
              </span>
            </div>
            {canOp && (
              <Button size="sm" variant="outline" onClick={() => setShowResolveModal(true)} className="text-xs h-6 px-2">
                Clôturer localement
              </Button>
            )}
          </div>
        )}

        <TicketPanel entityType="incident" entityId={id} canOp={canOp} canCreate={!isResolved} />

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2 border-t border-border/50 text-[11px] text-muted-foreground">
          <div>
            <span className="block text-[10px] uppercase">Ouverture</span>
            <strong className="text-foreground"><Timestamp value={data.created_at} /></strong>
          </div>
          <div>
            <span className="block text-[10px] uppercase">Dernière mise à jour</span>
            <strong className="text-foreground"><Timestamp value={data.updated_at} /></strong>
          </div>
          <div>
            <span className="block text-[10px] uppercase">Résolution</span>
            <strong className="text-foreground">{data.resolved_at ? <Timestamp value={data.resolved_at} /> : "En cours"}</strong>
          </div>
          <div>
            <span className="block text-[10px] uppercase">Score de priorité</span>
            <strong className="text-foreground font-mono">{data.priority_score ?? "—"}/100</strong>
          </div>
        </div>
      </div>

      {/* Analyse de Cause Racine & Justification */}
      <div className="rounded-xl border border-border bg-card p-4 space-y-2">
        <h3 className="font-semibold text-sm text-foreground flex items-center gap-1.5">
          <ShieldAlert className="size-4 text-primary" />
          Analyse de Cause Racine & Corrélation
        </h3>
        <div className="rounded-lg bg-muted/40 p-3 space-y-1.5">
          <div className="flex items-center justify-between text-xs">
            {(() => {
              const rc = rootCauseStatement(data.root_cause_state, data.primary_device, data.root_cause);
              return (
                <span className={cn("font-semibold", rc.isConfirmed ? "text-emerald-700 dark:text-emerald-400" : "text-amber-700 dark:text-amber-400")}>
                  {rc.text}
                </span>
              );
            })()}
          </div>
          {data.correlation_reason && (
            <p className="text-xs text-muted-foreground leading-relaxed">
              {data.correlation_reason}
            </p>
          )}
        </div>

        {/* Synthèse Contextuelle & IA de l'incident */}
        <ContextualExplainer
          endpoint={`/api/v1/incidents/${encodeURIComponent(id)}/explain`}
          title="Synthèse & Diagnostic de l'Incident (Relève d'Exploitation)"
          initialDeterministicText={data.observed_summary || data.resolution_summary || undefined}
          deterministicHeader={`État NAICA : ${data.severity} (${data.priority_score ?? "—"}/100) — Corrélation ${data.correlation_state || "candidate"}`}
        />
      </div>

      {/* Rayon d'impact en 3 tiers (GAP-010) */}
      <div className="rounded-xl border border-border bg-card p-4 space-y-3">
        <h3 className="font-semibold text-sm text-foreground flex items-center gap-1.5">
          <Layers className="size-4 text-primary" />
          Périmètre d&apos;Impact Topologique (3 Tiers)
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {/* Tier 1 : Observé */}
          <div className="rounded-lg border border-red-500/20 bg-red-500/5 p-3 space-y-1.5">
            <h4 className="font-semibold text-xs text-red-700 dark:text-red-400 flex items-center gap-1">
              <Server className="size-3.5" />
              Impacts Observés (Panne mesurée)
            </h4>
            <div className="text-[11px] font-mono text-muted-foreground">
              {tiers?.observed && tiers.observed.length > 0 ? (
                <ul className="list-disc list-inside space-y-0.5 text-foreground">
                  {tiers.observed.map((d) => (
                    <li key={d}>{d}</li>
                  ))}
                </ul>
              ) : (
                <p className="italic">Aucun équipement en panne directe observée.</p>
              )}
            </div>
          </div>

          {/* Tier 2 : Déduit */}
          <div className="rounded-lg border border-amber-500/20 bg-amber-500/5 p-3 space-y-1.5">
            <h4 className="font-semibold text-xs text-amber-700 dark:text-amber-400 flex items-center gap-1">
              <Activity className="size-3.5" />
              Impacts déduits (isolement topologique)
            </h4>
            <div className="text-[11px] font-mono text-muted-foreground">
              {tiers?.inferred && tiers.inferred.length > 0 ? (
                <ul className="list-disc list-inside space-y-0.5 text-foreground">
                  {tiers.inferred.map((d) => (
                    <li key={d}>{d}</li>
                  ))}
                </ul>
              ) : (
                <p className="italic">Aucun équipement déduit isolé.</p>
              )}
            </div>
          </div>

          {/* Tier 3 : Possible */}
          <div className="rounded-lg border border-blue-500/20 bg-blue-500/5 p-3 space-y-1.5">
            <h4 className="font-semibold text-xs text-blue-700 dark:text-blue-400 flex items-center gap-1">
              <Database className="size-3.5" />
              Impacts Potentiels (Dégradation possible)
            </h4>
            <div className="text-[11px] font-mono text-muted-foreground">
              {tiers?.possible && tiers.possible.length > 0 ? (
                <ul className="list-disc list-inside space-y-0.5 text-foreground">
                  {tiers.possible.map((d) => (
                    <li key={d}>{d}</li>
                  ))}
                </ul>
              ) : (
                <p className="italic">Aucun impact collatéral possible.</p>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Alertes rattachées à l'incident */}
      <div className="rounded-xl border border-border bg-card p-4 space-y-2">
        <h3 className="font-semibold text-sm text-foreground">
          Alertes Opérationnelles Corrélées ({(data.alerts ?? []).length})
        </h3>
        <div className="divide-y divide-border/50 border border-border rounded-lg overflow-hidden">
          {(data.alerts ?? []).map((a) => {
            const aid = typeof a === "string" ? a : a.id;
            const atitle = typeof a === "string" ? null : a.title;
            const astatus = typeof a === "string" ? null : a.status;
            return (
              <Link
                key={aid}
                href={`/alertes?search=${encodeURIComponent(aid)}`}
                className="p-2.5 flex items-center justify-between hover:bg-muted/40 transition-colors group"
                title="Consulter cette alerte opérationnelle"
              >
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11px] text-primary font-semibold group-hover:underline">{aid}</span>
                  {atitle && <span className="text-foreground">{atitle}</span>}
                </div>
                <div className="flex items-center gap-2">
                  {astatus && (
                    <span className="rounded bg-muted px-2 py-0.5 text-[10px] font-mono uppercase text-muted-foreground">
                      {astatus}
                    </span>
                  )}
                  <span className="text-xs text-muted-foreground group-hover:text-primary transition-colors">→</span>
                </div>
              </Link>
            );
          })}
          {(!data.alerts || data.alerts.length === 0) && (
            <p className="p-3 text-center text-muted-foreground italic">Aucune alerte rattachée.</p>
          )}
        </div>
      </div>

      {/* Chronologie de preuves déterministes */}
      <div className="rounded-xl border border-border bg-card p-4 space-y-2">
        <h3 className="font-semibold text-sm text-foreground flex items-center gap-1.5">
          <Clock className="size-4 text-primary" />
          Chronologie de Preuves Déterministes (Timeline)
        </h3>
        <div className="space-y-1.5">
          {(data.timeline ?? []).map((t, i) => (
            <div key={i} className="flex items-start gap-2.5 rounded bg-muted/30 p-2 text-[11px]">
              <span className="font-mono text-muted-foreground shrink-0">{t.timestamp}</span>
              <span className="rounded border border-border bg-card px-1.5 py-0.2 font-mono text-[10px] shrink-0">
                {t.source}
              </span>
              <span className="font-semibold text-foreground shrink-0">{t.state_transition || "EVENT"}</span>
              <span className="text-muted-foreground flex-1">{t.event}</span>
              {t.evidence && <span className="text-muted-foreground italic font-mono text-[10px]">[{t.evidence}]</span>}
            </div>
          ))}
          {(!data.timeline || data.timeline.length === 0) && (
            <p className="text-center py-4 text-muted-foreground italic">Aucun événement de chronologie archivé.</p>
          )}
        </div>
      </div>

      {/* Modale de Résolution d'incident */}
      {showResolveModal && (
        <ResolveIncidentModal
          incidentId={data.id}
          onClose={() => setShowResolveModal(false)}
          onSuccess={() => {
            setShowResolveModal(false);
            refresh(true);
          }}
        />
      )}
    </div>
  );
}

function ResolveIncidentModal({
  incidentId,
  onClose,
  onSuccess,
}: {
  incidentId: string;
  onClose: () => void;
  onSuccess: () => void;
}) {
  const [reason, setReason] = useState("manual_resolution");
  const [note, setNote] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    setLoading(true);
    setError(null);
    try {
      await apiPost(`/api/v1/incidents/${encodeURIComponent(incidentId)}/resolve`, {
        reason,
        note: note || null,
      });
      onSuccess();
    } catch (e) {
      setError(String(e));
      setLoading(false);
    }
  }

  return (
    <Modal onClose={onClose} labelledBy="incident-resolve-title" variant="center">
      <div className="w-full max-w-md rounded-xl border border-border bg-card p-5 space-y-4 shadow-xl">
        <div>
          <h3 id="incident-resolve-title" className="text-sm font-semibold">Résoudre l&apos;incident {incidentId}</h3>
          <p className="text-xs text-muted-foreground mt-0.5">
            Clôture l&apos;incident opérationnel et consigne l&apos;intervention dans l&apos;audit trail.
          </p>
        </div>

        {error && <p className="text-xs text-red-500 font-mono">{error}</p>}

        <div className="space-y-3 text-xs">
          <div>
            <label htmlFor="fld-incident-detail-1" className="block font-medium mb-1">Motif de résolution :</label>
            <select
              id="fld-incident-detail-1"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              className="w-full rounded-md border border-border bg-background p-2 text-xs"
            >
              <option value="manual_resolution">Résolution manuelle par l&apos;opérateur</option>
              <option value="fixed">Corrigé / Équipement ou lien rétabli</option>
              <option value="condition_cleared">Condition disparue / Retour à la normale</option>
              <option value="false_positive">Fausse alerte / Corrélation invalidée</option>
              <option value="mitigated">Solution de contournement appliquée</option>
            </select>
          </div>

          <div>
            <label htmlFor="fld-incident-detail-2" className="block font-medium mb-1">Compte-rendu d&apos;intervention (note) :</label>
            <textarea
              id="fld-incident-detail-2"
              rows={3}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Action corrective effectuée, référence ticket ou intervention…"
              className="w-full rounded-md border border-border bg-background p-2 text-xs placeholder:text-muted-foreground"
            />
          </div>
        </div>

        <div className="flex justify-end gap-2 pt-2 border-t border-border">
          <Button variant="ghost" size="sm" onClick={onClose} disabled={loading} className="text-xs">
            Annuler
          </Button>
          <Button size="sm" onClick={submit} disabled={loading} className="text-xs">
            {loading ? "Enregistrement…" : "Confirmer la clôture"}
          </Button>
        </div>
      </div>
    </Modal>
  );
}

"use client";

import { useState } from "react";
import { AlertCircle, ShieldAlert, CheckCircle2, EyeOff, Clock, ArrowUpRight, Flame, Link2, Activity, VolumeX, Check, CheckCheck } from "lucide-react";
import type { SiteOperationsData, SiteOperationalAlert, SiteOperationalIncident } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { apiPost, hasRole } from "@/lib/api";
import { Modal } from "@/components/naica/modal";
import { EmptyState } from "@/components/naica/bits";

function Badge({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
  variant?: "outline" | "default" | "secondary";
}) {
  return (
    <span className={cn("inline-flex items-center rounded-md border border-border px-2 py-0.5 text-xs font-medium", className)}>
      {children}
    </span>
  );
}

interface OperationsSectionProps {
  data?: SiteOperationsData;
  site: string;
  /** Confiance du site : sans elle (ou LIMITED/UNKNOWN), « aucune alerte » est tempéré. */
  trustState?: string | null;
  onRefresh?: () => void;
  onInspectEvidence?: (alert: SiteOperationalAlert) => void;
}

export function OperationsSection({
  data,
  site,
  trustState,
  onRefresh,
  onInspectEvidence,
}: OperationsSectionProps) {
  const limitedKnowledge = !trustState || trustState === "LIMITED" || trustState === "UNKNOWN";
  const [tab, setTab] = useState<"alerts" | "incidents" | "resolved" | "suppressed">("alerts");
  const [actingId, setActingId] = useState<string | null>(null);

  // Dialogs d'action opérateur
  const [resolvingAlertId, setResolvingAlertId] = useState<string | null>(null);
  const [suppressingAlertId, setSuppressingAlertId] = useState<string | null>(null);
  const [resolvingIncidentId, setResolvingIncidentId] = useState<string | null>(null);

  const canOp = hasRole("operator");

  if (!data) return null;

  const openAlerts = data.open_alerts || [];
  const ackAlerts = data.acknowledged_alerts || [];
  const activeAlerts = [...openAlerts, ...ackAlerts];
  const activeIncidents = data.active_incidents || [];
  const resolved = data.recently_resolved || [];
  const suppressed = data.suppressed || [];

  async function handleAck(alertId: string) {
    setActingId(alertId);
    try {
      await apiPost(`/api/v1/alerts/${encodeURIComponent(alertId)}/ack`, { note: "Acquitté depuis Site Assurance Workspace" });
      onRefresh?.();
    } catch (e) {
      alert(`Erreur lors de l'acquittement : ${e}`);
    } finally {
      setActingId(null);
    }
  }

  return (
    <section id="operations" className="scroll-mt-16 rounded-xl border border-border bg-card p-4 space-y-4">
      {/* En-tête de section */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold tracking-tight">Opérations & Incidents du Site</h3>
            <Badge variant="outline" className="text-[10px] font-mono">
              Cycle de vie opérationnel standard
            </Badge>
          </div>
          <p className="text-[11px] text-muted-foreground mt-0.5">
            Ségrégation stricte des constats et alertes éligibles · Corrélation d&apos;incidents déterministe · Traçabilité totale
          </p>
        </div>

        {/* Compteurs rapides */}
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <button
            onClick={() => setTab("alerts")}
            className={cn(
              "px-2.5 py-1 rounded-md transition-colors flex items-center gap-1.5 font-medium",
              tab === "alerts" ? "bg-primary text-primary-foreground" : "bg-muted hover:bg-muted/80 text-foreground"
            )}
          >
            <AlertCircle className="size-3.5" />
            <span>Alertes Actives</span>
            <span className="ml-1 rounded-full bg-background/20 px-1.5 py-0.2 text-[10px] tabular-nums font-mono">
              {activeAlerts.length}
            </span>
          </button>

          <button
            onClick={() => setTab("incidents")}
            className={cn(
              "px-2.5 py-1 rounded-md transition-colors flex items-center gap-1.5 font-medium",
              tab === "incidents" ? "bg-primary text-primary-foreground" : "bg-muted hover:bg-muted/80 text-foreground"
            )}
          >
            <ShieldAlert className="size-3.5" />
            <span>Incidents Corrélés</span>
            <span className="ml-1 rounded-full bg-background/20 px-1.5 py-0.2 text-[10px] tabular-nums font-mono">
              {activeIncidents.length}
            </span>
          </button>

          <button
            onClick={() => setTab("resolved")}
            className={cn(
              "px-2.5 py-1 rounded-md transition-colors flex items-center gap-1.5 font-medium",
              tab === "resolved" ? "bg-primary text-primary-foreground" : "bg-muted hover:bg-muted/80 text-foreground"
            )}
          >
            <CheckCircle2 className="size-3.5" />
            <span>Récemment Résolues</span>
            <span className="ml-1 rounded-full bg-background/20 px-1.5 py-0.2 text-[10px] tabular-nums font-mono">
              {resolved.length}
            </span>
          </button>

          <button
            onClick={() => setTab("suppressed")}
            className={cn(
              "px-2.5 py-1 rounded-md transition-colors flex items-center gap-1.5 font-medium",
              tab === "suppressed" ? "bg-primary text-primary-foreground" : "bg-muted hover:bg-muted/80 text-foreground"
            )}
          >
            <EyeOff className="size-3.5" />
            <span>Mises en sourdine</span>
            <span className="ml-1 rounded-full bg-background/20 px-1.5 py-0.2 text-[10px] tabular-nums font-mono">
              {suppressed.length}
            </span>
          </button>
        </div>
      </div>

      {/* Contenu des onglets */}
      {tab === "alerts" && (
        <div className="space-y-3">
          {activeAlerts.length === 0 ? (
            <EmptyState kind="none" subject={`alerte opérationnelle active sur ${site}`} feminine limitedKnowledge={limitedKnowledge} />
          ) : (
            <div className="space-y-3">
              {activeAlerts.map((a) => (
                <div
                  key={a.id}
                  className={cn(
                    "rounded-lg border p-3 text-xs space-y-2 transition-colors",
                    a.status === "ACKNOWLEDGED"
                      ? "border-blue-500/30 bg-blue-500/5"
                      : "border-border bg-card/60"
                  )}
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[10px] text-muted-foreground">{a.id}</span>
                        <h4 className="font-semibold text-sm">{a.title}</h4>
                        <Badge
                          variant="outline"
                          className={cn(
                            "text-[10px] font-bold uppercase",
                            a.operational_priority === "CRITICAL" || a.source_severity === "CRITICAL"
                              ? "bg-red-500 text-white"
                              : "bg-amber-500 text-white"
                          )}
                        >
                          {a.operational_priority || a.source_severity}
                        </Badge>
                        <Badge variant="outline" className="text-[10px] font-mono">
                          Score : {a.priority_score}/100
                        </Badge>
                        <Badge variant="outline" className="text-[10px] font-mono text-muted-foreground">
                          {a.finding_type}
                        </Badge>
                        {a.status === "ACKNOWLEDGED" && (
                          <Badge variant="outline" className="text-[10px] bg-blue-500/10 text-blue-700 dark:text-blue-400 border-blue-500/30">
                            Acquittée {a.acknowledged_by ? `par ${a.acknowledged_by}` : ""}
                          </Badge>
                        )}
                      </div>
                      <p className="text-[11px] text-muted-foreground">{a.eligibility_reason}</p>
                    </div>

                    {/* Actions opérateur */}
                    <div className="flex items-center gap-1.5 shrink-0">
                      {onInspectEvidence && (
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-7 text-xs"
                          onClick={() => onInspectEvidence(a)}
                          title="Examiner la preuve technique"
                        >
                          Preuve
                        </Button>
                      )}
                      {canOp && a.status === "OPEN" && (
                        <Button
                          variant="outline"
                          size="sm"
                          className="h-7 text-xs"
                          disabled={actingId === a.id}
                          onClick={() => handleAck(a.id)}
                        >
                          <Check className="size-3 mr-1" /> Ack
                        </Button>
                      )}
                      {canOp && (
                        <Button
                          variant="outline"
                          size="sm"
                          className="h-7 text-xs"
                          disabled={actingId === a.id}
                          onClick={() => setSuppressingAlertId(a.id)}
                          title="Mettre en sourdine"
                        >
                          <VolumeX className="size-3 mr-1" /> Sourdine
                        </Button>
                      )}
                      {canOp && (
                        <Button
                          variant="secondary"
                          size="sm"
                          className="h-7 text-xs"
                          disabled={actingId === a.id}
                          onClick={() => setResolvingAlertId(a.id)}
                        >
                          <CheckCheck className="size-3 mr-1" /> Résoudre
                        </Button>
                      )}
                      {!canOp && (
                        <span className="text-[10px] text-muted-foreground italic">
                          (Lecture seule)
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Contexte & Métadonnées d'éligibilité */}
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 border-t border-border/50 text-[10px] text-muted-foreground">
                    <div>
                      <span className="block uppercase text-[9px]">Équipement cible</span>
                      <strong className="text-foreground">{a.device_hostname}</strong> ({a.device_role})
                    </div>
                    <div>
                      <span className="block uppercase text-[9px]">Première vue</span>
                      <span>{a.first_seen}</span> ({a.occurrence_count} vue{a.occurrence_count > 1 ? "s" : ""})
                    </div>
                    <div>
                      <span className="block uppercase text-[9px]">Fraîcheur de preuve</span>
                      <span className={cn(
                        a.evidence_freshness === "stale" ? "text-amber-500 font-semibold" : ""
                      )}>
                        {a.evidence_freshness === "stale" ? "Preuve obsolète (> 48h)" : "Preuve fraîche"}
                      </span>
                    </div>
                    <div>
                      <span className="block uppercase text-[9px]">Corrélation de dérive</span>
                      <p className={a.change_correlation?.drift_detected ? "text-amber-500 font-semibold" : ""}>
                        {a.change_correlation?.drift_detected
                          ? "⚠️ Modif config < 2h détectée"
                          : "Aucune modif récente"}
                      </p>
                    </div>
                  </div>

                  {/* Rayon d'impact topologique */}
                  {a.blast_radius && (
                    <div className="rounded bg-muted/40 p-2 text-[10px] space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-muted-foreground flex items-center gap-1">
                          <Activity className="size-3" /> Rayon d&apos;impact topologique (Network Truth)
                        </span>
                        <span className="font-mono text-muted-foreground">
                          Confiance calculée : {Math.round((a.blast_radius.confidence || 0) * 100)}%
                        </span>
                      </div>
                      <p className="text-muted-foreground">{a.blast_radius.uncertainty_note}</p>
                      {a.blast_radius.inferred_impact?.downstream_devices && a.blast_radius.inferred_impact.downstream_devices.length > 0 && (
                        <div className="flex flex-wrap items-center gap-1 pt-1">
                          <span className="text-muted-foreground">Accès dépendants en aval :</span>
                          {a.blast_radius.inferred_impact.downstream_devices.map((d) => (
                            <Badge key={d} variant="outline" className="text-[9px] py-0 px-1 font-mono">
                              {d}
                            </Badge>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === "incidents" && (
        <div className="space-y-3">
          {activeIncidents.length === 0 ? (
            <EmptyState kind="none" subject={`incident opérationnel corrélé sur ${site}`} limitedKnowledge={limitedKnowledge} />
          ) : (
            <div className="space-y-3">
              {activeIncidents.map((inc) => (
                <div key={inc.id} className="rounded-lg border border-border bg-card/60 p-4 space-y-3 text-xs">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[10px] text-muted-foreground">{inc.id}</span>
                        <h4 className="font-semibold text-sm">{inc.title}</h4>
                        <Badge
                          variant="outline"
                          className={cn(
                            "text-[10px] font-bold uppercase",
                            inc.severity === "CRITICAL" ? "bg-red-500 text-white" : "bg-amber-500 text-white"
                          )}
                        >
                          {inc.severity}
                        </Badge>
                        <Badge variant="outline" className="text-[10px] font-mono">
                          {inc.kind}
                        </Badge>
                        <Badge
                          variant="outline"
                          className={cn(
                            "text-[10px]",
                            inc.correlation_state === "confirmed"
                              ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30"
                              : "bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/30"
                          )}
                        >
                          {inc.correlation_state === "confirmed" ? "Corrélation confirmée" : "Corrélation candidate"}
                        </Badge>
                      </div>
                      {inc.llm_summary && (
                        <p className="text-muted-foreground text-[11px] mt-1 bg-primary/5 p-2 rounded border border-primary/20">
                          {inc.llm_summary}
                        </p>
                      )}
                    </div>

                    <div className="flex flex-col items-end gap-1.5">
                      <div className="text-right text-[10px] text-muted-foreground">
                        <p>Créé le : {inc.created_at}</p>
                        <p>{inc.alerts.length} alerte(s) corrélée(s)</p>
                      </div>
                      {canOp && (
                        <Button
                          size="sm"
                          variant="secondary"
                          className="h-7 text-xs"
                          onClick={() => setResolvingIncidentId(inc.id)}
                        >
                          <CheckCheck className="size-3 mr-1" /> Résoudre l&apos;incident
                        </Button>
                      )}
                    </div>
                  </div>

                  {/* Chronologie de preuves (Incident Evidence Timeline) */}
                  {inc.timeline && inc.timeline.length > 0 && (
                    <div className="space-y-1.5 pt-2 border-t border-border/50">
                      <h5 className="text-[11px] font-semibold text-muted-foreground flex items-center gap-1">
                        <Clock className="size-3" /> Chronologie de Preuves Déterministes (Timeline)
                      </h5>
                      <div className="space-y-1 max-h-48 overflow-y-auto pr-1">
                        {inc.timeline.map((t, idx) => (
                          <div key={idx} className="flex items-start gap-2 text-[10px] rounded bg-muted/40 p-1.5">
                            <span className="font-mono text-muted-foreground shrink-0">{t.timestamp}</span>
                            <Badge variant="outline" className="text-[9px] py-0 px-1 font-mono shrink-0">
                              {t.source}
                            </Badge>
                            <span className="font-medium text-foreground">{t.state_transition}</span>
                            <span className="text-muted-foreground truncate">{t.evidence}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === "resolved" && (
        <div className="space-y-2">
          {resolved.length === 0 ? (
            <p className="text-center py-6 text-muted-foreground text-xs">Aucune alerte résolue sur les 7 derniers jours.</p>
          ) : (
            <div className="divide-y divide-border/40 rounded-lg border border-border">
              {resolved.map((r) => (
                <div key={r.id} className="p-2.5 flex items-center justify-between text-xs">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[10px] text-muted-foreground">{r.id}</span>
                      <span className="font-medium">{r.title}</span>
                      <Badge variant="outline" className="text-[9px] font-mono">
                        Motif : {r.resolution_reason}
                      </Badge>
                    </div>
                    <p className="text-[10px] text-muted-foreground mt-0.5">
                      Équipement : {r.device_hostname} · Résolu le : {r.resolved_at} {r.resolved_by ? `par ${r.resolved_by}` : ""}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === "suppressed" && (
        <div className="space-y-2">
          {suppressed.length === 0 ? (
            <p className="text-center py-6 text-muted-foreground text-xs">Aucune alerte en sourdine.</p>
          ) : (
            <div className="space-y-2">
              {suppressed.map((s) => (
                <div key={s.id} className="rounded-lg border border-border/60 bg-muted/20 p-3 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[10px] text-muted-foreground">{s.id}</span>
                      <span className="font-medium">{s.title}</span>
                      <Badge variant="outline" className="text-[9px] bg-amber-500/10 text-amber-700 dark:text-amber-400">
                        Sourdine : {s.suppression_reason}
                      </Badge>
                    </div>
                    <span className="text-[10px] text-muted-foreground">Le constat FAIL technique reste actif</span>
                  </div>
                  <p className="text-[11px] text-muted-foreground">{s.eligibility_reason}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Modale de Résolution d'alerte (GAP-020) */}
      {resolvingAlertId && (
        <ResolveAlertModal
          alertId={resolvingAlertId}
          onClose={() => setResolvingAlertId(null)}
          onSuccess={() => {
            setResolvingAlertId(null);
            onRefresh?.();
          }}
        />
      )}

      {/* Modale de Mise en Sourdine d'alerte */}
      {suppressingAlertId && (
        <SuppressAlertModal
          alertId={suppressingAlertId}
          onClose={() => setSuppressingAlertId(null)}
          onSuccess={() => {
            setSuppressingAlertId(null);
            onRefresh?.();
          }}
        />
      )}

      {/* Modale de Résolution d'incident */}
      {resolvingIncidentId && (
        <ResolveIncidentModal
          incidentId={resolvingIncidentId}
          onClose={() => setResolvingIncidentId(null)}
          onSuccess={() => {
            setResolvingIncidentId(null);
            onRefresh?.();
          }}
        />
      )}
    </section>
  );
}

// -------------------------------------------------------------
// Modale de Résolution d'alerte (GAP-020)
// -------------------------------------------------------------

function ResolveAlertModal({
  alertId,
  onClose,
  onSuccess,
}: {
  alertId: string;
  onClose: () => void;
  onSuccess: () => void;
}) {
  const [reason, setReason] = useState("fixed");
  const [note, setNote] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    setLoading(true);
    setError(null);
    try {
      await apiPost(`/api/v1/alerts/${encodeURIComponent(alertId)}/resolve`, {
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
    <Modal onClose={onClose} labelledBy="ops-alert-resolve-title" variant="center">
      <div className="w-full max-w-md rounded-xl border border-border bg-card p-5 space-y-4 shadow-xl">
        <div>
          <h3 id="ops-alert-resolve-title" className="text-sm font-semibold">Résoudre l&apos;alerte #{alertId}</h3>
          <p className="text-xs text-muted-foreground mt-0.5">
            Sélectionnez le motif exact de résolution. Cette action est inscrite de manière immuable au journal d&apos;audit.
          </p>
        </div>

        {error && <p className="text-xs text-red-500 font-mono">{error}</p>}

        <div className="space-y-3 text-xs">
          <div>
            <label htmlFor="fld-operations-section-1" className="block font-medium mb-1">Motif de résolution :</label>
            <select
              id="fld-operations-section-1"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              className="w-full rounded-md border border-border bg-background p-2 text-xs"
            >
              <option value="fixed">Corrigé / Conforme (fixed)</option>
              <option value="no_longer_observed">Non observé / Condition disparue (no_longer_observed)</option>
              <option value="accepted_exception">Exception formellement approuvée (accepted_exception)</option>
              <option value="false_positive">Faux positif prouvé (false_positive)</option>
              <option value="mitigated">Mesure compensatoire en place (mitigated)</option>
            </select>
          </div>

          <div>
            <label htmlFor="fld-operations-section-2" className="block font-medium mb-1">Note de justification (facultatif) :</label>
            <textarea
              id="fld-operations-section-2"
              rows={3}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Détails sur la vérification ou la correction effectuée…"
              className="w-full rounded-md border border-border bg-background p-2 text-xs placeholder:text-muted-foreground"
            />
          </div>
        </div>

        <div className="flex justify-end gap-2 pt-2 border-t border-border">
          <Button variant="ghost" size="sm" onClick={onClose} disabled={loading} className="text-xs">
            Annuler
          </Button>
          <Button size="sm" onClick={submit} disabled={loading} className="text-xs">
            {loading ? "Enregistrement…" : "Confirmer la résolution"}
          </Button>
        </div>
      </div>
    </Modal>
  );
}

// -------------------------------------------------------------
// Modale de Mise en Sourdine d'alerte
// -------------------------------------------------------------

function SuppressAlertModal({
  alertId,
  onClose,
  onSuccess,
}: {
  alertId: string;
  onClose: () => void;
  onSuccess: () => void;
}) {
  const [reason, setReason] = useState("maintenance_window");
  const [duration, setDuration] = useState("4");
  const [note, setNote] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    setLoading(true);
    setError(null);
    try {
      await apiPost(`/api/v1/alerts/${encodeURIComponent(alertId)}/suppress`, {
        reason,
        duration_hours: parseInt(duration, 10),
        note: note || null,
      });
      onSuccess();
    } catch (e) {
      setError(String(e));
      setLoading(false);
    }
  }

  return (
    <Modal onClose={onClose} labelledBy="ops-alert-suppress-title" variant="center">
      <div className="w-full max-w-md rounded-xl border border-border bg-card p-5 space-y-4 shadow-xl">
        <div>
          <h3 id="ops-alert-suppress-title" className="text-sm font-semibold">Mettre en sourdine #{alertId}</h3>
          <p className="text-xs text-muted-foreground mt-0.5">
            Masque temporairement l&apos;alerte de la file active sans supprimer le constat technique.
          </p>
        </div>

        {error && <p className="text-xs text-red-500 font-mono">{error}</p>}

        <div className="space-y-3 text-xs">
          <div>
            <label htmlFor="fld-operations-section-3" className="block font-medium mb-1">Motif de mise en sourdine :</label>
            <select
              id="fld-operations-section-3"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              className="w-full rounded-md border border-border bg-background p-2 text-xs"
            >
              <option value="maintenance_window">Fenêtre de maintenance planifiée</option>
              <option value="planned_change">Changement planifié</option>
              <option value="downstream_symptom">Symptôme d&apos;une autre panne</option>
              <option value="known_stale_evidence">Preuve obsolète connue</option>
              <option value="accepted_exception">Exception acceptée</option>
            </select>
          </div>

          <div>
            <label htmlFor="fld-operations-section-4" className="block font-medium mb-1">Durée :</label>
            <select
              id="fld-operations-section-4"
              value={duration}
              onChange={(e) => setDuration(e.target.value)}
              className="w-full rounded-md border border-border bg-background p-2 text-xs"
            >
              <option value="2">2 heures</option>
              <option value="4">4 heures</option>
              <option value="8">8 heures</option>
              <option value="24">24 heures (1 jour)</option>
              <option value="72">72 heures (3 jours)</option>
            </select>
          </div>

          <div>
            <label htmlFor="fld-operations-section-5" className="block font-medium mb-1">Note de justification :</label>
            <textarea
              id="fld-operations-section-5"
              rows={2}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Référence de changement ou justificatif…"
              className="w-full rounded-md border border-border bg-background p-2 text-xs placeholder:text-muted-foreground"
            />
          </div>
        </div>

        <div className="flex justify-end gap-2 pt-2 border-t border-border">
          <Button variant="ghost" size="sm" onClick={onClose} disabled={loading} className="text-xs">
            Annuler
          </Button>
          <Button size="sm" onClick={submit} disabled={loading} className="text-xs">
            {loading ? "Enregistrement…" : "Confirmer"}
          </Button>
        </div>
      </div>
    </Modal>
  );
}

// -------------------------------------------------------------
// Modale de Résolution d'incident
// -------------------------------------------------------------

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
    <Modal onClose={onClose} labelledBy="ops-incident-resolve-title" variant="center">
      <div className="w-full max-w-md rounded-xl border border-border bg-card p-5 space-y-4 shadow-xl">
        <div>
          <h3 id="ops-incident-resolve-title" className="text-sm font-semibold">Résoudre l&apos;incident {incidentId}</h3>
          <p className="text-xs text-muted-foreground mt-0.5">
            Clôture l&apos;incident opérationnel et met à jour la chronologie de preuves.
          </p>
        </div>

        {error && <p className="text-xs text-red-500 font-mono">{error}</p>}

        <div className="space-y-3 text-xs">
          <div>
            <label htmlFor="fld-operations-section-6" className="block font-medium mb-1">Motif de résolution :</label>
            <select
              id="fld-operations-section-6"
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
            <label htmlFor="fld-operations-section-7" className="block font-medium mb-1">Compte-rendu d&apos;intervention (note) :</label>
            <textarea
              id="fld-operations-section-7"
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

"use client";

import { useEffect, useState, useCallback, useMemo } from "react";
import Link from "next/link";
import { Check, CheckCheck, Eye, ShieldAlert, X, History, VolumeX, RotateCcw, AlertTriangle, Layers, Database } from "lucide-react";
import { apiGet, apiPost, hasRole, type AlertsResponse, type DetailedAlert, type AlertItem } from "@/lib/api";
import { SeverityBadge, Loading, ErrorBox } from "./bits";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { cn } from "@/lib/utils";
import { freshnessView } from "@/lib/truth";
import { EvaluationBanner } from "./incidents";
import { TicketPanel } from "./ticket-panel";
import { ContextualExplainer } from "./contextual-explainer";
import { HelpHint } from "@/components/naica/help-hint";
import { Modal } from "@/components/naica/modal";
import { Timestamp } from "@/components/naica/bits";
import { RealtimeEventsView } from "./realtime-events";

const SEVS = ["", "CRITIQUE", "HAUTE", "MOYENNE", "BASSE"];

export function AlertsContent() {
  const [alertsTab, setAlertsTab] = useState<"alerts" | "syslog">("alerts");
  const [data, setData] = useState<AlertsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<string>("active");
  const [severity, setSeverity] = useState<string>("");
  const [site, setSite] = useState("");
  const [search, setSearch] = useState("");
  const [selectedAlertId, setSelectedAlertId] = useState<string | number | null>(null);

  const canOp = hasRole("operator");

  const load = useCallback(() => {
    const qs = new URLSearchParams({ status, severity, site }).toString();
    apiGet<AlertsResponse>(`/api/v1/alerts?${qs}`)
      .then(setData)
      .catch((e) => setError(String(e)));
  }, [status, severity, site]);

  useEffect(() => {
    load();
  }, [load]);

  async function ack(id: string | number) {
    await apiPost(`/api/v1/alerts/${id}/ack`, { note: "Acquitté depuis la console des alertes" });
    load();
  }

  async function ackAll() {
    if (!confirm("Acquitter toutes les alertes correspondant aux filtres ?")) return;
    await apiPost("/api/v1/alerts/ack-all", { site: site || null, severity: severity || null });
    load();
  }

  // Filtrage local texte sur hostname / titre / finding_type
  const filteredItems = useMemo(() => {
    if (!data?.items) return [];
    let items = [...data.items];
    if (search.trim()) {
      const q = search.trim().toLowerCase();
      items = items.filter(
        (a) =>
          a.title.toLowerCase().includes(q) ||
          (a.hostname ?? "").toLowerCase().includes(q) ||
          (a.finding_type ?? "").toLowerCase().includes(q) ||
          (a.site ?? "").toLowerCase().includes(q)
      );
    }
    // Tri par priorité opérationnelle décroissante
    return items.sort((a, b) => (b.priority_score ?? 0) - (a.priority_score ?? 0));
  }, [data?.items, search]);

  if (error) return <ErrorBox error={error} onRetry={load} />;
  if (!data) return <Loading />;

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-4">
        <div className="flex flex-wrap items-center gap-2 border-b border-border pb-2.5">
          <button
            onClick={() => setAlertsTab("alerts")}
            className={cn(
              "rounded-lg px-3.5 py-2 text-xs font-semibold transition-all",
              alertsTab === "alerts"
                ? "bg-foreground text-background shadow-sm"
                : "bg-muted/40 text-muted-foreground hover:bg-muted hover:text-foreground"
            )}
          >
            Alertes
          </button>
          <button
            onClick={() => setAlertsTab("syslog")}
            className={cn(
              "rounded-lg px-3.5 py-2 text-xs font-semibold transition-all",
              alertsTab === "syslog"
                ? "bg-foreground text-background shadow-sm"
                : "bg-muted/40 text-muted-foreground hover:bg-muted hover:text-foreground"
            )}
          >
            Journaux Syslog &amp; traps SNMP
          </button>
        </div>

        {alertsTab === "syslog" && <RealtimeEventsView />}

        {alertsTab === "alerts" && (
          <>
        <EvaluationBanner ev={data.evaluation} />

        {/* Barre de filtres opérationnels */}
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <Segmented
              value={status}
              onChange={(v) => setStatus(v)}
              options={[
                ["active", "Actives"],
                ["acked", "Acquittées"],
                ["suppressed", "En sourdine"],
                ["resolved", "Résolues"],
                ["all", "Toutes"],
              ]}
            />

            <select
              aria-label="Filtrer par priorité"
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              className="rounded-md border border-border bg-card px-2.5 py-1 text-xs font-medium"
            >
              {SEVS.map((s) => (
                <option key={s} value={s}>
                  {s || "Toutes priorités"}
                </option>
              ))}
            </select>

            <select
              aria-label="Filtrer par site"
              value={site}
              onChange={(e) => setSite(e.target.value)}
              className="rounded-md border border-border bg-card px-2.5 py-1 text-xs font-medium"
            >
              <option value="">Tous les sites</option>
              {data.sites.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>

            <input
              type="text"
              placeholder="Rechercher équipement, titre, motif…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="rounded-md border border-border bg-card px-2.5 py-1 text-xs w-56 placeholder:text-muted-foreground"
            />

            <span className="text-xs text-muted-foreground font-mono">
              {filteredItems.length} alerte(s)
            </span>
          </div>

          <div className="flex items-center gap-2">
            {canOp && (status === "active" || status === "all") && filteredItems.length > 0 && (
              <Button size="sm" variant="secondary" className="text-xs" onClick={ackAll}>
                <CheckCheck className="size-3.5 mr-1" /> Tout acquitter
              </Button>
            )}
            {!canOp && (
              <span className="text-[11px] text-muted-foreground italic">
                Mode consultation (rôle Opérateur requis pour agir)
              </span>
            )}
          </div>
        </div>

        {/* Tableau d'alertes hiérarchisé par priorité */}
        <div className="rounded-xl border border-border bg-card overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow className="bg-muted/30">
                <TableHead className="w-24">Priorité</TableHead>
                <TableHead className="w-16">Score</TableHead>
                <TableHead>Alerte & Motif</TableHead>
                <TableHead>Équipement & Site</TableHead>
                <TableHead>Statut</TableHead>
                <TableHead>Date</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredItems.map((a) => {
                const prio = a.operational_priority || a.severity;
                const score = a.priority_score;
                return (
                  <TableRow
                    key={String(a.id)}
                    className={cn(
                      "cursor-pointer hover:bg-muted/40 transition-colors",
                      a.is_acked && "bg-muted/20",
                      a.status === "RESOLVED" && "bg-muted/40"
                    )}
                    onClick={() => setSelectedAlertId(a.id)}
                  >
                    <TableCell>
                      <SeverityBadge severity={prio} />
                    </TableCell>
                    <TableCell className="font-mono text-xs font-semibold">
                      {score !== undefined ? `${score}/100` : "—"}
                    </TableCell>
                    <TableCell>
                      <div className="font-medium text-xs text-foreground">{a.title}</div>
                      {a.eligibility_reason && (
                        <div className="text-[11px] text-muted-foreground line-clamp-1">
                          {a.eligibility_reason}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      <span className="font-medium text-foreground">{a.hostname ?? "—"}</span>
                      {a.site ? <span className="ml-1 text-[11px]">· {a.site}</span> : null}
                    </TableCell>
                    <TableCell>
                      <span
                        className={cn(
                          "inline-block rounded px-1.5 py-0.5 text-[10px] font-mono uppercase tracking-wide",
                          a.status === "OPEN"
                            ? "bg-red-500/10 text-red-700 dark:text-red-400 border border-red-500/20"
                            : a.status === "ACKNOWLEDGED"
                            ? "bg-blue-500/10 text-blue-700 dark:text-blue-400 border border-blue-500/20"
                            : a.status === "SUPPRESSED"
                            ? "bg-slate-500/10 text-slate-500 border border-slate-500/20"
                            : "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20"
                        )}
                      >
                        {a.status ?? (a.is_acked ? "ACK" : "OUVERTE")}
                      </span>
                    </TableCell>
                    <TableCell className="tabular-nums text-xs text-muted-foreground">
                      <Timestamp value={a.created_at ?? a.first_seen} />
                    </TableCell>
                    <TableCell className="text-right" onClick={(e) => e.stopPropagation()}>
                      <div className="flex items-center justify-end gap-1.5">
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-7 px-2 text-xs"
                          onClick={() => setSelectedAlertId(a.id)}
                          title="Examiner les preuves et l'audit"
                        >
                          <Eye className="size-3.5" />
                        </Button>
                        {canOp && !a.is_acked && a.status !== "RESOLVED" && (
                          <Button
                            variant="outline"
                            size="sm"
                            className="h-7 px-2 text-xs"
                            onClick={() => ack(a.id)}
                            title="Acquitter"
                          >
                            <Check className="size-3.5 mr-1" /> Ack
                          </Button>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
              {filteredItems.length === 0 && (
                <TableRow>
                  <TableCell colSpan={7} className="py-12 text-center text-sm text-muted-foreground">
                    {(data?.items?.length ?? 0) === 0
                      ? "Aucune alerte enregistrée pour ce statut. Ceci ne couvre que ce que NAICA observe : sur un site à connaissance limitée, l'absence d'alerte n'implique pas une infrastructure saine."
                      : "Aucune alerte opérationnelle ne correspond aux filtres appliqués : élargissez ou réinitialisez les filtres."}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </div>
          </>
        )}
      </div>

      {/* Tiroir de détail d'alerte avec preuves et piste d'audit */}
      {selectedAlertId !== null && (
        <AlertDetailDrawer
          alertId={selectedAlertId}
          canOp={canOp}
          onClose={() => setSelectedAlertId(null)}
          onUpdated={() => {
            load();
          }}
        />
      )}
    </div>
  );
}

function Segmented({
  value,
  onChange,
  options,
}: {
  value: string;
  onChange: (v: string) => void;
  options: [string, string][];
}) {
  return (
    <div className="flex items-center rounded-md border border-border p-0.5 bg-card">
      {options.map(([v, label]) => (
        <button
          key={v}
          onClick={() => onChange(v)}
          className={cn(
            "rounded px-2.5 py-1 text-xs transition-colors font-medium",
            value === v
              ? "bg-primary text-primary-foreground shadow-xs"
              : "text-muted-foreground hover:bg-muted hover:text-foreground"
          )}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

// -------------------------------------------------------------
// Tiroir de détail exhaustif avec preuve et piste d'audit
// -------------------------------------------------------------

function AlertDetailDrawer({
  alertId,
  canOp,
  onClose,
  onUpdated,
}: {
  alertId: string | number;
  canOp: boolean;
  onClose: () => void;
  onUpdated: () => void;
}) {
  const [detail, setDetail] = useState<DetailedAlert | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  // Modales d'action
  const [showResolveModal, setShowResolveModal] = useState(false);
  const [showSuppressModal, setShowSuppressModal] = useState(false);

  const reloadDetail = useCallback(() => {
    setLoading(true);
    apiGet<DetailedAlert>(`/api/v1/alerts/${alertId}`)
      .then((res) => {
        setDetail(res);
        setLoading(false);
      })
      .catch((e) => {
        setError(String(e));
        setLoading(false);
      });
  }, [alertId]);

  useEffect(() => {
    reloadDetail();
  }, [reloadDetail]);

  async function handleAck() {
    await apiPost(`/api/v1/alerts/${alertId}/ack`, { note: "Acquitté depuis le tiroir d'investigation" });
    reloadDetail();
    onUpdated();
  }

  async function handleReopen() {
    await apiPost(`/api/v1/alerts/${alertId}/reopen`, { reason: "Réouvert manuellement par l'opérateur" });
    reloadDetail();
    onUpdated();
  }

  return (
    <Modal onClose={onClose} labelledBy="alert-drawer-title" variant="drawer">
      <div className="h-full w-full max-w-2xl bg-card border-l border-border p-5 flex flex-col shadow-2xl animate-in slide-in-from-right duration-200 overflow-hidden">
        {/* En-tête tiroir */}
        <div className="flex items-start justify-between border-b border-border pb-3.5 shrink-0">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <span className="text-xs font-mono text-muted-foreground">Alerte #{String(alertId)}</span>
              {detail && (
                <span
                  className={cn(
                    "rounded px-2 py-0.5 text-[10px] font-mono font-semibold uppercase tracking-wider",
                    detail.status === "OPEN"
                      ? "bg-red-500/10 text-red-700 dark:text-red-400 border border-red-500/20"
                      : detail.status === "RESOLVED"
                      ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20"
                      : "bg-amber-500/10 text-amber-700 dark:text-amber-400 border border-amber-500/20"
                  )}
                >
                  {detail.status}
                </span>
              )}
              {detail && <SeverityBadge severity={detail.operational_priority || detail.source_severity} />}
              {detail && (
                <span className="text-xs font-mono font-semibold text-primary">
                  Score : {detail.priority_score}/100
                </span>
              )}
            </div>
            <h2 id="alert-drawer-title" className="text-base font-semibold leading-tight text-foreground">
              {detail ? detail.title : `Chargement de l'alerte #${String(alertId)}...`}
            </h2>
          </div>
          <button
            onClick={onClose}
            className="rounded-md p-1.5 text-muted-foreground hover:bg-muted hover:text-foreground"
          >
            <X className="size-4" />
          </button>
        </div>

        {/* Corps défilable */}
        <div className="flex-1 overflow-y-auto py-4 space-y-4 text-xs">
          {loading && <Loading />}
          {error && <ErrorBox error={error} onRetry={reloadDetail} />}

          {detail && (
            <>
              {/* Synthèse éligibilité & décision */}
              <div className="rounded-lg border border-border bg-muted/20 p-3 space-y-2">
                <h3 className="font-semibold text-foreground flex items-center gap-1.5">
                  <ShieldAlert className="size-3.5 text-primary" />
                  Décision d&apos;Éligibilité & Contexte Opérationnel
                </h3>
                <p className="text-foreground leading-relaxed">
                  {detail.eligibility_reason || "Constat éligible selon les règles de priorisation."}
                </p>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 pt-2 border-t border-border/50 text-[11px] text-muted-foreground">
                  <div>
                    <span className="block text-[10px] uppercase font-semibold text-muted-foreground">Site</span>
                    <Link href={`/sites/${encodeURIComponent(detail.site)}`} className="text-primary hover:underline font-semibold">
                      {detail.site} →
                    </Link>
                  </div>
                  <div>
                    <span className="block text-[10px] uppercase font-semibold text-muted-foreground">Équipement</span>
                    {detail.device_hostname ? (
                      <Link href={`/device/${encodeURIComponent(detail.device_hostname)}`} className="text-primary hover:underline font-semibold font-mono">
                        {detail.device_hostname} →
                      </Link>
                    ) : (
                      <strong className="text-foreground">—</strong>
                    )}
                  </div>
                  <div>
                    <span className="block text-[10px] uppercase font-semibold text-muted-foreground">Rôle réseau</span>
                    <strong className="text-foreground">{detail.device_role || "—"}</strong>
                  </div>
                  <div>
                    <span className="block text-[10px] uppercase font-semibold text-muted-foreground">Type de constat</span>
                    <strong className="text-foreground font-mono">{detail.finding_type}</strong>
                  </div>
                  <div>
                    <span className="block text-[10px] uppercase font-semibold text-muted-foreground">Fraîcheur preuve <HelpHint term="stale" /></span>
                    <strong className={cn(
                      freshnessView(detail.evidence_freshness).tone === "good" ? "text-emerald-500" :
                      freshnessView(detail.evidence_freshness).tone === "warn" ? "text-amber-500" : "text-muted-foreground"
                    )}>
                      {freshnessView(detail.evidence_freshness).label}
                    </strong>
                  </div>
                  <div>
                    <span className="block text-[10px] uppercase font-semibold text-muted-foreground">Première détection</span>
                    <strong className="text-foreground font-mono"><Timestamp value={detail.first_seen} /></strong>
                  </div>
                  <div>
                    <span className="block text-[10px] uppercase font-semibold text-muted-foreground">Dernière détection</span>
                    <strong className="text-foreground font-mono"><Timestamp value={detail.last_seen} /></strong>
                  </div>
                  <div>
                    <span className="block text-[10px] uppercase font-semibold text-muted-foreground">Occurrences</span>
                    <strong className="text-foreground font-mono">{detail.occurrence_count || 1}</strong>
                  </div>
                  <div>
                    <span className="block text-[10px] uppercase font-semibold text-muted-foreground">Source preuve</span>
                    <strong className="text-foreground font-mono">{detail.verification_source || "persisted"}</strong>
                  </div>
                </div>
              </div>

              {/* Statut de mise en sourdine (Maintenance) */}
              {(detail.status === "SUPPRESSED" || detail.suppression_reason) && (
                <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-2.5 text-xs text-amber-800 dark:text-amber-300 space-y-1">
                  <span className="font-semibold flex items-center gap-1.5">
                    <VolumeX className="size-3.5 text-amber-700 dark:text-amber-400" />
                    Alerte mise en sourdine (Maintenance d&apos;infrastructure)
                  </span>
                  <p className="text-[11px] text-muted-foreground">
                    Motif : {detail.suppression_reason || "Maintenance déclarée"}
                    {detail.suppression_note ? ` — Note : ${detail.suppression_note}` : ""}
                    {detail.suppressed_until ? ` — Actif jusqu&apos;au : ${detail.suppressed_until}` : ""}
                  </p>
                </div>
              )}

              {/* Relation avec l'Incident canonique */}
              <div className="rounded-lg border border-border bg-muted/20 p-2.5 text-xs flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="size-3.5 text-primary" />
                  {detail.incident_id ? (
                    <span>Rattachée à l&apos;incident canonique : <strong className="font-mono text-foreground">{detail.incident_id}</strong></span>
                  ) : (
                    <span className="text-muted-foreground italic">Alerte autonome (non rattachée à un incident majeur)</span>
                  )}
                </div>
                {detail.incident_id && (
                  <Link href={`/incidents/${encodeURIComponent(detail.incident_id)}`} className="text-primary hover:underline font-medium text-[11px]">
                    Voir l&apos;incident associé →
                  </Link>
                )}
              </div>

              {/* Explication Contextuelle IA / Déterministe */}
              <ContextualExplainer
                endpoint={`/api/v1/alerts/${alertId}/explain`}
                title="Explication Contextuelle du Risque & Diagnostic"
                initialDeterministicText={detail.description}
                deterministicHeader={`Priorité calculée : ${detail.operational_priority || detail.source_severity} (${detail.priority_score}/100)`}
              />

              {/* Rayon d'impact (Blast Radius) */}
              {detail.blast_radius && (
                <div className="rounded-lg border border-border bg-muted/20 p-3 space-y-2">
                  <h3 className="font-semibold text-foreground flex items-center gap-1.5">
                    <Layers className="size-3.5 text-primary" />
                    Rayon d&apos;Impact & Dépendances
                  </h3>
                  <div className="flex items-center gap-4 text-xs">
                    <span>
                      Portée : <strong className="font-mono text-foreground">{detail.blast_radius.scope_type || "local"}</strong>
                    </span>
                    {typeof detail.blast_radius.confidence === "number" && (
                      <span>
                        Certitude : <strong className="font-mono text-foreground">{Math.round(detail.blast_radius.confidence * 100)}%</strong>
                      </span>
                    )}
                  </div>
                  {detail.blast_radius.rationale && (
                    <p className="text-[11px] text-muted-foreground">{detail.blast_radius.rationale}</p>
                  )}
                  {detail.blast_radius.impact_tiers && (
                    <div className="space-y-1 pt-1 text-[11px]">
                      {detail.blast_radius.impact_tiers.observed && detail.blast_radius.impact_tiers.observed.length > 0 && (
                        <div>
                          <span className="text-emerald-700 dark:text-emerald-400 font-semibold">Impacts observés :</span>{" "}
                          <span className="font-mono">{detail.blast_radius.impact_tiers.observed.join(", ")}</span>
                        </div>
                      )}
                      {detail.blast_radius.impact_tiers.inferred && detail.blast_radius.impact_tiers.inferred.length > 0 && (
                        <div>
                          <span className="text-amber-700 dark:text-amber-400 font-semibold">Impacts inférés :</span>{" "}
                          <span className="font-mono">{detail.blast_radius.impact_tiers.inferred.join(", ")}</span>
                        </div>
                      )}
                      {detail.blast_radius.impact_tiers.possible && detail.blast_radius.impact_tiers.possible.length > 0 && (
                        <div>
                          <span className="text-blue-700 dark:text-blue-400 font-semibold">Impacts potentiels :</span>{" "}
                          <span className="font-mono">{detail.blast_radius.impact_tiers.possible.join(", ")}</span>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              {/* Preuve brute / Payload */}
              <div className="rounded-lg border border-border bg-muted/20 p-3 space-y-2">
                <h3 className="font-semibold text-foreground flex items-center gap-1.5">
                  <Database className="size-3.5 text-primary" />
                  Preuve Technique & Observation
                </h3>
                <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
                  <span>Horodatage : {detail.evidence_timestamp || detail.first_seen || "Non précisé"}</span>
                  <span>Fraîcheur : {detail.evidence_freshness || "Non qualifiée"}</span>
                  <span>Occurrences : {detail.occurrence_count || 1}</span>
                </div>
                {detail.evidence_payload && Object.keys(detail.evidence_payload).length > 0 ? (
                  <pre className="max-h-48 overflow-y-auto rounded bg-background p-2 text-[10px] font-mono border border-border text-foreground">
                    {JSON.stringify(detail.evidence_payload, null, 2)}
                  </pre>
                ) : (
                  <p className="text-[11px] text-muted-foreground italic">Aucun extrait brut consigné dans le payload.</p>
                )}
              </div>

              {/* Journal d'audit opérationnel immuable */}
              <div className="rounded-lg border border-border bg-muted/20 p-3 space-y-2">
                <h3 className="font-semibold text-foreground flex items-center gap-1.5">
                  <History className="size-3.5 text-primary" />
                  Journal d&apos;Audit Opérationnel
                </h3>
                <div className="space-y-1.5">
                  {(detail.audit_trail || []).map((t, idx) => (
                    <div key={idx} className="flex items-start gap-2 text-[11px] border-b border-border/40 pb-1 last:border-0">
                      <span className="font-mono text-muted-foreground shrink-0">{t.timestamp}</span>
                      <span className="font-semibold text-foreground shrink-0">[{t.actor}]</span>
                      <span className="text-primary shrink-0">{t.action}</span>
                      <span className="text-muted-foreground">{t.reason ? `(${t.reason})` : ""}</span>
                      {t.note && <span className="text-foreground italic">— {t.note}</span>}
                    </div>
                  ))}
                  {(!detail.audit_trail || detail.audit_trail.length === 0) && (
                    <p className="text-[11px] text-muted-foreground italic">Aucune transaction d&apos;audit archivée.</p>
                  )}
                </div>
              </div>
            </>
          )}
        </div>

        <div className="mx-5 mb-2"><TicketPanel entityType="alert" entityId={String(alertId)} canOp={canOp} canCreate={detail?.status !== "RESOLVED"} /></div>

        {/* Barre d'actions opérateur */}
        {detail && (
          <div className="border-t border-border pt-3.5 flex flex-wrap items-center justify-between gap-2 shrink-0">
            <div className="flex items-center gap-2">
              {canOp && detail.status === "OPEN" && (
                <Button size="sm" variant="outline" className="text-xs" onClick={handleAck}>
                  <Check className="size-3.5 mr-1" /> Acquitter
                </Button>
              )}
              {canOp && (detail.status === "OPEN" || detail.status === "ACKNOWLEDGED") && (
                <Button
                  size="sm"
                  variant="outline"
                  className="text-xs"
                  onClick={() => setShowSuppressModal(true)}
                >
                  <VolumeX className="size-3.5 mr-1" /> Mettre en sourdine
                </Button>
              )}
              {canOp && detail.status !== "RESOLVED" && (
                <Button
                  size="sm"
                  variant="default"
                  className="text-xs"
                  onClick={() => setShowResolveModal(true)}
                >
                  <CheckCheck className="size-3.5 mr-1" /> Résoudre
                </Button>
              )}
              {canOp && (detail.status === "RESOLVED" || detail.status === "SUPPRESSED") && (
                <Button size="sm" variant="secondary" className="text-xs" onClick={handleReopen}>
                  <RotateCcw className="size-3.5 mr-1" /> Réouvrir
                </Button>
              )}
              {!canOp && (
                <span className="text-xs text-muted-foreground italic">
                  Droits insuffisants pour modifier l&apos;état (rôle Opérateur requis).
                </span>
              )}
            </div>
            <Button size="sm" variant="ghost" onClick={onClose} className="text-xs">
              Fermer
            </Button>
          </div>
        )}

        {/* Modale de Résolution (GAP-020) */}
        {showResolveModal && (
          <ResolveModal
            alertId={alertId}
            onClose={() => setShowResolveModal(false)}
            onSuccess={() => {
              setShowResolveModal(false);
              reloadDetail();
              onUpdated();
            }}
          />
        )}

        {/* Modale de Mise en Sourdine */}
        {showSuppressModal && (
          <SuppressModal
            alertId={alertId}
            onClose={() => setShowSuppressModal(false)}
            onSuccess={() => {
              setShowSuppressModal(false);
              reloadDetail();
              onUpdated();
            }}
          />
        )}
      </div>
    </Modal>
  );
}

// -------------------------------------------------------------
// Modale de Résolution avec motifs stricts (GAP-020)
// -------------------------------------------------------------

function ResolveModal({
  alertId,
  onClose,
  onSuccess,
}: {
  alertId: string | number;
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
      await apiPost(`/api/v1/alerts/${alertId}/resolve`, { reason, note: note || null });
      onSuccess();
    } catch (e) {
      setError(String(e));
      setLoading(false);
    }
  }

  return (
    <Modal onClose={onClose} labelledBy="alert-resolve-title" variant="center">
      <div className="w-full max-w-md rounded-xl border border-border bg-card p-5 space-y-4 shadow-xl">
        <div>
          <h3 id="alert-resolve-title" className="text-sm font-semibold">Résoudre l&apos;alerte #{String(alertId)}</h3>
          <p className="text-xs text-muted-foreground mt-0.5">
            Sélectionnez le motif exact de résolution. Cette action est inscrite de manière immuable au journal d&apos;audit.
          </p>
        </div>

        {error && <p className="text-xs text-red-500 font-mono">{error}</p>}

        <div className="space-y-3 text-xs">
          <div>
            <label htmlFor="fld-alerts-1" className="block font-medium mb-1">Motif de résolution :</label>
            <select
              id="fld-alerts-1"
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
            <label htmlFor="fld-alerts-2" className="block font-medium mb-1">Note de justification (facultatif) :</label>
            <textarea
              id="fld-alerts-2"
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
// Modale de Mise en Sourdine (Suppression déterministe)
// -------------------------------------------------------------

function SuppressModal({
  alertId,
  onClose,
  onSuccess,
}: {
  alertId: string | number;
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
      await apiPost(`/api/v1/alerts/${alertId}/suppress`, {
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
    <Modal onClose={onClose} labelledBy="alert-suppress-title" variant="center">
      <div className="w-full max-w-md rounded-xl border border-border bg-card p-5 space-y-4 shadow-xl">
        <div>
          <h3 id="alert-suppress-title" className="text-sm font-semibold">Mettre en sourdine #{String(alertId)}</h3>
          <p className="text-xs text-muted-foreground mt-0.5">
            Masque temporairement l&apos;alerte de la file active sans supprimer le constat sous-jacent.
          </p>
        </div>

        {error && <p className="text-xs text-red-500 font-mono">{error}</p>}

        <div className="space-y-3 text-xs">
          <div>
            <label htmlFor="fld-alerts-3" className="block font-medium mb-1">Motif de mise en sourdine :</label>
            <select
              id="fld-alerts-3"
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
            <label htmlFor="fld-alerts-4" className="block font-medium mb-1">Durée :</label>
            <select
              id="fld-alerts-4"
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
            <label htmlFor="fld-alerts-5" className="block font-medium mb-1">Note de justification (facultatif) :</label>
            <textarea
              id="fld-alerts-5"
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

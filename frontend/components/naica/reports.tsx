"use client";

import { useEffect, useState } from "react";
import {
  Gauge, Server, ShieldAlert, ListChecks, CloudSun, Sparkles,
  FileText, FileType, Download, Loader2, Ticket, Mail, CalendarClock,
} from "lucide-react";
import {
  apiGet, apiPost, downloadFile, getPersona,
  type ReportsResponse, type SavedReport, type ReportSchedule, type ReportAudience,
  type AudienceScheduleStatus,
} from "@/lib/api";
import { Button } from "@/components/ui/button";
import { KpiCard } from "./kpi-card";
import { SiteScoresChart } from "./charts";
import { SeverityBadge, Loading, ErrorBox, EmptyState } from "./bits";
import { cn } from "@/lib/utils";
import { AI_DISCLAIMER } from "@/lib/truth";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Timestamp } from "./bits";
import { partialDataNotice } from "@/lib/errors";

type PeriodKey = "daily" | "weekly" | "monthly";

const PERIODS: { key: PeriodKey; label: string; hint: string }[] = [
  { key: "daily", label: "Journalier", hint: "24 h" },
  { key: "weekly", label: "Hebdomadaire", hint: "7 j" },
  { key: "monthly", label: "Mensuel", hint: "30 j" },
];

// "ACTIVITY" = rapport d'activité historique (seul à pouvoir partir par e-mail / ouvrir un ticket GLPI).
type AudienceChoice = ReportAudience | "ACTIVITY";

const AUDIENCES: { key: AudienceChoice; label: string; hint: string }[] = [
  { key: "OPERATOR", label: "Opérateur", hint: "prochaines actions" },
  { key: "IT_MANAGER", label: "Responsable IT", hint: "santé, conformité, backlog" },
  { key: "MANAGEMENT", label: "Direction", hint: "synthèse courte" },
  { key: "AUDITOR", label: "Auditeur", hint: "preuves, contrôles, exceptions" },
  { key: "ACTIVITY", label: "Activité", hint: "historique · e-mail / GLPI" },
];

const AUDIENCE_BADGE: Record<string, string> = {
  OPERATOR: "Opérateur",
  IT_MANAGER: "Resp. IT",
  MANAGEMENT: "Direction",
  AUDITOR: "Audit",
};

const PERIOD_BADGE: Record<string, string> = {
  daily: "Journalier",
  weekly: "Hebdo",
  monthly: "Mensuel",
};

const SAVED_FILTERS: { key: PeriodKey | "all"; label: string }[] = [
  { key: "all", label: "Tous" },
  { key: "daily", label: "Journalier" },
  { key: "weekly", label: "Hebdo" },
  { key: "monthly", label: "Mensuel" },
];

function defaultAudienceForPersona(persona: string | null): AudienceChoice {
  switch (persona) {
    case "dsi":
      return "MANAGEMENT";
    case "it_manager":
      return "IT_MANAGER";
    case "security_auditor":
      return "AUDITOR";
    case "network_operator":
      return "OPERATOR";
    default:
      return "IT_MANAGER";
  }
}

export function ReportsContent() {
  const [data, setData] = useState<ReportsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<SavedReport[]>([]);
  const [schedules, setSchedules] = useState<ReportSchedule[]>([]);
  const [audienceSchedules, setAudienceSchedules] = useState<AudienceScheduleStatus[]>([]);
  const [period, setPeriod] = useState<PeriodKey>("weekly");
  const [audience, setAudience] = useState<AudienceChoice>("IT_MANAGER");
  const [savedFilter, setSavedFilter] = useState<PeriodKey | "all">("all");
  const [createTicket, setCreateTicket] = useState(false);
  const [sendEmail, setSendEmail] = useState(false);
  const [gen, setGen] = useState<"" | "html" | "pdf">("");
  const [genMsg, setGenMsg] = useState<string | null>(null);

  useEffect(() => {
    setAudience(defaultAudienceForPersona(getPersona()));
    apiGet<ReportsResponse>("/api/v1/reports")
      .then((d) => {
        setData(d);
        setSaved(d.saved_reports);
        setSchedules(d.schedules ?? []);
        setAudienceSchedules(d.audience_schedules ?? []);
      })
      .catch((e) => setError(String(e)));
  }, []);

  async function generate(fmt: "html" | "pdf") {
    setGen(fmt);
    setGenMsg(null);
    try {
      const r = await apiPost<{
        ok: boolean;
        file?: string;
        format?: string;
        error?: string;
        period_label?: string;
        audience?: ReportAudience;
        provenance?: { data_cutoff?: string; known_limitations?: string[]; failed_sections?: string[] };
        ai_generated?: boolean;
        trends_status?: string | null;
        glpi_ticket?: { ok?: boolean; ticket_email?: string; error?: string };
        email?: { ok?: boolean };
      }>("/api/v1/reports/generate", {
        period,
        fmt,
        ...(audience === "ACTIVITY"
          ? { create_ticket: createTicket, send_email: sendEmail }
          : { audience }),
      });
      if (!r.ok) setGenMsg(r.error ?? "Échec de la génération");
      else {
        const parts = [`Rapport ${r.period_label ?? period} généré : ${r.file}`];
        if (r.provenance?.data_cutoff) parts.push(`données arrêtées au ${r.provenance.data_cutoff}`);
        const partial = partialDataNotice(r.provenance?.failed_sections);
        if (partial) parts.push(partial);
        if (r.audience) parts.push(r.ai_generated ? "synthèse IA incluse (étiquetée)" : "synthèse déterministe (sans IA)");
        if (r.trends_status && r.trends_status !== "full") parts.push(`comparaison ${r.trends_status === "partial" ? "partielle" : "indisponible"} (historique insuffisant)`);
        if (r.email) parts.push(r.email.ok ? "e-mail envoyé" : "e-mail non envoyé");
        if (r.glpi_ticket) {
          parts.push(
            r.glpi_ticket.ok
              ? `ticket GLPI → ${r.glpi_ticket.ticket_email ?? "helpdesk"}`
              : `ticket GLPI échec${r.glpi_ticket.error ? ` (${r.glpi_ticket.error})` : ""}`,
          );
        }
        setGenMsg(parts.join(" · "));
        const d = await apiGet<ReportsResponse>("/api/v1/reports");
        setSaved(d.saved_reports);
        setSchedules(d.schedules ?? []);
        setSavedFilter(period);
        if (r.file) downloadFile(`/api/v1/reports/download/${r.file}`, r.file).catch(() => {});
      }
    } catch (e) {
      setGenMsg(String(e));
    } finally {
      setGen("");
    }
  }

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  const s = data.stats;
  const w = data.line_weather;
  const fleetParts = [`${s.online_reachable ?? s.reachable} joignables`];
  if (s.offline) fleetParts.push(`${s.offline} hors ligne`);
  if (s.online_unreachable) fleetParts.push(`${s.online_unreachable} console fermée`);
  const fleetHint = fleetParts.join(" · ");
  const busy = gen !== "";
  const visibleSaved =
    savedFilter === "all" ? saved : saved.filter((r) => r.period === savedFilter);

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-6">
        {/* Génération multi-période */}
        <div className="rounded-xl border border-border bg-card p-4">
          <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-sm font-medium">Générer un rapport</h2>
              <p className="mt-0.5 text-xs text-muted-foreground">
                Semaine {data.week_number} · page actualisée le {data.generated_at}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-1 rounded-lg border border-border bg-muted/40 p-1">
              {PERIODS.map((p) => (
                <button
                  key={p.key}
                  type="button"
                  onClick={() => setPeriod(p.key)}
                  disabled={busy}
                  className={cn(
                    "rounded-md px-3 py-1.5 text-xs transition-colors",
                    period === p.key
                      ? "bg-primary text-primary-foreground shadow-sm"
                      : "text-muted-foreground hover:bg-background",
                  )}
                >
                  {p.label}
                  <span className="ml-1">({p.hint})</span>
                </button>
              ))}
            </div>
          </div>

          <div className="mb-3 flex flex-wrap items-center gap-1 rounded-lg border border-border bg-muted/40 p-1">
            {AUDIENCES.map((a) => (
              <button
                key={a.key}
                type="button"
                onClick={() => setAudience(a.key)}
                disabled={busy}
                title={a.hint}
                className={cn(
                  "rounded-md px-3 py-1.5 text-xs transition-colors",
                  audience === a.key
                    ? "bg-primary text-primary-foreground shadow-sm"
                    : "text-muted-foreground hover:bg-background",
                )}
              >
                {a.label}
              </button>
            ))}
          </div>
          {audience !== "ACTIVITY" && (
            <p className="mb-3 text-xs text-muted-foreground">
              {AUDIENCES.find((a) => a.key === audience)?.hint}. Le rapport expose sa provenance (génération, coupure des
              données, périmètre, fraîcheur des preuves, limites). Synthèse IA facultative, étiquetée « {AI_DISCLAIMER} » ;
              les statuts de ticket sont locaux NAICA (aucune clôture GLPI impliquée).
            </p>
          )}

          {audience === "ACTIVITY" && (
          <div className="mb-3 flex flex-wrap items-center gap-4 text-xs text-muted-foreground">
            <label className="inline-flex items-center gap-1.5">
              <input
                type="checkbox"
                checked={sendEmail}
                onChange={(e) => setSendEmail(e.target.checked)}
                disabled={busy}
              />
              <Mail className="size-3.5" />
              Envoyer par e-mail (destinataires Paramètres)
            </label>
            <label className="inline-flex items-center gap-1.5">
              <input
                type="checkbox"
                checked={createTicket}
                onChange={(e) => setCreateTicket(e.target.checked)}
                disabled={busy}
              />
              <Ticket className="size-3.5" />
              Ouvrir un ticket GLPI (destinataire configuré côté serveur)
            </label>
          </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="secondary" onClick={() => generate("html")} disabled={busy}>
              {gen === "html" ? <Loader2 className="size-4 animate-spin" /> : <FileText className="size-4" />}
              HTML
            </Button>
            <Button size="sm" onClick={() => generate("pdf")} disabled={busy}>
              {gen === "pdf" ? <Loader2 className="size-4 animate-spin" /> : <FileType className="size-4" />}
              PDF
            </Button>
            {genMsg && <span className="text-xs text-muted-foreground">{genMsg}</span>}
          </div>

          {audienceSchedules.length > 0 && (
            <div className="mt-4 border-t border-border pt-3">
              <div className="mb-1 flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                <CalendarClock className="size-3.5" />
                Envoi planifié par public (configuration fichier : reports.scheduled_audiences)
              </div>
              <p className="mb-2 text-[11px] text-muted-foreground">
                Désactivé par défaut. Un public activé sans destinataire n&apos;envoie rien. Aucun ticket GLPI n&apos;est créé
                pour ces rapports.
              </p>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {audienceSchedules.map((a) => (
                  <div
                    key={a.audience}
                    className={cn(
                      "rounded-lg border p-2 text-xs",
                      a.enabled ? "border-border bg-muted/30" : "border-dashed border-border",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium">{AUDIENCE_BADGE[a.audience] ?? a.audience}</span>
                      <span className="rounded-md bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground">
                        {a.enabled ? (a.configuration_ok ? "Actif" : "Config. incomplète") : "Désactivé"}
                      </span>
                    </div>
                    <p className="mt-0.5 text-muted-foreground">
                      {a.schedule} · {a.recipient_count} destinataire(s) ({a.recipients_source}) ·{" "}
                      {a.sites.length ? a.sites.join(", ") : "flotte entière"} · {a.format.toUpperCase()} ·{" "}
                      IA {a.include_ai ? "oui (étiquetée)" : "non"}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {schedules.length > 0 && (
            <div className="mt-4 border-t border-border pt-3">
              <div className="mb-2 flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                <CalendarClock className="size-3.5" />
                Génération automatique planifiée
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                {schedules.map((sc) => (
                  <div
                    key={sc.period}
                    className={cn(
                      "rounded-lg border p-2 text-xs",
                      sc.enabled
                        ? "border-border bg-muted/30"
                        : "border-dashed border-border bg-transparent",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium">{sc.label}</span>
                      <span
                        className={cn(
                          "rounded-md px-1.5 py-0.5 text-[10px]",
                          sc.enabled
                            ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
                            : "bg-muted text-muted-foreground",
                        )}
                      >
                        {sc.enabled ? "Actif" : "Inactif"}
                      </span>
                    </div>
                    <p className="mt-0.5 text-muted-foreground">{sc.when}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Rapports générés */}
        {saved.length === 0 && (
          <EmptyState kind="none_yet" subject="rapport généré" hint="Choisissez un public et une période ci-dessus, puis générez un rapport en HTML ou PDF." />
        )}
        {saved.length > 0 && (
          <div className="rounded-xl border border-border bg-card">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
              <span className="text-sm font-medium">
                Rapports générés
                <span className="ml-1 text-xs font-normal text-muted-foreground">
                  ({visibleSaved.length}/{saved.length})
                </span>
              </span>
              <div className="flex flex-wrap items-center gap-1 rounded-lg border border-border bg-muted/40 p-0.5">
                {SAVED_FILTERS.map((f) => (
                  <button
                    key={f.key}
                    type="button"
                    onClick={() => setSavedFilter(f.key)}
                    className={cn(
                      "rounded-md px-2 py-1 text-[11px] transition-colors",
                      savedFilter === f.key
                        ? "bg-primary text-primary-foreground"
                        : "text-muted-foreground hover:bg-background",
                    )}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            </div>
            <div className="divide-y divide-border">
              {visibleSaved.length === 0 && (
                <p className="px-4 py-3 text-xs text-muted-foreground">
                  Aucun rapport {PERIOD_BADGE[savedFilter]?.toLowerCase() ?? ""} enregistré pour le moment.
                </p>
              )}
              {visibleSaved.map((r) => (
                <div key={r.name} className="flex items-center gap-3 px-4 py-2 text-sm">
                  {r.format === "pdf" ? <FileType className="size-4 text-red-500" /> : <FileText className="size-4 text-muted-foreground" />}
                  <span className="flex-1 truncate">{r.name}</span>
                  {r.audience && (
                    <span className="rounded-md border border-primary/40 bg-primary/10 px-1.5 py-0.5 text-[10px] text-primary">
                      {AUDIENCE_BADGE[r.audience] ?? r.audience}
                    </span>
                  )}
                  {r.period && (
                    <span className="rounded-md border border-border bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground">
                      {PERIOD_BADGE[r.period] ?? r.period}
                    </span>
                  )}
                  <span className="text-xs text-muted-foreground">{r.size_kb} ko · <Timestamp value={r.modified} /></span>
                  <button
                    onClick={() => downloadFile(`/api/v1/reports/download/${r.name}`, r.name)}
                    className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-1 text-xs hover:bg-muted"
                  >
                    <Download className="size-3.5" /> Télécharger
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Synthèse */}
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
          <KpiCard title="Score global" value={s.avg_score_known === false ? "—" : `${s.avg_score}%`} icon={Gauge} tone={s.avg_score_known === false ? "default" : s.avg_score >= 80 ? "success" : s.avg_score >= 50 ? "warning" : "danger"} />
          <KpiCard title="Équipements" value={s.total_devices} hint={fleetHint} icon={Server} />
          <KpiCard title="CVE critiques" value={s.cve_critical} icon={ShieldAlert} tone="danger" />
          <KpiCard title="Constats critiques" value={s.critical_findings} icon={ListChecks} tone="danger" />
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <div className="lg:col-span-2">
            <SiteScoresChart data={data.scores_by_site} />
          </div>

          {/* Météo des liens WAN */}
          <div className="rounded-xl border border-border bg-card p-4">
            <div className="mb-3 flex items-center gap-2">
              <CloudSun className="size-4 text-muted-foreground" />
              <h3 className="text-sm font-medium">Météo des liens WAN</h3>
            </div>
            {w.available ? (
              <>
                {w.counts && (
                  <div className="mb-3 flex flex-wrap gap-2 text-xs">
                    {Object.entries(w.counts).map(([k, v]) => (
                      <span key={k} className="rounded-md border border-border bg-muted px-2 py-1">
                        {k} : <strong>{v}</strong>
                      </span>
                    ))}
                  </div>
                )}
                {w.ai_summary && (
                  <div className="rounded-md border border-border bg-muted/40 p-2 text-xs text-muted-foreground">
                    <p className="mb-1 font-medium text-amber-700 dark:text-amber-400">{AI_DISCLAIMER}</p>
                    <p>{w.ai_summary}</p>
                  </div>
                )}
                <p className="mt-2 text-xs text-muted-foreground">{w.links?.length ?? 0} liens supervisés</p>
              </>
            ) : (
              <p className="text-xs text-muted-foreground">
                Indisponible pour le moment{w.error ? ` (${w.error})` : ""}.
              </p>
            )}
          </div>
        </div>

        {/* Analyses IA */}
        {data.llm_analyses.length > 0 && (
          <div className="rounded-xl border border-border bg-card p-4">
            <div className="mb-3 flex items-center gap-2">
              <Sparkles className="size-4 text-muted-foreground" />
              <h3 className="text-sm font-medium">Analyses assistées par IA ({data.llm_analyses.length})</h3>
            </div>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {data.llm_analyses.slice(0, 8).map((a, i) => (
                <div key={i} className="rounded-lg border border-border bg-muted/30 p-3 text-xs">
                  <p className="font-medium">
                    {a.hostname} <span className="text-muted-foreground">· {a.site} · {a.rule_id}</span>
                  </p>
                  <p className="mt-1 whitespace-pre-wrap text-muted-foreground">
                    {String(
                      (a.analysis?.["analyse"] as string) ??
                        (a.analysis?.["resume"] as string) ??
                        (a.analysis?.["explication"] as string) ??
                        JSON.stringify(a.analysis).slice(0, 300)
                    )}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Historique des collectes */}
        <div className="rounded-xl border border-border bg-card">
          <div className="border-b border-border px-4 py-3 text-sm font-medium">Historique des collectes</div>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Date</TableHead>
                <TableHead className="text-right">Équipements</TableHead>
                <TableHead className="text-right">Dérives</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.collection_history.map((c, i) => (
                <TableRow key={i}>
                  <TableCell className="font-medium tabular-nums">{c.started_at}</TableCell>
                  <TableCell className="text-right tabular-nums">{c.total}</TableCell>
                  <TableCell className="text-right tabular-nums">{c.drifts}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>

        {/* Top non-conformités */}
        <div className="rounded-xl border border-border bg-card">
          <div className="border-b border-border px-4 py-3 text-sm font-medium">Principales non-conformités</div>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Règle</TableHead>
                <TableHead>Sévérité</TableHead>
                <TableHead className="text-right">Occurrences</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.top_findings.map((f) => (
                <TableRow key={f.rule_id}>
                  <TableCell className="font-medium">
                    {f.rule_name}
                    <span className="ml-1 text-xs text-muted-foreground">{f.rule_id}</span>
                  </TableCell>
                  <TableCell>
                    <SeverityBadge severity={f.severity} />
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{f.count}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      </div>
    </div>
  );
}

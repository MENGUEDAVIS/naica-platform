"use client";

import { useEffect, useState } from "react";
import { useApiGet } from "@/hooks/use-api";
import {
  Gauge,
  Server,
  ShieldAlert,
  Siren,
  ListChecks,
  GitCompareArrows,
  RefreshCw,
  MapPinOff,
  Wifi,
  Ticket,
  AlertCircle,
  HelpCircle,
  Lock,
  Layers,
  ArrowRight,
} from "lucide-react";
import Link from "next/link";
import {
  type Overview,
  type IncidentsResponse,
  type LifecycleResponse,
  type SitesResponse,
} from "@/lib/api";
import { siteExceptions, severityRank } from "./sites";
import { WanPill } from "./topology/status";
import { KpiCard } from "./kpi-card";
import { SiteScoresChart, SeverityDonut } from "./charts";
import { SeverityBadge, ScorePill, Loading, ErrorBox, DeviceStatusBadge } from "./bits";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { cn } from "@/lib/utils";

type Persona = "complet" | "dsi" | "noc" | "rssi";
const PERSONAS: { id: Persona; label: string }[] = [
  { id: "complet", label: "Complet" },
  { id: "dsi", label: "DSI" },
  { id: "noc", label: "NOC" },
  { id: "rssi", label: "RSSI" },
];

interface DiscoveryCoverageSummary {
  label: string;
  sites: { site: string; score: number | null; gap_summary?: { total: number; limits_analysis: number } }[];
}

export function OverviewContent() {
  const [persona, setPersona] = useState<Persona>("dsi");
  const { data, error } = useApiGet<Overview>("/api/v1/overview");
  const { data: incidents } = useApiGet<IncidentsResponse>("/api/v1/incidents");
  const { data: sitesData } = useApiGet<SitesResponse>("/api/v1/sites");
  const { data: coverageData } = useApiGet<DiscoveryCoverageSummary>("/api/v1/discovery/coverage");
  // Le plan de renouvellement relit les show version : on ne le charge que pour la vue DSI.
  const { data: lifecycle } = useApiGet<LifecycleResponse>(persona === "dsi" ? "/api/v1/lifecycle" : null);

  useEffect(() => {
    setPersona((localStorage.getItem("naica_persona") as Persona) || "dsi");
  }, []);

  function choose(p: Persona) {
    setPersona(p);
    localStorage.setItem("naica_persona", p);
  }

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          {/* Sélecteur de persona */}
          <div className="flex items-center gap-1 rounded-md border border-border p-0.5 w-fit bg-card">
            {PERSONAS.map((p) => (
              <button
                key={p.id}
                onClick={() => choose(p.id)}
                className={cn(
                  "rounded px-3 py-1 text-xs font-medium transition-colors",
                  persona === p.id ? "bg-primary text-primary-foreground shadow-xs" : "text-muted-foreground hover:bg-muted"
                )}
              >
                {p.label}
              </button>
            ))}
          </div>

          <div className="text-xs text-muted-foreground flex items-center gap-2">
            <span>Dernière collecte : <strong className="text-foreground font-mono">{data.last_collection || "Données initiales"}</strong></span>
          </div>
        </div>

        {/* Action Center : 8 Cartes Actionnables Opérateur */}
        <OperatorActionCenter
          overview={data}
          incidents={incidents}
          sites={sitesData}
          coverage={coverageData}
        />

        {persona !== "rssi" && <ExceptionsPanel sitesData={sitesData} />}
        {persona === "complet" && <Complet data={data} />}
        {persona === "dsi" && <Dsi data={data} lifecycle={lifecycle} />}
        {persona === "noc" && <Noc data={data} incidents={incidents} />}
        {persona === "rssi" && <Rssi data={data} />}
      </div>
    </div>
  );
}

/* ---------- Operator Action Center : 8 Cartes Actionnables ---------- */

function OperatorActionCenter({
  overview,
  incidents,

  coverage,
}: {
  overview: Overview;
  incidents: IncidentsResponse | null;
  sites: SitesResponse | null;
  coverage: DiscoveryCoverageSummary | null;
}) {
  // Règle : un compte inconnu s'affiche « — » (non évalué), jamais 0 ni un chiffre de substitution.
  const NA = "—";
  const num = (v: number | null | undefined): number | null => (typeof v === "number" ? v : null);
  const show = (v: number | null): string | number => (v === null ? NA : v);
  const ops = overview.operations;
  const truth = ops?.fleet_truth;

  const activeIncidents = num(ops?.incidents?.active) ?? num(incidents?.summary?.active_incidents);
  const criticalAlerts = num(ops?.alerts?.critical);
  const totalActiveAlerts = num(ops?.alerts?.active) ?? num(overview.kpis.active_alerts);
  const ticketsAttention = num(ops?.tickets?.attention);
  const failedTickets = num(ops?.tickets?.failed);

  // Sites à confiance LIMITED / UNKNOWN : projection de confiance réelle (pas une déduction à partir des exceptions)
  const limitedTrustSites = num(truth?.limited_or_unknown_sites);

  // Traitements bloqués : calculables uniquement par site (fiche d'assurance) — jamais un total flotte inventé
  const blockedTreatments = num(truth?.treatments_blocked);

  // Lacunes de connaissance ouvertes (table réelle ; à défaut, somme de la couverture si elle est fournie)
  const coverageSum = Array.isArray(coverage?.sites)
    ? coverage.sites.reduce((acc, s) => acc + (s.gap_summary?.limits_analysis ?? 0), 0)
    : null;
  const knowledgeGaps = num(truth?.knowledge_gaps_open) ?? coverageSum;

  const cveByApp = truth?.cve_critical_by_applicability ?? null;
  const cveHint = cveByApp
    ? `${cveByApp.confirmed ?? 0} confirmée(s) · ${cveByApp.possible ?? 0} possible(s) · ${cveByApp.unassessed ?? 0} non évaluée(s)`
    : "Applicabilité non évaluée au niveau flotte";
  const positive = (v: number | null) => v !== null && v > 0;

  return (
    <section className="space-y-2">
      <div className="flex items-center justify-between">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
          <Layers className="size-3.5 text-primary" />
          Priorités & Actions Opérateur Immédiates
        </h2>
        <span className="text-[11px] text-muted-foreground">
          Chaque carte mène vers la vue filtrée correspondante
        </span>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {/* 1. Incidents Actifs */}
        <KpiCard
          href="/incidents?status=active"
          title="Incidents Actifs"
          value={show(activeIncidents)}
          hint="Pannes et dégradations réseau en cours"
          icon={Siren}
          tone={positive(activeIncidents) ? "danger" : "default"}
        />

        {/* 2. Alertes Critiques / Hautes */}
        <KpiCard
          href="/alertes?status=active"
          title="Alertes Critiques"
          value={show(criticalAlerts)}
          hint={totalActiveAlerts === null ? "Alertes actives : non évalué" : `${totalActiveAlerts} alertes actives à qualifier`}
          icon={ShieldAlert}
          tone={positive(criticalAlerts) ? "danger" : positive(totalActiveAlerts) ? "warning" : "default"}
        />

        {/* 3. Tickets Nécessitant Attention */}
        <KpiCard
          href="/incidents"
          title="Tickets à Traiter"
          value={show(ticketsAttention)}
          hint="Tickets Helpdesk en cours ou attente"
          icon={Ticket}
          tone={positive(ticketsAttention) ? "warning" : "default"}
        />

        {/* 4. Échecs de Livraison Ticket */}
        <KpiCard
          href="/incidents"
          title="Échecs Envoi Tickets"
          value={show(failedTickets)}
          hint={failedTickets === null ? "Non évalué" : failedTickets > 0 ? "Erreur transport mail/GLPI à réexpédier" : "Aucun échec d'acheminement enregistré"}
          icon={AlertCircle}
          tone={positive(failedTickets) ? "danger" : "default"}
        />

        {/* 5. Sites en Confiance Limitée / Partielle */}
        <KpiCard
          href="/sites"
          title="Sites Confiance Limitée"
          value={show(limitedTrustSites)}
          hint={limitedTrustSites === null ? "Confiance des sites non évaluée" : "Absence d'alerte ≠ infrastructure saine"}
          icon={HelpCircle}
          tone={positive(limitedTrustSites) ? "warning" : "default"}
        />

        {/* 6. Traitements Bloqués */}
        <KpiCard
          href="/sites"
          title="Traitements Bloqués"
          value={show(blockedTreatments)}
          hint={blockedTreatments === null ? "Calculé par site : ouvrir la fiche d'un site" : "Verrou actif / prérequis manquants"}
          icon={Lock}
          tone={positive(blockedTreatments) ? "warning" : "default"}
        />

        {/* 7. Vulnérabilités Critiques Confirmées */}
        <KpiCard
          href="/vulnerabilites"
          title="CVE critiques (CVSS ≥ 9)"
          value={overview.kpis.cve_critical}
          hint={cveHint}
          icon={ShieldAlert}
          tone={overview.kpis.cve_critical > 0 ? "danger" : "default"}
        />

        {/* 8. Lacunes de Connaissance à Collecter */}
        <KpiCard
          href="/couverture"
          title="Lacunes Connaissance"
          value={show(knowledgeGaps)}
          hint={knowledgeGaps === null ? "Non évalué" : "Données limitant l'assurance réseau"}
          icon={Layers}
          tone={positive(knowledgeGaps) ? "warning" : "default"}
        />
      </div>
    </section>
  );
}

/* ---------- helpers d'affichage partagés ---------- */

/** « À traiter » : les sites en exception d'abord (décision avant détail). */
function ExceptionsPanel({ sitesData }: { sitesData: SitesResponse | null }) {
  if (!sitesData) return null;
  const todo = sitesData.sites
    .filter((s) => siteExceptions(s).length > 0)
    .sort((a, b) => severityRank(a) - severityRank(b) || a.site.localeCompare(b.site));
  return (
    <div className={cn("rounded-xl border bg-card", todo.length ? "border-amber-500/40" : "border-border")}>
      <div className="flex items-center justify-between border-b border-border px-4 py-3">
        <h3 className="text-sm font-medium">
          {todo.length ? `${todo.length} site${todo.length > 1 ? "s" : ""} à traiter` : "Aucune exception détectée (mesures disponibles)"}
        </h3>
        <Link href="/sites" className="text-xs text-muted-foreground hover:text-foreground">Tous les sites →</Link>
      </div>
      {todo.length > 0 && (
        <ul className="divide-y divide-border/50">
          {todo.slice(0, 5).map((s) => (
            <li key={s.site}>
              <Link href={`/sites/${encodeURIComponent(s.site)}`} className="flex items-center gap-3 px-4 py-2.5 hover:bg-muted/40">
                <span className="w-32 shrink-0 truncate text-sm font-medium">{s.site}</span>
                <span className="min-w-0 flex-1 truncate text-xs text-muted-foreground">{siteExceptions(s).join(" · ")}</span>
                <WanPill state={s.wan.state} />
                <ScorePill score={s.compliance.score} />
              </Link>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function DevicesAtRisk({ data }: { data: Overview }) {
  return (
    <div className="rounded-xl border border-border bg-card">
      <div className="border-b border-border px-4 py-3">
        <h3 className="text-sm font-medium">Équipements les plus à risque</h3>
      </div>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Équipement</TableHead>
            <TableHead>Site</TableHead>
            <TableHead>Rôle</TableHead>
            <TableHead className="text-right">Score</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {data.top_devices_at_risk.map((d) => (
            <TableRow key={d.id}>
              <TableCell className="font-medium">
                <div className="flex flex-wrap items-center gap-2">
                  <Link href={`/device/${encodeURIComponent(d.hostname)}`} className="hover:underline">
                    {d.hostname}
                  </Link>
                  <DeviceStatusBadge isOnline={d.is_online} isReachable={d.is_reachable} status={d.status} freshness={d.freshness} ageSeconds={d.observation_age_seconds} />
                </div>
              </TableCell>
              <TableCell className="text-muted-foreground">{d.site ?? "—"}</TableCell>
              <TableCell className="text-muted-foreground">{d.role ?? "—"}</TableCell>
              <TableCell className="text-right">
                <ScorePill score={d.score} />
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

function TopRules({ data }: { data: Overview }) {
  return (
    <div className="rounded-xl border border-border bg-card">
      <div className="border-b border-border px-4 py-3">
        <h3 className="text-sm font-medium">Non-conformités les plus fréquentes</h3>
      </div>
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
  );
}

function RecentAlerts({ data }: { data: Overview }) {
  return (
    <div className="rounded-xl border border-border bg-card">
      <div className="border-b border-border px-4 py-3">
        <h3 className="text-sm font-medium">Alertes récentes</h3>
      </div>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Sévérité</TableHead>
            <TableHead>Alerte</TableHead>
            <TableHead>Équipement</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {data.recent_alerts.map((a) => (
            <TableRow key={a.id}>
              <TableCell><SeverityBadge severity={a.severity} /></TableCell>
              <TableCell className="font-medium">
                <Link href={`/alertes?search=${encodeURIComponent(a.title)}`} className="hover:underline">
                  {a.title}
                </Link>
              </TableCell>
              <TableCell className="text-muted-foreground">{a.hostname ?? "—"}</TableCell>
            </TableRow>
          ))}
          {data.recent_alerts.length === 0 && (
            <TableRow><TableCell colSpan={3} className="py-6 text-center text-sm text-muted-foreground">Aucune alerte active.</TableCell></TableRow>
          )}
        </TableBody>
      </Table>
    </div>
  );
}

// Feu réseau (traffic light) : nb de sites OK / à traiter / isolés — cliquable sans aucune carte morte
function NetworkTrafficLight({ sitesData }: { sitesData?: SitesResponse | null }) {
  const { data: fetchedSites } = useApiGet<SitesResponse>(sitesData ? null : "/api/v1/sites");
  const actualSites = sitesData ?? fetchedSites;
  let ok = 0, deg = 0, down = 0;
  for (const s of actualSites?.sites ?? []) {
    if (s.status === "down") down++;
    else if (siteExceptions(s).length > 0) deg++;
    else ok++;
  }
  const Item = ({ c, n, l, href }: { c: string; n: number; l: string; href: string }) => (
    <Link
      href={href}
      className="flex flex-1 items-center gap-2 rounded-lg border border-border bg-card p-3 transition-colors hover:border-primary/50 hover:bg-muted/30"
    >
      <span className={cn("size-3 rounded-full", c)} />
      <span className="text-2xl font-medium">{n}</span>
      <span className="text-xs text-muted-foreground flex-1">{l}</span>
      <ArrowRight className="size-3 text-muted-foreground" />
    </Link>
  );
  return (
    <div className="flex flex-col sm:flex-row gap-3">
      <Item c="bg-emerald-500" n={ok} l="sites opérationnels" href="/sites" />
      <Item c="bg-amber-500" n={deg} l="sites à traiter" href="/sites" />
      <Item c="bg-red-500" n={down} l="sites isolés" href="/sites" />
    </div>
  );
}

/* ---------- Persona : Complet ---------- */
function Complet({ data }: { data: Overview }) {
  const k = data.kpis;
  const reach = k.devices_online_reachable ?? k.devices_reachable;
  const unreach = k.devices_online_unreachable ?? Math.max(0, (k.devices_online ?? reach) - reach);
  const offline = k.devices_offline ?? null; // absent = « — » (jamais 0 par défaut)

  return (
    <>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        <KpiCard href="/conformite" title="Score conformité" value={k.score === null ? "—" : `${k.score}%`} icon={Gauge} tone={k.score === null ? "default" : k.score >= 80 ? "success" : k.score >= 50 ? "warning" : "danger"} />
        <KpiCard
          href="/parc"
          title="Équipements"
          value={k.devices_total}
          hint={`${reach} joignables${unreach > 0 ? ` · ${unreach} injoign.` : ""} · ${offline ?? "—"} HS${(k.devices_unknown ?? 0) > 0 ? ` · ${k.devices_unknown} inconnus` : ""}`}
          icon={Server}
        />
        <KpiCard href="/vulnerabilites" title="CVE critiques" value={k.cve_critical} icon={ShieldAlert} tone="danger" />
        <KpiCard href="/conformite" title="Constats critiques" value={k.critical_findings} hint={`${k.high_findings} en sévérité haute`} icon={ListChecks} tone="danger" />
        <KpiCard href="/alertes?status=active" title="Alertes actives" value={k.active_alerts} hint={data.operations ? `${data.operations.alerts.open} ouvertes · ${data.operations.alerts.acknowledged} acquittées — voir /alertes` : undefined} icon={Siren} tone="warning" />
        <KpiCard href="/parc" title="Dérives config (24h)" value={k.config_drifts_24h} icon={GitCompareArrows} />
      </div>
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2"><SiteScoresChart data={data.scores_by_site} /></div>
        <SeverityDonut data={data.severity_breakdown} />
      </div>
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <DevicesAtRisk data={data} />
        <TopRules data={data} />
      </div>
    </>
  );
}

/* ---------- Persona : DSI (stratégique) ---------- */
function Dsi({ data, lifecycle }: { data: Overview; lifecycle: LifecycleResponse | null }) {
  const k = data.kpis;
  return (
    <>
      <p className="text-xs text-muted-foreground">Vue direction — pilotage global et priorités d&apos;investissement.</p>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
        <KpiCard href="/conformite" title="Score de conformité global" value={k.score === null ? "—" : `${k.score}%`} icon={Gauge} tone={k.score === null ? "default" : k.score >= 80 ? "success" : k.score >= 50 ? "warning" : "danger"} />
        <KpiCard href="/parc" title="Parc supervisé" value={k.devices_total} hint={`sur ${data.scores_by_site.length} sites`} icon={Server} />
        <KpiCard href="/cycle-de-vie" title="À renouveler en priorité" value={lifecycle?.summary?.prioritaire ?? "…"} hint={`${lifecycle?.summary?.eol ?? 0} logiciels en fin de vie`} icon={RefreshCw} tone="warning" />
        <KpiCard href="/vulnerabilites" title="CVE critiques" value={k.cve_critical} icon={ShieldAlert} tone="danger" />
      </div>
      <NetworkTrafficLight />
      <SiteScoresChart data={data.scores_by_site} />
      <DevicesAtRisk data={data} />
    </>
  );
}

/* ---------- Persona : NOC (opérationnel) ---------- */
function Noc({ data, incidents }: { data: Overview; incidents: IncidentsResponse | null }) {
  const k = data.kpis;
  const offline = k.devices_offline ?? null; // absent = « — » (jamais 0 par défaut)
  const unreach = k.devices_online_unreachable ?? 0;

  return (
    <>
      <p className="text-xs text-muted-foreground">Vue exploitation — temps réel : disponibilité et incidents.</p>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
        <KpiCard href="/alertes?status=active" title="Alertes actives" value={k.active_alerts} hint={data.operations ? `${data.operations.alerts.open} ouvertes · ${data.operations.alerts.acknowledged} acquittées — voir /alertes` : undefined} icon={Siren} tone="warning" />
        <KpiCard
          href="/parc"
          title="Équipements hors ligne (ping)"
          value={offline ?? "—"}
          hint={[unreach > 0 ? `${unreach} en ligne mais console fermée` : "", (k.devices_unknown ?? 0) > 0 ? `${k.devices_unknown} jamais mesuré(s)` : ""].filter(Boolean).join(" · ") || undefined}
          icon={Wifi}
          tone={(offline ?? 0) > 0 ? "danger" : "default"}
        />
        <KpiCard href="/incidents" title="Sites impactés" value={incidents?.summary.sites_impacted ?? "…"} hint={`${incidents?.summary.active_incidents ?? 0} incident(s) actif(s)`} icon={MapPinOff} tone="danger" />
        <KpiCard href="/parc" title="Dérives config (24h)" value={k.config_drifts_24h} icon={GitCompareArrows} />
      </div>
      {incidents && incidents.incidents.length > 0 && (
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          {incidents.incidents.slice(0, 4).map((inc) => (
            <Link key={inc.id} href={`/incidents/${encodeURIComponent(inc.id)}`} className="rounded-xl border border-border bg-card p-3 hover:border-primary/50">
              <div className="mb-1 flex items-center gap-2">
                <h3 className="text-sm font-semibold">{inc.site}</h3>
                <span className="text-xs font-medium">{inc.severity}</span>
                <span className="ml-auto text-xs text-muted-foreground">{inc.alert_count} alerte(s)</span>
              </div>
              <p className="text-xs text-muted-foreground">{inc.title}</p>
            </Link>
          ))}
        </div>
      )}
      <RecentAlerts data={data} />
    </>
  );
}

/* ---------- Persona : RSSI (sécurité) ---------- */
function Rssi({ data }: { data: Overview }) {
  const k = data.kpis;
  return (
    <>
      <p className="text-xs text-muted-foreground">Vue sécurité — vulnérabilités et non-conformités.</p>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
        <KpiCard href="/vulnerabilites" title="CVE critiques (CVSS ≥ 9)" value={k.cve_critical} icon={ShieldAlert} tone="danger" />
        <KpiCard href="/conformite" title="Constats critiques" value={k.critical_findings} icon={ListChecks} tone="danger" />
        <KpiCard href="/conformite" title="Constats hauts" value={k.high_findings} icon={ListChecks} tone="warning" />
        <KpiCard href="/conformite" title="Score de conformité" value={k.score === null ? "—" : `${k.score}%`} icon={Gauge} tone={k.score === null ? "default" : k.score >= 80 ? "success" : k.score >= 50 ? "warning" : "danger"} />
      </div>
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <SeverityDonut data={data.severity_breakdown} />
        <div className="lg:col-span-2"><TopRules data={data} /></div>
      </div>
      <DevicesAtRisk data={data} />
    </>
  );
}

"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  Bell,
  GitPullRequest,
  Server,
  Siren,
} from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import { getAccess } from "@/lib/api";
import { canSee } from "@/lib/access";
import { IMPACT_TONE, filterBySite, sourcesFailedMessage, type Situation } from "@/lib/situations";
import { cn } from "@/lib/utils";
import { StandardEmptyState } from "./empty-state";
import { KpiCard } from "./kpi-card";
import { useSiteFilter } from "./site-context";
import type { SituationsResponse } from "./situations";

interface Queue extends SituationsResponse {
  alertes_par_site: Array<{ site: string; total: number; critique: number }>;
  equipements_jamais_collectes: Array<{ hostname: string; site: string | null }>;
  demandes_de_changement: Array<{ id: number; title: string | null; status: string; created_by: string | null; next: string }>;
  actions_terrain: Array<{ action: string; hostname: string }>;
  counts: { situations: number; alertes_non_acquittees: number; jamais_collectes: number; changements: number };
}

interface HealthSummary {
  status?: string;
  stats?: {
    total_devices?: number;
    online?: number;
    offline?: number;
    unknown?: number;
    stale?: number;
  };
}

type ProblemCategory = "WAN" | "Hors ligne" | "Console" | "CVE" | "Incident" | "Alerte";

function classifyObservation(obs: Situation["observations"][number]): ProblemCategory {
  const hay = `${obs.kind ?? ""} ${obs.text ?? ""}`.toLowerCase();
  if (/\bwan\b|liaison|opérateur|circuit|tunnel|bgp/.test(hay)) return "WAN";
  if (/hors ligne|offline|injoignable|unreachable|down|perte de ping/.test(hay)) return "Hors ligne";
  if (/console|ssh|snmp|telnet|accès|auth|credential|timeout/.test(hay)) return "Console";
  if (/cve|vuln|critique.*sécurité|kev|advisory/.test(hay)) return "CVE";
  if (/incident|panne|outage/.test(hay)) return "Incident";
  return "Alerte";
}

function problemBreakdown(s: Situation): Array<{ category: ProblemCategory; count: number }> {
  const counts = new Map<ProblemCategory, number>();
  for (const obs of s.observations) {
    const cat = classifyObservation(obs);
    counts.set(cat, (counts.get(cat) ?? 0) + 1);
  }
  const order: ProblemCategory[] = ["WAN", "Hors ligne", "Console", "CVE", "Incident", "Alerte"];
  return order
    .filter((cat) => (counts.get(cat) ?? 0) > 0)
    .map((cat) => ({ category: cat, count: counts.get(cat)! }));
}

function contextualNextStep(s: Situation, breakdown: Array<{ category: ProblemCategory; count: number }>): string {
  const raw = (s.action_proposee ?? "").trim();
  const isGeneric = !raw || /^qualifier les alertes actives\.?$/i.test(raw);
  if (!isGeneric) return raw;

  if (s.evaluation.cause_confirmee) return `Traiter la cause confirmée : ${s.evaluation.cause_confirmee}`;
  if (s.evaluation.cause_candidate) return `Vérifier la cause probable : ${s.evaluation.cause_candidate}`;

  const cats = new Set(breakdown.map((b) => b.category));
  if (cats.has("WAN")) return `Vérifier la liaison WAN et la redondance opérateur sur ${s.site}`;
  if (cats.has("Hors ligne")) return `Contrôler la joignabilité et l'alimentation des équipements hors ligne`;
  if (cats.has("Console")) return `Rétablir l'accès console / supervision (SSH ou SNMP) sur ${s.site}`;
  if (cats.has("CVE")) return `Prioriser la remédiation des CVE applicables sur ${s.site}`;
  if (s.contexte.incidents > 0) return `Prendre en charge ${s.contexte.incidents} incident(s) ouvert(s) sur ${s.site}`;
  if (s.contexte.pannes_suivies > 0) return `Diagnostiquer ${s.contexte.pannes_suivies} panne(s) suivie(s) sur ${s.site}`;
  const firstObs = s.observations.find((o) => o.text)?.text;
  if (firstObs) return `Vérifier : ${firstObs}`;
  return raw || "Qualifier les alertes actives";
}

function Block({
  title,
  count,
  action,
  children,
}: {
  title: string;
  count: number;
  action?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <section className="rounded-xl border border-border bg-card p-4" aria-label={title}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold">{title} <span className="text-muted-foreground">({count})</span></h2>
        {action}
      </div>
      <div className="mt-2 text-xs">{count ? children : <span className="text-muted-foreground">Rien à traiter.</span>}</div>
    </section>
  );
}

/** File de travail de l'exploitation : infos clés et file d'actions compacte priorisée. */
export function WorkQueueContent() {
  const { selectedSite } = useSiteFilter();
  const { data, error } = useApiGet<Queue>("/api/v1/work-queue");
  const { data: health } = useApiGet<HealthSummary>("/api/v1/health");
  const [access, setAccess] = useState<ReturnType<typeof getAccess>>(null);

  useEffect(() => {
    setAccess(getAccess());
  }, []);

  if (error) return <StandardEmptyState title="File de travail indisponible" reason="Le service n'a pas répondu ; rien n'est affirmé." tone="warn" technicalCode={String(error)} />;
  if (!data) return <p className="p-4 text-sm text-muted-foreground">Chargement…</p>;

  const sits = filterBySite(data.situations, selectedSite);
  const alerts = filterBySite(data.alertes_par_site, selectedSite);
  const never = data.equipements_jamais_collectes.filter((d) => !selectedSite || d.site === selectedSite);
  const partial = sourcesFailedMessage(data.sources_failed);

  const unackCount = selectedSite
    ? alerts.reduce((acc, a) => acc + a.total, 0)
    : typeof data.counts?.alertes_non_acquittees === "number"
      ? data.counts.alertes_non_acquittees
      : alerts.reduce((acc, a) => acc + a.total, 0);
  const critAlerts = alerts.reduce((acc, a) => acc + a.critique, 0);
  const changesCount =
    typeof data.counts?.changements === "number"
      ? data.counts.changements
      : data.demandes_de_changement.length;

  const stats = health?.stats;
  const hasFleetStats = typeof stats?.total_devices === "number";
  const totalDevices = hasFleetStats ? stats.total_devices! : null;
  const onlineDevices = typeof stats?.online === "number" ? stats.online : null;
  const offlineDevices = typeof stats?.offline === "number" ? stats.offline : 0;
  const unknownDevices = typeof stats?.unknown === "number" ? stats.unknown : 0;

  let fleetValue = "—";
  let fleetHint = "Statut parc indisponible";
  let fleetTone: "default" | "warning" | "success" = "default";

  if (totalDevices !== null) {
    fleetValue = onlineDevices !== null ? `${onlineDevices} / ${totalDevices} en ligne` : `${totalDevices} suivi(s)`;
    if (totalDevices === 0) {
      fleetHint = "Aucun équipement recensé";
      fleetTone = "default";
    } else if (offlineDevices > 0 || unknownDevices > 0) {
      const parts: string[] = [];
      if (offlineDevices > 0) parts.push(`${offlineDevices} hors ligne`);
      if (unknownDevices > 0) parts.push(`${unknownDevices} non mesuré(s)`);
      fleetHint = parts.join(" · ");
      fleetTone = offlineDevices > 0 ? "warning" : "default";
    } else if (onlineDevices === totalDevices) {
      fleetHint = "Tous mesurés en ligne";
      fleetTone = "success";
    } else {
      fleetHint = "État partiellement mesuré";
      fleetTone = "default";
    }
  }

  return (
    <div className="space-y-6">
      {partial && <p className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs">{partial}</p>}

      <section aria-label="Infos clés" className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <KpiCard
          title="Situations ouvertes"
          value={sits.length}
          hint={selectedSite ? `Site ${selectedSite}` : partial ? "Couverture partielle" : "Classées par impact puis ancienneté"}
          icon={Siren}
          tone={sits.length > 0 ? "danger" : "default"}
          href={canSee(access, "/situations") ? "/situations" : undefined}
        />
        <KpiCard
          title="Alertes non acquittées"
          value={unackCount}
          hint={
            critAlerts > 0
              ? `Dont ${critAlerts} critique(s) · ${alerts.length} site(s)`
              : alerts.length > 0
                ? `Réparties sur ${alerts.length} site(s)`
                : "Aucune alerte en attente"
          }
          icon={Bell}
          tone={critAlerts > 0 ? "danger" : unackCount > 0 ? "warning" : "default"}
          href={canSee(access, "/alertes") ? "/alertes" : undefined}
        />
        <KpiCard
          title="Parc supervisé"
          value={fleetValue}
          hint={fleetHint}
          icon={Server}
          tone={fleetTone}
          href={canSee(access, "/parc") ? "/parc" : undefined}
        />
        <KpiCard
          title="Changements en attente"
          value={changesCount}
          hint={changesCount > 0 ? "À simuler ou approuver" : "Aucune demande en attente"}
          icon={GitPullRequest}
          tone={changesCount > 0 ? "warning" : "default"}
          href={canSee(access, "/changements") ? "/changements" : undefined}
        />
      </section>

      <div className="space-y-4">
        <Block
          title="Situations ouvertes (impact puis ancienneté)"
          count={sits.length}
          action={
            canSee(access, "/situations") ? (
              <Link href="/situations" className="text-xs font-medium text-primary hover:underline">
                Vue détaillée →
              </Link>
            ) : undefined
          }
        >
          <div className="divide-y divide-border rounded-lg border border-border">
            {sits.map((s) => {
              const breakdown = problemBreakdown(s);
              const nextStep = contextualNextStep(s, breakdown);
              const targetHref = s.site ? `/sites/${encodeURIComponent(s.site)}` : "/situations";
              return (
                <div
                  key={s.id}
                  className="flex flex-col gap-2 px-3 py-2.5 transition-colors hover:bg-muted/30 md:flex-row md:items-center md:justify-between"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <Link href={targetHref} className="text-sm font-semibold text-foreground hover:underline">
                        {s.site}
                      </Link>
                      <span className={cn("rounded-md border px-2 py-0.5 text-[11px] font-medium", IMPACT_TONE[s.impact] ?? IMPACT_TONE[0])}>
                        {s.impact_label}
                      </span>
                      {breakdown.map((b) => (
                        <span
                          key={b.category}
                          className="rounded-md border border-border bg-muted/60 px-1.5 py-0.5 text-[11px] text-foreground"
                        >
                          {b.category} ({b.count})
                        </span>
                      ))}
                      {s.since && (
                        <span className="text-[11px] text-muted-foreground">· depuis {s.since}</span>
                      )}
                    </div>
                    <p className="text-xs text-muted-foreground">
                      <span className="font-medium text-foreground">Prochaine étape :</span> {nextStep}
                    </p>
                  </div>
                  <div className="shrink-0">
                    <Link
                      href={targetHref}
                      className="inline-flex items-center rounded-md border border-border bg-background px-2.5 py-1 text-xs font-medium text-primary hover:border-primary/50 hover:bg-muted/40"
                    >
                      Ouvrir le dossier →
                    </Link>
                  </div>
                </div>
              );
            })}
          </div>
        </Block>

        <div className="grid gap-4 lg:grid-cols-2">
          <Block title="Alertes non acquittées par site" count={alerts.length}>
            <ul className="space-y-1">{alerts.map((a) => (
              <li key={a.site}><Link className="underline" href={`/alertes?site=${encodeURIComponent(a.site)}`}>{a.site}</Link> — {a.total} alerte(s){a.critique ? `, dont ${a.critique} critique(s)` : ""}</li>))}</ul>
          </Block>
          <Block title="Demandes de changement à simuler ou approuver" count={data.demandes_de_changement.length}>
            <ul className="space-y-1">{data.demandes_de_changement.map((c) => (
              <li key={c.id}><Link className="underline" href="/changements">#{c.id}</Link> {c.title ?? "(sans titre)"} — {c.next}</li>))}</ul>
          </Block>
          <Block title="Équipements jamais collectés" count={never.length}>
            <ul className="space-y-1">{never.slice(0, 15).map((d) => (
              <li key={d.hostname}><Link className="underline" href={`/device/${encodeURIComponent(d.hostname)}`}>{d.hostname}</Link> — {d.site ?? "site inconnu"}</li>))}</ul>
          </Block>
          <Block title="Actions terrain ouvertes" count={data.actions_terrain.length}>
            <ul className="space-y-1">{data.actions_terrain.slice(0, 15).map((a) => <li key={a.hostname}>{a.action}</li>)}</ul>
          </Block>
        </div>
      </div>
    </div>
  );
}

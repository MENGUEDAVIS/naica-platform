"use client";

import Link from "next/link";
import { useState } from "react";
import { ArrowLeft, Info, ShieldAlert, AlertCircle, Wrench, ChevronDown, CheckCircle2 } from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import type { L3Adjacency, SiteTopology, TopoLink, SiteAssuranceResponse } from "@/lib/api";
import { Loading, ErrorBox } from "./bits";
import { SiteCanvas, bundleProtocol } from "./topology/site-canvas";
import { EvidenceBadge, evidenceSummary } from "./topology/evidence";
import { TopologyLegend } from "./topology/legend";
import { DevicesSection } from "./site/devices";
import { FirewallSection } from "./site/firewall";
import { WanSection } from "./site/wan";
import { VlanSection } from "./site/vlans";
import { RoutingSection } from "./site/routing";
import { ImportantGaps, MissingEvidence } from "./site/gaps";
import { trustStateDetails } from "@/lib/truth";
import { cn } from "@/lib/utils";

// Unified Assurance Workspace v1 Components
import { AssuranceHeader } from "./site/assurance/assurance-header";
import { SummaryCards } from "./site/assurance/summary-cards";
import { ComplianceSection } from "./site/assurance/compliance-section";
import { VulnerabilitiesSection } from "./site/assurance/vulnerabilities-section";
import { LifecycleSection } from "./site/assurance/lifecycle-section";
import { RenewalSection } from "./site/assurance/renewal-section";
import { TreatmentSection } from "./site/assurance/treatment-section";
import { OperationsSection } from "./site/assurance/operations-section";
import { EvidenceDrawer, type DrawerEvidenceData } from "./site/assurance/evidence-drawer";

const NAV: [string, string][] = [
  ["operations", "1. Opérations & Incidents"],
  ["treatment", "2. Traitements & Remédiations"],
  ["limitations", "3. Confiance & Lacunes"],
  ["domain-summaries", "4. Synthèses Domaines"],
  ["structure", "5. Topologie & Réseau (Niveau 3)"],
];

/**
 * Site Assurance Workspace (/sites/{site}) — Hiérarchisé Operator-First :
 * 1. Attention & État opérationnel immédiat
 * 2. Incidents actifs & alertes en cours
 * 3. Traitements bloqués / actionnables
 * 4. Confiance, couverture gouvernante & lacunes
 * 5. Synthèses domaines (Conformité, Vulnérabilités, Cycle de vie)
 * 6. Topologie détaillée et preuves brutes (collapsible Niveau 3)
 */
export type SiteDetailTab = "topology" | "operations" | "compliance";

export function SiteDetailContent({ site }: { site: string }) {
  const { data, error } = useApiGet<SiteTopology>(`/api/v1/sites/${encodeURIComponent(site)}/topology`);
  const { data: assurance, error: assuranceError, refresh: refreshAssurance } = useApiGet<SiteAssuranceResponse>(
    `/api/v1/sites/${encodeURIComponent(site)}/assurance`
  );

  const [activeTab, setActiveTab] = useState<SiteDetailTab>("topology");
  const [selected, setSelected] = useState<string | null>(null);
  const [drawerData, setDrawerData] = useState<DrawerEvidenceData | null>(null);

  if (error || assuranceError) {
    return (
      <div className="space-y-3 p-4">
        <BackLink />
        <ErrorBox error={error || assuranceError || "Erreur de chargement"} />
      </div>
    );
  }
  if (!data) return <Loading />;

  const link = data.links.find((l) => l.id === selected) ?? null;
  const adjacency = data.l3_adjacencies.find((a) => a.id === selected) ?? null;
  const lk = data.summary.links;
  const trustInfo = trustStateDetails(assurance?.trust_state);

  // Sans données d'assurance (chargement, échec) : « non évalué » — jamais 0 ni « nominal ».
  const opsKnown = !!assurance?.operations;
  const activeIncidentsCount = opsKnown ? (assurance?.operations?.active_incidents?.length ?? 0) : null;
  const openAlertsCount = opsKnown ? (assurance?.operations?.open_alerts?.length ?? 0) : null;
  const ackAlertsCount = opsKnown ? (assurance?.operations?.acknowledged_alerts?.length ?? 0) : null;
  const totalActiveAlerts = openAlertsCount === null || ackAlertsCount === null ? null : openAlertsCount + ackAlertsCount;
  const blockedCount = assurance?.treatment?.summary?.blocked_count;
  const blockedTreatmentsCount = typeof blockedCount === "number" ? blockedCount : null;
  const hasIncidents = (activeIncidentsCount ?? 0) > 0;
  const hasAlerts = (totalActiveAlerts ?? 0) > 0;
  // Le vert (« rien à signaler ») n'est réservé qu'à un site à confiance AUTORITAIRE ; sinon neutre + mise en garde.
  const trustLevel = assurance?.trust_state ?? null;
  const calmButUncertain = opsKnown && !hasIncidents && !hasAlerts && trustLevel !== "AUTHORITATIVE";
  const nz = (v: number | null) => (v === null ? "—" : v);

  const scrollToSection = (id: string) => {
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: "smooth" });
    }
  };

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-4">
        <BackLink />

        {/* 1. Attention / current operational state & Assurance Header */}
        {assurance && <AssuranceHeader data={assurance} />}

        {/* Bloc d'Attention Immédiate Opérateur */}
        <div className={cn(
          "rounded-xl border p-4 text-xs space-y-2 shadow-xs transition-colors",
          hasIncidents
            ? "border-red-500/40 bg-red-500/5 text-red-950 dark:text-red-200"
            : hasAlerts
            ? "border-amber-500/40 bg-amber-500/5 text-amber-950 dark:text-amber-200"
            : opsKnown && !calmButUncertain
            ? "border-emerald-500/30 bg-emerald-500/5 text-emerald-950 dark:text-emerald-200"
            : "border-border bg-muted/30 text-foreground"
        )}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {hasIncidents ? (
                <ShieldAlert className="size-4 text-red-700 dark:text-red-400 shrink-0" />
              ) : hasAlerts ? (
                <AlertCircle className="size-4 text-amber-700 dark:text-amber-400 shrink-0" />
              ) : opsKnown && !calmButUncertain ? (
                <CheckCircle2 className="size-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
              ) : (
                <Info className="size-4 text-muted-foreground shrink-0" />
              )}
              <h2 className="text-sm font-semibold">
                {hasIncidents
                  ? `Attention Requise : ${activeIncidentsCount} incident(s) actif(s) sur ${site}`
                  : hasAlerts
                  ? `Surveillance Opérationnelle : ${totalActiveAlerts} alerte(s) active(s) sur ${site}`
                  : !opsKnown
                  ? `Opérations de ${site} : état non évalué (données d'assurance non chargées)`
                  : calmButUncertain
                  ? `Aucune alerte ni incident actif enregistré sur ${site} — connaissance du site ${trustInfo.label.toLowerCase()} : cela n'implique pas une infrastructure saine`
                  : `Aucune alerte ni incident actif sur ${site} (site à confiance autoritaire)`}
              </h2>
            </div>
            <div className="flex items-center gap-2 text-[11px]">
              <button
                type="button"
                onClick={() => setActiveTab("operations")}
                className="font-medium hover:underline text-primary cursor-pointer"
              >
                Voir les opérations →
              </button>
            </div>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 border-t border-border/40 text-[11px]">
            <div>
              <span className="text-muted-foreground block text-[10px] uppercase font-semibold">Incidents actifs</span>
              <strong className={hasIncidents ? "text-red-700 dark:text-red-400 font-bold" : "text-foreground"}>
                {nz(activeIncidentsCount)}
              </strong>
            </div>
            <div>
              <span className="text-muted-foreground block text-[10px] uppercase font-semibold">Alertes actives</span>
              <strong className={hasAlerts ? "text-amber-700 dark:text-amber-400 font-bold" : "text-foreground"}>
                {nz(totalActiveAlerts)}{openAlertsCount === null ? "" : ` (${openAlertsCount} ouvertes)`}
              </strong>
            </div>
            <div>
              <span className="text-muted-foreground block text-[10px] uppercase font-semibold">Traitements bloqués</span>
              <strong className={(blockedTreatmentsCount ?? 0) > 0 ? "text-amber-700 dark:text-amber-400 font-bold" : "text-foreground"}>
                {nz(blockedTreatmentsCount)}
              </strong>
            </div>
            <div>
              <span className="text-muted-foreground block text-[10px] uppercase font-semibold">Niveau de confiance</span>
              <strong className="text-foreground">{trustInfo.label}</strong>
            </div>
          </div>
        </div>

        {/* Sélecteur d'onglets principal UX : Topologie Réseau mise en avant */}
        <div className="sticky top-0 z-20 -mx-1 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border bg-background/95 p-1.5 backdrop-blur-md shadow-xs">
          <div className="flex flex-wrap items-center gap-1">
            <button
              type="button"
              onClick={() => setActiveTab("topology")}
              className={cn(
                "flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-all cursor-pointer",
                activeTab === "topology"
                  ? "bg-primary text-primary-foreground shadow-xs"
                  : "text-muted-foreground hover:bg-muted hover:text-foreground"
              )}
            >
              <Wrench className="size-3.5" />
              1. Schéma & Topologie Réseau
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("operations")}
              className={cn(
                "flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-all cursor-pointer",
                activeTab === "operations"
                  ? "bg-primary text-primary-foreground shadow-xs"
                  : "text-muted-foreground hover:bg-muted hover:text-foreground"
              )}
            >
              <AlertCircle className="size-3.5" />
              2. Opérations & Incidents
              {(totalActiveAlerts ?? 0) > 0 && (
                <span className={cn(
                  "rounded-full px-1.5 py-0.2 text-[10px] font-bold",
                  activeTab === "operations" ? "bg-primary-foreground/20 text-primary-foreground" : "bg-red-500/15 text-red-600 dark:text-red-400"
                )}>
                  {totalActiveAlerts}
                </span>
              )}
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("compliance")}
              className={cn(
                "flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-all cursor-pointer",
                activeTab === "compliance"
                  ? "bg-primary text-primary-foreground shadow-xs"
                  : "text-muted-foreground hover:bg-muted hover:text-foreground"
              )}
            >
              <ShieldAlert className="size-3.5" />
              3. Posture, Conformité & Renouvellement
            </button>
          </div>

          <div className="hidden sm:flex items-center gap-2 pr-2 text-[11px] text-muted-foreground">
            <span>Site : <strong className="text-foreground">{site}</strong></span>
          </div>
        </div>

        {/* ========================================================================= */}
        {/* ONGLET 1 : SCHÉMA & TOPOLOGIE RÉSEAU (INTERACTIF DRAG & DROP / ZOOM)      */}
        {/* ========================================================================= */}
        {activeTab === "topology" && (
          <div className="space-y-4">
            <div className="rounded-xl border border-border bg-card p-4 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 pb-3">
                <div>
                  <h3 className="text-sm font-bold text-foreground flex items-center gap-2">
                    <Wrench className="size-4 text-primary" />
                    Topologie Canonique & Relations Réseau Observées
                  </h3>
                  <p className="text-[11px] text-muted-foreground mt-0.5">
                    {data.summary.devices} équipement(s) · {data.links.length} lien(s) physique(s)
                    {lk.inferred ? ` (dont ${lk.inferred} inféré${lk.inferred > 1 ? "s" : ""})` : ""}
                    {lk.declared ? ` · ${lk.declared} déclaré${lk.declared > 1 ? "s" : ""}` : ""}
                    {data.port_channels.length ? ` · ${data.port_channels.length} port-channel(s)` : ""}
                    {data.l3_adjacencies.length ? ` · ${data.l3_adjacencies.length} adjacence(s) L3` : ""}
                  </p>
                </div>
                <TopologyLegend />
              </div>

              {data.nodes.length === 0 ? (
                <p className="py-8 text-center text-sm text-muted-foreground">Aucun équipement.</p>
              ) : (
                <SiteCanvas topo={data} selectedLink={selected} onSelectLink={setSelected} />
              )}

              {link ? (
                <LinkDetail
                  link={link}
                  onInspect={() =>
                    setDrawerData({
                      title: `Lien Topologique : ${link.from} ⇄ ${link.to}`,
                      category: "Vérité Réseau (Lien)",
                      device: link.from,
                      source: "CDP / LLDP / MAC table",
                      sessionId: link.source_session_id ?? null,
                      observedAt: link.source_observation_at ?? link.evidence.observed_at,
                      stale: link.stale ?? link.evidence.stale ?? null,
                      confidence: link.evidence.confidence ?? undefined,
                      note: evidenceSummary(link.evidence),
                      rawSafeText: `Lien: ${link.from} (${link.from_port || "?"}) ⇄ ${link.to} (${link.to_port || "?"})\nÉtat: ${link.evidence.state}\nFraîcheur: ${(link.stale ?? link.evidence.stale) === true ? "Obsolète (> 48h)" : (link.stale ?? link.evidence.stale) === false ? "Fraîche" : "Inconnue"}\nProvenance: ${JSON.stringify(link.provenance || [], null, 2)}`,
                    })
                  }
                />
              ) : adjacency ? (
                <AdjacencyDetail a={adjacency} />
              ) : (
                <p className="flex items-start gap-1.5 text-[11px] text-muted-foreground bg-muted/20 p-2.5 rounded-lg border border-border/50">
                  <Info className="mt-px size-3.5 shrink-0 text-primary" />
                  <span>
                    Vous pouvez <strong>déplacer chaque équipement à la souris</strong> (Drag & Drop), <strong>zoomer à la molette</strong> ou utiliser la barre d&apos;outils. Cliquez un équipement pour sa fiche, un lien pour afficher sa preuve d&apos;observation.
                  </span>
                </p>
              )}

              {/* Sous-sections Techniques d'Infrastructure (Accordéons pliables) */}
              <div className="space-y-3 pt-3 border-t border-border/60">
                <WanSection data={data} />
                <FirewallSection data={data} />
                <DevicesSection data={data} />
                <VlanSection data={data} />
                <RoutingSection data={data} />

                {/* Trunks details */}
                {data.trunks.length > 0 && (
                  <details className="rounded-xl border border-border bg-card">
                    <summary className="cursor-pointer select-none px-4 py-3 text-sm font-medium">
                      Trunks <span className="ml-2 text-xs font-normal text-muted-foreground">{data.trunks.length} (show interfaces trunk)</span>
                    </summary>
                    <div className="max-h-64 overflow-auto border-t border-border">
                      <table className="w-full text-left text-xs">
                        <thead className="sticky top-0 bg-muted/60 text-muted-foreground">
                          <tr>
                            <th className="px-2 py-1">Équipement</th>
                            <th className="px-2 py-1">Port</th>
                            <th className="px-2 py-1">Natif</th>
                            <th className="px-2 py-1">VLAN autorisés</th>
                            <th className="px-2 py-1">VLAN actifs</th>
                          </tr>
                        </thead>
                        <tbody>
                          {data.trunks.map((t) => (
                            <tr key={t.device + t.port} className="border-t border-border/50">
                              <td className="px-2 py-1">{t.device}</td>
                              <td className="px-2 py-1">{t.port}</td>
                              <td className="px-2 py-1">{t.native_vlan ?? "—"}</td>
                              <td className="px-2 py-1 font-mono">{t.allowed ?? "—"}</td>
                              <td className="px-2 py-1 font-mono">{t.vlans ?? "—"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </details>
                )}
              </div>
            </div>
          </div>
        )}

        {/* ========================================================================= */}
        {/* ONGLET 2 : OPÉRATIONS & INCIDENTS ACTIFS                                  */}
        {/* ========================================================================= */}
        {activeTab === "operations" && (
          <div className="space-y-4">
            {assurance && assurance.operations && (
              <OperationsSection
                trustState={assurance.trust_state}
                data={assurance.operations}
                site={site}
                onRefresh={() => refreshAssurance(true)}
                onInspectEvidence={(alt) =>
                  setDrawerData({
                    title: `Alerte Opérationnelle : ${alt.id}`,
                    category: `Opérations (${alt.finding_type})`,
                    device: alt.device_hostname,
                    source: alt.title,
                    sessionId: null,
                    observedAt: alt.evidence_timestamp || alt.first_seen || null,
                    stale: alt.evidence_freshness === "stale" ? true : alt.evidence_freshness === "fresh" ? false : null,
                    confidence: alt.blast_radius?.confidence ?? null,
                    note: `${alt.eligibility_reason}\nRayon d'impact : ${alt.blast_radius?.scope_type || "local"} (${typeof alt.blast_radius?.confidence === "number" ? Math.round(alt.blast_radius.confidence * 100) + "% certitude" : "certitude non disponible"})`,
                    rawSafeText: JSON.stringify(alt, null, 2),
                  })
                }
              />
            )}

            {assurance && assurance.treatment && (
              <TreatmentSection
                summary={assurance.treatment.summary}
                plans={assurance.treatment.plans}
                onInspectEvidence={setDrawerData}
              />
            )}

            <section id="limitations" className="scroll-mt-16 rounded-xl border border-border bg-card p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2.5">
                <div>
                  <h3 className="text-sm font-semibold text-foreground">Limites de Connaissance & Couverture</h3>
                  <p className="text-[11px] text-muted-foreground mt-0.5">
                    Explication en français clair des limites d&apos;observation et de calcul du site.
                  </p>
                </div>
                <span className={cn("rounded-full border px-2.5 py-0.5 text-xs font-semibold", trustInfo.badgeClass)}>
                  {trustInfo.label}
                </span>
              </div>

              <div className="rounded-lg bg-muted/30 p-3 space-y-1.5 text-xs">
                <p className="text-foreground leading-relaxed">
                  <strong>Définition du niveau de confiance ({trustInfo.level}) :</strong> {trustInfo.description}
                </p>
                {trustInfo.caveatAlerts && (
                  <div className="mt-2 rounded border border-amber-500/30 bg-amber-500/10 p-2 text-amber-800 dark:text-amber-300 font-semibold flex items-center gap-1.5">
                    <AlertCircle className="size-4 shrink-0 text-amber-700 dark:text-amber-400" />
                    <span>{trustInfo.alertWarningMessage}</span>
                  </div>
                )}
              </div>

              <ImportantGaps data={data} />
              <MissingEvidence data={data} />
            </section>
          </div>
        )}

        {/* ========================================================================= */}
        {/* ONGLET 3 : POSTURE, CONFORMITÉ, VULNÉRABILITÉS & RENOUVELLEMENT           */}
        {/* ========================================================================= */}
        {activeTab === "compliance" && assurance && (
          <div className="space-y-4">
            <SummaryCards
              cards={assurance.cards}
              onSelectSection={(sec) => {
                if (sec === "operations") setActiveTab("operations");
                else scrollToSection(sec);
              }}
            />

            <ComplianceSection
              findings={assurance.compliance.findings}
              catalogVersion={assurance.compliance.catalog_version}
              counts={assurance.compliance.counts}
              severities={assurance.compliance.severities}
              staleCount={assurance.compliance.stale_evaluations_count}
              onInspectEvidence={setDrawerData}
            />

            <VulnerabilitiesSection
              summary={assurance.vulnerabilities.summary}
              items={assurance.vulnerabilities.items}
              onInspectEvidence={setDrawerData}
            />

            <LifecycleSection
              summary={assurance.lifecycle.summary}
              assets={assurance.lifecycle.assets}
              onInspectEvidence={setDrawerData}
            />

            <RenewalSection
              summary={assurance.renewal.summary}
              assets={assurance.renewal.assets}
              onInspectEvidence={setDrawerData}
            />
          </div>
        )}

        {/* Evidence Drawer / Inspector */}
        <EvidenceDrawer
          isOpen={Boolean(drawerData)}
          onClose={() => setDrawerData(null)}
          data={drawerData}
        />
      </div>
    </div>
  );
}

function BackLink() {
  return (
    <Link href="/sites" className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
      <ArrowLeft className="size-3.5" /> Tous les sites
    </Link>
  );
}

function LinkDetail({ link, onInspect }: { link: TopoLink; onInspect?: () => void }) {
  return (
    <div className="mt-2 rounded-lg border border-border bg-muted/30 p-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium">
            {link.from} {link.from_port || "?"} ⇄ {link.to} {link.to_port || "?"}
          </span>
          <EvidenceBadge evidence={link.evidence} />
        </div>
        {onInspect && (
          <button
            onClick={onInspect}
            className="rounded bg-muted px-2 py-0.5 text-[11px] font-medium text-muted-foreground hover:bg-primary/10 hover:text-primary transition-colors"
          >
            Inspecter la preuve
          </button>
        )}
      </div>
      <p className="mt-1 text-muted-foreground">{evidenceSummary(link.evidence)}</p>
      {link.bundle && (
        <p className="mt-1 text-muted-foreground">
          Membre du port-channel {link.bundle.ends.map((e) => `${e.device} ${e.name} (${e.bundled}/${e.members} agrégés, port ${e.port} : ${e.member_state})`).join(" ⇄ ")}
          {" · "}protocole : <b>{bundleProtocol(link.bundle.protocol).long}</b> <EvidenceBadge evidence={link.bundle.evidence} />
        </p>
      )}
      {link.trunk && (
        <p className="mt-1 text-muted-foreground">
          Trunk {link.trunk.status ?? ""}{link.trunk.via && link.trunk.via !== link.from_port && link.trunk.via !== link.to_port ? ` (porté par ${link.trunk.via})` : ""}
          {" · "}VLAN natif {link.trunk.native_vlan ?? "?"} · VLAN actifs {link.trunk.vlans ?? "non collectés"}
        </p>
      )}
    </div>
  );
}

function AdjacencyDetail({ a }: { a: L3Adjacency }) {
  return (
    <div className="mt-2 rounded-lg border border-border bg-muted/30 p-3 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">
          L3 · {a.a_device} {a.a_interface} ({a.a_ip}) ⇄ {a.b_device} {a.b_interface} ({a.b_ip})
        </span>
        <EvidenceBadge evidence={a.evidence} />
      </div>
      <p className="mt-1 text-muted-foreground">Sous-réseau {a.subnet} · {evidenceSummary(a.evidence)}</p>
      <p className="mt-1 text-muted-foreground">Relation de routage (même sous-réseau) — ce n&apos;est pas la preuve d&apos;un câble entre ces deux équipements.</p>
    </div>
  );
}

"use client";

import Link from "next/link";
import { useState } from "react";
import { ArrowLeft, ExternalLink } from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import type { PolicyDetail } from "@/lib/api";
import { Loading, ErrorBox, SeverityBadge } from "../bits";
import { CountsBar, GovernanceBadge, StateBadge } from "./bits";
import { TreatmentPanel } from "./treatment";

const REL: Record<string, string> = { supports: "contribue à", equivalent_topic: "même thème", related: "lié" };
const REVIEW: Record<string, string> = { proposed: "proposé", verified: "vérifié", unverified: "non vérifié", needs_review: "à revoir" };
const KIND: Record<string, string> = { vendor_recommendation: "Recommandation constructeur", implementation_guidance: "Guide de mise en œuvre", framework_control: "Contrôle de référentiel" };

function Block({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="rounded-xl border border-border bg-card">
      <h3 className="border-b border-border px-4 py-2.5 text-sm font-medium">{title}</h3>
      <div className="px-4 py-3 text-xs">{children}</div>
    </section>
  );
}

/** Fiche d'une politique NAICA : objectif, mappings (avec leur niveau de revue), références, évaluation, résultats, traitements, exceptions. */
export function PolicyDetailContent({ id }: { id: string }) {
  const { data, error } = useApiGet<PolicyDetail>(`/api/v1/compliance/policies/${encodeURIComponent(id)}`);
  const [open, setOpen] = useState<string | null>(null);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const d = data;
  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-4">
        <Link href="/conformite" className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"><ArrowLeft className="size-3.5" /> Conformité</Link>
        <div className="flex flex-wrap items-center gap-3">
          <h2 className="text-lg font-semibold">{d.title}</h2>
          <span className="font-mono text-xs text-muted-foreground">{d.id} · v{d.version}</span>
          <SeverityBadge severity={d.severity} />
          <span className="text-xs text-muted-foreground">{d.family_title}</span>
          {d.legacy_ids.length > 0 && <span className="text-[11px] text-muted-foreground">anciens identifiants : {d.legacy_ids.join(", ")}</span>}
        </div>

        <div className="grid gap-4 lg:grid-cols-2">
          <Block title="Objectif de sécurité">
            <p>{d.security_objective}</p>
            <p className="mt-2 text-muted-foreground"><b>Justification</b> : {d.rationale}</p>
          </Block>
          <Block title="Comment NAICA l'évalue">
            <p>Évaluateur <code>{d.how_evaluated.evaluator}</code> v{d.how_evaluated.evaluator_version} — déterministe, sans LLM.</p>
            <p className="mt-1">Preuves requises : {d.how_evaluated.evidence_requirements.map((e) => `${e.kind}${e.max_age_hours ? ` (≤ ${e.max_age_hours} h)` : ""}`).join(", ")}</p>
            <p className="mt-1 text-muted-foreground">{d.how_evaluated.unknown_rule}</p>
            <p className="mt-1">Applicabilité : fournisseurs {d.applicability.vendors.join(", ") || "tous"} · plateformes {d.applicability.platforms.join(", ") || "toutes"} · rôles {d.applicability.roles.join(", ") || "tous"} · capacités {d.applicability.capabilities.join(", ") || "—"}</p>
          </Block>
        </div>

        <Block title="Correspondance avec les référentiels">
          {d.framework_mappings.length === 0 ? <p className="text-muted-foreground">Politique interne NAICA : aucun mapping vers un référentiel faisant autorité.</p> : (
            <ul className="space-y-2">
              {d.framework_mappings.map((m, i) => (
                <li key={i}>
                  <a href={m.framework_url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-medium hover:underline">
                    {m.framework_name}{m.control_id ? ` — ${m.control_id}` : ""}<ExternalLink className="size-3" />
                  </a>{" "}
                  <span className="text-muted-foreground">{m.control ? `« ${m.control.short_title} » · ` : m.topic ? `thème : ${m.topic} (section non vérifiée) · ` : ""}{REL[m.relationship]} · confiance {m.confidence} · <i>{REVIEW[m.review_status] ?? m.review_status}</i></span>
                  {m.control && <p className="text-muted-foreground">Lecture NAICA : {m.control.interpretation}</p>}
                  {m.note && <p className="text-amber-700 dark:text-amber-400">Note : {m.note}</p>}
                </li>
              ))}
            </ul>
          )}
          <p className="mt-2 text-[11px] text-muted-foreground">Les textes normatifs sous licence ne sont pas reproduits : identifiants, interprétation NAICA et liens officiels uniquement.</p>
        </Block>

        <Block title="Références (liens externes)">
          <ul className="space-y-1">
            {d.references.map((r) => (
              <li key={r.url}><span className="text-muted-foreground">{KIND[r.kind] ?? r.kind} : </span>
                <a href={r.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 hover:underline">{r.label}<ExternalLink className="size-3" /></a></li>
            ))}
          </ul>
        </Block>

        <Block title={`Résultats (${d.results.total} équipement(s) évalué(s))`}>
          <CountsBar counts={d.results.counts} />
        </Block>

        <Block title={`Actifs en écart (${d.affected_assets.length})`}>
          {d.affected_assets.length === 0 ? <p className="text-muted-foreground">Aucun écart actuellement.</p> : (
            <ul className="divide-y divide-border/50">
              {d.affected_assets.map((a) => (
                <li key={a.hostname} className="py-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Link href={`/device/${encodeURIComponent(a.hostname)}`} className="font-medium hover:underline">{a.hostname}</Link>
                    <span className="text-muted-foreground">{a.site}</span>
                    <StateBadge state={a.state} />
                    <GovernanceBadge status={a.governance_status} title={a.exception ? `propriétaire ${a.exception.owner}, expire ${a.exception.expires_at}` : undefined} />
                    <span className="text-muted-foreground">depuis {a.since ?? "?"}</span>
                    {d.treatment_planner && (
                      <button onClick={() => setOpen(open === a.hostname ? null : a.hostname)} className="ml-auto rounded border border-border px-2 py-0.5 hover:bg-accent">
                        {open === a.hostname ? "Fermer" : "Options de traitement"}
                      </button>
                    )}
                  </div>
                  <p className="mt-1 text-muted-foreground">{a.reason}</p>
                  {a.evidence.map((e, i) => (
                    <p key={i} className="font-mono text-[10.5px] text-muted-foreground">↳ {e.kind} ({e.collected_at ?? "?"}) : {e.excerpt.slice(0, 2).join(" | ")}</p>
                  ))}
                  {open === a.hostname && <div className="mt-2"><TreatmentPanel hostname={a.hostname} policyId={d.id} /></div>}
                </li>
              ))}
            </ul>
          )}
        </Block>

        <Block title={`Exceptions (${d.exceptions.length})`}>
          {d.exceptions.length === 0 ? <p className="text-muted-foreground">Aucune exception. Une exception approuvée n&apos;efface pas l&apos;écart technique : elle ajoute un statut de gouvernance.</p> : (
            <ul className="space-y-2">
              {d.exceptions.map((e) => (
                <li key={e.id}>
                  <b>{e.scope_type} {e.scope_value}</b> · {e.status} · propriétaire {e.owner}{e.approved_by ? ` · approuvée par ${e.approved_by}` : ""} · expire {e.expires_at?.slice(0, 10)}
                  <p className="text-muted-foreground">{e.justification} — mesures compensatoires : {e.compensating_controls.join(" ; ")}</p>
                </li>
              ))}
            </ul>
          )}
        </Block>

        {d.treatments.length > 0 && (
          <Block title="Suivi des traitements">
            <ul className="space-y-1">{d.treatments.map((t) => <li key={t.scope_value}>{t.scope_value} : {t.option_id} — <b>{t.status}</b> ({t.owner ?? "—"}, {t.updated_at})</li>)}</ul>
          </Block>
        )}
      </div>
    </div>
  );
}

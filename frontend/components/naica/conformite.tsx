"use client";

import { useEffect, useState } from "react";
import { apiGet, type FindingsResponse, type FindingRow, type ComplianceFamiliesResponse, type FrameworkView } from "@/lib/api";
import { useApiGet } from "@/hooks/use-api";
import { FamilyCards } from "./compliance/families";
import { CountsBar } from "./compliance/bits";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { SiteScoresChart, SeverityDonut } from "./charts";
import { SeverityBadge, Loading, ErrorBox } from "./bits";
import { DataTable, type Column } from "./data-table";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

interface Breakdown { devices: number; score: number | null; technical: number | null; architecture: number | null; system: number | null; unmeasured: number; coverage_pct: number | null; accepted_exceptions: number; method: string }

/** Score proportionnel par axe : architecture (segmentation, trunks, STP) et système (accès, authentification, services). */
function ScoreBreakdown() {
  const { data } = useApiGet<Breakdown>("/api/v1/compliance/score-breakdown");
  if (!data) return null;
  const fmt = (v: number | null) => (v === null ? "—" : `${v} %`);
  const cell = (label: string, v: number | null, hint: string) => (
    <div className="rounded-lg border bg-card p-3"><div className="text-xs text-muted-foreground">{label}</div><div className="text-2xl font-semibold tabular-nums">{fmt(v)}</div><div className="text-[11px] text-muted-foreground">{hint}</div></div>
  );
  return (
    <section aria-label="Score proportionnel">
      <h2 className="mb-2 text-sm font-semibold">État du parc par axe</h2>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        {cell("Global (gouverné)", data.score, "exceptions approuvées exclues")}
        {cell("Technique", data.technical, "tous les écarts comptent")}
        {cell("Architecture", data.architecture, "segmentation, trunks, STP, VLAN de gestion")}
        {cell("Système", data.system, "accès, SNMP, HTTP, secrets")}
        {cell("Couverture", data.coverage_pct, `preuves de moins de 7 jours · ${data.accepted_exceptions} exception(s) approuvée(s)`)}
      </div>
      <p className="mt-2 text-[11px] text-muted-foreground">{data.method}{data.unmeasured > 0 ? ` ${data.unmeasured} équipement(s) sans preuve fraîche ne sont pas notés.` : ""}</p>
    </section>
  );
}

const FINDING_COLUMNS: Column<FindingRow>[] = [
  {
    key: "host",
    header: "Équipement",
    sortValue: (f) => f.hostname,
    render: (f) => (
      <span className="font-medium">
        {f.hostname}
        <span className="ml-1 text-xs text-muted-foreground">{f.site ?? ""}</span>
      </span>
    ),
    csv: (f) => f.hostname,
  },
  {
    key: "rule",
    header: "Règle",
    sortValue: (f) => f.rule_name,
    render: (f) => (
      <span className="text-muted-foreground">
        {f.rule_name}
        <span className="ml-1 text-xs">{f.rule_id}</span>
      </span>
    ),
    csv: (f) => `${f.rule_name} (${f.rule_id})`,
  },
  {
    key: "sev",
    header: "Sévérité",
    sortValue: (f) =>
      ({
        CRITIQUE: 0,
        CRITICAL: 0,
        HAUTE: 1,
        HIGH: 1,
        MOYENNE: 2,
        MEDIUM: 2,
        BASSE: 3,
        LOW: 3,
        INFO: 4,
      }[f.severity] ?? 5),
    render: (f) => <SeverityBadge severity={f.severity} />,
    csv: (f) => f.severity,
  },
];

export function ConformiteContent() {
  const [data, setData] = useState<FindingsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiGet<FindingsResponse>("/api/v1/findings").then(setData).catch((e) => setError(String(e)));
  }, []);

  const fam = useApiGet<ComplianceFamiliesResponse>("/api/v1/compliance/families");
  const framework = useSearchParams().get("framework");
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-6">
        {framework && <FrameworkPanel id={framework} />}
        <ScoreBreakdown />
        <section>
          <h2 className="mb-2 text-sm font-semibold">Familles de contrôles</h2>
          <p className="mb-3 text-[11px] text-muted-foreground">
            Vue systémique d&apos;abord ; cliquez une politique pour son objectif, ses preuves, ses références et ses options de traitement.
            Les équipements « inconnus » (preuve absente) ne sont jamais comptés conformes.
          </p>
          {fam.data ? <FamilyCards families={fam.data.families} /> : fam.error ? <ErrorBox error={fam.error} /> : <Loading />}
        </section>

        <h2 className="text-sm font-semibold">Constats détaillés (vue historique)</h2>
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <div className="lg:col-span-2">
            <SiteScoresChart data={data.scores_by_site} />
          </div>
          <SeverityDonut data={data.severity_breakdown} />
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="rounded-xl border border-border bg-card">
            <div className="border-b border-border px-4 py-3">
              <h3 className="text-sm font-medium">Règles les plus enfreintes</h3>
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
                {data.top_rules.map((r) => (
                  <TableRow key={r.rule_id}>
                    <TableCell className="font-medium">
                      {r.rule_name}
                      <span className="ml-1 text-xs text-muted-foreground">{r.rule_id}</span>
                    </TableCell>
                    <TableCell><SeverityBadge severity={r.severity} /></TableCell>
                    <TableCell className="text-right tabular-nums">{r.count}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>

          <div className="rounded-xl border border-border bg-card">
            <div className="border-b border-border px-4 py-3">
              <h3 className="text-sm font-medium">Constats actifs ({data.count})</h3>
            </div>
            <DataTable<FindingRow>
              rows={data.items}
              rowKey={(f) => f.id}
              csvName="naica-conformite"
              pageSize={20}
              columns={FINDING_COLUMNS}
            />
          </div>
        </div>
      </div>
    </div>
  );
}


/** Vue par référentiel : chaque politique est listée sous ses contrôles, mais comptée une seule fois dans le total. */
function FrameworkPanel({ id }: { id: string }) {
  const { data, error } = useApiGet<FrameworkView>(`/api/v1/compliance/frameworks/${encodeURIComponent(id)}`);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  return (
    <section className="rounded-xl border border-border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
        <div>
          <h3 className="text-sm font-medium">Vue {data.framework.name}</h3>
          <p className="text-[11px] text-muted-foreground">{data.framework.license_note}</p>
        </div>
        <Link href="/conformite" className="text-xs text-primary hover:underline">Fermer</Link>
      </div>
      <div className="space-y-3 px-4 py-3 text-xs">
        <CountsBar counts={data.evaluation_counts} />
        <p className="text-muted-foreground">{data.unique_policies} politique(s) NAICA distincte(s). {data.note}</p>
        <ul className="space-y-2">
          {data.controls.map((c) => (
            <li key={c.control_id ?? c.topic}>
              <b>{c.control_id ?? "Thème"}</b> {c.short_title} {!c.verified && <i className="text-muted-foreground">(non vérifié)</i>}
              <ul className="ml-4 list-disc text-muted-foreground">
                {c.policies.map((p) => (
                  <li key={p.id}><Link href={`/conformite/policy/${p.id}`} className="hover:underline">{p.id} {p.title}</Link> — {p.relationship}, confiance {p.confidence}, {p.review_status} · {p.counts.FAIL} écart / {p.counts.PASS} ok / {p.counts.UNKNOWN} inconnu</li>
                ))}
              </ul>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

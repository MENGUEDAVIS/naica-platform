"use client";

import { useEffect, useState } from "react";
import {
  apiGet,
  type AssetIdentityResponse, type AssetLifecycleResponse, type AssetVulnResponse, type UpgradeResponse, type EvFact, type EvidenceState,
} from "@/lib/api";
import { Loading, ErrorBox } from "./bits";
import { cn } from "@/lib/utils";

const TABS = [
  { id: "identity", label: "Identité" },
  { id: "lifecycle", label: "Cycle de vie" },
  { id: "vulns", label: "Vulnérabilités" },
  { id: "upgrade", label: "Mise à niveau" },
] as const;
type TabId = (typeof TABS)[number]["id"];

const EV_CLS: Record<EvidenceState, string> = {
  confirmed: "bg-emerald-500/10 text-emerald-500 border-emerald-500/20",
  inferred: "bg-amber-500/10 text-amber-500 border-amber-500/20",
  declared: "bg-blue-500/10 text-blue-500 border-blue-500/20",
  unknown: "bg-muted text-muted-foreground border-border",
};
const EV_LABEL: Record<EvidenceState, string> = { confirmed: "confirmé", inferred: "inféré", declared: "déclaré", unknown: "inconnu" };

export function EvidencePill({ state, confidence }: { state: EvidenceState; confidence?: number | null }) {
  return (
    <span className={cn("rounded-md border px-1.5 py-0.5 text-[11px]", EV_CLS[state] ?? EV_CLS.unknown)} title="L'état (nature de la preuve) est indépendant de la confiance">
      {EV_LABEL[state] ?? state}
      {confidence != null && <span className="ml-1 opacity-70"> · conf. {confidence}</span>}
    </span>
  );
}

function Row({ label, fact }: { label: string; fact: EvFact }) {
  return (
    <div className="flex items-center justify-between gap-3 py-2 text-xs">
      <span className="text-muted-foreground">{label}</span>
      <span className="flex items-center gap-2 min-w-0">
        <span className="truncate font-mono text-xs font-medium text-foreground">{fact.value ?? "—"}</span>
        <EvidencePill state={fact.state} confidence={fact.confidence} />
      </span>
    </div>
  );
}

const APPLI_CLS: Record<string, string> = {
  confirmed: "bg-red-500/10 text-red-500 border-red-500/20",
  possible: "bg-amber-500/10 text-amber-500 border-amber-500/20",
  not_applicable: "bg-emerald-500/10 text-emerald-500 border-emerald-500/20",
  unknown: "bg-muted text-muted-foreground border-border",
};
const APPLI_LABEL: Record<string, string> = { confirmed: "applicable confirmé", possible: "possible", not_applicable: "non applicable", unknown: "inconnu" };
const MS_LABEL: Record<string, string> = {
  end_of_sale: "Fin de vente", end_of_software_maintenance: "Fin de maintenance logicielle",
  end_of_security_support: "Fin du support de sécurité", last_date_of_support: "Dernière date de support",
};

function Identity({ host }: { host: string }) {
  const [d, setD] = useState<AssetIdentityResponse | null>(null);
  const [e, setE] = useState<string | null>(null);
  useEffect(() => { apiGet<AssetIdentityResponse>(`/api/v1/assets/${encodeURIComponent(host)}/identity`).then(setD).catch((x) => setE(String(x))); }, [host]);
  if (e) return <ErrorBox error={e} />;
  if (!d) return <Loading />;
  const i = d.identity;
  if (!i) return <p className="text-xs text-muted-foreground">Identité inconnue : {d.reason}</p>;
  return (
    <div className="space-y-3">
      <div className="divide-y divide-border/60">
        <Row label="PID exact" fact={i.product.exact_pid} />
        <Row label="Famille de produit" fact={i.product.product_family} />
        <Row label="Numéro de série (châssis)" fact={i.chassis_serial} />
        <Row label="Famille d'OS" fact={i.software.os_family} />
        <Row label="Révision matérielle" fact={i.product.hardware_revision} />
        <div className="flex items-center justify-between gap-3 py-2 text-xs">
          <span className="text-muted-foreground">Version / train / image</span>
          <span className="truncate font-mono text-xs font-medium text-foreground">
            {i.software.version_raw ?? "—"} · {i.software.train ?? "—"} · {i.software.image ?? "—"}
          </span>
        </div>
      </div>
      {i.stack_members.length > 1 && (
        <div className="rounded-md border border-border/60 bg-muted/25 px-3 py-2 font-mono text-[11px] text-muted-foreground">
          Pile : {i.stack_members.map((m) => `#${m.member} ${m.pid ?? "?"} ${m.serial ?? ""} ${m.role ?? ""}`).join(" · ")}
        </div>
      )}
      {i.gaps.length > 0 && <div className="text-xs text-amber-500">Lacunes (≠ alertes) : {i.gaps.join(", ")}</div>}
      {i.conflicts.length > 0 && <div className="text-xs text-red-500">Conflit d&apos;identité : {i.conflicts.map((c) => `${c.confirmed} ≠ ${c.other}`).join(" ; ")}</div>}
      <div className="flex flex-wrap items-center gap-1.5 border-t border-border/50 pt-2.5 text-[11px] text-muted-foreground">
        <span>État global :</span>
        <EvidencePill state={i.identity_state} confidence={i.identity_confidence} />
        <span>· observé le <span className="font-mono tabular-nums">{i.observed_at ?? "—"}</span></span>
      </div>
    </div>
  );
}

function Lifecycle({ host }: { host: string }) {
  const [d, setD] = useState<AssetLifecycleResponse | null>(null);
  const [e, setE] = useState<string | null>(null);
  useEffect(() => { apiGet<AssetLifecycleResponse>(`/api/v1/assets/${encodeURIComponent(host)}/lifecycle`).then(setD).catch((x) => setE(String(x))); }, [host]);
  if (e) return <ErrorBox error={e} />;
  if (!d) return <Loading />;
  const part = (title: string, p: AssetLifecycleResponse["hardware"], hints?: { text: string; confidence: number }[]) => (
    <div className="rounded-lg border border-border/80 bg-background/40 p-3">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs font-medium">
        <span className="text-foreground">{title}</span>
        <span className="text-[11px] text-muted-foreground">
          statut calculé : <b className="text-foreground">{p.presentation.status}</b> (fiabilité {p.presentation.reliability})
        </span>
      </div>
      <div className="divide-y divide-border/50">
        {Object.keys(MS_LABEL).map((k) => {
          const m = p.record?.milestones?.[k];
          return (
            <div key={k} className="flex items-center justify-between gap-3 py-1.5 text-xs">
              <span className="text-muted-foreground">{MS_LABEL[k]}</span>
              <span className="flex items-center gap-2 min-w-0">
                <span className="font-mono tabular-nums text-foreground">{m?.date ?? "inconnue"}</span>
                <EvidencePill state={m?.state ?? "unknown"} confidence={m?.confidence} />
                {m?.date && <span className="max-w-[14rem] truncate text-[11px] text-muted-foreground" title={`${m.source} · relevé ${m.retrieved_at ?? "?"}`}>{m.source}</span>}
              </span>
            </div>
          );
        })}
      </div>
      {hints && hints.length > 0 && <p className="mt-2 text-[11px] text-amber-500">Repère de famille (inféré, jamais une date) : {hints[0].text}</p>}
    </div>
  );
  return (
    <div className="space-y-3">
      {part("Matériel (PID)", d.hardware)}
      {part("Logiciel (train)", d.software, d.software.hints)}
      {d.errors.length > 0 && <p className="text-xs text-amber-500">Fournisseurs en erreur (dernière valeur conservée) : {d.errors.map((x) => `${x.provider}: ${x.error}`).join(" ; ")}</p>}
    </div>
  );
}

function Vulns({ host }: { host: string }) {
  const [d, setD] = useState<AssetVulnResponse | null>(null);
  const [e, setE] = useState<string | null>(null);
  useEffect(() => { apiGet<AssetVulnResponse>(`/api/v1/assets/${encodeURIComponent(host)}/vulnerabilities`).then(setD).catch((x) => setE(String(x))); }, [host]);
  if (e) return <ErrorBox error={e} />;
  if (!d) return <Loading />;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-1.5 text-[11px]">
        {Object.entries(d.summary).map(([k, v]) => <span key={k} className={cn("rounded-md border px-2 py-0.5 tabular-nums", APPLI_CLS[k])}>{APPLI_LABEL[k]} : {v}</span>)}
      </div>
      <p className="text-xs text-muted-foreground">{d.note}</p>
      {d.items.length === 0 && <p className="text-xs text-muted-foreground">Aucun avis évalué (PSIRT non interrogé, identité insuffisante ou aucun avis pour cette release).</p>}
      <div className="divide-y divide-border/60 rounded-lg border border-border/80">
        {d.items.map((v) => (
          <div key={v.advisory_id} className="p-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono font-medium text-foreground">{v.advisory_id}</span>
              <span className={cn("rounded-md border px-1.5 py-0.5 text-[11px] tabular-nums", APPLI_CLS[v.applicability])}>{APPLI_LABEL[v.applicability]} · conf. {v.confidence}</span>
            </div>
            <div className="mt-1 text-muted-foreground">{v.title}</div>
            <div className="mt-1 tabular-nums text-[11px] text-muted-foreground">
              CVSS <b className="text-foreground">{v.cvss ?? "?"}</b> · {v.cve_ids.length} CVE · release listée affectée par le constructeur : <b className="text-foreground">{v.vendor_says_release_affected === null ? "indéterminé" : v.vendor_says_release_affected ? "oui" : "non"}</b> · corrigée dans : <span className="font-mono text-foreground">{v.first_fixed.join(", ") || "—"}</span>
            </div>
            <ul className="mt-1.5 list-disc space-y-0.5 pl-4 text-[11px] text-muted-foreground">{v.reasons.map((r) => <li key={r.code}><b className="text-foreground">{r.code}</b> — {r.text}</li>)}</ul>
          </div>
        ))}
      </div>
    </div>
  );
}

const READINESS_LABEL: Record<string, string> = {
  train_change_required: "Changement de train requis",
  upgrade_available: "Mise à niveau disponible",
  up_to_date: "À jour",
  blocked: "Bloqué",
  unknown: "Inconnu",
};

const AUTOMATION_LABEL: Record<string, string> = {
  advisory: "Conseil uniquement",
  manual: "Manuel",
  assisted: "Assisté",
};

function Upgrade({ host }: { host: string }) {
  const [d, setD] = useState<UpgradeResponse | null>(null);
  const [e, setE] = useState<string | null>(null);
  useEffect(() => { apiGet<UpgradeResponse>(`/api/v1/assets/${encodeURIComponent(host)}/upgrade`).then(setD).catch((x) => setE(String(x))); }, [host]);
  if (e) return <ErrorBox error={e} />;
  if (!d) return <Loading />;
  return (
    <div className="space-y-3 text-xs">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
        <span className="text-muted-foreground">Statut :</span>
        <b className="text-foreground">{READINESS_LABEL[d.readiness] ?? d.readiness}</b>
        <span className="text-muted-foreground">· niveau :</span>
        <b className="text-foreground">{AUTOMATION_LABEL[d.automation_level] ?? d.automation_level}</b>
        <span className="text-[11px] text-muted-foreground">(aucune mise à niveau n&apos;est lancée automatiquement)</span>
      </div>
      <div className="divide-y divide-border/60 rounded-lg border border-border/80 bg-background/40 px-3">
        <div className="flex items-center justify-between gap-3 py-2">
          <span className="text-muted-foreground">Installée</span>
          <span className="font-mono font-medium text-foreground">{d.installed.release ?? "—"} <span className="font-normal text-muted-foreground">({d.installed.train ?? "—"})</span></span>
        </div>
        <div className="flex items-center justify-between gap-3 py-2">
          <span className="text-muted-foreground">Première release corrigée (branche)</span>
          <span className="font-mono font-medium text-foreground">{d.minimum_fixed_in_train ?? "—"}</span>
        </div>
        <div className="flex items-center justify-between gap-3 py-2">
          <span className="text-muted-foreground">Recommandée par le constructeur</span>
          <span className="font-mono font-medium text-foreground">{d.vendor_recommended?.release ?? "non publiée / inconnue"}</span>
        </div>
        <div className="flex items-center justify-between gap-3 py-2">
          <span className="text-muted-foreground">Candidat</span>
          <span className="font-mono font-medium text-foreground">{d.candidate?.release ?? "aucun"}</span>
        </div>
      </div>
      {d.why.map((w) => <p key={w} className="text-xs text-muted-foreground">{w}</p>)}
      {d.blockers.length > 0 && <p className="text-xs text-red-500">Blocages : {d.blockers.join(" ; ")}</p>}
      {d.prerequisites.length > 0 && (
        <ul className="space-y-1.5 text-xs">
          {d.prerequisites.map((p) => (
            <li key={p.id} className="flex items-start gap-2"><span className={cn("shrink-0 rounded-md border px-1.5 py-0.5 text-[11px]", p.status === "met" ? EV_CLS.confirmed : p.status === "unmet" ? APPLI_CLS.confirmed : EV_CLS.unknown)}>{p.status === "unknown" ? "inconnu" : p.status}</span><span><b className="text-foreground">{p.id}</b> — <span className="text-muted-foreground">{p.detail}</span></span></li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function AssetIntelligencePanel({ hostname }: { hostname: string }) {
  const [tab, setTab] = useState<TabId>("identity");
  return (
    <div>
      <div className="flex items-center gap-1 overflow-x-auto border-b border-border px-4" role="tablist">
        {TABS.map((t) => {
          const active = tab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setTab(t.id)}
              className={cn(
                "-mb-px whitespace-nowrap border-b-2 px-3 py-2.5 text-xs font-medium transition-colors",
                active
                  ? "border-primary text-foreground"
                  : "border-transparent text-muted-foreground hover:border-border hover:text-foreground"
              )}
            >
              {t.label}
            </button>
          );
        })}
      </div>
      <div className="p-4">
        {tab === "identity" && <Identity host={hostname} />}
        {tab === "lifecycle" && <Lifecycle host={hostname} />}
        {tab === "vulns" && <Vulns host={hostname} />}
        {tab === "upgrade" && <Upgrade host={hostname} />}
      </div>
    </div>
  );
}

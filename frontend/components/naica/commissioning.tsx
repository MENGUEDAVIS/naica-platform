"use client";

import { useState } from "react";
import Link from "next/link";
import { useApiGet } from "@/hooks/use-api";
import { apiPost, getRole } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { StandardEmptyState } from "./empty-state";
import { STEP_LABEL, type Step } from "@/lib/commissioning";
import { cn } from "@/lib/utils";

interface Status {
  steps: Step[]; done: number; total: number;
  sites: Array<{ name: string; role: string; declared_by: string }>;
  operators: Array<{ name: string; link_types: string; support_contact: string; declared_by: string }>;
}

const TONE: Record<Step["state"], string> = {
  DONE: "border-emerald-500/40 bg-emerald-500/10", PARTIAL: "border-amber-500/40 bg-amber-500/10", TODO: "border-slate-400/40 bg-slate-500/10",
};

function Declare({ id, title, fields, path, onDone }: { id: string; title: string; path: string; onDone: () => void;
  fields: Array<{ key: string; label: string }> }) {
  const [form, setForm] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState<string | null>(null);
  return (
    <form id={id} className="space-y-2 rounded-xl border border-border bg-card p-4" onSubmit={async (e) => {
      e.preventDefault();
      try { await apiPost(path, form); setForm({}); setMsg("Enregistré (donnée déclarée)."); onDone(); }
      catch (err) { setMsg(`Enregistrement refusé : ${String(err)}`); }
    }}>
      <h2 className="text-sm font-semibold">{title}</h2>
      <div className="grid gap-2 sm:grid-cols-3">
        {fields.map((f, i) => (
          <label key={f.key} className="text-xs">{f.label}
            <Input required={i === 0} value={form[f.key] ?? ""} onChange={(e) => setForm({ ...form, [f.key]: e.target.value })} />
          </label>
        ))}
      </div>
      <Button type="submit" size="sm">Déclarer</Button>
      {msg && <p role="status" className="text-xs text-muted-foreground">{msg}</p>}
    </form>
  );
}

/** Parcours de mise en service : sites, opérateurs, identifiants, première collecte, lacunes. */
export function CommissioningContent() {
  const { data, error, refresh } = useApiGet<Status>("/api/v1/commissioning/status");
  const isAdmin = typeof window !== "undefined" && getRole() === "admin";
  const reload = () => { refresh().catch(() => {}); };
  if (error) return <StandardEmptyState title="Mise en service indisponible" reason="Le service n'a pas répondu ; aucune étape n'est affirmée." tone="warn" technicalCode={error} />;
  if (!data) return <p className="p-4 text-sm text-muted-foreground">Chargement…</p>;
  return (
    <div className="h-full overflow-y-auto p-4">
      <div className="mx-auto max-w-4xl space-y-4">
        <p className="text-sm">{data.done} étape(s) faite(s) sur {data.total}.</p>
        <ol className="space-y-2">{data.steps.map((s, i) => (
          <li key={s.id} className={cn("flex flex-wrap items-center justify-between gap-2 rounded-xl border p-3", TONE[s.state])}>
            <div><div className="text-sm font-medium">{i + 1}. {s.label}</div><div className="text-xs text-muted-foreground">{s.detail}</div></div>
            <div className="flex items-center gap-3 text-xs"><span>{STEP_LABEL[s.state]}</span><Link className="underline" href={s.href}>Ouvrir</Link></div>
          </li>))}
        </ol>
        {!isAdmin && <p className="text-xs text-muted-foreground">La déclaration des sites et des opérateurs est réservée à l&apos;administrateur.</p>}
        {isAdmin && <>
          <Declare id="sites" title="Sites" path="/api/v1/commissioning/sites" onDone={reload}
            fields={[{ key: "name", label: "Nom du site" }, { key: "role", label: "Rôle" }, { key: "note", label: "Note" }]} />
          <Declare id="operateurs" title="Opérateurs" path="/api/v1/commissioning/operators" onDone={reload}
            fields={[{ key: "name", label: "Opérateur" }, { key: "link_types", label: "Types de liaison" }, { key: "support_contact", label: "Contact support" }]} />
        </>}
        <div className="grid gap-3 sm:grid-cols-2 text-xs">
          <ul className="rounded-xl border border-border bg-card p-3"><li className="font-semibold">Sites déclarés</li>
            {data.sites.length ? data.sites.map((s) => <li key={s.name}>{s.name}{s.role ? ` — ${s.role}` : ""} <span className="text-muted-foreground">(par {s.declared_by})</span></li>) : <li className="text-muted-foreground">Aucun</li>}</ul>
          <ul className="rounded-xl border border-border bg-card p-3"><li className="font-semibold">Opérateurs déclarés</li>
            {data.operators.length ? data.operators.map((o) => <li key={o.name}>{o.name}{o.link_types ? ` — ${o.link_types}` : ""} <span className="text-muted-foreground">(par {o.declared_by})</span></li>) : <li className="text-muted-foreground">Aucun</li>}</ul>
        </div>
      </div>
    </div>
  );
}

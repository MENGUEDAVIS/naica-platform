"use client";

import { useState } from "react";
import { useApiGet } from "@/hooks/use-api";
import { apiPost, getAccess, hasRole } from "@/lib/api";
import { canWrite } from "@/lib/access";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { StandardEmptyState } from "./empty-state";
import { useSiteFilter } from "./site-context";
import { MAINTENANCE_LABEL, maintenanceError, type Maintenance } from "@/lib/commissioning";

interface Response { items: Maintenance[]; operators: string[]; note: string }
const EMPTY = { operator: "", site: "", starts_at: "", ends_at: "", description: "", reference: "" };

/** Maintenances annoncées par les opérateurs, saisies à la main. Une maintenance s'annule avec motif, jamais supprimée. */
export function MaintenancesContent() {
  const { data, error, refresh } = useApiGet<Response>("/api/v1/operator-maintenances");
  const { selectedSite, sites } = useSiteFilter();
  const [form, setForm] = useState(EMPTY);
  const [msg, setMsg] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState<{ id: number; reason: string } | null>(null);
  const editable = typeof window !== "undefined" && hasRole("operator") && canWrite(getAccess(), "maintenances");
  if (error) return <StandardEmptyState title="Maintenances indisponibles" reason="Le service n'a pas répondu ; aucune maintenance n'est affirmée." tone="warn" technicalCode={error} />;
  if (!data) return <p className="p-4 text-sm text-muted-foreground">Chargement…</p>;
  const items = data.items.filter((m) => !selectedSite || !m.site || m.site === selectedSite);
  const reload = () => { refresh().catch(() => {}); };
  const field = (key: keyof typeof EMPTY, label: string, type = "text") => (
    <label className="text-xs">{label}<Input type={type} value={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.value })} {...(key === "operator" ? { list: "operateurs" } : key === "site" ? { list: "sites-connus" } : {})} /></label>
  );
  return (
    <div className="h-full overflow-y-auto p-4">
      <div className="mx-auto max-w-4xl space-y-4">
        <p className="text-xs text-muted-foreground">{data.note}</p>
        {editable && (
          <form className="space-y-2 rounded-xl border border-border bg-card p-4" onSubmit={async (e) => {
            e.preventDefault();
            const problem = maintenanceError(form);
            if (problem) { setMsg(problem); return; }
            try { await apiPost("/api/v1/operator-maintenances", form); setForm(EMPTY); setMsg("Maintenance enregistrée (déclarée)."); reload(); }
            catch (err) { setMsg(`Enregistrement refusé : ${String(err)}`); }
          }}>
            <h2 className="text-sm font-semibold">Saisir une maintenance annoncée</h2>
            <datalist id="operateurs">{data.operators.map((o) => <option key={o} value={o} />)}</datalist>
            <datalist id="sites-connus">{sites.map((s) => <option key={s} value={s} />)}</datalist>
            <div className="grid gap-2 sm:grid-cols-2">
              {field("operator", "Opérateur")}{field("site", "Site (vide = tous les sites)")}
              {field("starts_at", "Début", "datetime-local")}{field("ends_at", "Fin", "datetime-local")}
              {field("description", "Description")}{field("reference", "Référence opérateur")}
            </div>
            <Button type="submit" size="sm">Enregistrer</Button>
            {msg && <p role="status" className="text-xs text-muted-foreground">{msg}</p>}
          </form>
        )}
        {items.length === 0 ? <StandardEmptyState title="Aucune maintenance saisie" reason="La saisie est manuelle : cela ne prouve pas qu'aucune maintenance n'est prévue." />
          : <ul className="space-y-2">{items.map((m) => (
            <li key={m.id} className="rounded-xl border border-border bg-card p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <b>{m.operator} — {m.site ?? "tous les sites"}</b><span>{MAINTENANCE_LABEL[m.state]} · Déclaré par {m.declared_by}</span>
              </div>
              <p>Du {m.starts_at} au {m.ends_at}{m.reference ? ` · réf. ${m.reference}` : ""}</p>
              <p>{m.description}</p>
              {m.cancel_reason && <p className="text-muted-foreground">Annulée : {m.cancel_reason}</p>}
              {editable && (m.state === "ONGOING" || m.state === "UPCOMING") && (cancelling?.id === m.id ? (
                <div className="mt-2 flex gap-2">
                  <Input aria-label="Motif d'annulation" placeholder="Motif d'annulation" value={cancelling.reason} onChange={(e) => setCancelling({ id: m.id, reason: e.target.value })} />
                  <Button size="sm" disabled={cancelling.reason.trim().length < 3} onClick={async () => {
                    try { await apiPost(`/api/v1/operator-maintenances/${m.id}/cancel`, { reason: cancelling.reason }); setCancelling(null); reload(); }
                    catch (err) { setMsg(`Annulation refusée : ${String(err)}`); }
                  }}>Confirmer</Button>
                </div>
              ) : <Button size="sm" variant="outline" className="mt-2" onClick={() => setCancelling({ id: m.id, reason: "" })}>Annuler cette maintenance</Button>)}
            </li>))}</ul>}
      </div>
    </div>
  );
}

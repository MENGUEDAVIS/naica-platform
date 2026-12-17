"use client";

import { useMemo, useState } from "react";
import { useApiGet } from "@/hooks/use-api";
import { apiPut, getRole } from "@/lib/api";
import {
  type Criticality, CRITICALITY_VALUES, canEditCriticality, criticalityFormError, criticalityLabel,
} from "@/lib/watch";

interface Declared { scope_kind: "site" | "asset"; scope_key: string; value: Criticality; note: string | null; set_by: string; set_at: string }
interface CriticalityResponse { values: Criticality[]; default: Criticality; count: number; declared: Declared[] }
interface AuditRow { old_value: string | null; new_value: string; note: string | null; changed_by: string; changed_at: string }

/** Criticité métier DÉCLARÉE par une personne (site ou équipement). Jamais déduite du rôle technique. Défaut : Non définie. */
export function CriticiteContent() {
  const { data, error, refresh } = useApiGet<CriticalityResponse>("/api/v1/criticality");
  const targets = useApiGet<{ sites: string[]; assets: string[] }>("/api/v1/criticality/targets");
  const [scope, setScope] = useState<"site" | "asset">("site");
  const [key, setKey] = useState("");
  const [value, setValue] = useState<Criticality>("HIGH");
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [audit, setAudit] = useState<{ title: string; rows: AuditRow[] } | null>(null);
  const canEdit = canEditCriticality(getRole());

  const options = useMemo(() => {
    return scope === "site" ? targets.data?.sites ?? [] : targets.data?.assets ?? [];
  }, [scope, targets.data]);

  async function save() {
    const bad = criticalityFormError(key, value);
    if (bad) return setMsg({ kind: "err", text: bad });
    try {
      await apiPut(`/api/v1/criticality/${scope}/${encodeURIComponent(key)}`, { value, note: note.trim() || null });
      setMsg({ kind: "ok", text: `Criticité de ${key} : ${criticalityLabel(value)}. Le changement est audité.` });
      setNote("");
      await refresh();
    } catch (e) {
      setMsg({ kind: "err", text: `Échec de l'enregistrement : ${String(e)}` });
    }
  }

  async function showAudit(d: Declared) {
    const { apiGet } = await import("@/lib/api");
    const r = await apiGet<{ audit: AuditRow[] }>(`/api/v1/criticality/${d.scope_kind}/${encodeURIComponent(d.scope_key)}/audit`, { fresh: true });
    setAudit({ title: `${d.scope_kind === "site" ? "Site" : "Équipement"} ${d.scope_key}`, rows: r.audit });
  }

  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto max-w-5xl space-y-6 p-4 lg:p-6">
        <p className="rounded-lg border bg-card p-3 text-xs text-muted-foreground">
          La criticité métier est une <b>décision humaine</b>. Un équipement « cœur » ou « pare-feu » a un impact technique élevé, mais sa criticité métier reste
          <b> Non définie</b> tant que vous ne la déclarez pas : NAICA ne la déduit jamais. Un équipement prime sur son site.
        </p>

        {canEdit ? (
          <section className="space-y-3 rounded-lg border bg-card p-4" aria-label="Définir une criticité">
            <h2 className="text-sm font-semibold">Définir une criticité</h2>
            <div className="grid gap-3 md:grid-cols-4">
              <label className="text-xs">Portée
                <select className="mt-1 w-full rounded-md border bg-background p-1.5" value={scope} onChange={(e) => { setScope(e.target.value as "site" | "asset"); setKey(""); }}>
                  <option value="site">Site</option><option value="asset">Équipement</option>
                </select>
              </label>
              <label className="text-xs">{scope === "site" ? "Site" : "Équipement"}
                <select className="mt-1 w-full rounded-md border bg-background p-1.5" value={key} onChange={(e) => setKey(e.target.value)}>
                  <option value="">—</option>{options.map((o) => <option key={o} value={o}>{o}</option>)}
                </select>
              </label>
              <label className="text-xs">Criticité
                <select className="mt-1 w-full rounded-md border bg-background p-1.5" value={value} onChange={(e) => setValue(e.target.value as Criticality)}>
                  {CRITICALITY_VALUES.map((v) => <option key={v} value={v}>{criticalityLabel(v)}</option>)}
                </select>
              </label>
              <label className="text-xs">Justification (audit)
                <input className="mt-1 w-full rounded-md border bg-background p-1.5" value={note} onChange={(e) => setNote(e.target.value)} maxLength={200} />
              </label>
            </div>
            <button type="button" onClick={save} className="rounded-md border bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground">Enregistrer</button>
            {msg && <p role="status" className={msg.kind === "ok" ? "text-xs text-emerald-700 dark:text-emerald-400" : "text-xs text-red-700 dark:text-red-400"}>{msg.text}</p>}
          </section>
        ) : (
          <p className="rounded-lg border bg-card p-3 text-xs text-muted-foreground">Lecture seule : définir une criticité demande le rôle opérateur ou administrateur.</p>
        )}

        <section className="space-y-2" aria-label="Criticités déclarées">
          <h2 className="text-sm font-semibold">Criticités déclarées ({data?.count ?? 0})</h2>
          {error && !data ? <p className="text-sm text-red-700 dark:text-red-400">Indisponible : {error}</p> :
            !data || data.declared.length === 0 ? <p className="rounded-lg border bg-card p-3 text-sm text-muted-foreground">Aucune criticité déclarée : toutes les valeurs sont « Non définie ».</p> : (
              <div className="overflow-x-auto rounded-lg border bg-card">
                <table className="w-full text-xs">
                  <thead><tr className="text-left text-muted-foreground"><th className="p-2">Portée</th><th>Cible</th><th>Criticité</th><th>Justification</th><th>Par</th><th>Le</th><th /></tr></thead>
                  <tbody>{data.declared.map((d) => (
                    <tr key={`${d.scope_kind}:${d.scope_key}`} className="border-t">
                      <td className="p-2">{d.scope_kind === "site" ? "Site" : "Équipement"}</td><td>{d.scope_key}</td><td>{criticalityLabel(d.value)}</td>
                      <td>{d.note ?? "—"}</td><td>{d.set_by}</td><td>{d.set_at.slice(0, 16)}</td>
                      <td><button type="button" className="text-primary hover:underline" onClick={() => void showAudit(d)}>Historique</button></td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            )}
        </section>

        {audit && (
          <section className="space-y-2 rounded-lg border bg-card p-3" aria-label="Historique">
            <div className="flex justify-between"><h2 className="text-sm font-semibold">Historique — {audit.title}</h2><button type="button" className="text-xs text-primary hover:underline" onClick={() => setAudit(null)}>Fermer</button></div>
            <ul className="space-y-1 text-xs">{audit.rows.map((r, i) => (
              <li key={i}>{r.changed_at.slice(0, 16)} · {r.changed_by} : {criticalityLabel(r.old_value)} → <b>{criticalityLabel(r.new_value)}</b>{r.note ? ` — ${r.note}` : ""}</li>
            ))}</ul>
          </section>
        )}
      </div>
    </div>
  );
}

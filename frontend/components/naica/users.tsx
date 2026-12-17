"use client";

import { useEffect, useState, useCallback } from "react";
import { UserPlus, Trash2, KeyRound } from "lucide-react";
import { apiGet, apiPost, apiPut, apiDelete, type UsersResponse } from "@/lib/api";
import { LEVEL_LABEL, type Level } from "@/lib/access";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Loading, ErrorBox } from "./bits";
import { PERSONAS, PERSONA_LABEL, type Persona } from "@/lib/executive";

interface AccessInfo { own_grants: Record<string, Level>; profile_defaults: Record<string, Level>; effective: { restricted: boolean; views: Record<string, Level> }; views: Record<string, string>; levels: Level[]; persona: string | null }

/** Accès par vue d'un compte : le profil donne la base, ici on ajuste vue par vue (aucun / lecture / écriture). */
function AccessEditor({ username, onClose }: { username: string; onClose: () => void }) {
  const [info, setInfo] = useState<AccessInfo | null>(null);
  const [own, setOwn] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => {
    apiGet<AccessInfo>(`/api/v1/users/${encodeURIComponent(username)}/access`, { fresh: true }).then((r) => { setInfo(r); setOwn(r.own_grants); }).catch((e) => setMsg(String(e)));
  }, [username]);
  async function save() {
    const grants = Object.fromEntries(Object.entries(own).filter(([, v]) => v));
    try {
      await apiPut(`/api/v1/users/${encodeURIComponent(username)}/access`, { grants });
      setMsg("Droits enregistrés (effectifs à la prochaine requête du compte).");
    } catch (e) {
      setMsg(`Échec : ${String(e)}`);
    }
  }
  if (!info) return <div className="p-3 text-xs">{msg ?? "Chargement…"}</div>;
  return (
    <div className="rounded-lg border bg-card p-4" aria-label={`Accès de ${username}`}>
      <div className="mb-2 flex items-center justify-between">
        <h3 className="text-sm font-semibold">Accès de {username}</h3>
        <button className="text-xs underline" onClick={onClose}>Fermer</button>
      </div>
      <p className="mb-3 text-[11px] text-muted-foreground">
        {info.persona || Object.keys(info.own_grants).length ? "Compte restreint : seules les vues ci-dessous sont accessibles (le rôle reste le plafond des modifications)." : "Sans profil ni droit propre, ce compte garde l'accès complet historique. Définir un droit ou un profil le restreint."}
      </p>
      <div className="grid grid-cols-1 gap-x-6 gap-y-1 md:grid-cols-2">
        {Object.entries(info.views).map(([view, label]) => (
          <label key={view} className="flex items-center justify-between gap-2 text-xs">
            <span>{label}<span className="ml-1 text-[10px] text-muted-foreground">({LEVEL_LABEL[info.effective.views[view] ?? "none"]})</span></span>
            <select value={own[view] ?? ""} onChange={(e) => setOwn({ ...own, [view]: e.target.value })} className="rounded border bg-background px-1 py-0.5 text-xs">
              <option value="">Hérité du profil{info.profile_defaults[view] ? ` : ${LEVEL_LABEL[info.profile_defaults[view]]}` : " : aucun"}</option>
              {info.levels.map((l) => <option key={l} value={l}>{LEVEL_LABEL[l]}</option>)}
            </select>
          </label>
        ))}
      </div>
      <div className="mt-3 flex items-center gap-3">
        <Button size="sm" onClick={save}>Enregistrer les droits</Button>
        {msg && <span role="status" className="text-xs">{msg}</span>}
      </div>
    </div>
  );
}

export function UsersContent() {
  const [data, setData] = useState<UsersResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [accessFor, setAccessFor] = useState<string | null>(null);
  const [nu, setNu] = useState({ username: "", password: "", role: "viewer", persona: "" });
  const [msg, setMsg] = useState<string | null>(null);

  const load = useCallback(() => {
    apiGet<UsersResponse>("/api/v1/users").then(setData).catch((e) => setError(String(e)));
  }, []);
  useEffect(() => {
    load();
  }, [load]);

  async function create() {
    setMsg(null);
    const r = await apiPost<{ ok: boolean; error?: string }>("/api/v1/users", nu);
    if (!r.ok) setMsg(r.error ?? "Erreur");
    else {
      setNu({ username: "", password: "", role: "viewer", persona: "" });
      load();
    }
  }
  async function setRole(username: string, role: string) {
    await apiPost(`/api/v1/users/${username}/role`, { role });
    load();
  }
  async function setPersona(username: string, persona: string) {
    await apiPost(`/api/v1/users/${username}/persona`, { persona: persona || null });
    load();
  }
  async function resetPwd(username: string) {
    const password = prompt(`Nouveau mot de passe pour ${username} :`);
    if (password) {
      await apiPost(`/api/v1/users/${username}/password`, { password });
      setMsg(`Mot de passe de ${username} mis à jour.`);
    }
  }
  async function del(username: string) {
    if (!confirm(`Supprimer l'utilisateur ${username} ?`)) return;
    const r = await apiDelete<{ ok: boolean; error?: string }>(`/api/v1/users/${username}`);
    if (!r.ok) setMsg(r.error ?? "Erreur");
    else load();
  }

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full max-w-4xl space-y-4">
        {/* Création */}
        <div className="rounded-xl border border-border bg-card p-4">
          <div className="mb-3 flex items-center gap-2">
            <UserPlus className="size-4 text-muted-foreground" />
            <h3 className="text-sm font-medium">Nouvel utilisateur</h3>
          </div>
          <div className="flex flex-wrap items-end gap-2">
            <Input placeholder="Identifiant" value={nu.username} onChange={(e) => setNu({ ...nu, username: e.target.value })} className="max-w-[10rem]" />
            <Input placeholder="Mot de passe" type="password" value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} className="max-w-[12rem]" />
            <select value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value })} className="rounded-md border border-border bg-card px-2 py-1.5 text-sm">
              {data.roles.map((r) => (
                <option key={r} value={r}>{r}</option>
              ))}
            </select>
            <select value={nu.persona} onChange={(e) => setNu({ ...nu, persona: e.target.value })} aria-label="Profil d'accueil" className="rounded-md border border-border bg-card px-2 py-1.5 text-sm">
              <option value="">Profil : navigation complète</option>
              {PERSONAS.map((p: Persona) => (
                <option key={p} value={p}>{PERSONA_LABEL[p]}</option>
              ))}
            </select>
            <Button size="sm" onClick={create} disabled={!nu.username || !nu.password}>Créer</Button>
          </div>
          {msg && <p className="mt-2 text-xs text-amber-500">{msg}</p>}
        </div>
        {accessFor && <AccessEditor username={accessFor} onClose={() => setAccessFor(null)} />}

        {/* Liste */}
        <div className="rounded-xl border border-border bg-card">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Utilisateur</TableHead>
                <TableHead>Rôle</TableHead>
                <TableHead title="Ce que l'utilisateur voit en premier — n'accorde aucun droit">Profil d&apos;accueil</TableHead>
                <TableHead>Dernière connexion</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.users.map((u) => (
                <TableRow key={u.username}>
                  <TableCell className="font-medium">
                    {u.username}
                    {u.username === data.me && <span className="ml-1 text-xs text-muted-foreground">(vous)</span>}
                  </TableCell>
                  <TableCell>
                    <select
                      value={u.role}
                      onChange={(e) => setRole(u.username, e.target.value)}
                      className="rounded-md border border-border bg-card px-1.5 py-1 text-xs"
                    >
                      {data.roles.map((r) => (
                        <option key={r} value={r}>{r}</option>
                      ))}
                    </select>
                  </TableCell>
                  <TableCell>
                    <select
                      value={(u as { persona?: string | null }).persona ?? ""}
                      onChange={(e) => setPersona(u.username, e.target.value)}
                      aria-label={`Profil d'accueil de ${u.username}`}
                      className="rounded-md border border-border bg-card px-1.5 py-1 text-xs"
                    >
                      <option value="">Technique (défaut)</option>
                      {PERSONAS.map((p: Persona) => (
                        <option key={p} value={p}>{PERSONA_LABEL[p]}</option>
                      ))}
                    </select>
                  </TableCell>
                  <TableCell className="text-muted-foreground tabular-nums">{u.last_login ?? "—"}</TableCell>
                  <TableCell className="text-right">
                    <div className="flex items-center justify-end gap-1">
                      <button onClick={() => setAccessFor(accessFor === u.username ? null : u.username)} className="rounded-md border border-border px-2 py-1 text-xs hover:bg-muted" title="Droits par vue">
                        Accès
                      </button>
                      <button onClick={() => resetPwd(u.username)} className="rounded-md border border-border p-1 hover:bg-muted" title="Réinitialiser le mot de passe">
                        <KeyRound className="size-3.5" />
                      </button>
                      <button onClick={() => del(u.username)} className="rounded-md border border-border p-1 text-red-500 hover:bg-red-500/10" title="Supprimer">
                        <Trash2 className="size-3.5" />
                      </button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      </div>
    </div>
  );
}

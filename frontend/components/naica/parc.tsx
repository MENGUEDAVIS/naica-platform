"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { Search, CircleDot, CircleOff, ChevronRight, Server, Network, ShieldCheck, HardDrive, Router, Plug, Plus, Loader2, X, CheckCircle2, XCircle, Pencil, Trash2, Activity, AlertTriangle, HelpCircle } from "lucide-react";
import { apiPost, apiDelete, hasRole, pingDevice, pingAllDevices, type DevicesResponse, type DeviceRow } from "@/lib/api";
import { useApiGet } from "@/hooks/use-api";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { toast } from "@/lib/toast";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ScorePill, DeviceStatusBadge } from "./bits";
import { cn } from "@/lib/utils";
import { Modal } from "@/components/naica/modal";

// Regroupement des rôles bruts en familles d'équipements
const ROLE_FAMILY: Record<string, { label: string; icon: typeof Server; order: number }> = {
  core: { label: "Cœur de réseau", icon: Network, order: 1 },
  distribution: { label: "Distribution", icon: Router, order: 2 },
  access: { label: "Accès", icon: Server, order: 3 },
  poe: { label: "Switches PoE", icon: Plug, order: 4 },
  firewall: { label: "Pare-feu", icon: ShieldCheck, order: 5 },
  server: { label: "Serveurs", icon: HardDrive, order: 6 },
  autre: { label: "Autres", icon: Server, order: 9 },
};

function familyOf(role?: string | null) {
  const r = (role || "").toLowerCase();
  if (r in ROLE_FAMILY && r !== "autre") return r;
  if (r.includes("fire") || r.includes("forti") || r.includes("fw")) return "firewall";
  if (r.includes("serv")) return "server";
  if (r.includes("dist")) return "distribution";
  if (r.includes("core") || r.includes("cœur")) return "core";
  if (r.includes("poe")) return "poe";
  if (r.includes("acc") || r.includes("switch")) return "access";
  return "autre";
}



function statusDotClass(d: DeviceRow): string {
  if (d.is_online === true && d.is_reachable === true) return "bg-emerald-500";
  if (d.is_online === true && d.is_reachable === false) return "bg-amber-500";
  if (d.is_online === false) return "bg-red-500";
  return "bg-muted-foreground/50";
}

export function ParcContent() {
  const { data, error, refresh } = useApiGet<DevicesResponse>("/api/v1/devices");
  const [query, setQuery] = useState("");
  const [site, setSite] = useState<string>("");
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [showAdd, setShowAdd] = useState(false);
  const [editing, setEditing] = useState<DeviceRow | null>(null);
  const [pinging, setPinging] = useState(false);
  const canOp = hasRole("operator");
  const canAdmin = hasRole("admin");

  async function removeDevice(d: DeviceRow) {
    if (!confirm(`Supprimer ${d.hostname} de l'inventaire ?`)) return;
    try {
      await apiDelete(`/api/v1/device/${encodeURIComponent(d.hostname)}`);
      toast.success("Équipement supprimé", d.hostname);
      refresh(true).catch(() => undefined);
    } catch (e) {
      toast.error("Suppression impossible", String(e));
    }
  }

  async function runPingAll() {
    setPinging(true);
    try {
      const res = await pingAllDevices(site || undefined);
      toast.success(
        "Ping du parc terminé",
        `${res.online}/${res.total} en ligne (dont ${res.online_unreachable} injoignables console) · ${res.offline} hors ligne`
      );
      refresh(true).catch(() => undefined);
    } catch (e) {
      toast.error("Échec du ping", String(e));
    } finally {
      setPinging(false);
    }
  }

  async function runPingOne(hostname: string) {
    try {
      const res = await pingDevice(hostname);
      if (res.is_online) {
        if (res.is_reachable) {
          toast.success("En ligne & joignable", `${hostname} · ${res.latency_ms ?? 0} ms`);
        } else {
          toast.warning("En ligne (injoignable)", `${hostname} répond au ping (${res.latency_ms ?? 0} ms) mais console indisponible`);
        }
      } else {
        toast.error("Hors ligne", `${hostname} ne répond pas au ping`);
      }
      refresh(true).catch(() => undefined);
    } catch (e) {
      toast.error("Erreur ping", String(e));
    }
  }

  const filtered = useMemo(() => {
    if (!data) return [];
    const q = query.trim().toLowerCase();
    return data.items.filter((d: DeviceRow) => {
      if (site && d.site !== site) return false;
      if (statusFilter === "online_reachable" && !(d.is_online === true && d.is_reachable === true)) return false;
      if (statusFilter === "online_unreachable" && !(d.is_online === true && d.is_reachable === false)) return false;
      if (statusFilter === "offline" && d.is_online !== false) return false;
      if (statusFilter === "unknown" && !(d.is_online === null || d.is_online === undefined)) return false;
      if (!q) return true;
      return [d.hostname, d.ip, d.role, d.model, d.os_version]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q));
    });
  }, [data, query, site, statusFilter]);

  const groups = useMemo(() => {
    const g: Record<string, DeviceRow[]> = {};
    for (const d of filtered) (g[familyOf(d.role)] ??= []).push(d);
    return Object.entries(g).sort(
      (a, b) => (ROLE_FAMILY[a[0]]?.order ?? 99) - (ROLE_FAMILY[b[0]]?.order ?? 99)
    );
  }, [filtered]);

  const searching = query.trim().length > 0 || statusFilter.length > 0;

  function toggle(key: string) {
    setOpen((prev) => {
      const n = new Set(prev);
      if (n.has(key)) n.delete(key);
      else n.add(key);
      return n;
    });
  }

  if (error) return <div className="p-6 text-sm text-red-500">Erreur de chargement ({error}).</div>;
  if (!data) return <div className="p-6 text-sm text-muted-foreground">Chargement…</div>;

  return (
    <div className="h-full w-full overflow-y-auto p-4">
      <div className="mx-auto w-full space-y-4">
        {/* Barre de filtres unique style Linear */}
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-card p-2">
          <div className="relative min-w-[200px] flex-1 max-w-xs">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder="Rechercher (nom, IP, modèle…)"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="h-7 pl-8 text-xs"
            />
          </div>

          <select
            aria-label="Filtrer par site"
            value={site}
            onChange={(e) => setSite(e.target.value)}
            className="h-7 rounded-md border border-border bg-background px-2 text-xs font-medium text-foreground"
          >
            <option value="">Tous les sites</option>
            {data.sites.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>

          <select
            aria-label="Filtrer par état"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="h-7 rounded-md border border-border bg-background px-2 text-xs font-medium text-foreground"
          >
            <option value="">Tous les états</option>
            <option value="online_reachable">En ligne &amp; joignables</option>
            <option value="online_unreachable">En ligne (injoignables)</option>
            <option value="offline">Hors ligne</option>
            <option value="unknown">Inconnu</option>
          </select>

          <span className="ml-auto font-mono text-xs tabular-nums text-muted-foreground">
            {filtered.length} / {data.count} équipements
          </span>

          {canOp && (
            <div className="flex items-center gap-1.5">
              <Button size="sm" variant="outline" className="h-7 text-xs" onClick={runPingAll} disabled={pinging} title="Vérifier la connectivité ping ICMP">
                {pinging ? <Loader2 className="size-3.5 animate-spin" /> : <Activity className="size-3.5 text-sky-500" />}
                Pinger le parc
              </Button>
              <Button size="sm" className="h-7 text-xs" onClick={() => setShowAdd(true)}>
                <Plus className="size-3.5" /> Ajouter
              </Button>
            </div>
          )}
        </div>

        {/* Résumé connectivité & joignabilité */}
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
          <div className="rounded-lg border border-border bg-card p-2.5">
            <span className="text-[11px] text-muted-foreground">Total analysé</span>
            <p className="text-base font-semibold tabular-nums">{filtered.length}</p>
          </div>
          <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-2.5">
            <span className="flex items-center gap-1 text-[11px] font-medium text-emerald-500">
              <CircleDot className="size-3" /> En ligne &amp; Joignables
            </span>
            <p className="text-base font-semibold tabular-nums text-emerald-500">
              {filtered.filter((d) => d.is_online === true && d.is_reachable === true).length}
            </p>
          </div>
          <div className="rounded-lg border border-amber-500/20 bg-amber-500/5 p-2.5">
            <span className="flex items-center gap-1 text-[11px] font-medium text-amber-500">
              <AlertTriangle className="size-3" /> En ligne (injoignables)
            </span>
            <p className="text-base font-semibold tabular-nums text-amber-500">
              {filtered.filter((d) => d.is_online === true && d.is_reachable === false).length}
            </p>
          </div>
          <div className="rounded-lg border border-red-500/20 bg-red-500/5 p-2.5">
            <span className="flex items-center gap-1 text-[11px] font-medium text-red-500">
              <CircleOff className="size-3" /> Hors ligne (ping)
            </span>
            <p className="text-base font-semibold tabular-nums text-red-500">
              {filtered.filter((d) => d.is_online === false).length}
            </p>
          </div>
          <div className="rounded-lg border border-border bg-muted/30 p-2.5">
            <span className="flex items-center gap-1 text-[11px] font-medium text-muted-foreground">
              <HelpCircle className="size-3" /> Inconnu (jamais mesuré ou périmé)
            </span>
            <p className="text-base font-semibold tabular-nums text-muted-foreground">
              {filtered.filter((d) => d.is_online === null || d.is_online === undefined).length}
            </p>
          </div>
        </div>

        {/* Groupes par type d'équipement (repliables, style Linear Inventory Table) */}
        <div className="space-y-2">
          {groups.map(([key, devices]) => {
            const fam = ROLE_FAMILY[key] ?? ROLE_FAMILY.autre;
            const expanded = searching || open.has(key);
            const scored = devices.filter((d) => d.score !== null);
            const avg =
              scored.length > 0
                ? Math.round(scored.reduce((s, d) => s + (d.score ?? 0), 0) / scored.length)
                : null;
            const offline = devices.filter((d) => d.is_online === false).length;
            const onlineUnreachable = devices.filter((d) => d.is_online === true && d.is_reachable === false).length;
            const unknownCount = devices.filter((d) => d.is_online === null || d.is_online === undefined).length;
            return (
              <div key={key} className="overflow-hidden rounded-lg border border-border bg-card">
                <button
                  onClick={() => toggle(key)}
                  className="flex w-full items-center gap-2.5 px-3.5 py-2.5 text-left transition-colors hover:bg-muted/40"
                >
                  <ChevronRight className={cn("size-3.5 text-muted-foreground transition-transform", expanded && "rotate-90")} />
                  <fam.icon className="size-3.5 text-muted-foreground" />
                  <span className="text-[13px] font-medium text-foreground">{fam.label}</span>
                  <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
                    {devices.length}
                  </span>
                  {offline > 0 && (
                    <span className="rounded bg-red-500/10 px-1.5 py-0.5 text-[11px] font-medium tabular-nums text-red-500">
                      {offline} hors ligne
                    </span>
                  )}
                  {unknownCount > 0 && (
                    <span className="rounded bg-muted px-1.5 py-0.5 text-[11px] font-medium tabular-nums text-muted-foreground">
                      {unknownCount} inconnu(s)
                    </span>
                  )}
                  {onlineUnreachable > 0 && (
                    <span className="rounded bg-amber-500/10 px-1.5 py-0.5 text-[11px] font-medium tabular-nums text-amber-500">
                      {onlineUnreachable} injoignable(s)
                    </span>
                  )}
                  <span className="ml-auto flex items-center gap-1.5 text-xs text-muted-foreground">
                    <span>score moyen</span>
                    <ScorePill score={avg} />
                  </span>
                </button>

                {expanded && (
                  <div className="border-t border-border/70">
                    <Table>
                      <TableHeader>
                        <TableRow className="text-[11px] hover:bg-transparent">
                          <TableHead className="h-8">Équipement</TableHead>
                          <TableHead className="h-8">Site</TableHead>
                          <TableHead className="h-8">IP</TableHead>
                          <TableHead className="h-8">Modèle / OS</TableHead>
                          <TableHead className="h-8">État</TableHead>
                          <TableHead className="h-8 text-right">Score</TableHead>
                          {canOp && <TableHead className="h-8 text-right">Actions</TableHead>}
                        </TableRow>
                      </TableHeader>
                      <TableBody className="divide-y divide-border/50">
                        {devices.map((d) => (
                          <TableRow key={d.id} className="text-xs hover:bg-muted/35">
                            <TableCell className="py-2 font-medium">
                              <Link
                                href={`/device/${encodeURIComponent(d.hostname)}`}
                                className="inline-flex items-center gap-2 text-foreground hover:text-primary hover:underline"
                              >
                                <span
                                  aria-hidden="true"
                                  className={cn("size-2 shrink-0 rounded-full", statusDotClass(d))}
                                />
                                <span>{d.hostname}</span>
                              </Link>
                            </TableCell>
                            <TableCell className="py-2 text-muted-foreground">{d.site ?? "—"}</TableCell>
                            <TableCell className="py-2 font-mono text-xs tabular-nums text-muted-foreground">
                              {d.ip ?? "—"}
                            </TableCell>
                            <TableCell className="py-2 text-muted-foreground">
                              <span>{d.model ?? "—"}</span>
                              {d.os_version ? (
                                <span className="ml-1.5 font-mono text-[11px] text-muted-foreground/80">
                                  · {d.os_version}
                                </span>
                              ) : null}
                            </TableCell>
                            <TableCell className="py-2 tabular-nums">
                              <DeviceStatusBadge
                                isOnline={d.is_online}
                                isReachable={d.is_reachable}
                                status={d.status}
                                freshness={d.freshness}
                                ageSeconds={d.observation_age_seconds}
                                pingLatency={d.ping_latency_ms}
                              />
                            </TableCell>
                            <TableCell className="py-2 text-right tabular-nums">
                              <ScorePill score={d.score} />
                            </TableCell>
                            {canOp && (
                              <TableCell className="py-2 text-right">
                                <div className="flex items-center justify-end gap-1">
                                  <button
                                    onClick={() => runPingOne(d.hostname)}
                                    className="rounded border border-border p-1 text-muted-foreground transition-colors hover:bg-muted hover:text-sky-400"
                                    title="Pinger cet équipement (ICMP)"
                                  >
                                    <Activity className="size-3.5" />
                                  </button>
                                  <button
                                    onClick={() => setEditing(d)}
                                    className="rounded border border-border p-1 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
                                    title="Modifier les infos de connexion"
                                  >
                                    <Pencil className="size-3.5" />
                                  </button>
                                  {canAdmin && (
                                    <button
                                      onClick={() => removeDevice(d)}
                                      className="rounded border border-border p-1 text-muted-foreground transition-colors hover:bg-red-500/10 hover:text-red-500"
                                      title="Supprimer l'équipement"
                                    >
                                      <Trash2 className="size-3.5" />
                                    </button>
                                  )}
                                </div>
                              </TableCell>
                            )}
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
              </div>
            );
          })}
          {groups.length === 0 && (
            <div className="rounded-lg border border-border bg-card p-8 text-center text-sm text-muted-foreground">
              Aucun équipement ne correspond aux filtres.
            </div>
          )}
        </div>
      </div>

      {(showAdd || editing) && (
        <AddDeviceDialog
          sites={data.sites}
          initial={editing}
          onClose={() => { setShowAdd(false); setEditing(null); }}
          onSaved={() => { setShowAdd(false); setEditing(null); refresh(true).catch(() => undefined); }}
        />
      )}
    </div>
  );
}

const ROLE_OPTIONS = ["access", "distribution", "core", "poe", "firewall", "router", "server"];

type CheckResult = { reachable: boolean; protocol?: string; model?: string | null; ios_version?: string | null; error?: string };

function AddDeviceDialog({ sites, initial, onClose, onSaved }: { sites: string[]; initial?: DeviceRow | null; onClose: () => void; onSaved: () => void }) {
  const isEdit = !!initial;
  const [f, setF] = useState({
    hostname: initial?.hostname ?? "", ip: initial?.ip ?? "", site: initial?.site ?? (sites[0] ?? ""),
    role: initial?.role ?? "access", protocol: initial?.protocol ?? "ssh",
    username: initial?.username ?? "", password: "", enable_password: "", snmp_community: "",
    requires_jump: initial?.requires_jump ?? false, jump_host_hostname: initial?.jump_host_hostname ?? "",
    note: initial?.note ?? "",
  });
  const [busy, setBusy] = useState(false);
  const [check, setCheck] = useState<CheckResult | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const up = (k: keyof typeof f, v: string | boolean) => setF((s) => ({ ...s, [k]: v }));
  const valid = f.hostname.trim() && f.ip.trim() && f.site.trim();
  // Ne pas perdre un rôle/site hors liste lors d'une édition
  const roleOptions = ROLE_OPTIONS.includes(f.role) ? ROLE_OPTIONS : [f.role, ...ROLE_OPTIONS];
  const siteOptions = f.site && !sites.includes(f.site) ? [f.site, ...sites] : sites;

  async function save(withCheck: boolean) {
    if (!valid || busy) return;
    setBusy(true); setErr(null); setCheck(null);
    try {
      // 1) Enregistrement (rapide, persiste toujours l'équipement + identifiants au coffre)
      // previous_hostname : permet le renommage (le hostname est la clé UNIQUE en base)
      const payload = {
        ...f,
        check: false,
        previous_hostname: isEdit ? (initial?.hostname ?? null) : null,
      };
      const r = await apiPost<{ ok: boolean; error?: string; hostname?: string; renamed?: boolean }>(
        "/api/v1/devices",
        payload,
      );
      if (!r.ok) { setErr(r.error || "Échec de l'enregistrement"); return; }
      const savedHost = r.hostname || f.hostname;
      toast.success(
        isEdit
          ? (r.renamed ? `Renommé → ${savedHost}` : "Équipement mis à jour")
          : "Équipement ajouté",
        savedHost,
      );
      if (!withCheck) { onSaved(); return; }
      // 2) Test de connectivité séparé — l'équipement reste enregistré même s'il échoue
      try {
        const c = await apiPost<CheckResult & { ok: boolean }>(`/api/v1/device/${encodeURIComponent(savedHost)}/check`, {});
        setCheck(c);
        if (c.reachable) {
          toast.success("Équipement joignable", `${savedHost} — ${c.model ?? "OK"}`);
          setTimeout(onSaved, 1400);
        } else {
          toast.error("Injoignable", c.error || "Connexion impossible");
        }
      } catch {
        setCheck({ reachable: false, error: "Test trop long ou interrompu — l'équipement est bien enregistré, réessayez la vérification depuis sa fiche." });
      }
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal onClose={onClose} labelledBy="device-form-title" variant="center">
      <div className="max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-2xl border border-border bg-card p-5 shadow-xl" onClick={(e) => e.stopPropagation()}>
        <div className="mb-4 flex items-center justify-between">
          <h2 id="device-form-title" className="text-lg font-semibold">{isEdit ? "Modifier l'équipement" : "Ajouter un équipement"}</h2>
          <button onClick={onClose} className="rounded-md border border-border p-1.5 text-muted-foreground hover:bg-muted" aria-label="Fermer"><X className="size-4" /></button>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Field label="Nom d'hôte *">
            <Input
              value={f.hostname}
              onChange={(e) => up("hostname", e.target.value)}
              placeholder="CMACADLANET99"
            />
            {isEdit && initial?.hostname && f.hostname.trim() !== initial.hostname && (
              <p className="mt-1 text-[11px] text-amber-700 dark:text-amber-400">
                Renommage : {initial.hostname} → {f.hostname.trim() || "…"}
              </p>
            )}
          </Field>
          <Field label="Adresse IP *"><Input value={f.ip} onChange={(e) => up("ip", e.target.value)} placeholder="192.0.2.10" /></Field>
          <Field label="Site *">
            <select value={f.site} onChange={(e) => up("site", e.target.value)} className="h-9 w-full rounded-md border border-border bg-card px-2 text-sm">
              {siteOptions.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>
          <Field label="Rôle">
            <select value={f.role} onChange={(e) => up("role", e.target.value)} className="h-9 w-full rounded-md border border-border bg-card px-2 text-sm">
              {roleOptions.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </Field>
          <Field label="Protocole">
            <select value={f.protocol} onChange={(e) => up("protocol", e.target.value)} className="h-9 w-full rounded-md border border-border bg-card px-2 text-sm">
              <option value="ssh">SSH</option>
              <option value="telnet">Telnet</option>
            </select>
          </Field>
          <Field label="Utilisateur"><Input value={f.username} onChange={(e) => up("username", e.target.value)} placeholder="admin" /></Field>
          <Field label="Mot de passe"><Input type="password" value={f.password} onChange={(e) => up("password", e.target.value)} placeholder={isEdit ? "laisser vide = inchangé" : "••••••"} /></Field>
          <Field label="Mot de passe enable"><Input type="password" value={f.enable_password} onChange={(e) => up("enable_password", e.target.value)} placeholder={isEdit ? "inchangé" : "(optionnel)"} /></Field>
          <Field label="Communauté SNMP"><Input value={f.snmp_community} onChange={(e) => up("snmp_community", e.target.value)} placeholder={isEdit ? "inchangé" : "(optionnel)"} /></Field>
          <p className="text-[11px] text-muted-foreground sm:col-span-2">
            Si l&apos;accès demande un <strong>compte</strong> (SSH avec identifiant, comme dans PuTTY), renseignez l&apos;<strong>utilisateur</strong> ET le mot de passe.
            S&apos;il ne demande qu&apos;un mot de passe (mot de passe de ligne), laissez l&apos;utilisateur vide. La vérification teste SSH puis Telnet et retient celui qui répond.
            {isEdit && " Les mots de passe laissés vides ne sont pas modifiés."}
          </p>
          <div className="flex items-end pb-1">
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={f.requires_jump} onChange={(e) => up("requires_jump", e.target.checked)} /> Passe par un rebond (jump)</label>
          </div>
          {f.requires_jump && (
            <Field label="Hôte de rebond"><Input value={f.jump_host_hostname} onChange={(e) => up("jump_host_hostname", e.target.value)} placeholder="hostname du jump" /></Field>
          )}
          <div className="sm:col-span-2">
            <Field label="Note"><Input value={f.note} onChange={(e) => up("note", e.target.value)} placeholder="(optionnel)" /></Field>
          </div>
        </div>

        {check && (
          <div className={cn("mt-3 flex items-start gap-2 rounded-lg border p-2.5 text-sm",
            check.reachable ? "border-emerald-500/30 bg-emerald-500/5" : "border-red-500/30 bg-red-500/5")}>
            {check.reachable ? <CheckCircle2 className="mt-0.5 size-4 text-emerald-500" /> : <XCircle className="mt-0.5 size-4 text-red-500" />}
            <div>
              {check.reachable
                ? <span><strong>Joignable</strong>{check.protocol ? ` en ${check.protocol.toUpperCase()}` : ""} — {check.model ?? "modèle inconnu"}{check.ios_version ? ` · IOS ${check.ios_version}` : ""}. Collecte possible.</span>
                : <span><strong>Injoignable</strong> — {check.error || "connexion impossible"}. L'équipement est enregistré ; vérifiez l'IP et les identifiants.</span>}
            </div>
          </div>
        )}
        {err && <p className="mt-3 text-sm text-red-500">{err}</p>}

        <div className="mt-4 flex items-center justify-end gap-2">
          <Button variant="outline" size="sm" onClick={onClose} disabled={busy}>Annuler</Button>
          <Button variant="outline" size="sm" onClick={() => save(false)} disabled={!valid || busy}>Enregistrer</Button>
          <Button size="sm" onClick={() => save(true)} disabled={!valid || busy}>
            {busy ? <Loader2 className="size-4 animate-spin" /> : <CheckCircle2 className="size-4" />}
            Enregistrer &amp; vérifier
          </Button>
        </div>
      </div>
    </Modal>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return <div className="space-y-1"><label className="text-xs text-muted-foreground">{label}</label>{children}</div>;
}

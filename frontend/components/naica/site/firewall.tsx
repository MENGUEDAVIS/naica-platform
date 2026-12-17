import type { SiteFirewall, SiteTopology } from "@/lib/api";
import { EvidenceBadge } from "../topology/evidence";
import { Empty, Section, Unknown } from "./section";
import { cn } from "@/lib/utils";

const STATE: Record<SiteFirewall["state"], { label: string; cls: string }> = {
  ok: { label: "Instantané API récent", cls: "text-emerald-700 dark:text-emerald-400" },
  stale: { label: "Instantané obsolète", cls: "text-amber-700 dark:text-amber-400" },
  failed: { label: "Collecte API en échec", cls: "text-red-700 dark:text-red-400" },
  no_snapshot: { label: "Aucun instantané API", cls: "text-muted-foreground" },
};

/** Pare-feu : faits API FortiGate (interfaces, SD-WAN, HA) et relations établies avec le reste du site. */
export function FirewallSection({ data }: { data: SiteTopology }) {
  return (
    <Section id="pare-feu" title="Pare-feu"
      hint="Interfaces, sous-réseaux, routes et SD-WAN viennent de l'API FortiOS (lecture seule). Aucun lien avec un switch n'est supposé.">
      {data.firewalls.length === 0 ? <Empty>Aucun pare-feu déclaré dans l&apos;inventaire de ce site.</Empty> : (
        <div className="divide-y divide-border/60">
          {data.firewalls.map((f) => <FirewallCard key={f.device} fw={f} data={data} />)}
        </div>
      )}
    </Section>
  );
}

function FirewallCard({ fw, data }: { fw: SiteFirewall; data: SiteTopology }) {
  const st = STATE[fw.state];
  const links = data.links.filter((l) => fw.link_ids.includes(l.id));
  const adj = data.l3_adjacencies.filter((a) => fw.adjacencies.includes(a.id));
  const wanIfs = new Set((fw.sdwan?.members ?? []).map((m) => m.interface));
  return (
    <div className="space-y-3 px-4 py-3 text-xs">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="text-sm font-medium">{fw.device}</span>
        <span className="text-muted-foreground">{fw.ip}</span>
        {fw.model && <span className="text-muted-foreground">{fw.model} · {fw.version ?? "version ?"}</span>}
        <span className={cn("font-medium", st.cls)}>{st.label}{fw.collected_at ? ` (${fw.collected_at})` : ""}</span>
        {fw.ha && <span className="text-muted-foreground" title={fw.ha.peers.map((p) => `${p.hostname ?? p.serial}${p.primary ? " (primaire)" : ""}`).join(", ")}>
          HA {fw.ha.mode ?? "?"}{fw.ha.peers.length ? ` · ${fw.ha.peers.length} pair(s)` : ""}</span>}
      </div>

      {fw.state === "no_snapshot" && (
        <p className="text-muted-foreground">Interfaces, VLAN, routes et SD-WAN de ce pare-feu : <Unknown>non collectés</Unknown> (collecte FortiGate désactivée, injoignable ou jeton absent).</p>
      )}
      {fw.errors.length > 0 && <p className="text-amber-700 dark:text-amber-400">Endpoints en erreur : {fw.errors.join(" · ")}</p>}

      <div>
        <p className="mb-1 font-medium">Relations avec le site</p>
        {links.length === 0 && adj.length === 0 ? (
          <p className="text-muted-foreground"><Unknown>aucune relation établie</Unknown> — ni câblage observé (CDP/LLDP, MAC), ni sous-réseau commun avec un équipement L3.</p>
        ) : (
          <ul className="space-y-0.5">
            {links.map((l) => (
              <li key={l.id}>câblage : {l.from} {l.from_port} ⇄ {l.to} {l.to_port} <EvidenceBadge evidence={l.evidence} /></li>
            ))}
            {adj.map((a) => (
              <li key={a.id}>L3 : {a.a_device} {a.a_interface} ({a.a_ip}) ⇄ {a.b_device} {a.b_interface} ({a.b_ip}) · <span className="font-mono">{a.subnet}</span>{" "}
                <EvidenceBadge evidence={a.evidence} /></li>
            ))}
          </ul>
        )}
      </div>

      {fw.interfaces.length > 0 && (
        <details>
          <summary className="cursor-pointer select-none font-medium">Interfaces ({fw.interfaces.length}) · sorties par défaut : {fw.default_exits.length ? fw.default_exits.map((e) => `${e.interface ?? "?"}${e.gateway ? `→${e.gateway}` : ""}`).join(", ") : "inconnues"}</summary>
          <div className="mt-2 max-h-72 overflow-auto rounded-md border border-border">
            <table className="w-full text-left">
              <thead className="sticky top-0 bg-muted/60 text-muted-foreground">
                <tr><th className="px-2 py-1">Interface</th><th className="px-2 py-1">Alias</th><th className="px-2 py-1">Rôle</th>
                  <th className="px-2 py-1">VLAN</th><th className="px-2 py-1">Sous-réseau</th><th className="px-2 py-1">Lien</th></tr>
              </thead>
              <tbody>
                {fw.interfaces.map((i) => (
                  <tr key={i.name} className="border-t border-border/50">
                    <td className="px-2 py-1 font-medium">{i.name}{wanIfs.has(i.name) && <span className="ml-1 rounded bg-primary/10 px-1 text-[9.5px] text-primary">SD-WAN</span>}
                      {i.parent && <span className="text-muted-foreground"> ↳ {i.parent}</span>}
                      {(i.members?.length ?? 0) > 0 && <span className="text-muted-foreground"> [{i.members?.join(", ")}]</span>}</td>
                    <td className="px-2 py-1">{i.alias ?? "—"}</td>
                    <td className="px-2 py-1">{i.role ?? "—"}</td>
                    <td className="px-2 py-1 tabular-nums">{i.vlan_id ?? "—"}</td>
                    <td className="px-2 py-1 font-mono">{i.cidr ? `${i.ip} (${i.cidr})` : i.ip ?? <Unknown>sans IP</Unknown>}</td>
                    <td className="px-2 py-1">{i.link === null ? <Unknown title="Lien physique non rapporté par l'API">non rapporté</Unknown> : i.link ? "up" : <span className="text-red-500">down</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </div>
  );
}

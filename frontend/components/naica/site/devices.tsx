import Link from "next/link";
import type { SiteTopology, TopoNode } from "@/lib/api";
import { ScorePill } from "../bits";
import { DeviceIcon, KIND_LABEL } from "../topology/device-icon";
import { statusColor } from "../topology/site-canvas";
import { Empty, Section, Unknown } from "./section";

const TIER_ORDER: TopoNode["kind"][] = ["firewall", "router", "core", "distribution", "access", "ap", "server", "phone", "unknown"];

/** Cœur / distribution / accès : un équipement par ligne, avec ce que le réseau PROUVE (liens, bundles, rôle FHRP). */
export function DevicesSection({ data }: { data: SiteTopology }) {
  const fhrpRole = new Map<string, string[]>();
  for (const g of data.fhrp) {
    const tag = `${g.protocol.toUpperCase()} ${g.interface}/${g.group}`;
    for (const [role, who] of [["actif", g.active], ["standby", g.standby]] as const) {
      if (who?.device) (fhrpRole.get(who.device) ?? fhrpRole.set(who.device, []).get(who.device)!).push(`${role} ${tag}`);
    }
    if (g.state === "configured_only") for (const c of g.configured_on) {
      (fhrpRole.get(c.device) ?? fhrpRole.set(c.device, []).get(c.device)!).push(`membre ${tag} (rôle inconnu)`);
    }
  }
  const pcs = new Map<string, string[]>();
  for (const p of data.port_channels) (pcs.get(p.device) ?? pcs.set(p.device, []).get(p.device)!).push(`${p.name} ${p.protocol ? p.protocol.toUpperCase() : "?"} ×${p.members.length}`);
  const unlinked = new Set(data.summary.unlinked_devices);
  const sorted = [...data.nodes].filter((n) => n.known).sort((a, b) => TIER_ORDER.indexOf(a.kind) - TIER_ORDER.indexOf(b.kind) || a.label.localeCompare(b.label));
  return (
    <Section id="equipements" title="Cœur · distribution · accès"
      hint="Rôle = inventaire (déclaré). Liens, bundles et rôle HSRP/VRRP = ce qui a été observé.">
      {sorted.length === 0 ? <Empty>Aucun équipement.</Empty> : (
        <div className="max-h-96 overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-card text-muted-foreground">
              <tr className="border-b border-border">
                <th className="px-3 py-2">Équipement</th><th className="px-3 py-2">Rôle (inventaire)</th>
                <th className="px-3 py-2 text-right">Liens</th><th className="px-3 py-2">Port-channels</th>
                <th className="px-3 py-2">HSRP / VRRP</th><th className="px-3 py-2 text-right">Conformité</th>
              </tr>
            </thead>
            <tbody>
              {sorted.map((n) => (
                <tr key={n.id} className="border-b border-border/50 align-top">
                  <td className="px-3 py-1.5">
                    <Link href={`/device/${encodeURIComponent(n.label)}`} className="inline-flex items-center gap-1.5 font-medium hover:underline">
                      <span className="inline-block size-2 rounded-full" style={{ background: statusColor(n) }} />
                      <DeviceIcon kind={n.kind} className="size-4" /> {n.label}
                    </Link>
                    <p className="text-[10.5px] text-muted-foreground">{n.ip ?? "—"}</p>
                  </td>
                  <td className="px-3 py-1.5">{n.role ?? <Unknown title="Aucun rôle renseigné dans l'inventaire">rôle absent</Unknown>}
                    <p className="text-[10.5px] text-muted-foreground">{KIND_LABEL[n.kind] ?? n.kind}</p></td>
                  <td className="px-3 py-1.5 text-right tabular-nums">
                    {unlinked.has(n.id) ? <Unknown title="Aucun voisin CDP/LLDP, MAC/ARP ni lien déclaré">aucun lien</Unknown> : n.degree ?? 0}
                  </td>
                  <td className="px-3 py-1.5">{pcs.get(n.id)?.join(" · ") ?? <span className="text-muted-foreground">—</span>}</td>
                  <td className="px-3 py-1.5">{fhrpRole.get(n.id)?.map((t) => <p key={t} className={t.includes("inconnu") ? "italic text-muted-foreground" : ""}>{t}</p>) ?? <span className="text-muted-foreground">—</span>}</td>
                  <td className="px-3 py-1.5 text-right"><ScorePill score={n.score} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Section>
  );
}

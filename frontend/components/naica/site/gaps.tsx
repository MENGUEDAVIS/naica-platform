import type { KnowledgeGap, SiteTopology } from "@/lib/api";
import { Section } from "./section";
import { cn } from "@/lib/utils";

const SCOPE: Record<KnowledgeGap["scope"], string> = {
  site: "Site", device: "Équipements", vlan: "VLAN", firewall: "Pare-feu", wan: "WAN",
  routing: "Routage", fhrp: "HSRP / VRRP", port_channel: "Port-channels",
};

/** Lacunes importantes (limitent une analyse) : visibles d'emblée. Ce ne sont PAS des alertes. */
export function ImportantGaps({ data }: { data: SiteTopology }) {
  const imp = data.knowledge_gaps.filter((g) => g.impact === "limits_analysis");
  if (imp.length === 0) return null;
  return (
    <Section id="lacunes-importantes" title="Lacunes d'infrastructure importantes"
      hint="Ce que NAICA ne sait pas et qui empêche une conclusion. Ce sont des lacunes de connaissance, pas des alertes d'exploitation.">
      <ul className="max-h-64 space-y-1 overflow-auto px-4 py-3 text-xs">
        {imp.map((g) => (
          <li key={g.id} className="flex gap-2"><span className="text-amber-500">◆</span><span>{g.message}</span>
            <span className="ml-auto shrink-0 text-muted-foreground">{SCOPE[g.scope]}</span></li>
        ))}
      </ul>
    </Section>
  );
}

/** Preuves manquantes (toutes) + explication du calcul de la couverture. */
export function MissingEvidence({ data }: { data: SiteTopology }) {
  const c = data.coverage;
  const byScope = new Map<string, KnowledgeGap[]>();
  for (const g of data.knowledge_gaps) (byScope.get(g.scope) ?? byScope.set(g.scope, []).get(g.scope)!).push(g);
  return (
    <Section id="lacunes" title="Preuves manquantes"
      hint={`${data.knowledge_gaps.length} lacune(s) — rangées par domaine. Ne créent aucune alerte.`}>
      <details open className="px-4 py-3 text-xs">
        <summary className="cursor-pointer select-none font-medium">
          {c.label} : {c.score != null ? `${c.score} %` : "non calculable"}
        </summary>
        <p className="mt-1 text-muted-foreground">{c.caveat}</p>
        <p className="mt-1 text-muted-foreground">{c.formula}</p>
        <table className="mt-2 w-full text-left">
          <thead className="text-muted-foreground"><tr><th className="py-1">Composante</th><th className="py-1 text-right">Poids</th><th className="py-1 text-right">Ratio</th><th className="py-1 pl-3">Base de calcul</th></tr></thead>
          <tbody>
            {c.components.map((k) => (
              <tr key={k.id} className={cn("border-t border-border/50", !k.applicable && "text-muted-foreground")}>
                <td className="py-1">{k.label}</td>
                <td className="py-1 text-right tabular-nums">{k.weight}</td>
                <td className="py-1 text-right tabular-nums">{k.applicable ? `${k.numerator}/${k.denominator}` : "sans objet"}</td>
                <td className="py-1 pl-3 text-muted-foreground">{k.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>
      <div className="space-y-3 border-t border-border px-4 py-3 text-xs">
        {[...byScope.entries()].map(([scope, gs]) => (
          <details key={scope} open={gs.some((g) => g.impact === "limits_analysis")}>
            <summary className="cursor-pointer select-none font-medium">{SCOPE[scope as KnowledgeGap["scope"]] ?? scope} <span className="font-normal text-muted-foreground">({gs.length})</span></summary>
            <ul className="mt-1 list-disc space-y-0.5 pl-5 text-muted-foreground">
              {gs.map((g) => <li key={g.id}>{g.message}</li>)}
            </ul>
          </details>
        ))}
        <p className="text-muted-foreground">
          Couverture : {data.summary.devices_with_config}/{data.summary.devices} configurations collectées ·{" "}
          {data.summary.devices_with_cdp} équipement(s) avec voisins CDP.
        </p>
      </div>
    </Section>
  );
}

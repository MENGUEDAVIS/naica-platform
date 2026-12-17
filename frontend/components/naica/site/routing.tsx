import type { EgressGroup, SiteTopology } from "@/lib/api";
import { EvidenceBadge } from "../topology/evidence";
import { Empty, Section, Unknown } from "./section";

function Chain({ g }: { g: EgressGroup }) {
  return (
    <li className="space-y-1 px-4 py-2.5">
      <p className="font-medium">
        {g.subnets.length > 3 ? `${g.subnets.slice(0, 3).join(", ")} … (+${g.subnets.length - 3})` : g.subnets.join(", ")}
        <span className="ml-2 font-normal text-muted-foreground" title={g.subnets.join(", ")}>depuis {g.from}</span>
      </p>
      <p className="flex flex-wrap items-center gap-1.5 text-muted-foreground">
        {g.steps.map((s, i) => (
          <span key={i} className="inline-flex items-center gap-1">
            {s.device}
            {s.next_hop ? <>→ <span className="font-mono">{s.next_hop}</span>{s.next_hop_owner ? <> ({s.next_hop_owner.device} {s.next_hop_owner.interface}) <EvidenceBadge evidence={s.next_hop_owner.evidence} /></> : <Unknown>propriétaire inconnu</Unknown>}</> : <Unknown>pas de route par défaut collectée</Unknown>}
            {i < g.steps.length - 1 && <span>›</span>}
          </span>
        ))}
        {g.exit.type === "firewall" && (
          <span>› <b className="text-foreground">{g.exit.device}</b> sort par {g.exit.interfaces.length ? g.exit.interfaces.map((e) => `${e.interface}${e.gateway ? ` (${e.gateway})` : ""}`).join(" / ") : <Unknown>routes du pare-feu inconnues</Unknown>}</span>
        )}
        {g.exit.type === "external" && <span>› <Unknown>sortie hors site non attribuée ({g.exit.next_hop})</Unknown></span>}
      </p>
    </li>
  );
}

/** Routage et passerelles : routes par défaut collectées + chaîne « par où sort ce sous-réseau ? » (non vérifiée). */
export function RoutingSection({ data }: { data: SiteTopology }) {
  const r = data.routing;
  return (
    <Section id="routage" title="Routage &amp; passerelles"
      hint="Chaîne construite à partir des routes par défaut collectées — explication, pas vérification formelle du chemin réel (OSPF/BGP non simulés).">
      {r.devices.length === 0 ? <Empty>Aucun équipement L3 avec configuration collectée.</Empty> : (
        <>
          <div className="px-4 py-3 text-xs">
            <p className="mb-1 font-medium">Routes par défaut par équipement L3</p>
            <ul className="space-y-0.5 text-muted-foreground">
              {r.devices.map((d) => (
                <li key={d.device}>
                  <span className="text-foreground">{d.device}</span> →{" "}
                  {d.defaults.length ? d.defaults.map((h) => h.ip ?? h.interface ?? "?").join(", ") : <Unknown>aucune route par défaut collectée</Unknown>}{" "}
                  {d.defaults.length > 0 && <EvidenceBadge evidence={d.default_evidence} />}
                  <span className="ml-2">{d.has_route_table ? `${d.route_count} route(s)` : "table de routage non collectée"}
                    {d.dynamic_protocols_in_config.length ? ` · config ${d.dynamic_protocols_in_config.join("/").toUpperCase()}` : ""}</span>
                </li>
              ))}
            </ul>
          </div>
          <div className="border-t border-border">
            <p className="px-4 pt-3 text-xs font-medium">Par où sort chaque sous-réseau ?</p>
            {r.egress.length === 0 ? <Empty>Aucun sous-réseau d&apos;hôtes avec propriétaire L3 connu.</Empty> : (
              <ul className="divide-y divide-border/50 text-xs">{r.egress.map((g, i) => <Chain key={i} g={g} />)}</ul>
            )}
            <p className="px-4 pb-3 text-[11px] text-muted-foreground">Méthode : chaîne de routes par défaut collectées — non vérifiée.</p>
          </div>
        </>
      )}
    </Section>
  );
}

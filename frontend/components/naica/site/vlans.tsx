"use client";

import { Fragment, useState } from "react";
import { ChevronRight } from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import type { SiteGateway, SiteTopology, SiteVlan, VlanDetail } from "@/lib/api";
import { EvidenceBadge, evidenceSummary } from "../topology/evidence";
import { Empty, Section, Unknown } from "./section";
import { cn } from "@/lib/utils";

const TYPE_LABEL: Record<SiteGateway["type"], string> = { hsrp: "HSRP", vrrp: "VRRP", svi: "SVI", firewall: "Pare-feu" };

function Operational({ g }: { g: SiteGateway }) {
  const op = g.operational;
  if (!op) return null;
  if (op.state === "conflict" || op.active?.conflict) {
    return <p className="text-red-500" title={evidenceSummary(op.evidence)}>⚠ observations contradictoires — actif non établi</p>;
  }
  if (op.state === "unknown" || !op.active) {
    return (
      <p>
        <Unknown title={evidenceSummary(op.evidence)}>actif inconnu</Unknown>{" "}
        <span className="text-muted-foreground">(état HSRP/VRRP non collecté — la configuration seule ne le dit pas)</span>
      </p>
    );
  }
  const who = (x: { device?: string | null; ip?: string | null } | null) => x?.device ?? x?.ip ?? "?";
  return (
    <p title={evidenceSummary(op.evidence)}>
      actif <b>{who(op.active)}</b>{op.standby ? <> · standby {who(op.standby)}</> : null}{" "}
      <EvidenceBadge evidence={op.evidence} />
    </p>
  );
}

function GatewayCell({ v }: { v: SiteVlan }) {
  const g = v.gateway;
  if (!g) return <Unknown>inconnue</Unknown>;
  return (
    <div className="space-y-0.5">
      <p className="flex flex-wrap items-center gap-1">
        <span className="font-mono">{g.ip}</span>
        <span className="rounded bg-muted px-1 text-[10px] font-semibold uppercase">{TYPE_LABEL[g.type]}</span>
        <EvidenceBadge evidence={g.evidence} />
      </p>
      <p className="text-muted-foreground">{g.owners.join(" / ")}{g.interface ? ` (${g.interface})` : ""}</p>
      <Operational g={g} />
      {v.gateways_other.length > 0 && <p className="text-amber-700 dark:text-amber-400">+ {v.gateways_other.length} autre(s) passerelle(s) possible(s)</p>}
    </div>
  );
}

function VlanRow({ v, site, open, onToggle }: { v: SiteVlan; site: string; open: boolean; onToggle: () => void }) {
  return (
    <Fragment>
      <tr className="cursor-pointer border-b border-border/50 align-top hover:bg-muted/30" onClick={onToggle}>
        <td className="px-3 py-2 font-medium tabular-nums">
          <ChevronRight className={cn("mr-1 inline size-3 transition-transform", open && "rotate-90")} />{v.id}
        </td>
        <td className="px-3 py-2">
          {v.name ?? <Unknown>sans nom</Unknown>}
          {v.name_consistency === "conflict" && v.names && (
            <p className="text-amber-500" title={Object.entries(v.names).map(([n, c]) => `${n} (${c})`).join(", ")}>⚠ noms en conflit : {Object.keys(v.names).join(" / ")}</p>
          )}
        </td>
        <td className="px-3 py-2 text-muted-foreground" title={[...v.defined_on, ...v.observed_on].join(", ")}>
          {v.defined_on.length} défini · {v.carried_count} porté
          {v.observed_on.length > 0 && <span className="block text-amber-700 dark:text-amber-400">vu aussi sur {v.observed_on.length} sans définition</span>}
          <span className="block">{v.access_port_total} port(s) d&apos;accès · {v.trunk_count} trunk(s)</span>
        </td>
        <td className="px-3 py-2">
          {v.subnets.length ? (
            <span className="font-mono">
              {v.subnets.join(", ")}
              {v.secondary_subnets.length > 0 && <span className="text-muted-foreground"> (+{v.secondary_subnets.join(", ")})</span>}
            </span>
          ) : (
            <span title={evidenceSummary(v.subnet_evidence)}>
              <Unknown>sous-réseau inconnu</Unknown>
              {v.observed_on.length + v.defined_on.length > 0 && <span className="block text-muted-foreground">vu sur {[...v.defined_on, ...v.observed_on].slice(0, 3).join(", ")}{v.defined_on.length + v.observed_on.length > 3 ? "…" : ""}</span>}
            </span>
          )}
          {v.subnet_conflict && <p className="text-red-500">⚠ plusieurs sous-réseaux actifs</p>}
        </td>
        <td className="px-3 py-2"><GatewayCell v={v} /></td>
        <td className="px-3 py-2">
          {v.firewall ? (
            <span title={evidenceSummary(v.firewall.evidence)}>
              {v.firewall.device} {v.firewall.interface}{" "}
              <span className="text-muted-foreground">{v.firewall.relation === "gateway" ? "(passerelle)" : "(même sous-réseau)"}</span>{" "}
              <EvidenceBadge evidence={v.firewall.evidence} />
            </span>
          ) : <span className="text-muted-foreground">—</span>}
        </td>
        <td className="px-3 py-2 text-right tabular-nums" title="Adresses MAC distinctes vues dynamiquement dans ce VLAN">{v.hosts_observed || "—"}</td>
      </tr>
      {open && (
        <tr className="border-b border-border bg-muted/20">
          <td colSpan={7} className="px-4 py-3"><VlanDetailPanel site={site} vlan={v.id} /></td>
        </tr>
      )}
    </Fragment>
  );
}

function VlanDetailPanel({ site, vlan }: { site: string; vlan: string }) {
  const { data, error } = useApiGet<VlanDetail>(`/api/v1/sites/${encodeURIComponent(site)}/vlans/${encodeURIComponent(vlan)}`);
  if (error) return <p className="text-xs text-red-500">Détail indisponible ({error})</p>;
  if (!data) return <p className="text-xs text-muted-foreground">Chargement du détail…</p>;
  const ports = Object.entries(data.access_ports);
  return (
    <div className="grid gap-4 text-xs md:grid-cols-2">
      <div className="space-y-2">
        <p className="font-medium">Sources du sous-réseau</p>
        {data.subnet_sources.length === 0 ? <p><Unknown>aucune interface L3 vue pour ce VLAN</Unknown></p> : (
          <ul className="space-y-0.5">
            {data.subnet_sources.map((s, i) => (
              <li key={i}>
                <span className="font-mono">{s.cidr}</span> · {s.via === "svi" ? "SVI" : "FortiGate"} {s.device} {s.interface} ({s.ip})
                {s.secondary ? " · secondaire" : ""}{s.shutdown ? " · shutdown" : ""} <EvidenceBadge evidence={s.evidence} />
              </li>
            ))}
          </ul>
        )}
        {data.fhrp.length > 0 && (
          <>
            <p className="pt-1 font-medium">HSRP / VRRP</p>
            <ul className="space-y-1">
              {data.fhrp.map((g) => (
                <li key={`${g.protocol}${g.group}`}>
                  {g.protocol.toUpperCase()} groupe {g.group} · VIP {g.virtual_ip ?? "?"} · membres {g.configured_on.map((c) => `${c.device}${c.priority != null ? ` (prio ${c.priority}${c.preempt ? ", preempt" : ""})` : ""}`).join(", ")}
                  {g.observations.length === 0 ? <span className="block"><Unknown>aucune observation show standby/vrrp</Unknown></span> : (
                    <span className="block text-muted-foreground">
                      {g.observations.map((o) => `${o.device}: ${o.local_state}${o.priority != null ? ` prio ${o.priority}` : ""} (${o.observed_at ?? "?"})`).join(" · ")}
                    </span>
                  )}
                </li>
              ))}
            </ul>
          </>
        )}
      </div>
      <div className="space-y-2">
        <p className="font-medium">Ports d&apos;accès ({ports.reduce((n, [, p]) => n + p.length, 0)}) et trunks ({data.trunk_ports.length})</p>
        {ports.length === 0 ? <p className="text-muted-foreground">Aucun port d&apos;accès listé par show vlan.</p> : (
          <ul className="space-y-0.5 text-muted-foreground">
            {ports.map(([h, p]) => <li key={h}><span className="text-foreground">{h}</span> : {p.slice(0, 12).join(", ")}{p.length > 12 ? ` … (+${p.length - 12})` : ""}</li>)}
          </ul>
        )}
        {data.trunk_ports.length > 0 && <p className="text-muted-foreground">Trunks : {data.trunk_ports.map((t) => `${t.device} ${t.port}`).join(", ")}</p>}
      </div>
      <div className="md:col-span-2">
        <p className="mb-1 font-medium">Endpoints observés ({data.endpoints_total}{data.endpoints_total > data.endpoints.length ? `, ${data.endpoints.length} affichés` : ""})</p>
        {data.endpoints.length === 0 ? <p className="text-muted-foreground">Aucun endpoint dynamique vu dans ce VLAN.</p> : (
          <div className="max-h-48 overflow-auto rounded-md border border-border">
            <table className="w-full text-left">
              <thead className="sticky top-0 bg-muted/60 text-muted-foreground"><tr><th className="px-2 py-1">MAC</th><th className="px-2 py-1">IP</th><th className="px-2 py-1">Équipement · port</th><th className="px-2 py-1">Preuve</th></tr></thead>
              <tbody>
                {data.endpoints.map((e) => (
                  <tr key={e.mac} className="border-t border-border/50">
                    <td className="px-2 py-1 font-mono">{e.mac}</td>
                    <td className="px-2 py-1 font-mono">{e.ip ?? <Unknown>IP inconnue</Unknown>}</td>
                    <td className="px-2 py-1">{e.device} {e.port}</td>
                    <td className="px-2 py-1"><EvidenceBadge evidence={e.evidence} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

/** VLAN → nom → commutateurs → ports → sous-réseau → passerelle → propriétaire → état HSRP/VRRP → pare-feu → endpoints. */
export function VlanSection({ data }: { data: SiteTopology }) {
  const [open, setOpen] = useState<string | null>(null);
  const unresolved = data.vlans.filter((v) => v.status === "unresolved").length;
  return (
    <Section id="vlans" title="VLAN &amp; sous-réseaux"
      hint="VLAN : show vlan · sous-réseau : interface L3 (Cisco running-config ou FortiGate API), jamais un /24 supposé · cliquez une ligne pour le détail."
      right={<span className="text-[11px] text-muted-foreground">{data.vlans.length} VLAN · {unresolved} sans sous-réseau ni passerelle</span>}>
      {data.vlans.length === 0 ? <Empty>Aucun VLAN collecté sur ce site.</Empty> : (
        <div className="max-h-[32rem] overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 z-10 bg-card text-muted-foreground">
              <tr className="border-b border-border">
                <th className="px-3 py-2">VLAN</th><th className="px-3 py-2">Nom</th><th className="px-3 py-2">Commutateurs · ports</th>
                <th className="px-3 py-2">Sous-réseau</th><th className="px-3 py-2">Passerelle · propriétaire · état</th>
                <th className="px-3 py-2">Pare-feu</th><th className="px-3 py-2 text-right">Hôtes</th>
              </tr>
            </thead>
            <tbody>
              {data.vlans.map((v) => <VlanRow key={v.id} v={v} site={data.site} open={open === v.id} onToggle={() => setOpen(open === v.id ? null : v.id)} />)}
            </tbody>
          </table>
        </div>
      )}
    </Section>
  );
}

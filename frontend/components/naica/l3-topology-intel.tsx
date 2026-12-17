"use client";

import { useMemo, useState } from "react";
import {
  Route,
  ShieldAlert,
  ShieldCheck,
  Layers,
  GitBranch,
  Search,
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
} from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import {
  type L3TopologyIntelResponse,
  type L3RoutingPeer,
  type L3VrfVdomDomain,
  type L3NextHopResolution,
} from "@/lib/api";
import { KpiCard } from "./kpi-card";
import { DataTable, type Column } from "./data-table";
import { Input } from "@/components/ui/input";
import { Loading, ErrorBox } from "./bits";
import { cn } from "@/lib/utils";

type L3Tab = "peers" | "intervlan" | "vrf" | "nexthops";

function postureStyle(posture: string) {
  switch (posture) {
    case "STRICT":
      return {
        label: "Stricte",
        cls: "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400",
      };
    case "WARNING":
      return {
        label: "À revoir",
        cls: "border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400",
      };
    case "PERMISSIVE_RISK":
      return {
        label: "Permissive",
        cls: "border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400",
      };
    default:
      return {
        label: "Inconnue (non collecté)",
        cls: "border-border bg-muted text-muted-foreground",
      };
  }
}

export function L3TopologyIntel({ selectedSite }: { selectedSite?: string | null }) {
  const { data, error } = useApiGet<L3TopologyIntelResponse>("/api/v1/topology/l3-intel");
  const [tab, setTab] = useState<L3Tab>("peers");
  const [q, setQ] = useState("");

  const filteredPeers = useMemo(() => {
    if (!data?.routing_peers) return [];
    const query = q.trim().toLowerCase();
    return data.routing_peers.filter((p) => {
      if (selectedSite && p.site.toLowerCase() !== selectedSite.toLowerCase()) return false;
      if (!query) return true;
      return [p.device, p.site, p.peer_ip, p.egress_interface, p.protocol, p.remote_as]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(query));
    });
  }, [data?.routing_peers, selectedSite, q]);

  const filteredMatrices = useMemo(() => {
    if (!data?.intervlan_matrices) return [];
    return data.intervlan_matrices.filter(
      (m) => !selectedSite || m.site.toLowerCase() === selectedSite.toLowerCase()
    );
  }, [data?.intervlan_matrices, selectedSite]);

  const filteredVrfs = useMemo(() => {
    if (!data?.vrf_vdom_domains) return [];
    return data.vrf_vdom_domains.filter(
      (v) => !selectedSite || v.site.toLowerCase() === selectedSite.toLowerCase()
    );
  }, [data?.vrf_vdom_domains, selectedSite]);

  const filteredNextHops = useMemo(() => {
    if (!data?.nexthop_resolutions) return [];
    const query = q.trim().toLowerCase();
    return data.nexthop_resolutions.filter((n) => {
      if (selectedSite && n.site.toLowerCase() !== selectedSite.toLowerCase()) return false;
      if (!query) return true;
      return [n.site, n.source_device, n.nexthop_ip, n.egress_interface, n.resolved_switch, n.vendor]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(query));
    });
  }, [data?.nexthop_resolutions, selectedSite, q]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  const { summary } = data;

  const PEER_COLS: Column<L3RoutingPeer>[] = [
    {
      key: "site",
      header: "Site / Équipement",
      sortValue: (p) => `${p.site}-${p.device}`,
      csv: (p) => `${p.site} (${p.device})`,
      render: (p) => (
        <div className="flex flex-col">
          <span className="text-xs font-semibold text-foreground">{p.site}</span>
          <span className="font-mono text-[11px] text-muted-foreground">{p.device}</span>
        </div>
      ),
    },
    {
      key: "protocol",
      header: "Protocole",
      sortValue: (p) => p.protocol,
      csv: (p) => p.protocol,
      render: (p) => (
        <span className="rounded bg-indigo-500/10 px-2 py-0.5 font-mono text-xs font-semibold text-indigo-600 dark:text-indigo-400">
          {p.protocol}
        </span>
      ),
    },
    {
      key: "peer",
      header: "Voisin (Peer IP)",
      sortValue: (p) => p.peer_ip,
      csv: (p) => p.peer_ip,
      render: (p) => (
        <div className="flex flex-col">
          <span className="font-mono text-xs font-semibold text-foreground">{p.peer_ip}</span>
          <span className="text-[11px] text-muted-foreground">{p.remote_as}</span>
        </div>
      ),
    },
    {
      key: "egress",
      header: "Interface / Tunnel",
      sortValue: (p) => p.egress_interface,
      csv: (p) => p.egress_interface,
      render: (p) => <span className="font-mono text-xs">{p.egress_interface}</span>,
    },
    {
      key: "prefixes",
      header: "Préfixes appris",
      sortValue: (p) => p.prefixes_received,
      csv: (p) => String(p.prefixes_received),
      render: (p) => (
        <span className="font-mono text-xs font-bold text-foreground">
          {p.prefixes_received}
        </span>
      ),
    },
    {
      key: "state",
      header: "État session",
      sortValue: (p) => p.session_state,
      csv: (p) => p.session_state,
      render: (p) => (
        <span
          title={p.session_state}
          className={cn(
            "rounded px-2 py-0.5 text-[11px] font-semibold",
            p.session_state === "Established" || p.session_state === "ACTIVE_IN_RIB" || p.session_state.startsWith("FULL")
              ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
              : "bg-amber-500/15 text-amber-600 dark:text-amber-400"
          )}
        >
          {p.session_state === "ACTIVE_IN_RIB" ? "Actif (RIB)" : p.session_state}
        </span>
      ),
    },
    {
      key: "evidence",
      header: "Source",
      sortValue: (p) => p.evidence_state,
      csv: (p) => p.evidence_state,
      render: (p) => (
        <span className="font-mono text-[10px] uppercase text-muted-foreground">
          {p.evidence_state}
        </span>
      ),
    },
  ];

  const VRF_COLS: Column<L3VrfVdomDomain>[] = [
    {
      key: "site",
      header: "Site / Équipement",
      sortValue: (v) => `${v.site}-${v.device}`,
      csv: (v) => `${v.site} (${v.device})`,
      render: (v) => (
        <div className="flex flex-col">
          <span className="text-xs font-semibold">{v.site}</span>
          <span className="font-mono text-[11px] text-muted-foreground">{v.device}</span>
        </div>
      ),
    },
    {
      key: "kind",
      header: "Type",
      sortValue: (v) => v.kind,
      csv: (v) => v.kind,
      render: (v) => (
        <span className="rounded bg-muted px-2 py-0.5 font-mono text-xs font-semibold">
          {v.kind}
        </span>
      ),
    },
    {
      key: "domain",
      header: "Nom VRF / VDOM",
      sortValue: (v) => v.domain_name,
      csv: (v) => v.domain_name,
      render: (v) => <span className="font-mono text-xs font-bold">{v.domain_name}</span>,
    },
    {
      key: "counts",
      header: "Interfaces / Sous-réseaux / Routes",
      sortValue: (v) => v.routes_count,
      csv: (v) => `${v.interfaces_count} itf / ${v.subnets_count} subnets / ${v.routes_count} routes`,
      render: (v) => (
        <span className="font-mono text-xs text-muted-foreground">
          {v.interfaces_count} itf · {v.subnets_count} préfixes · {v.routes_count} routes
        </span>
      ),
    },
    {
      key: "sample",
      header: "Interfaces rattachées",
      sortValue: (v) => v.sample_interfaces.join(","),
      csv: (v) => v.sample_interfaces.join(" ; "),
      render: (v) => (
        <span className="font-mono text-[11px] text-muted-foreground">
          {v.sample_interfaces.join(", ")}
        </span>
      ),
    },
  ];

  const NH_COLS: Column<L3NextHopResolution>[] = [
    {
      key: "site",
      header: "Site / Routeur",
      sortValue: (n) => `${n.site}-${n.source_device}`,
      csv: (n) => `${n.site} (${n.source_device})`,
      render: (n) => (
        <div className="flex flex-col">
          <span className="text-xs font-semibold">{n.site}</span>
          <span className="font-mono text-[11px] text-muted-foreground">{n.source_device}</span>
        </div>
      ),
    },
    {
      key: "nexthop",
      header: "Next-Hop IP",
      sortValue: (n) => n.nexthop_ip,
      csv: (n) => n.nexthop_ip,
      render: (n) => (
        <div className="flex flex-col">
          <span className="font-mono text-xs font-bold">{n.nexthop_ip}</span>
          <span className="font-mono text-[10px] text-muted-foreground">
            {n.protocol} · ex: {n.sample_prefix}
          </span>
        </div>
      ),
    },
    {
      key: "egress",
      header: "Interface de sortie",
      sortValue: (n) => n.egress_interface,
      csv: (n) => n.egress_interface,
      render: (n) => <span className="font-mono text-xs">{n.egress_interface}</span>,
    },
    {
      key: "resolved",
      header: "Résolution physique (switch · port · MAC)",
      sortValue: (n) => n.resolved_switch,
      csv: (n) => `${n.resolved_switch} ${n.resolved_port} ${n.mac}`,
      render: (n) => (
        <div className="flex flex-col font-mono text-xs">
          <span className="font-medium text-foreground">
            {n.resolved_switch} · {n.resolved_port}
          </span>
          <span className="text-[11px] text-muted-foreground">
            {n.vendor} {n.mac !== "—" ? `(${n.mac})` : ""}
          </span>
        </div>
      ),
    },
    {
      key: "status",
      header: "Résolution",
      sortValue: (n) => n.resolution_status,
      csv: (n) => n.resolution_status,
      render: (n) => (
        <span
          title={n.resolution_status}
          className={cn(
            "rounded px-2 py-0.5 text-[11px] font-semibold",
            n.resolution_status === "RESOLVED_L2"
              ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
              : n.resolution_status === "EXTERNAL_ISP_PEER"
              ? "bg-blue-500/15 text-blue-600 dark:text-blue-400"
              : "bg-muted text-muted-foreground"
          )}
        >
          {n.resolution_status === "RESOLVED_L2"
            ? "Résolu L2"
            : n.resolution_status === "EXTERNAL_ISP_PEER"
            ? "Pair WAN / opérateur"
            : "Non résolu"}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      {/* KPI Cards */}
      <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
        <KpiCard
          title="Adjacences BGP / OSPF"
          value={summary.routing_peers_total}
          icon={GitBranch}
          hint={`${summary.bgp_peers_count} BGP · ${summary.ospf_peers_count} OSPF`}
        />
        <KpiCard
          title="Préfixes BGP appris"
          value={summary.total_bgp_prefixes_learned}
          icon={Route}
          hint="Confirmés dans la RIB"
        />
        <KpiCard
          title="Domaines VRF / VDOM"
          value={summary.vrf_vdom_domains_count}
          icon={Layers}
          hint="Isolation L3 observée"
        />
        <KpiCard
          title="Sites inter-VLAN à risque"
          value={summary.intervlan_permissive_sites}
          icon={summary.intervlan_permissive_sites > 0 ? ShieldAlert : ShieldCheck}
          tone={summary.intervlan_permissive_sites > 0 ? "warning" : "success"}
          hint="Règles ANY→ANY détectées"
        />
        <KpiCard
          title="Next-hops résolus"
          value={`${summary.nexthops_resolved}/${summary.nexthops_total}`}
          icon={CheckCircle2}
          hint="Corrélation L3 ↔ L2 / opérateur"
        />
      </div>

      {/* Sub-tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-border pb-3">
        {(
          [
            ["peers", "Adjacences BGP / OSPF", filteredPeers.length],
            ["intervlan", "Matrice de sécurité inter-VLAN", filteredMatrices.length],
            ["vrf", "Cloisonnement VRF / VDOM", filteredVrfs.length],
            ["nexthops", "Rattachement physique des next-hops", filteredNextHops.length],
          ] as [L3Tab, string, number][]
        ).map(([id, label, count]) => (
          <button
            key={id}
            onClick={() => setTab(id)}
            className={cn(
              "inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-semibold transition-all",
              tab === id
                ? "bg-primary text-primary-foreground shadow-sm"
                : "bg-muted/40 text-muted-foreground hover:bg-muted hover:text-foreground"
            )}
          >
            <span>{label}</span>
            <span className="rounded-full bg-background/20 px-1.5 text-[10px]">{count}</span>
          </button>
        ))}
      </div>

      {/* TAB 1 : BGP / OSPF PEERS */}
      {tab === "peers" && (
        <div className="space-y-4">
          <div className="relative max-w-md">
            <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder="Rechercher par site, voisin IP, tunnel, protocole…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              className="h-9 pl-9 text-xs"
            />
          </div>
          <DataTable<L3RoutingPeer>
            columns={PEER_COLS}
            rows={filteredPeers}
            rowKey={(p, i) => `${p.device}-${p.peer_ip}-${p.egress_interface}-${i}`}
            pageSize={15}
            csvName="naica_l3_routing_peers"
          />
        </div>
      )}

      {/* TAB 2 : INTER-VLAN SECURITY MATRIX */}
      {tab === "intervlan" && (
        <div className="grid gap-4 md:grid-cols-2">
          {filteredMatrices.map((m) => {
            const ps = postureStyle(m.segmentation_posture);
            return (
              <div
                key={`${m.site}-${m.firewall}`}
                className="rounded-xl border border-border bg-card p-4 shadow-sm space-y-3"
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h4 className="text-sm font-bold text-foreground">{m.site}</h4>
                    <p className="font-mono text-xs text-muted-foreground">
                      {m.firewall} · {m.zones_count} zone(s) L3 · {m.policy_summary.total} politiques
                    </p>
                  </div>
                  <span title={m.segmentation_posture} className={cn("rounded-md border px-2 py-0.5 text-[11px] font-semibold", ps.cls)}>
                    {ps.label}
                  </span>
                </div>

                <div className="grid grid-cols-4 gap-2 rounded-lg bg-muted/30 p-2 text-center text-xs">
                  <div>
                    <div className="font-mono font-bold text-foreground">{m.policy_summary.accept}</div>
                    <div className="text-[10px] text-muted-foreground">Accept</div>
                  </div>
                  <div>
                    <div className="font-mono font-bold text-foreground">{m.policy_summary.deny}</div>
                    <div className="text-[10px] text-muted-foreground">Deny</div>
                  </div>
                  <div>
                    <div className={cn("font-mono font-bold", m.policy_summary.all_to_all > 0 ? "text-red-500" : "text-foreground")}>
                      {m.policy_summary.all_to_all}
                    </div>
                    <div className="text-[10px] text-muted-foreground">ANY→ANY</div>
                  </div>
                  <div>
                    <div className={cn("font-mono font-bold", m.policy_summary.service_any > 5 ? "text-amber-500" : "text-foreground")}>
                      {m.policy_summary.service_any}
                    </div>
                    <div className="text-[10px] text-muted-foreground">Svc=ALL</div>
                  </div>
                </div>

                <p className="text-xs text-muted-foreground">{m.risk_note}</p>

                {m.zones.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {m.zones.slice(0, 10).map((z, zi) => (
                      <span
                        key={zi}
                        className="rounded border border-border bg-background px-2 py-0.5 font-mono text-[10px]"
                        title={`${z.tier} (${z.cidr})`}
                      >
                        {z.interface} · {z.cidr}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* TAB 3 : VRF / VDOM */}
      {tab === "vrf" && (
        <DataTable<L3VrfVdomDomain>
          columns={VRF_COLS}
          rows={filteredVrfs}
          rowKey={(v, i) => `${v.device}-${v.domain_name}-${i}`}
          pageSize={15}
          csvName="naica_l3_vrf_vdom"
        />
      )}

      {/* TAB 4 : NEXT-HOP RESOLUTION */}
      {tab === "nexthops" && (
        <div className="space-y-4">
          <div className="relative max-w-md">
            <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder="Rechercher un Next-Hop IP, switch, interface, site…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              className="h-9 pl-9 text-xs"
            />
          </div>
          <DataTable<L3NextHopResolution>
            columns={NH_COLS}
            rows={filteredNextHops}
            rowKey={(n, i) => `${n.source_device}-${n.nexthop_ip}-${n.egress_interface}-${i}`}
            pageSize={15}
            csvName="naica_l3_nexthops"
          />
        </div>
      )}
    </div>
  );
}

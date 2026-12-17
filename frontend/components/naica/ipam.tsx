"use client";

import { Fragment, useMemo, useState } from "react";
import Link from "next/link";
import {
  Search,
  Network,
  Boxes,
  Layers,
  AlertTriangle,
  MapPin,
  CheckCircle2,
  Gauge,
  Filter,
  X,
  ChevronDown,
  ChevronRight,
  ArrowRight,
} from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import { type IpamResponse, type IpamHost, type SubnetDetail } from "@/lib/api";
import { KpiCard } from "./kpi-card";
import { DataTable, type Column } from "./data-table";
import { Input } from "@/components/ui/input";
import { Loading, ErrorBox } from "./bits";
import { cn } from "@/lib/utils";
import { DhcpTracker } from "./dhcp-tracker";

function typeStyle(t: string): string {
  switch (t) {
    case "Point d'accès":
      return "border-sky-500/30 bg-sky-500/10 text-sky-600 dark:text-sky-400";
    case "Copieur/Imprimante":
      return "border-violet-500/30 bg-violet-500/10 text-violet-600 dark:text-violet-400";
    case "Téléphone IP":
      return "border-teal-500/30 bg-teal-500/10 text-teal-600 dark:text-teal-400";
    case "Caméra":
      return "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400";
    case "Serveur":
      return "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400";
    case "Poste":
      return "border-blue-500/30 bg-blue-500/10 text-blue-600 dark:text-blue-400";
    case "Pare-feu":
      return "border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400";
    case "Réseau":
      return "border-indigo-500/30 bg-indigo-500/10 text-indigo-600 dark:text-indigo-400";
    default:
      return "border-border bg-muted text-muted-foreground";
  }
}

const COLUMNS: Column<IpamHost>[] = [
  {
    key: "ip",
    header: "Adresse IP",
    sortValue: (h) => h.ip ?? "",
    csv: (h) => h.ip ?? "",
    render: (h) => (
      <span className="font-mono font-medium text-foreground">
        {h.ip ?? <span className="text-muted-foreground/50">—</span>}
      </span>
    ),
  },
  {
    key: "site",
    header: "Site",
    sortValue: (h) => h.site ?? "",
    csv: (h) => h.site ?? "",
    render: (h) =>
      h.site ? (
        <span className="inline-flex items-center gap-1 rounded-md border border-border bg-muted/40 px-2 py-0.5 text-xs font-medium">
          <MapPin className="size-3 text-muted-foreground" />
          {h.site}
        </span>
      ) : (
        <span className="text-xs text-muted-foreground">—</span>
      ),
  },
  {
    key: "mac",
    header: "Adresse MAC",
    sortValue: (h) => h.mac ?? "",
    csv: (h) => h.mac ?? "",
    render: (h) => (
      <span className="font-mono text-xs text-muted-foreground">
        {h.mac ?? "—"}
      </span>
    ),
  },
  {
    key: "vlan",
    header: "VLAN",
    sortValue: (h) => h.vlan ?? "",
    csv: (h) => h.vlan ?? "",
    render: (h) =>
      h.vlan ? (
        <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs font-medium">
          VLAN {h.vlan}
        </span>
      ) : (
        <span className="text-xs text-muted-foreground">—</span>
      ),
  },
  {
    key: "loc",
    header: "Équipement · Localisation",
    sortValue: (h) => h.name ?? h.device,
    csv: (h) => `${h.name ? h.name + " @ " : ""}${h.device}${h.port ? " " + h.port : ""}`,
    render: (h) => (
      <div className="leading-tight">
        {h.name && <div className="font-medium text-foreground">{h.name}</div>}
        <div className="flex items-center gap-1 text-xs text-muted-foreground">
          <Link
            href={`/device/${encodeURIComponent(h.device)}`}
            className="hover:text-primary hover:underline"
          >
            {h.device}
          </Link>
          {h.port && <span className="font-mono">· {h.port}</span>}
        </div>
      </div>
    ),
  },
  {
    key: "type",
    header: "Type",
    sortValue: (h) => h.type,
    csv: (h) => h.type,
    render: (h) => (
      <span className={cn("rounded-md border px-2 py-0.5 text-[11px] font-medium", typeStyle(h.type))}>
        {h.type}
      </span>
    ),
  },
  {
    key: "vendor",
    header: "Constructeur",
    sortValue: (h) => h.vendor_short ?? h.vendor ?? "",
    csv: (h) => h.vendor ?? "",
    render: (h) => (
      <span className="text-xs text-muted-foreground" title={h.vendor ?? undefined}>
        {h.vendor_short ?? (h.port_desc ? h.port_desc.replace(/"/g, "") : "—")}
      </span>
    ),
  },
];

type View = "sous-reseaux" | "hotes" | "anomalies" | "dhcp";

export function IpamContent() {
  const { data, error } = useApiGet<IpamResponse>("/api/v1/ipam");
  const [view, setView] = useState<View>("sous-reseaux");
  const [selectedSite, setSelectedSite] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [subnet, setSubnet] = useState<string | null>(null);
  const [typeF, setTypeF] = useState<string | null>(null);

  const availableSites = useMemo(() => {
    if (!data) return [];
    if (data.sites && data.sites.length > 0) return data.sites;
    const s = new Set<string>();
    data.hosts.forEach((h) => {
      if (h.site) s.add(h.site);
    });
    return Array.from(s).sort();
  }, [data]);

  const filteredSubnets = useMemo(() => {
    if (!data) return [];
    const list = !selectedSite
      ? data.subnets_detail
      : data.subnets_detail.filter((s) => s.sites && s.sites.includes(selectedSite));
    // Tri par taux d'utilisation décroissant pour repérer les sous-réseaux saturés en premier
    return [...list].sort((a, b) => b.occupancy - a.occupancy || a.cidr.localeCompare(b.cidr));
  }, [data, selectedSite]);

  const filteredHosts = useMemo(() => {
    if (!data) return [];
    const query = q.trim().toLowerCase();
    return data.hosts.filter((h) => {
      if (selectedSite && h.site !== selectedSite) return false;
      if (typeF && h.type !== typeF) return false;
      if (subnet && !h.ip?.startsWith(subnet.replace(".0/24", "."))) return false;
      if (!query) return true;
      return [
        h.ip,
        h.mac,
        h.device,
        h.port,
        h.site,
        h.vlan,
        h.vendor,
        h.port_desc,
        h.type,
        h.name,
      ]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(query));
    });
  }, [data, selectedSite, typeF, subnet, q]);

  const filteredAnomalies = useMemo(() => {
    if (!data) return null;
    if (!selectedSite) return data.anomalies;
    const matchingCidrs = new Set(filteredSubnets.map((s) => s.cidr));
    const noGw = data.anomalies.subnets_no_gateway.filter((c) => matchingCidrs.has(c));
    const multiVlan = data.anomalies.subnets_multi_vlan.filter((s) => matchingCidrs.has(s.cidr));
    return {
      ...data.anomalies,
      subnets_no_gateway: noGw,
      subnets_multi_vlan: multiVlan,
      total:
        data.anomalies.duplicate_ips.length +
        data.anomalies.mac_multi_port.length +
        noGw.length +
        multiVlan.length,
    };
  }, [data, selectedSite, filteredSubnets]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  function openSubnetHosts(cidr: string) {
    setSubnet(cidr);
    setView("hotes");
  }

  const avgOccupancy =
    filteredSubnets.length > 0
      ? Math.round(
          filteredSubnets.reduce((acc, s) => acc + s.occupancy, 0) /
            filteredSubnets.length
        )
      : 0;

  return (
    <div className="h-full w-full overflow-y-auto p-4 space-y-4">
      <div className="mx-auto max-w-7xl space-y-4">
        {/* En-tête compacte — adressage séparé du routage */}
        <div className="rounded-xl border border-border bg-card p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h1 className="text-lg font-bold tracking-tight text-foreground">
                Plan d&apos;Adressage IPAM
              </h1>
              <p className="text-xs text-muted-foreground">
                Sous-réseaux /24, adresses observées, baux DHCP et conflits ARP — le routage L3/BGP est dans{" "}
                <Link href="/topologie-l3" className="underline hover:text-foreground">Topologie L3</Link>.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <Link
                href="/sites"
                className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-background px-3 py-1.5 text-xs font-medium text-foreground hover:bg-muted"
              >
                <Layers className="size-3.5 text-primary" />
                Sites
              </Link>
            </div>
          </div>

          {/* Barre de sélection de Site */}
          <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-border/60">
            <span className="mr-1 inline-flex items-center gap-1 text-xs font-medium text-muted-foreground">
              <Filter className="size-3.5" /> Site :
            </span>
            <button
              onClick={() => setSelectedSite(null)}
              className={cn(
                "rounded-md px-2.5 py-1 text-xs font-medium transition-all",
                selectedSite === null
                  ? "bg-primary text-primary-foreground shadow-sm"
                  : "bg-muted/50 text-muted-foreground hover:bg-muted hover:text-foreground"
              )}
            >
              Tous ({data.count})
            </button>
            {availableSites.map((site) => {
              const countForSite = data.hosts.filter((h) => h.site === site).length;
              const isSelected = selectedSite === site;
              return (
                <button
                  key={site}
                  onClick={() => setSelectedSite(isSelected ? null : site)}
                  className={cn(
                    "inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-medium transition-all",
                    isSelected
                      ? "bg-primary text-primary-foreground shadow-sm"
                      : "bg-muted/50 text-muted-foreground hover:bg-muted hover:text-foreground"
                  )}
                >
                  {site}
                  <span className={cn("text-[10px] opacity-80", isSelected ? "text-primary-foreground" : "text-muted-foreground")}>
                    ({countForSite})
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        {/* KPI Cards dynamiques */}
        <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
          <KpiCard
            title="Adresses recensées"
            value={filteredHosts.length}
            icon={Network}
            hint={selectedSite ? `Site ${selectedSite}` : "Tous sites"}
          />
          <KpiCard
            title="Sous-réseaux"
            value={filteredSubnets.length}
            icon={Boxes}
            hint="Préfixes /24"
          />
          <KpiCard
            title="Occupation moyenne"
            value={`${avgOccupancy}%`}
            icon={Gauge}
            tone={avgOccupancy > 75 ? "warning" : "default"}
            hint="Espace adressé"
          />
          <KpiCard
            title="VLANs détectés"
            value={Object.keys(data.vlans).length}
            icon={Layers}
            hint="Segmentation locale"
          />
          <KpiCard
            title="Anomalies IP"
            value={filteredAnomalies?.total ?? 0}
            icon={AlertTriangle}
            tone={(filteredAnomalies?.total ?? 0) > 0 ? "warning" : "success"}
            hint={(filteredAnomalies?.total ?? 0) === 0 ? "Aucun conflit" : "Conflits / orphelins"}
          />
        </div>

        {/* Sélecteur d'onglets principal */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2">
          <div className="flex flex-wrap items-center gap-2">
            {(
              [
                ["sous-reseaux", "Sous-réseaux (comparatif)", filteredSubnets.length],
                ["hotes", "Hôtes & équipements", filteredHosts.length],
                ["anomalies", "Anomalies & conflits", filteredAnomalies?.total ?? 0],
                ["dhcp", "Baux DHCP & serveurs", null],
              ] as [View, string, number | null][]
            ).map(([v, label, badgeCount]) => (
              <button
                key={v}
                onClick={() => setView(v)}
                className={cn(
                  "inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-semibold transition-all",
                  view === v
                    ? "bg-foreground text-background shadow-sm"
                    : "bg-muted/40 text-muted-foreground hover:bg-muted hover:text-foreground"
                )}
              >
                <span>{label}</span>
                {badgeCount !== null && (
                  <span
                    className={cn(
                      "rounded-full px-1.5 py-0.2 text-[10px] tabular-nums",
                      view === v
                        ? "bg-background/20 text-background"
                        : "bg-muted-foreground/20 text-muted-foreground"
                    )}
                  >
                    {badgeCount}
                  </span>
                )}
              </button>
            ))}
          </div>

          {selectedSite && (
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <span>Filtre : <strong className="text-foreground">{selectedSite}</strong></span>
              <button
                onClick={() => setSelectedSite(null)}
                className="inline-flex items-center gap-0.5 rounded px-1.5 py-0.5 text-[11px] hover:bg-muted text-muted-foreground hover:text-foreground"
              >
                <X className="size-3" /> Réinitialiser
              </button>
            </div>
          )}
        </div>

        {/* VUE 1 : SOUS-RÉSEAUX (table comparative compacte + inspection à la demande) */}
        {view === "sous-reseaux" && (
          <SubnetsComparisonTable
            subnets={filteredSubnets}
            hosts={data.hosts}
            anomalies={filteredAnomalies ?? data.anomalies}
            selectedSite={selectedSite}
            onOpenHosts={openSubnetHosts}
            onOpenDhcp={(site) => {
              if (site) setSelectedSite(site);
              setView("dhcp");
            }}
          />
        )}

        {/* VUE 2 : HÔTES */}
        {view === "hotes" && (
          <div className="space-y-4">
            <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
              <div className="relative flex-1 max-w-md">
                <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  placeholder="Rechercher une IP, MAC, switch, port, équipement, marque…"
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                  className="pl-9 h-9 text-xs"
                />
              </div>
              {(subnet || typeF || selectedSite || q) && (
                <button
                  onClick={() => {
                    setSubnet(null);
                    setTypeF(null);
                    setQ("");
                  }}
                  className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground self-start md:self-auto"
                >
                  <X className="size-3.5" /> Réinitialiser les filtres
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-xs text-muted-foreground mr-1">Types :</span>
              <Chip label={`Tous (${filteredHosts.length})`} active={typeF === null} onClick={() => setTypeF(null)} />
              {Object.entries(data.types).map(([t, n]) => (
                <button
                  key={t}
                  onClick={() => setTypeF(typeF === t ? null : t)}
                  className={cn(
                    "rounded-md border px-2.5 py-1 text-xs font-medium transition-colors",
                    typeF === t
                      ? typeStyle(t) + " ring-2 ring-primary/40 font-semibold"
                      : typeStyle(t) + " opacity-75 hover:opacity-100"
                  )}
                >
                  {t} · {n}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-xs text-muted-foreground mr-1">Sous-réseaux :</span>
              <Chip label="Tous les sous-réseaux" active={subnet === null} onClick={() => setSubnet(null)} />
              {filteredSubnets.map((s) => (
                <Chip
                  key={s.cidr}
                  label={`${s.cidr} (${s.used})`}
                  active={subnet === s.cidr}
                  onClick={() => setSubnet(subnet === s.cidr ? null : s.cidr)}
                />
              ))}
            </div>

            <div className="rounded-xl border border-border bg-card shadow-sm overflow-hidden">
              <DataTable<IpamHost>
                rows={filteredHosts}
                rowKey={(h, i) => `${h.ip ?? h.mac}-${i}`}
                csvName={`naica-ipam-${selectedSite || "tous"}`}
                pageSize={25}
                columns={COLUMNS}
              />
            </div>
          </div>
        )}

        {/* VUE 3 : ANOMALIES */}
        {view === "anomalies" && (
          <AnomaliesView a={filteredAnomalies ?? data.anomalies} onOpen={openSubnetHosts} />
        )}

        {/* VUE 4 : BAUX DHCP, CONFLITS & ROGUE PROTECTION */}
        {view === "dhcp" && <DhcpTracker selectedSite={selectedSite} />}
      </div>
    </div>
  );
}

/* ---------- Vue sous-réseaux : table comparative compacte + inspection inline ---------- */
function SubnetsComparisonTable({
  subnets,
  hosts,
  anomalies,
  selectedSite,
  onOpenHosts,
  onOpenDhcp,
}: {
  subnets: SubnetDetail[];
  hosts: IpamHost[];
  anomalies: IpamResponse["anomalies"];
  selectedSite: string | null;
  onOpenHosts: (cidr: string) => void;
  onOpenDhcp: (site: string | null) => void;
}) {
  const [expandedCidr, setExpandedCidr] = useState<string | null>(null);
  const [search, setSearch] = useState("");

  const noGwSet = useMemo(() => new Set(anomalies.subnets_no_gateway ?? []), [anomalies]);
  const multiVlanSet = useMemo(
    () => new Set((anomalies.subnets_multi_vlan ?? []).map((x) => x.cidr)),
    [anomalies]
  );

  const visibleSubnets = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return subnets;
    return subnets.filter((s) =>
      [s.cidr, ...(s.sites ?? []), ...(s.vlans ?? []), s.gateway]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q))
    );
  }, [subnets, search]);

  if (subnets.length === 0) {
    return (
      <div className="rounded-xl border border-border bg-card p-10 text-center">
        <Boxes className="mx-auto size-8 text-muted-foreground opacity-50" />
        <h3 className="mt-2 text-sm font-semibold">Aucun sous-réseau trouvé</h3>
        <p className="mt-1 text-xs text-muted-foreground">
          {selectedSite
            ? `Aucun sous-réseau associé au site ${selectedSite}.`
            : "Aucun sous-réseau n'a été recensé dans la base."}
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="relative w-full max-w-xs">
          <Search className="absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            placeholder="Filtrer CIDR, site, VLAN, passerelle…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="h-8 pl-8 text-xs"
          />
        </div>
        <span className="text-[11px] text-muted-foreground">
          Cliquer sur un sous-réseau pour inspecter les hôtes, IP libres et conflits.
        </span>
      </div>

      <div className="rounded-xl border border-border bg-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-border bg-muted/30 text-[11px] font-medium text-muted-foreground">
                <th className="py-2.5 pl-3 pr-2 w-8" aria-label="Inspecter" />
                <th className="py-2.5 px-2">Sous-réseau &amp; VLAN</th>
                <th className="py-2.5 px-2">Site</th>
                <th className="py-2.5 px-2">Passerelle</th>
                <th className="py-2.5 px-2 text-right">Hôtes observés</th>
                <th className="py-2.5 px-2 w-40">Utilisation</th>
                <th className="py-2.5 pl-2 pr-4">DHCP / Anomalies</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {visibleSubnets.map((s) => {
                const isOpen = expandedCidr === s.cidr;
                const prefix = s.cidr.replace(".0/24", ".");
                const dupInSubnet = (anomalies.duplicate_ips ?? []).filter((d) => d.ip.startsWith(prefix));
                const flags: string[] = [];
                if (dupInSubnet.length > 0) flags.push(`${dupInSubnet.length} conflit(s) IP`);
                if (noGwSet.has(s.cidr)) flags.push("Sans passerelle");
                if (multiVlanSet.has(s.cidr)) flags.push("Multi-VLAN");

                const barColor =
                  s.occupancy >= 80 ? "bg-red-500" : s.occupancy >= 50 ? "bg-amber-500" : "bg-emerald-500";
                const pctColor =
                  s.occupancy >= 80
                    ? "text-red-600 dark:text-red-400"
                    : s.occupancy >= 50
                    ? "text-amber-700 dark:text-amber-400"
                    : "text-emerald-700 dark:text-emerald-400";

                const subnetHosts = isOpen ? hosts.filter((h) => h.ip?.startsWith(prefix)) : [];

                return (
                  <Fragment key={s.cidr}>
                    <tr
                      onClick={() => setExpandedCidr(isOpen ? null : s.cidr)}
                      className={cn(
                        "cursor-pointer transition-colors hover:bg-muted/40",
                        isOpen && "bg-muted/30",
                        dupInSubnet.length > 0 && !isOpen && "bg-red-500/5"
                      )}
                    >
                      <td className="py-2.5 pl-3 pr-2 text-muted-foreground">
                        {isOpen ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
                      </td>
                      <td className="py-2.5 px-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono font-semibold text-foreground">{s.cidr}</span>
                          {s.vlans.length > 0 && (
                            <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                              VLAN {s.vlans.join(", ")}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="py-2.5 px-2">
                        {s.sites && s.sites.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {s.sites.map((st) => (
                              <span key={st} className="rounded bg-muted/60 px-1.5 py-0.5 text-[11px] font-medium text-foreground">
                                {st}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">Non assigné</span>
                        )}
                      </td>
                      <td className="py-2.5 px-2 font-mono text-[11px]">
                        {s.gateway ? (
                          <span className="text-foreground">{s.gateway}</span>
                        ) : (
                          <span className="text-amber-700 dark:text-amber-400 italic">Non détectée</span>
                        )}
                      </td>
                      <td className="py-2.5 px-2 text-right tabular-nums">
                        <span className="font-semibold text-foreground">{s.used}</span>
                        <span className="text-muted-foreground"> / {s.used + s.free}</span>
                      </td>
                      <td className="py-2.5 px-2">
                        <div className="flex items-center gap-2">
                          <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                            <div className={cn("h-full rounded-full", barColor)} style={{ width: `${s.occupancy}%` }} />
                          </div>
                          <span className={cn("w-9 text-right font-mono font-semibold tabular-nums", pctColor)}>
                            {s.occupancy}%
                          </span>
                        </div>
                      </td>
                      <td className="py-2.5 pl-2 pr-4">
                        {flags.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {flags.map((fl) => (
                              <span
                                key={fl}
                                className={cn(
                                  "rounded border px-1.5 py-0.5 text-[10px] font-semibold",
                                  fl.includes("conflit")
                                    ? "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400"
                                    : "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300"
                                )}
                              >
                                {fl}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-emerald-700 dark:text-emerald-400 font-medium">Nominal</span>
                        )}
                      </td>
                    </tr>

                    {isOpen && (
                      <tr className="bg-muted/15">
                        <td colSpan={7} className="p-4 border-t border-border/60">
                          <div className="space-y-3">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="text-xs">
                                <span className="font-mono font-bold text-foreground">{s.cidr}</span>
                                <span className="ml-2 text-muted-foreground">
                                  {s.used} utilisées · {s.free} disponibles · Passerelle {s.gateway ?? "non détectée"}
                                </span>
                              </div>
                              <div className="flex flex-wrap items-center gap-2">
                                <button
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onOpenDhcp(s.sites?.[0] ?? null);
                                  }}
                                  className="inline-flex items-center gap-1 rounded-md border border-border bg-card px-2.5 py-1 text-xs font-medium hover:bg-muted"
                                >
                                  Baux DHCP <ArrowRight className="size-3" />
                                </button>
                                <button
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onOpenHosts(s.cidr);
                                  }}
                                  className="inline-flex items-center gap-1 rounded-md bg-primary px-2.5 py-1 text-xs font-medium text-primary-foreground hover:bg-primary/90"
                                >
                                  Tous les hôtes ({s.used}) <ArrowRight className="size-3" />
                                </button>
                              </div>
                            </div>

                            <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                              {/* Aperçu des hôtes observés */}
                              <div className="rounded-lg border border-border bg-card p-3 space-y-2">
                                <div className="text-[11px] font-semibold text-foreground">
                                  Hôtes observés ({subnetHosts.length})
                                </div>
                                {subnetHosts.length === 0 ? (
                                  <p className="text-[11px] text-muted-foreground">Aucun hôte détaillé trouvé dans ce préfixe.</p>
                                ) : (
                                  <div className="max-h-40 overflow-y-auto">
                                    <table className="w-full text-[11px]">
                                      <tbody className="divide-y divide-border/40">
                                        {subnetHosts.slice(0, 12).map((h, i) => (
                                          <tr key={`${h.ip}-${i}`}>
                                            <td className="py-1 pr-2 font-mono font-medium">{h.ip}</td>
                                            <td className="py-1 pr-2 font-mono text-muted-foreground">{h.mac ?? "—"}</td>
                                            <td className="py-1 pr-2 truncate max-w-[140px]">{h.name || h.device}</td>
                                            <td className="py-1 text-right text-muted-foreground">{h.type}</td>
                                          </tr>
                                        ))}
                                      </tbody>
                                    </table>
                                    {subnetHosts.length > 12 && (
                                      <p className="mt-1.5 text-[10px] text-muted-foreground">
                                        + {subnetHosts.length - 12} autres hôtes (cliquez « Tous les hôtes »).
                                      </p>
                                    )}
                                  </div>
                                )}
                              </div>

                              {/* IP libres + Conflits du sous-réseau */}
                              <div className="space-y-3">
                                <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3 space-y-1.5">
                                  <div className="text-[11px] font-semibold text-emerald-700 dark:text-emerald-400">
                                    Adresses IP libres pour allocation ({s.free})
                                  </div>
                                  <div className="flex flex-wrap gap-1 max-h-24 overflow-y-auto">
                                    {s.free_sample.map((ip) => (
                                      <span
                                        key={ip}
                                        className="rounded border border-emerald-500/20 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-700 dark:text-emerald-400 font-medium"
                                      >
                                        {ip}
                                      </span>
                                    ))}
                                    {s.free > s.free_sample.length && (
                                      <span className="text-[10px] text-muted-foreground self-center">
                                        +{s.free - s.free_sample.length} autres
                                      </span>
                                    )}
                                  </div>
                                </div>

                                {dupInSubnet.length > 0 && (
                                  <div className="rounded-lg border border-red-500/30 bg-red-500/5 p-3 space-y-1">
                                    <div className="text-[11px] font-semibold text-red-700 dark:text-red-400">
                                      Conflits ARP détectés dans ce sous-réseau ({dupInSubnet.length})
                                    </div>
                                    {dupInSubnet.map((d) => (
                                      <div key={d.ip} className="flex justify-between gap-2 text-[11px] font-mono">
                                        <span className="font-bold text-red-600 dark:text-red-400">{d.ip}</span>
                                        <span className="text-muted-foreground">{d.macs.join(" · ")}</span>
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </div>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

/* ---------- Vue anomalies ---------- */
function AnomaliesView({
  a,
  onOpen,
}: {
  a: IpamResponse["anomalies"];
  onOpen: (c: string) => void;
}) {
  if (a.total === 0)
    return (
      <div className="space-y-4">
        <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/10 p-6 text-center space-y-2">
          <CheckCircle2 className="mx-auto size-8 text-emerald-600 dark:text-emerald-400" />
          <h3 className="text-sm font-semibold text-emerald-700 dark:text-emerald-300">
            Plan d&apos;adressage sain : Aucun conflit IP ni boucle réseau active
          </h3>
          <p className="text-xs text-muted-foreground max-w-md mx-auto">
            Toutes les passerelles L3 sont opérationnelles, aucun doublon ARP n&apos;est identifié, et la segmentation VLAN est conforme.
          </p>
        </div>

        {a.inter_site_moves && a.inter_site_moves.length > 0 && (
          <Section
            title={`Équipements itinérants observés inter-sites (${a.inter_site_moves.length})`}
            hint="Terminaux ou ordinateurs portables s'étant connectés sur plusieurs sites au cours de l'historique (techniciens / mobilité)."
          >
            {a.inter_site_moves.map((m) => (
              <div
                key={m.mac}
                className="flex flex-wrap items-center justify-between gap-2 border-b border-border py-2 text-xs last:border-0"
              >
                <div className="flex items-center gap-2">
                  <span className="font-mono font-medium text-foreground">{m.mac}</span>
                  <span className="rounded bg-primary/10 px-2 py-0.5 text-[10px] font-medium text-primary">
                    Sites : {m.sites.join(" ↔ ")}
                  </span>
                </div>
                <span className="font-mono text-[11px] text-muted-foreground">
                  {m.ports.join("  ·  ")}
                </span>
              </div>
            ))}
          </Section>
        )}
      </div>
    );

  return (
    <div className="space-y-4">
      {a.mac_multi_port.length > 0 && (
        <Section
          title={`MAC apprises sur plusieurs ports (${a.mac_multi_port.length})`}
          hint="Déplacement récent d'équipement, trunk non déclaré ou boucle réseau potentielle."
        >
          {a.mac_multi_port.map((m) => (
            <div
              key={m.mac}
              className="flex flex-wrap items-center justify-between gap-2 border-b border-border py-2 text-xs last:border-0"
            >
              <span className="font-mono font-medium text-foreground">{m.mac}</span>
              <span className="text-muted-foreground font-mono text-[11px]">
                {m.ports.join("  ·  ")}
              </span>
            </div>
          ))}
        </Section>
      )}

      {a.duplicate_ips.length > 0 && (
        <Section
          title={`Conflits d'adresses IP (${a.duplicate_ips.length})`}
          hint="Une même adresse IP est apprise sur plusieurs MAC distinctes (conflit ARP)."
        >
          {a.duplicate_ips.map((d) => (
            <div
              key={d.ip}
              className="flex flex-wrap items-center justify-between gap-2 border-b border-border py-2 text-xs last:border-0"
            >
              <span className="font-mono font-bold text-red-600 dark:text-red-400">
                {d.ip}
              </span>
              <span className="font-mono text-[11px] text-muted-foreground">
                {d.macs.join("  ·  ")}
              </span>
            </div>
          ))}
        </Section>
      )}

      {a.subnets_multi_vlan.length > 0 && (
        <Section
          title={`Sous-réseaux à cheval sur plusieurs VLAN (${a.subnets_multi_vlan.length})`}
          hint="Un préfixe /24 associé à plusieurs VLAN (à vérifier hors VLAN voix légitime)."
        >
          {a.subnets_multi_vlan.map((s) => (
            <button
              key={s.cidr}
              onClick={() => onOpen(s.cidr)}
              className="flex w-full items-center justify-between gap-2 border-b border-border py-2 text-left text-xs last:border-0 hover:bg-muted/50 rounded px-1 transition-colors"
            >
              <span className="font-mono font-semibold text-foreground">{s.cidr}</span>
              <span className="rounded bg-muted px-2 py-0.5 text-xs text-muted-foreground">
                VLANs : {s.vlans.join(", ")}
              </span>
            </button>
          ))}
        </Section>
      )}

      {a.subnets_no_gateway.length > 0 && (
        <Section
          title={`Sous-réseaux sans passerelle L3 identifiée (${a.subnets_no_gateway.length})`}
          hint="Aucune adresse d'équipement L3 (routeur, pare-feu, cœur) détectée dans le sous-réseau."
        >
          {a.subnets_no_gateway.map((c) => (
            <div
              key={c}
              className="border-b border-border py-2 font-mono text-xs last:border-0 text-foreground"
            >
              {c}
            </div>
          ))}
        </Section>
      )}
    </div>
  );
}

function Section({
  title,
  hint,
  children,
}: {
  title: string;
  hint: string;
  children: React.ReactNode;
}) {
  return (
    <div className="rounded-xl border border-border bg-card shadow-sm overflow-hidden">
      <div className="border-b border-border bg-muted/20 px-4 py-3">
        <h3 className="text-sm font-semibold text-foreground">{title}</h3>
        <p className="text-xs text-muted-foreground">{hint}</p>
      </div>
      <div className="max-h-80 overflow-y-auto px-4 py-2">{children}</div>
    </div>
  );
}

function Chip({
  label,
  active,
  onClick,
}: {
  label: string;
  active: boolean;
  onClick: () => void;
}) {
  return (
    <button
      onClick={onClick}
      className={cn(
        "rounded-lg border px-2.5 py-1 font-mono text-xs font-medium transition-colors",
        active
          ? "border-primary bg-primary text-primary-foreground shadow-sm"
          : "border-border bg-card text-muted-foreground hover:bg-muted hover:text-foreground"
      )}
    >
      {label}
    </button>
  );
}

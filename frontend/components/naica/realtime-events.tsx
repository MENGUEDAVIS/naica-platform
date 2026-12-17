"use client";

import { useMemo, useState } from "react";
import {
  Activity,
  AlertOctagon,
  BellRing,
  BookOpen,
  CheckCircle2,
  FlaskConical,
  Network,
  Play,
  Radio,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  Square,
  X,
} from "lucide-react";
import { useApiGet } from "@/hooks/use-api";
import { apiPost, hasRole } from "@/lib/api";
import { KpiCard } from "./kpi-card";
import { DataTable, type Column } from "./data-table";
import { ErrorBox, Loading, SeverityBadge, Timestamp } from "./bits";

// ---------------------------------------------------------------------------
// Interfaces TypeScript locales
// ---------------------------------------------------------------------------

export interface RealtimeEvent {
  id: number;
  received_at: string;
  source_ip: string;
  device_hostname: string | null;
  site: string | null;
  protocol: "SYSLOG" | "SNMP_TRAP" | string;
  facility: string | null;
  severity: "CRITICAL" | "HIGH" | "WARNING" | "INFO" | string;
  category:
    | "LINK_FLAP"
    | "STP_LOOP"
    | "DHCP_ROGUE"
    | "AUTH_ATTACK"
    | "ROUTING_BGP_HSRP"
    | "IPSEC_VPN"
    | "SYSTEM"
    | string;
  mnemonic: string | null;
  message: string;
  correlated_incident_hint: string | null;
  raw_payload: string | null;
  escalated_alert_id?: number | null;
}

export interface ListenerControlStatus {
  syslog_running: boolean;
  syslog_host: string;
  syslog_port: number;
  trap_port: number;
  last_error: string | null;
}

export interface RealtimeRule {
  id: string;
  name: string;
  category: string;
  severity: string;
  vendor: string;
  patterns: string[];
  description: string;
  incident_hint: string;
}

export interface RealtimeListenerStatus {
  ports: string;
  syslog_udp_active: boolean;
  syslog_host: string;
  syslog_port: number;
  snmp_trap_port: number;
  packets_received: number;
  started_at: string | null;
  error: string | null;
  ingestion_api: string;
}

export interface RealtimeSummary {
  total_events: number;
  last_24h_count: number;
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  by_protocol: Record<string, number>;
  top_sources: Array<{
    source_ip: string;
    label: string;
    site: string | null;
    cnt: number;
  }>;
  listener: RealtimeListenerStatus;
  listener_status?: ListenerControlStatus;
  rules: RealtimeRule[];
  rules_count: number;
}

interface RealtimeEventsResponse {
  events: RealtimeEvent[];
  count: number;
}

interface IngestResponse {
  status: string;
  ingested_by?: string | null;
  event: RealtimeEvent;
}

// ---------------------------------------------------------------------------
// Constantes & Présets opérateur
// ---------------------------------------------------------------------------

const SEVERITY_OPTIONS = [
  { value: "ALL", label: "Toutes sévérités" },
  { value: "CRITICAL", label: "Critique (CRITICAL)" },
  { value: "HIGH", label: "Haute (HIGH)" },
  { value: "WARNING", label: "Avertissement (WARNING)" },
  { value: "INFO", label: "Info (INFO)" },
];

const CATEGORY_OPTIONS = [
  { value: "ALL", label: "Toutes catégories" },
  { value: "STP_LOOP", label: "Boucle STP / BPDU Guard" },
  { value: "LINK_FLAP", label: "Flap Interface (L1/L2)" },
  { value: "DHCP_ROGUE", label: "DHCP Rogue / Snooping" },
  { value: "AUTH_ATTACK", label: "Attaque Auth / Brute-force" },
  { value: "ROUTING_BGP_HSRP", label: "Routage BGP / HSRP / OSPF" },
  { value: "IPSEC_VPN", label: "IPsec / VPN / SD-WAN" },
  { value: "SYSTEM", label: "Système" },
];

const CATEGORY_LABELS: Record<string, string> = {
  STP_LOOP: "Boucle STP",
  LINK_FLAP: "Link Flap",
  DHCP_ROGUE: "DHCP Rogue",
  AUTH_ATTACK: "Sécurité / Auth",
  ROUTING_BGP_HSRP: "BGP / HSRP / OSPF",
  IPSEC_VPN: "IPsec / SD-WAN",
  SYSTEM: "Système",
};

const CATEGORY_BADGE: Record<string, string> = {
  STP_LOOP: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400",
  DHCP_ROGUE: "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400",
  AUTH_ATTACK: "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-400",
  ROUTING_BGP_HSRP: "border-purple-500/30 bg-purple-500/10 text-purple-700 dark:text-purple-400",
  IPSEC_VPN: "border-indigo-500/30 bg-indigo-500/10 text-indigo-700 dark:text-indigo-400",
  LINK_FLAP: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-400",
  SYSTEM: "border-border bg-muted text-muted-foreground",
};

const TEST_PRESETS = [
  {
    label: "Cisco BPDU Guard",
    protocol: "SYSLOG" as const,
    source_ip: "10.20.1.10",
    oid: "",
    raw_message:
      "<186>Nov 25 08:15:10 SW-CORE-01 %SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on port Gi1/0/24 with BPDU Guard enabled. Disabling port.",
  },
  {
    label: "Cisco Link Flap",
    protocol: "SYSLOG" as const,
    source_ip: "10.20.1.10",
    oid: "",
    raw_message:
      "<187>Nov 25 08:16:02 SW-CORE-01 %LINK-3-UPDOWN: Interface GigabitEthernet1/0/12, changed state to down",
  },
  {
    label: "DHCP Rogue",
    protocol: "SYSLOG" as const,
    source_ip: "10.20.2.15",
    oid: "",
    raw_message:
      "<186>Nov 25 08:17:44 SW-ACC-02 %DHCP_SNOOPING-5-DHCP_SNOOPING_MATCH_MAC_FAIL: DHCP_SNOOPING drop message on untrusted port Gi0/8",
  },
  {
    label: "FortiGate IPsec Down",
    protocol: "SYSLOG" as const,
    source_ip: "10.30.1.1",
    oid: "",
    raw_message:
      '<188>date=2026-11-25 logid="0101037128" subtype="vpn" action="tunnel-down" msg="IPsec phase1 tunnel down toward HQ-WAN"',
  },
  {
    label: "Cisco Login Failed",
    protocol: "SYSLOG" as const,
    source_ip: "10.20.1.10",
    oid: "",
    raw_message:
      "<188>Nov 25 08:19:11 SW-CORE-01 %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 192.168.10.45]",
  },
  {
    label: "SNMP Trap linkDown",
    protocol: "SNMP_TRAP" as const,
    source_ip: "10.20.1.10",
    oid: "linkDown",
    raw_message: "ifIndex=24, ifDescr=GigabitEthernet1/0/24, ifOperStatus=down",
  },
];

function extractEscalatedAlertLabel(ev: RealtimeEvent): string | null {
  if (ev.escalated_alert_id != null) {
    return `Alerte #${ev.escalated_alert_id} créée`;
  }
  const hint = ev.correlated_incident_hint ?? "";
  const match = hint.match(/Alerte\s*#(\d+)/i);
  if (match) {
    return `Alerte #${match[1]} créée`;
  }
  if (/alerte.*(créée|escalad)/i.test(hint)) {
    return "Alerte escaladée";
  }
  return null;
}

// ---------------------------------------------------------------------------
// Composant principal
// ---------------------------------------------------------------------------

export function RealtimeEventsView() {
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [categoryFilter, setCategoryFilter] = useState<string>("ALL");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [drawerOpen, setDrawerOpen] = useState<boolean>(false);

  // Contrôle écouteur Syslog UDP
  const [listenerBusy, setListenerBusy] = useState<boolean>(false);
  const [listenerActionError, setListenerActionError] = useState<string | null>(null);

  // Formulaire de test d'ingestion
  const [ingestProtocol, setIngestProtocol] = useState<"SYSLOG" | "SNMP_TRAP">("SYSLOG");
  const [ingestIp, setIngestIp] = useState<string>("10.20.1.10");
  const [ingestOid, setIngestOid] = useState<string>("linkDown");
  const [ingestMessage, setIngestMessage] = useState<string>(TEST_PRESETS[0].raw_message);
  const [ingesting, setIngesting] = useState<boolean>(false);
  const [ingestError, setIngestError] = useState<string | null>(null);
  const [ingestSuccess, setIngestSuccess] = useState<RealtimeEvent | null>(null);

  const canIngest = hasRole("operator");

  const eventsPath = useMemo(() => {
    const params = new URLSearchParams();
    params.set("limit", "200");
    if (severityFilter !== "ALL") params.set("severity", severityFilter);
    if (categoryFilter !== "ALL") params.set("category", categoryFilter);
    return `/api/v1/events/realtime?${params.toString()}`;
  }, [severityFilter, categoryFilter]);

  const {
    data: summary,
    error: summaryError,
    loading: summaryLoading,
    refresh: refreshSummary,
  } = useApiGet<RealtimeSummary>("/api/v1/events/realtime/summary");

  const {
    data: eventsRes,
    error: eventsError,
    loading: eventsLoading,
    refresh: refreshEvents,
  } = useApiGet<RealtimeEventsResponse>(eventsPath);

  const handleRefreshAll = () => {
    void refreshSummary(true);
    void refreshEvents(true);
  };

  async function handleListenerControl(action: "start" | "stop") {
    setListenerActionError(null);
    setListenerBusy(true);
    try {
      await apiPost<ListenerControlStatus>(
        `/api/v1/events/realtime/listener/${action}`,
        action === "start" ? {} : undefined
      );
      await refreshSummary(true);
    } catch (err) {
      setListenerActionError(String(err));
    } finally {
      setListenerBusy(false);
    }
  }

  const filteredEvents = useMemo(() => {
    const list = eventsRes?.events ?? [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return list;
    return list.filter((ev) => {
      const hay = [
        ev.source_ip,
        ev.device_hostname,
        ev.site,
        ev.mnemonic,
        ev.message,
        ev.category,
        ev.protocol,
        ev.correlated_incident_hint,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [eventsRes, searchQuery]);

  async function handleIngestSubmit(e: React.FormEvent) {
    e.preventDefault();
    setIngestError(null);
    setIngestSuccess(null);
    setIngesting(true);
    try {
      const payload = {
        protocol: ingestProtocol,
        source_ip: ingestIp.trim(),
        raw_message: ingestMessage.trim(),
        oid: ingestProtocol === "SNMP_TRAP" ? ingestOid.trim() : null,
      };
      const res = await apiPost<IngestResponse>("/api/v1/events/realtime/ingest", payload);
      setIngestSuccess(res.event);
      handleRefreshAll();
    } catch (err) {
      setIngestError(String(err));
    } finally {
      setIngesting(false);
    }
  }

  function applyPreset(preset: (typeof TEST_PRESETS)[number]) {
    setIngestProtocol(preset.protocol);
    setIngestIp(preset.source_ip);
    setIngestOid(preset.oid || "linkDown");
    setIngestMessage(preset.raw_message);
    setIngestError(null);
    setIngestSuccess(null);
  }

  const columns: Column<RealtimeEvent>[] = useMemo(
    () => [
      {
        key: "received_at",
        header: "Horodatage",
        sortValue: (r) => r.received_at,
        csv: (r) => r.received_at,
        render: (r) => <Timestamp value={r.received_at} className="text-xs whitespace-nowrap" />,
      },
      {
        key: "severity",
        header: "Sévérité",
        sortValue: (r) => r.severity,
        csv: (r) => r.severity,
        render: (r) => <SeverityBadge severity={r.severity} />,
      },
      {
        key: "category",
        header: "Catégorie",
        sortValue: (r) => r.category,
        csv: (r) => r.category,
        render: (r) => (
          <span
            className={`inline-block rounded-md border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${
              CATEGORY_BADGE[r.category] ?? CATEGORY_BADGE.SYSTEM
            }`}
          >
            {CATEGORY_LABELS[r.category] ?? r.category}
          </span>
        ),
      },
      {
        key: "protocol",
        header: "Protocole",
        sortValue: (r) => r.protocol,
        csv: (r) => r.protocol,
        render: (r) => (
          <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
            {r.protocol}
          </span>
        ),
      },
      {
        key: "device",
        header: "Équipement / IP",
        sortValue: (r) => r.device_hostname || r.source_ip,
        csv: (r) => `${r.device_hostname ?? ""} (${r.source_ip})`,
        render: (r) => (
          <div className="min-w-[130px]">
            <div className="text-xs font-medium text-foreground">
              {r.device_hostname || r.source_ip}
            </div>
            {r.device_hostname && (
              <div className="font-mono text-[11px] text-muted-foreground">{r.source_ip}</div>
            )}
          </div>
        ),
      },
      {
        key: "site",
        header: "Site",
        sortValue: (r) => r.site || "",
        csv: (r) => r.site || "",
        render: (r) => (
          <span className="text-xs text-muted-foreground">{r.site || "—"}</span>
        ),
      },
      {
        key: "mnemonic",
        header: "Mnemonic",
        sortValue: (r) => r.mnemonic || "",
        csv: (r) => r.mnemonic || "",
        render: (r) =>
          r.mnemonic ? (
            <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-foreground">
              {r.mnemonic}
            </code>
          ) : (
            <span className="text-xs text-muted-foreground">—</span>
          ),
      },
      {
        key: "message",
        header: "Message & Corrélation",
        sortValue: (r) => r.message,
        csv: (r) => r.message,
        render: (r) => {
          const escalationLabel = extractEscalatedAlertLabel(r);
          return (
            <div className="max-w-md space-y-1">
              <p className="line-clamp-2 text-xs text-foreground" title={r.message}>
                {r.message}
              </p>
              {escalationLabel && (
                <span className="inline-flex items-center gap-1 rounded-full border border-red-500/30 bg-red-500/10 px-2 py-0.5 text-[10px] font-semibold text-red-700 dark:text-red-400">
                  <BellRing className="size-3" />
                  {escalationLabel}
                </span>
              )}
              {r.correlated_incident_hint && (
                <p className="text-[11px] text-amber-700 dark:text-amber-400">
                  Indice NOC : {r.correlated_incident_hint}
                </p>
              )}
            </div>
          );
        },
      },
    ],
    []
  );

  const totalEvents = summary?.total_events ?? 0;
  const criticalCount = summary?.by_severity?.CRITICAL ?? 0;
  const flapsL2Count =
    (summary?.by_category?.LINK_FLAP ?? 0) + (summary?.by_category?.STP_LOOP ?? 0);
  const securityAuthCount =
    (summary?.by_category?.AUTH_ATTACK ?? 0) + (summary?.by_category?.DHCP_ROGUE ?? 0);

  const listenerRunning =
    summary?.listener_status?.syslog_running ?? summary?.listener?.syslog_udp_active ?? false;
  const listenerHost =
    summary?.listener_status?.syslog_host ?? summary?.listener?.syslog_host ?? "0.0.0.0";
  const listenerPort =
    summary?.listener_status?.syslog_port ?? summary?.listener?.syslog_port ?? 5140;
  const trapPort =
    summary?.listener_status?.trap_port ?? summary?.listener?.snmp_trap_port ?? 162;
  const listenerLastError =
    summary?.listener_status?.last_error ?? summary?.listener?.error ?? null;

  if (summaryLoading && !summary && eventsLoading && !eventsRes) {
    return <Loading label="Chargement du collecteur temps réel Syslog & SNMP Traps…" />;
  }

  return (
    <div className="space-y-6">
      {/* En-tête */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-lg font-semibold text-foreground">
            Collecteur Temps Réel Syslog &amp; SNMP Traps
          </h2>
          <p className="text-xs text-muted-foreground">
            Supervision NOC pilotée par les événements (Cisco IOS &amp; FortiGate) avec enrichissement inventaire.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium ${
              summary?.listener?.syslog_udp_active
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                : "border-border bg-muted text-muted-foreground"
            }`}
            title={
              summary?.listener?.syslog_udp_active
                ? `Écouteur UDP actif sur le port ${summary.listener.syslog_port}`
                : "Écouteur UDP en veille — ingestion HTTP/Webhook active"
            }
          >
            <Radio className="size-3.5" />
            {summary?.listener?.ports ?? "UDP 514 / UDP 162"}
          </span>

          <button
            type="button"
            onClick={handleRefreshAll}
            className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-card px-3 py-1.5 text-xs font-medium text-foreground hover:bg-muted"
          >
            <RefreshCw className="size-3.5" /> Actualiser
          </button>

          {canIngest && (
            <button
              type="button"
              onClick={() => setDrawerOpen((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:opacity-90"
            >
              <FlaskConical className="size-3.5" /> Tester une ingestion Syslog
            </button>
          )}
        </div>
      </div>

      {summaryError && <ErrorBox error={summaryError} onRetry={() => void refreshSummary(true)} />}
      {eventsError && <ErrorBox error={eventsError} onRetry={() => void refreshEvents(true)} />}

      {/* Bannière statut écouteur Syslog UDP + contrôles opérateur */}
      <div
        className={`flex flex-col gap-3 rounded-xl border p-4 sm:flex-row sm:items-center sm:justify-between ${
          listenerRunning
            ? "border-emerald-500/30 bg-emerald-500/5"
            : "border-border bg-card"
        }`}
      >
        <div className="flex items-start gap-3">
          <span
            className={`mt-1 inline-flex size-2.5 shrink-0 rounded-full ${
              listenerRunning ? "bg-emerald-500 animate-pulse" : "bg-muted-foreground/50"
            }`}
          />
          <div className="space-y-0.5">
            <div className="flex flex-wrap items-center gap-2 text-xs font-semibold text-foreground">
              <span>
                Récepteur Syslog UDP :{" "}
                <span
                  className={
                    listenerRunning
                      ? "text-emerald-700 dark:text-emerald-400"
                      : "text-muted-foreground"
                  }
                >
                  {listenerRunning ? "ACTIF" : "ARRÊTÉ"}
                </span>
              </span>
              <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] font-normal text-muted-foreground">
                {listenerHost}:{listenerPort}
              </span>
              <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] font-normal text-muted-foreground">
                SNMP Trap UDP {trapPort}
              </span>
            </div>
            <p className="text-[11px] text-muted-foreground">
              {listenerRunning
                ? "Réception temps réel des trames Syslog UDP active. Les événements CRITICAL déclenchent une alerte automatique."
                : "Écouteur UDP arrêté — l'ingestion HTTP/Webhook reste opérationnelle. Démarrez l'écouteur pour recevoir les paquets UDP."}
            </p>
            {(listenerLastError || listenerActionError) && (
              <p className="text-[11px] text-red-700 dark:text-red-400">
                Dernière erreur : {listenerActionError ?? listenerLastError}
              </p>
            )}
          </div>
        </div>

        {canIngest && (
          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              disabled={listenerBusy || listenerRunning}
              onClick={() => void handleListenerControl("start")}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Play className="size-3.5" />
              Démarrer
            </button>
            <button
              type="button"
              disabled={listenerBusy || !listenerRunning}
              onClick={() => void handleListenerControl("stop")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-background px-3 py-1.5 text-xs font-medium text-foreground hover:bg-muted disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Square className="size-3.5" />
              Arrêter
            </button>
          </div>
        )}
      </div>

      {/* Cartes KPI */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <KpiCard
          title="Total événements"
          value={totalEvents}
          hint={`${summary?.last_24h_count ?? 0} sur les dernières 24h`}
          icon={Activity}
          tone="default"
        />
        <KpiCard
          title="Critiques"
          value={criticalCount}
          hint={`${summary?.by_severity?.HIGH ?? 0} haute sévérité`}
          icon={AlertOctagon}
          tone={criticalCount > 0 ? "danger" : "success"}
        />
        <KpiCard
          title="Flaps / L2"
          value={flapsL2Count}
          hint={`${summary?.by_category?.STP_LOOP ?? 0} STP · ${summary?.by_category?.LINK_FLAP ?? 0} Link Flap`}
          icon={Network}
          tone={flapsL2Count > 0 ? "warning" : "default"}
        />
        <KpiCard
          title="Sécurité / Auth"
          value={securityAuthCount}
          hint={`${summary?.by_category?.AUTH_ATTACK ?? 0} Auth · ${summary?.by_category?.DHCP_ROGUE ?? 0} DHCP Rogue`}
          icon={ShieldAlert}
          tone={securityAuthCount > 0 ? "danger" : "default"}
        />
      </div>

      {/* Panneau / Drawer de test d'ingestion opérateur */}
      {drawerOpen && canIngest && (
        <div className="rounded-xl border border-primary/30 bg-card p-5 shadow-sm">
          <div className="mb-4 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <FlaskConical className="size-4 text-primary" />
              <h3 className="text-sm font-semibold text-foreground">
                Tester une ingestion Syslog / SNMP Trap
              </h3>
            </div>
            <button
              type="button"
              onClick={() => setDrawerOpen(false)}
              className="rounded-md p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
              aria-label="Fermer le panneau de test"
            >
              <X className="size-4" />
            </button>
          </div>

          <div className="mb-4 flex flex-wrap gap-1.5">
            {TEST_PRESETS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                onClick={() => applyPreset(preset)}
                className="rounded-md border border-border bg-muted/50 px-2.5 py-1 text-[11px] font-medium text-foreground hover:bg-muted"
              >
                {preset.label}
              </button>
            ))}
          </div>

          <form onSubmit={handleIngestSubmit} className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-xs font-medium text-muted-foreground">
                  Protocole
                </label>
                <select
                  value={ingestProtocol}
                  onChange={(e) => setIngestProtocol(e.target.value as "SYSLOG" | "SNMP_TRAP")}
                  className="w-full rounded-lg border border-border bg-background px-2.5 py-1.5 text-xs text-foreground"
                >
                  <option value="SYSLOG">SYSLOG (RFC3164 / RFC5424)</option>
                  <option value="SNMP_TRAP">SNMP_TRAP (v2c / v3)</option>
                </select>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-muted-foreground">
                  Adresse IP source
                </label>
                <input
                  type="text"
                  required
                  value={ingestIp}
                  onChange={(e) => setIngestIp(e.target.value)}
                  placeholder="10.20.1.10"
                  className="w-full rounded-lg border border-border bg-background px-2.5 py-1.5 font-mono text-xs text-foreground"
                />
              </div>

              {ingestProtocol === "SNMP_TRAP" && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-muted-foreground">
                    OID / Nom du Trap
                  </label>
                  <input
                    type="text"
                    required
                    value={ingestOid}
                    onChange={(e) => setIngestOid(e.target.value)}
                    placeholder="linkDown / bgpBackwardTransition"
                    className="w-full rounded-lg border border-border bg-background px-2.5 py-1.5 font-mono text-xs text-foreground"
                  />
                </div>
              )}
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-muted-foreground">
                {ingestProtocol === "SYSLOG" ? "Message Syslog brut" : "Varbinds / Détails SNMP"}
              </label>
              <textarea
                rows={3}
                required={ingestProtocol === "SYSLOG"}
                value={ingestMessage}
                onChange={(e) => setIngestMessage(e.target.value)}
                className="w-full rounded-lg border border-border bg-background p-2.5 font-mono text-xs text-foreground"
              />
            </div>

            {ingestError && (
              <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-2.5 text-xs text-red-700 dark:text-red-300">
                Erreur d&apos;ingestion : {ingestError}
              </div>
            )}

            {ingestSuccess && (
              <div className="flex items-start gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-2.5 text-xs text-emerald-800 dark:text-emerald-300">
                <CheckCircle2 className="mt-0.5 size-4 shrink-0" />
                <div className="flex flex-wrap items-center gap-2">
                  <span>
                    Événement #{ingestSuccess.id} ingéré — classifié{" "}
                    <strong>{ingestSuccess.category}</strong> ({ingestSuccess.severity})
                    {ingestSuccess.device_hostname && ` sur ${ingestSuccess.device_hostname}`}.
                  </span>
                  {extractEscalatedAlertLabel(ingestSuccess) && (
                    <span className="inline-flex items-center gap-1 rounded-full border border-red-500/30 bg-red-500/10 px-2 py-0.5 text-[10px] font-semibold text-red-700 dark:text-red-400">
                      <BellRing className="size-3" />
                      {extractEscalatedAlertLabel(ingestSuccess)}
                    </span>
                  )}
                </div>
              </div>
            )}

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                className="rounded-lg border border-border px-3 py-1.5 text-xs font-medium text-muted-foreground hover:bg-muted"
              >
                Annuler
              </button>
              <button
                type="submit"
                disabled={ingesting}
                className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-3.5 py-1.5 text-xs font-medium text-primary-foreground hover:opacity-90 disabled:opacity-50"
              >
                <Send className="size-3.5" />
                {ingesting ? "Ingestion…" : "Envoyer l'événement"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Filtres & Table des événements temps réel */}
      <div className="rounded-xl border border-border bg-card shadow-xs">
        <div className="flex flex-col gap-3 border-b border-border p-4 md:flex-row md:items-center md:justify-between">
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filtrer par sévérité"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="rounded-lg border border-border bg-background px-2.5 py-1.5 text-xs text-foreground"
            >
              {SEVERITY_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <select
              aria-label="Filtrer par catégorie"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="rounded-lg border border-border bg-background px-2.5 py-1.5 text-xs text-foreground"
            >
              {CATEGORY_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="relative w-full md:w-72">
            <Search className="pointer-events-none absolute left-2.5 top-2 size-3.5 text-muted-foreground" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Rechercher IP, équipement, mnemonic…"
              className="w-full rounded-lg border border-border bg-background py-1.5 pl-8 pr-3 text-xs text-foreground"
            />
          </div>
        </div>

        {eventsLoading && !eventsRes ? (
          <Loading label="Chargement des événements…" />
        ) : filteredEvents.length === 0 ? (
          <div className="p-8 text-center text-xs text-muted-foreground">
            Aucun événement temps réel ne correspond aux filtres sélectionnés.
          </div>
        ) : (
          <DataTable
            columns={columns}
            rows={filteredEvents}
            rowKey={(r) => r.id}
            pageSize={20}
            csvName="naica-realtime-events"
          />
        )}
      </div>

      {/* Catalogue des règles de détection */}
      <div className="rounded-xl border border-border bg-card p-5 shadow-xs">
        <div className="mb-4 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <BookOpen className="size-4 text-muted-foreground" />
            <h3 className="text-sm font-semibold text-foreground">
              Catalogue des règles de détection temps réel ({summary?.rules_count ?? 0})
            </h3>
          </div>
          <span className="text-xs text-muted-foreground">Cisco IOS &amp; FortiGate</span>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
          {(summary?.rules ?? []).map((rule) => (
            <div
              key={rule.id}
              className="flex flex-col justify-between space-y-2 rounded-lg border border-border bg-muted/20 p-3.5"
            >
              <div className="space-y-1.5">
                <div className="flex items-start justify-between gap-2">
                  <span className="text-xs font-semibold text-foreground">{rule.name}</span>
                  <SeverityBadge severity={rule.severity} />
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span
                    className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${
                      CATEGORY_BADGE[rule.category] ?? CATEGORY_BADGE.SYSTEM
                    }`}
                  >
                    {CATEGORY_LABELS[rule.category] ?? rule.category}
                  </span>
                  <span className="text-[10px] text-muted-foreground">{rule.vendor}</span>
                </div>
                <p className="text-[11px] text-muted-foreground">{rule.description}</p>
              </div>

              <div className="flex flex-wrap gap-1 pt-1">
                {rule.patterns.map((pat) => (
                  <code
                    key={pat}
                    className="rounded bg-background px-1.5 py-0.5 font-mono text-[10px] text-foreground border border-border"
                  >
                    {pat}
                  </code>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export default RealtimeEventsView;

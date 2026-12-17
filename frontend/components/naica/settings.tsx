"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Bot,
  CalendarClock,
  CheckCircle2,
  Clock,
  Cloud,
  Info,
  Loader2,
  Network,
  Plug,
  Plus,
  Radar,
  RefreshCw,
  RotateCcw,
  Save,
  Server,
  Shield,
  Trash2,
  Wifi,
  XCircle,
} from "lucide-react";
import { apiGet, apiPost } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Loading, ErrorBox } from "./bits";
import {
  aiProviderMode,
  DEFAULT_FRESHNESS_SECONDS,
  formatAge,
  type FreshnessSource,
} from "@/lib/truth";

type Cfg = Record<string, Record<string, unknown>>;

type SettingsTab = "connectors" | "watch" | "freshness" | "ai" | "system";

type ConnectorId =
  | "zabbix"
  | "prtg"
  | "opennms"
  | "unifi"
  | "cloud_aws"
  | "cloud_azure"
  | "cloud_gcp"
  | "wazuh"
  | "elastic_siem"
  | "splunk"
  | "syslog_cef"
  | "netbox"
  | "glpi"
  | "nvd"
  | "operator_feeds";

type ConnectorMode = "Lecture seule" | "Bidirectionnel" | "Export sortant";

interface ConnectorTileMeta {
  id: ConnectorId;
  name: string;
  mode: ConnectorMode;
  summary: string;
}

interface ConnectorCategoryGroup {
  id: string;
  title: string;
  icon: React.ComponentType<{ className?: string }>;
  items: ConnectorTileMeta[];
}

const CONNECTOR_CATEGORIES: ConnectorCategoryGroup[] = [
  {
    id: "supervision",
    title: "Supervision",
    icon: Activity,
    items: [
      {
        id: "zabbix",
        name: "Zabbix",
        mode: "Lecture seule",
        summary: "Hôtes, déclencheurs actifs et mesures de disponibilité.",
      },
      {
        id: "prtg",
        name: "PRTG",
        mode: "Lecture seule",
        summary: "Sondes et états de capteurs collectés depuis PRTG.",
      },
      {
        id: "opennms",
        name: "OpenNMS",
        mode: "Lecture seule",
        summary: "Alarmes, pannes actives (outages) et nœuds OpenNMS.",
      },
      {
        id: "unifi",
        name: "Ubiquiti UniFi",
        mode: "Lecture seule",
        summary: "API Network v11.1.61 (Local ou Cloud Proxy) : sites, switchs, AP, clients & alertes API-first.",
      },
    ],
  },
  {
    id: "cloud_hybrid",
    title: "Infra Cloud & Hybride",
    icon: Cloud,
    items: [
      {
        id: "cloud_aws",
        name: "AWS",
        mode: "Lecture seule",
        summary: "VPCs, VPN site-to-site, Security Groups, instances EC2 et posture hybride.",
      },
      {
        id: "cloud_azure",
        name: "Microsoft Azure",
        mode: "Lecture seule",
        summary: "VNets, passerelles VPN, NSGs, VMs et corrélation réseau hybride.",
      },
      {
        id: "cloud_gcp",
        name: "Google Cloud (GCP)",
        mode: "Lecture seule",
        summary: "Réseaux VPC, tunnels VPN, règles pare-feu et instances Compute Engine.",
      },
    ],
  },
  {
    id: "siem",
    title: "SIEM & Sécurité",
    icon: Shield,
    items: [
      {
        id: "wazuh",
        name: "Wazuh",
        mode: "Lecture seule",
        summary: "Agents Wazuh et alertes d'agents déconnectés (API JWT).",
      },
      {
        id: "elastic_siem",
        name: "Elastic SIEM",
        mode: "Lecture seule",
        summary: "Alertes sécurité ouvertes collectées depuis Elasticsearch.",
      },
      {
        id: "splunk",
        name: "Splunk",
        mode: "Lecture seule",
        summary: "Alertes déclenchées via l'API REST Splunk (jeton Bearer).",
      },
      {
        id: "syslog_cef",
        name: "Export Syslog / CEF",
        mode: "Export sortant",
        summary: "Export des alertes critiques/hautes en ArcSight CEF / RFC 5424.",
      },
    ],
  },
  {
    id: "ipam_ticketing",
    title: "IPAM & Ticketing",
    icon: Network,
    items: [
      {
        id: "netbox",
        name: "NetBox",
        mode: "Lecture seule",
        summary: "Enrichissement des sites, équipements, adresses IP et VLANs.",
      },
      {
        id: "glpi",
        name: "GLPI",
        mode: "Bidirectionnel",
        summary: "Ouverture de tickets et retour des statuts GLPI vers NAICA.",
      },
    ],
  },
  {
    id: "watch_operators",
    title: "Veille & Opérateurs",
    icon: Radar,
    items: [
      {
        id: "nvd",
        name: "NVD (CVE API v2.0)",
        mode: "Lecture seule",
        summary: "Base nationale de vulnérabilités pour Cisco et Fortinet.",
      },
      {
        id: "operator_feeds",
        name: "Annonces opérateurs",
        mode: "Lecture seule",
        summary: "Flux RSS, Atom et pages d'état d'incidents et maintenances.",
      },
    ],
  },
];

function connectorModeBadgeClass(mode: ConnectorMode): string {
  if (mode === "Bidirectionnel") {
    return "border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300";
  }
  if (mode === "Export sortant") {
    return "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300";
  }
  return "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300";
}

interface OperatorFeed {
  name: string;
  operator: string;
  url: string;
  format: "rss" | "atom" | "json";
  enabled: boolean;
}

interface ConnectorRunInfo {
  status?: string;
  finished_at?: string;
  items_fetched?: number;
  items_matched?: number;
  error?: string | null;
}

interface ConnectorStatusEntry {
  name?: string;
  enabled?: boolean;
  configured?: boolean;
  last_run?: ConnectorRunInfo | null;
  counts?: Record<string, number | boolean>;
}

interface ConnectorsApiResponse {
  connectors?: Record<string, ConnectorStatusEntry> | ConnectorStatusEntry[];
}

interface ConnectorTestResponse {
  ok: boolean;
  message: string;
  version?: string;
  latency_ms?: number;
}

interface ConnectorSyncResponse {
  ok: boolean;
  message?: string;
  items_fetched?: number;
  items_matched?: number;
  updated?: number;
  error?: string;
}

interface OllamaTestResponse {
  ok: boolean;
  mode: string;
  base_url: string;
  configured_model: string;
  available_models?: string[];
  model_present?: boolean;
  message: string;
}

interface ActionFeedback {
  tone: "success" | "error";
  text: string;
}

const EMPTY_SECRETS = {
  ollama_api_key: "",
  fortigate_pass: "",
  fortigate_token: "",
  smtp_pass: "",
  opennms_pass: "",
  netbox_token: "",
  zabbix_token: "",
  zabbix_password: "",
  prtg_token: "",
  prtg_passhash: "",
  wazuh_password: "",
  elastic_api_key: "",
  splunk_token: "",
  glpi_app_token: "",
  glpi_user_token: "",
  nvd_api_key: "",
  unifi_api_key: "",
  aws_access_key_id: "",
  aws_secret_access_key: "",
  azure_client_secret: "",
  azure_token: "",
  gcp_token: "",
};

type SecretsState = typeof EMPTY_SECRETS;

const TABS: Array<{ id: SettingsTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: "connectors", label: "Connecteurs externes", icon: Plug },
  { id: "watch", label: "Veille & Planification", icon: CalendarClock },
  { id: "freshness", label: "Fraîcheur des données", icon: Clock },
  { id: "ai", label: "Assistant IA", icon: Bot },
  { id: "system", label: "Collecte, FortiGate & Notifications", icon: Server },
];

const LOCAL_MODEL_PRESETS = ["qwen2.5-coder:7b", "llama3.1:8b", "mistral:7b"] as const;

const WATCH_SOURCE_META: Array<{
  key: "cisa_kev" | "first_epss" | "fortinet_csaf" | "nvd";
  label: string;
  description: string;
  defaultHours: number;
}> = [
  {
    key: "cisa_kev",
    label: "CISA KEV",
    description: "Catalogue officiel des vulnérabilités activement exploitées.",
    defaultHours: 24,
  },
  {
    key: "first_epss",
    label: "FIRST EPSS",
    description: "Scores de probabilité d'exploitation pour prioriser les correctifs.",
    defaultHours: 24,
  },
  {
    key: "fortinet_csaf",
    label: "Fortinet CSAF",
    description: "Avis de sécurité PSIRT Fortinet au format structuré CSAF.",
    defaultHours: 12,
  },
  {
    key: "nvd",
    label: "NVD (Base CVE API v2.0)",
    description: "Base nationale de vulnérabilités (scores CVSS et descriptions CVE).",
    defaultHours: 24,
  },
];

const FRESHNESS_FIELDS: Array<{
  key: FreshnessSource;
  label: string;
  description: string;
}> = [
  {
    key: "ping",
    label: "Joignabilité (Ping)",
    description: "Validité d'un test de joignabilité ICMP/TCP.",
  },
  {
    key: "snmp",
    label: "Supervision SNMP",
    description: "Validité des métriques SNMP (interfaces, CPU, mémoire).",
  },
  {
    key: "config",
    label: "Configuration SSH",
    description: "Validité de la dernière sauvegarde de configuration.",
  },
  {
    key: "fortigate_api",
    label: "API FortiGate",
    description: "Validité des états collectés via l'API FortiOS.",
  },
  {
    key: "watch",
    label: "Veille vulnérabilités (CVE)",
    description: "Validité de la synchronisation des flux de veille sécurité.",
  },
  {
    key: "connectors",
    label: "Connecteurs externes",
    description: "Validité des données issues de NetBox, Zabbix, PRTG et GLPI.",
  },
];

function asRecord(val: unknown): Record<string, unknown> {
  return val && typeof val === "object" && !Array.isArray(val) ? (val as Record<string, unknown>) : {};
}

function formatDurationHint(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return "seuil invalide";
  if (seconds < 60) return `${Math.round(seconds)} s`;
  if (seconds < 3600) {
    const mins = Math.floor(seconds / 60);
    const rem = Math.round(seconds % 60);
    return rem > 0 ? `${mins} min ${rem} s` : `${mins} min`;
  }
  const hours = seconds / 3600;
  if (hours < 24) {
    const rounded = Number.isInteger(hours) ? String(hours) : hours.toFixed(1).replace(".", ",");
    return `${rounded} h`;
  }
  const days = hours / 24;
  const hStr = Number.isInteger(hours) ? String(hours) : hours.toFixed(1).replace(".", ",");
  const dStr = Number.isInteger(days) ? String(days) : days.toFixed(1).replace(".", ",");
  return `${hStr} h (${dStr} j)`;
}

function formatLastSync(iso?: string | null): string | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return null;
  const ageSec = Math.max(0, (Date.now() - ms) / 1000);
  return formatAge(ageSec);
}

function connectorBadge(entry?: ConnectorStatusEntry): { label: string; className: string } {
  if (entry?.last_run?.status === "error" || entry?.last_run?.error) {
    return {
      label: "Erreur",
      className: "border-red-500/30 bg-red-500/15 text-red-700 dark:text-red-400",
    };
  }
  if (entry?.enabled && entry?.configured) {
    return {
      label: "Actif",
      className: "border-emerald-500/30 bg-emerald-500/15 text-emerald-700 dark:text-emerald-400",
    };
  }
  if (entry?.configured) {
    return {
      label: "Configuré",
      className: "border-blue-500/30 bg-blue-500/15 text-blue-700 dark:text-blue-400",
    };
  }
  return {
    label: "Non configuré",
    className: "border-border bg-muted text-muted-foreground",
  };
}

export function SettingsContent() {
  const [cfg, setCfg] = useState<Cfg | null>(null);
  const [connectorStatuses, setConnectorStatuses] = useState<Record<string, ConnectorStatusEntry>>({});
  const [activeTab, setActiveTab] = useState<SettingsTab>("connectors");
  const [selectedConnector, setSelectedConnector] = useState<ConnectorId | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<ActionFeedback | null>(null);
  const [busy, setBusy] = useState(false);
  const [secrets, setSecrets] = useState<SecretsState>({ ...EMPTY_SECRETS });
  const [recipients, setRecipients] = useState<string | null>(null);

  const [testingConn, setTestingConn] = useState<Record<string, boolean>>({});
  const [syncingConn, setSyncingConn] = useState<Record<string, boolean>>({});
  const [connFeedback, setConnFeedback] = useState<Record<string, ActionFeedback>>({});

  const [ollamaTesting, setOllamaTesting] = useState(false);
  const [ollamaResult, setOllamaResult] = useState<OllamaTestResponse | null>(null);
  const [ollamaError, setOllamaError] = useState<string | null>(null);

  const loadConnectors = useCallback(async () => {
    try {
      const res = await apiGet<ConnectorsApiResponse>("/api/v1/connectors");
      const raw = res?.connectors;
      if (Array.isArray(raw)) {
        const mapped: Record<string, ConnectorStatusEntry> = {};
        for (const item of raw) {
          if (item && typeof item.name === "string") {
            mapped[item.name] = item;
          }
        }
        setConnectorStatuses(mapped);
      } else {
        setConnectorStatuses(raw ?? {});
      }
    } catch {
      // L'endpoint peut ne pas être encore disponible : on conserve l'état neutre.
    }
  }, []);

  useEffect(() => {
    apiGet<Cfg>("/api/v1/settings").then(setCfg).catch((e) => setError(String(e)));
    loadConnectors();
  }, [loadConnectors]);

  // Initialise la liste de destinataires depuis la config (une fois)
  useEffect(() => {
    if (cfg && recipients === null) {
      const mail = asRecord(asRecord(cfg.notifications).mail);
      const list = Array.isArray(mail.recipients_critical) ? (mail.recipients_critical as string[]) : [];
      setRecipients(list.join("\n"));
    }
  }, [cfg, recipients]);

  function upd(section: string, key: string, value: unknown) {
    setCfg((c) => (c ? { ...c, [section]: { ...asRecord(c[section]), [key]: value } } : c));
  }

  function updMail(key: string, value: unknown) {
    setCfg((c) => {
      if (!c) return c;
      const notif = asRecord(c.notifications);
      const mail = asRecord(notif.mail);
      return { ...c, notifications: { ...notif, mail: { ...mail, [key]: value } } };
    });
  }

  function updGlpi(key: string, value: unknown) {
    setCfg((c) => {
      if (!c) return c;
      const notif = asRecord(c.notifications);
      const glpi = asRecord(notif.glpi);
      return { ...c, notifications: { ...notif, glpi: { ...glpi, [key]: value } } };
    });
  }

  function updConnector(name: string, key: string, value: unknown) {
    setCfg((c) => {
      if (!c) return c;
      const connectors = asRecord(c.connectors);
      const item = asRecord(connectors[name]);
      return { ...c, connectors: { ...connectors, [name]: { ...item, [key]: value } } };
    });
  }

  function getOperatorFeeds(): OperatorFeed[] {
    const raw = asRecord(asRecord(cfg?.connectors).operator_feeds).feeds;
    if (!Array.isArray(raw)) return [];
    return raw.map((item) => {
      const r = asRecord(item);
      const fmt = r.format === "atom" || r.format === "json" ? r.format : "rss";
      return {
        name: String(r.name ?? ""),
        operator: String(r.operator ?? ""),
        url: String(r.url ?? ""),
        format: fmt,
        enabled: r.enabled !== false,
      };
    });
  }

  function setOperatorFeeds(feeds: OperatorFeed[]) {
    updConnector("operator_feeds", "feeds", feeds);
  }

  function updOperatorFeed(index: number, patch: Partial<OperatorFeed>) {
    const next = getOperatorFeeds().map((f, i) => (i === index ? { ...f, ...patch } : f));
    setOperatorFeeds(next);
  }

  function addOperatorFeed() {
    setOperatorFeeds([
      ...getOperatorFeeds(),
      { name: "", operator: "", url: "", format: "rss", enabled: true },
    ]);
  }

  function removeOperatorFeed(index: number) {
    setOperatorFeeds(getOperatorFeeds().filter((_, i) => i !== index));
  }

  function updWatchSchedulerEnabled(enabled: boolean) {
    setCfg((c) => {
      if (!c) return c;
      const watch = asRecord(c.watch);
      const scheduler = asRecord(watch.scheduler);
      return { ...c, watch: { ...watch, scheduler: { ...scheduler, enabled } } };
    });
  }

  function getWatchSourceState(key: string, defaultHours: number): { enabled: boolean; intervalHours: number } {
    const watch = asRecord(cfg?.watch);
    const sources = asRecord(watch.sources);
    const scheduler = asRecord(watch.scheduler);
    const jobs = asRecord(scheduler.jobs);
    const srcVal = sources[key];
    const jobVal = asRecord(jobs[key]);

    let enabled = false;
    if (typeof srcVal === "boolean") {
      enabled = srcVal;
    } else if (srcVal && typeof srcVal === "object") {
      enabled = !!(srcVal as Record<string, unknown>).enabled;
    } else if (typeof jobVal.enabled === "boolean") {
      enabled = jobVal.enabled;
    }

    const rawHours =
      (typeof jobVal.interval_hours === "number" ? jobVal.interval_hours : undefined) ??
      (srcVal && typeof srcVal === "object" && typeof (srcVal as Record<string, unknown>).interval_hours === "number"
        ? ((srcVal as Record<string, unknown>).interval_hours as number)
        : undefined) ??
      defaultHours;

    return { enabled, intervalHours: rawHours };
  }

  function updWatchSource(key: string, patch: { enabled?: boolean; intervalHours?: number }) {
    setCfg((c) => {
      if (!c) return c;
      const watch = asRecord(c.watch);
      const sources = asRecord(watch.sources);
      const scheduler = asRecord(watch.scheduler);
      const jobs = asRecord(scheduler.jobs);
      const prevSrc = sources[key];
      const prevJob = asRecord(jobs[key]);

      const nextSources = { ...sources };
      if (patch.enabled !== undefined) {
        if (prevSrc && typeof prevSrc === "object") {
          nextSources[key] = { ...(prevSrc as Record<string, unknown>), enabled: patch.enabled };
        } else {
          nextSources[key] = patch.enabled;
        }
      }

      const nextJob: Record<string, unknown> = { ...prevJob };
      if (patch.enabled !== undefined) nextJob.enabled = patch.enabled;
      if (patch.intervalHours !== undefined) nextJob.interval_hours = patch.intervalHours;

      return {
        ...c,
        watch: {
          ...watch,
          sources: nextSources,
          scheduler: {
            ...scheduler,
            jobs: { ...jobs, [key]: nextJob },
          },
        },
      };
    });
  }

  function updFreshness(key: FreshnessSource, seconds: number) {
    setCfg((c) => {
      if (!c) return c;
      const fresh = asRecord(c.freshness);
      return { ...c, freshness: { ...fresh, [key]: seconds } };
    });
  }

  function resetFreshnessDefaults() {
    setCfg((c) => (c ? { ...c, freshness: { ...DEFAULT_FRESHNESS_SECONDS } } : c));
  }

  async function testConnector(name: string) {
    setTestingConn((s) => ({ ...s, [name]: true }));
    setConnFeedback((f) => {
      const copy = { ...f };
      delete copy[name];
      return copy;
    });
    try {
      const res = await apiPost<ConnectorTestResponse>(`/api/v1/connectors/${name}/test`, {});
      const extras: string[] = [];
      if (res.version) extras.push(`version ${res.version}`);
      if (typeof res.latency_ms === "number") extras.push(`${Math.round(res.latency_ms)} ms`);
      const suffix = extras.length > 0 ? ` (${extras.join(" · ")})` : "";
      setConnFeedback((f) => ({
        ...f,
        [name]: {
          tone: res.ok ? "success" : "error",
          text: `${res.message || (res.ok ? "Connexion réussie." : "Échec de connexion.")}${suffix}`,
        },
      }));
    } catch (e) {
      setConnFeedback((f) => ({
        ...f,
        [name]: { tone: "error", text: `Erreur lors du test : ${String(e)}` },
      }));
    } finally {
      setTestingConn((s) => ({ ...s, [name]: false }));
    }
  }

  async function syncConnector(name: string) {
    setSyncingConn((s) => ({ ...s, [name]: true }));
    setConnFeedback((f) => {
      const copy = { ...f };
      delete copy[name];
      return copy;
    });
    try {
      const res = await apiPost<ConnectorSyncResponse>(`/api/v1/connectors/${name}/sync`, {});
      if (res.ok) {
        const parts: string[] = [];
        if (typeof res.items_fetched === "number") parts.push(`${res.items_fetched} récupéré(s)`);
        if (typeof res.items_matched === "number") parts.push(`${res.items_matched} associé(s)`);
        if (typeof res.updated === "number") parts.push(`${res.updated} mis à jour`);
        const detail = parts.length > 0 ? ` — ${parts.join(", ")}` : "";
        setConnFeedback((f) => ({
          ...f,
          [name]: {
            tone: "success",
            text: `${res.message || "Synchronisation terminée"}${detail}.`,
          },
        }));
        await loadConnectors();
      } else {
        setConnFeedback((f) => ({
          ...f,
          [name]: {
            tone: "error",
            text: res.error || res.message || "Échec de la synchronisation.",
          },
        }));
      }
    } catch (e) {
      setConnFeedback((f) => ({
        ...f,
        [name]: { tone: "error", text: `Erreur de synchronisation : ${String(e)}` },
      }));
    } finally {
      setSyncingConn((s) => ({ ...s, [name]: false }));
    }
  }

  async function testOllama() {
    setOllamaTesting(true);
    setOllamaResult(null);
    setOllamaError(null);
    try {
      const res = await apiPost<OllamaTestResponse>("/api/v1/connectors/ollama/test", {});
      setOllamaResult(res);
    } catch (e) {
      setOllamaError(`Erreur lors du test du modèle : ${String(e)}`);
    } finally {
      setOllamaTesting(false);
    }
  }

  async function save() {
    if (!cfg) return;
    setBusy(true);
    setMsg(null);
    try {
      const mail = asRecord(asRecord(cfg.notifications).mail);
      const glpi = asRecord(asRecord(cfg.notifications).glpi);
      const list = (recipients ?? "")
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      const connectors = asRecord(cfg.connectors);
      const netbox = asRecord(connectors.netbox);
      const zabbix = asRecord(connectors.zabbix);
      const prtg = asRecord(connectors.prtg);
      const opennms = asRecord(cfg.opennms);
      const wazuh = asRecord(connectors.wazuh);
      const elasticSiem = asRecord(connectors.elastic_siem);
      const splunk = asRecord(connectors.splunk);
      const syslogCef = asRecord(connectors.syslog_cef);
      const nvd = asRecord(connectors.nvd);
      const opFeeds = asRecord(connectors.operator_feeds);
      const unifiCfg = asRecord(connectors.unifi);
      const cloudAws = asRecord(connectors.cloud_aws);
      const cloudAzure = asRecord(connectors.cloud_azure);
      const cloudGcp = asRecord(connectors.cloud_gcp);

      const watch = asRecord(cfg.watch);
      const watchScheduler = asRecord(watch.scheduler);
      const watchSources = asRecord(watch.sources);

      const fresh = asRecord(cfg.freshness);
      const freshnessPayload: Record<FreshnessSource, number> = {
        ping: Number(fresh.ping ?? DEFAULT_FRESHNESS_SECONDS.ping),
        snmp: Number(fresh.snmp ?? DEFAULT_FRESHNESS_SECONDS.snmp),
        config: Number(fresh.config ?? DEFAULT_FRESHNESS_SECONDS.config),
        fortigate_api: Number(fresh.fortigate_api ?? DEFAULT_FRESHNESS_SECONDS.fortigate_api),
        watch: Number(fresh.watch ?? DEFAULT_FRESHNESS_SECONDS.watch),
        connectors: Number(fresh.connectors ?? DEFAULT_FRESHNESS_SECONDS.connectors),
      };

      const body = {
        collection: cfg.collection,
        schedule: cfg.schedule,
        ollama: {
          enabled: !!cfg.ollama?.enabled,
          base_url: cfg.ollama?.base_url ?? "",
          model: cfg.ollama?.model ?? "",
        },
        cisco_psirt: { min_cvss_score: cfg.cisco_psirt?.min_cvss_score },
        fortigate: {
          enabled: !!cfg.fortigate?.enabled,
          scheme: cfg.fortigate?.scheme,
          port: cfg.fortigate?.port,
          username: cfg.fortigate?.username,
          allow_password_auth: cfg.fortigate?.allow_password_auth ?? true,
        },
        opennms: {
          enabled: !!opennms.enabled,
          base_url: opennms.base_url ?? "",
          api_path: opennms.api_path ?? "/api/v2",
          username: opennms.username ?? "",
          verify_tls: opennms.verify_tls !== false,
        },
        ticketing: {
          enabled: !!asRecord(cfg.ticketing).enabled,
          delivery_mode: asRecord(cfg.ticketing).delivery_mode ?? "mock",
        },
        deployment: {
          external_effects: {
            ticketing_live: !!asRecord(asRecord(cfg.deployment).external_effects).ticketing_live,
          },
        },
        notifications: {
          mail: {
            smtp_host: mail.smtp_host,
            smtp_port: mail.smtp_port,
            smtp_tls: mail.smtp_tls,
            from_addr: mail.from_addr,
            from_name: mail.from_name ?? "NAICA",
            recipients_critical: list,
            recipients_daily: list,
            recipients_weekly: list,
          },
          glpi: {
            enabled: !!glpi.enabled,
            mode: glpi.mode ?? "api_rest",
            api_url: glpi.api_url ?? "",
            bidirectional: !!glpi.bidirectional,
            verify_tls: glpi.verify_tls !== false,
            auto_ticket_monthly: !!glpi.auto_ticket_monthly,
          },
        },
        connectors: {
          netbox: {
            enabled: !!netbox.enabled,
            url: netbox.url ?? "",
            verify_tls: netbox.verify_tls !== false,
          },
          zabbix: {
            enabled: !!zabbix.enabled,
            url: zabbix.url ?? "",
            username: zabbix.username ?? "",
            verify_tls: zabbix.verify_tls !== false,
          },
          prtg: {
            enabled: !!prtg.enabled,
            url: prtg.url ?? "",
            username: prtg.username ?? "",
            verify_tls: prtg.verify_tls !== false,
          },
          wazuh: {
            enabled: !!wazuh.enabled,
            url: wazuh.url ?? "",
            username: wazuh.username ?? "",
            verify_tls: wazuh.verify_tls !== false,
          },
          elastic_siem: {
            enabled: !!elasticSiem.enabled,
            url: elasticSiem.url ?? "",
            index: elasticSiem.index ?? ".alerts-security.alerts-*",
            verify_tls: elasticSiem.verify_tls !== false,
          },
          splunk: {
            enabled: !!splunk.enabled,
            url: splunk.url ?? "",
            search_query: splunk.search_query ?? "",
            verify_tls: splunk.verify_tls !== false,
          },
          syslog_cef: {
            enabled: !!syslogCef.enabled,
            host: syslogCef.host ?? "",
            port: Number(syslogCef.port ?? 514),
            protocol: syslogCef.protocol ?? "udp",
            min_severity: syslogCef.min_severity ?? "HAUTE",
          },
          nvd: {
            enabled: !!nvd.enabled,
            days_back: Number(nvd.days_back ?? 30),
          },
          operator_feeds: {
            enabled: !!opFeeds.enabled,
            feeds: getOperatorFeeds(),
          },
          unifi: {
            enabled: !!unifiCfg.enabled,
            mode: String(unifiCfg.mode ?? "local"),
            url: String(unifiCfg.url ?? ""),
            console_id: String(unifiCfg.console_id ?? ""),
            verify_tls: unifiCfg.verify_tls === true,
            include_clients: unifiCfg.include_clients !== false,
            include_stats: unifiCfg.include_stats !== false,
            syslog_fallback_enabled: unifiCfg.syslog_fallback_enabled !== false,
          },
          cloud_aws: {
            enabled: !!cloudAws.enabled,
            regions: Array.isArray(cloudAws.regions)
              ? cloudAws.regions
              : String(cloudAws.regions ?? "eu-west-3")
                  .split(",")
                  .map((s) => s.trim())
                  .filter(Boolean),
          },
          cloud_azure: {
            enabled: !!cloudAzure.enabled,
            subscription_id: String(cloudAzure.subscription_id ?? ""),
            tenant_id: String(cloudAzure.tenant_id ?? ""),
            client_id: String(cloudAzure.client_id ?? ""),
            verify_tls: cloudAzure.verify_tls !== false,
          },
          cloud_gcp: {
            enabled: !!cloudGcp.enabled,
            project_id: String(cloudGcp.project_id ?? ""),
            verify_tls: cloudGcp.verify_tls !== false,
          },
        },
        watch: {
          scheduler: {
            enabled: !!watchScheduler.enabled,
            jobs: asRecord(watchScheduler.jobs),
          },
          sources: watchSources,
        },
        freshness: freshnessPayload,
        secrets: Object.fromEntries(Object.entries(secrets).filter(([, v]) => v)),
      };

      const r = await apiPost<{ ok: boolean; error?: string }>("/api/v1/settings", body);
      if (r.ok) {
        setMsg({ tone: "success", text: "Paramètres enregistrés avec succès." });
        setSecrets({ ...EMPTY_SECRETS });
        await loadConnectors();
      } else {
        setMsg({ tone: "error", text: `Erreur d'enregistrement : ${r.error ?? "inconnue"}` });
      }
    } catch (e) {
      setMsg({ tone: "error", text: `Erreur réseau : ${String(e)}` });
    } finally {
      setBusy(false);
    }
  }

  if (error) return <ErrorBox error={error} />;
  if (!cfg) return <Loading />;

  const ol = asRecord(cfg.ollama);
  const co = asRecord(cfg.collection);
  const sc = asRecord(cfg.schedule);
  const fg = asRecord(cfg.fortigate);
  const ps = asRecord(cfg.cisco_psirt);
  const notif = asRecord(cfg.notifications);
  const mail = asRecord(notif.mail);
  const glpi = asRecord(notif.glpi);
  const connectors = asRecord(cfg.connectors);
  const netbox = asRecord(connectors.netbox);
  const zabbix = asRecord(connectors.zabbix);
  const prtg = asRecord(connectors.prtg);
  const opennms = asRecord(cfg.opennms);
  const unifiCfg = asRecord(connectors.unifi);
  const cloudAws = asRecord(connectors.cloud_aws);
  const cloudAzure = asRecord(connectors.cloud_azure);
  const cloudGcp = asRecord(connectors.cloud_gcp);
  const wazuh = asRecord(connectors.wazuh);
  const elasticSiem = asRecord(connectors.elastic_siem);
  const splunk = asRecord(connectors.splunk);
  const syslogCef = asRecord(connectors.syslog_cef);
  const nvd = asRecord(connectors.nvd);
  const opFeedsCfg = asRecord(connectors.operator_feeds);
  const operatorFeeds = getOperatorFeeds();
  const watch = asRecord(cfg.watch);
  const watchScheduler = asRecord(watch.scheduler);
  const fresh = asRecord(cfg.freshness);

  return (
    <div className="flex h-full w-full flex-col overflow-hidden">
      {/* Barre d'onglets */}
      <div className="shrink-0 border-b border-border bg-card/60 px-4 pt-3">
        <div className="mx-auto flex w-full max-w-4xl flex-wrap gap-1">
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => {
                  if (tab.id === "connectors" && activeTab === "connectors") {
                    setSelectedConnector(null);
                  }
                  setActiveTab(tab.id);
                }}
                className={`flex items-center gap-2 rounded-t-lg border-b-2 px-3 py-2 text-xs font-medium transition-colors sm:text-sm ${
                  active
                    ? "border-primary bg-background text-foreground"
                    : "border-transparent text-muted-foreground hover:bg-muted/50 hover:text-foreground"
                }`}
              >
                <Icon className="size-4 shrink-0" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Contenu principal défilant */}
      <div className="flex-1 overflow-y-auto p-4 pb-8">
        <div className="mx-auto w-full max-w-4xl space-y-4">
          {/* ONGLET 1 : CONNECTEURS EXTERNES */}
          {activeTab === "connectors" && (
            <>
              {selectedConnector === null ? (
                <div className="space-y-5">
                  <div className="flex flex-col gap-2 rounded-lg border border-border bg-muted/40 p-3 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
                    <p>
                      Les connecteurs d&apos;inventaire, de supervision et SIEM fonctionnent en{" "}
                      <strong>lecture seule</strong> (sauf GLPI bidirectionnel et export Syslog / CEF). Les jetons et
                      mots de passe sont chiffrés dans le coffre-fort NAICA et ne sont jamais réaffichés après
                      enregistrement.
                    </p>
                    <span className="shrink-0 self-start rounded-full border border-border bg-background px-2.5 py-1 text-[11px] font-medium text-foreground sm:self-center">
                      {
                        CONNECTOR_CATEGORIES.flatMap((c) => c.items).filter(
                          (item) => connectorStatuses[item.id]?.enabled && connectorStatuses[item.id]?.configured
                        ).length
                      }{" "}
                      / 11 actifs
                    </span>
                  </div>

                  {CONNECTOR_CATEGORIES.map((category) => {
                    const CategoryIcon = category.icon;
                    return (
                      <section key={category.id} className="space-y-2.5">
                        <div className="flex items-center gap-2 border-b border-border/60 pb-1.5">
                          <CategoryIcon className="size-4 text-primary" />
                          <h3 className="text-xs font-semibold uppercase tracking-wide text-foreground">
                            {category.title}
                          </h3>
                          <span className="text-[11px] text-muted-foreground">({category.items.length})</span>
                        </div>

                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                          {category.items.map((item) => {
                            const status = connectorStatuses[item.id];
                            const badge = connectorBadge(status);
                            const lastRun = status?.last_run;
                            const lastSyncAge = formatLastSync(lastRun?.finished_at);

                            return (
                              <button
                                key={item.id}
                                type="button"
                                onClick={() => setSelectedConnector(item.id)}
                                className="group flex flex-col justify-between rounded-xl border border-border bg-card p-3.5 text-left transition-all hover:border-primary/50 hover:bg-accent/30 hover:shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                              >
                                <div className="space-y-2">
                                  <div className="flex items-start justify-between gap-2">
                                    <span className="text-sm font-semibold text-foreground group-hover:text-primary">
                                      {item.name}
                                    </span>
                                    <span
                                      className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-medium ${badge.className}`}
                                    >
                                      {badge.label}
                                    </span>
                                  </div>

                                  <div>
                                    <span
                                      className={`inline-block rounded-md border px-1.5 py-0.5 text-[10px] font-medium ${connectorModeBadgeClass(item.mode)}`}
                                    >
                                      {item.mode}
                                    </span>
                                  </div>

                                  <p className="line-clamp-2 text-xs text-muted-foreground">{item.summary}</p>
                                </div>

                                <div className="mt-3 flex items-center justify-between gap-2 border-t border-border/50 pt-2.5 text-[11px]">
                                  <span className="truncate text-muted-foreground">
                                    {lastRun?.error ? (
                                      <span className="text-red-600 dark:text-red-400">Erreur de synchro</span>
                                    ) : lastSyncAge ? (
                                      <>
                                        Synchro : <strong className="font-medium text-foreground">{lastSyncAge}</strong>
                                        {typeof lastRun?.items_fetched === "number" && (
                                          <> · {lastRun.items_fetched}</>
                                        )}
                                      </>
                                    ) : (
                                      "Aucune synchro"
                                    )}
                                  </span>
                                  <span className="inline-flex shrink-0 items-center gap-1 font-medium text-primary">
                                    Configurer
                                    <ArrowRight className="size-3 transition-transform group-hover:translate-x-0.5" />
                                  </span>
                                </div>
                              </button>
                            );
                          })}
                        </div>
                      </section>
                    );
                  })}
                </div>
              ) : (
                <div className="space-y-4">
                  {/* Barre de navigation retour + changement rapide de connecteur */}
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-card/80 px-3 py-2">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => setSelectedConnector(null)}
                    >
                      <ArrowLeft className="size-3.5" />
                      Retour aux connecteurs
                    </Button>

                    <div className="flex items-center gap-2">
                      <label htmlFor="connector-quick-switch" className="text-xs text-muted-foreground">
                        Connecteur :
                      </label>
                      <select
                        id="connector-quick-switch"
                        value={selectedConnector}
                        onChange={(e) => setSelectedConnector(e.target.value as ConnectorId)}
                        className="h-8 rounded-md border border-border bg-background px-2.5 text-xs font-medium text-foreground outline-none focus:ring-1 focus:ring-primary"
                      >
                        {CONNECTOR_CATEGORIES.map((cat) => (
                          <optgroup key={cat.id} label={cat.title}>
                            {cat.items.map((item) => (
                              <option key={item.id} value={item.id}>
                                {item.name} ({connectorBadge(connectorStatuses[item.id]).label})
                              </option>
                            ))}
                          </optgroup>
                        ))}
                      </select>
                    </div>
                  </div>

                  {/* NetBox */}
                  {selectedConnector === "netbox" && (
                  <ConnectorCard
                    title="NetBox (IPAM / DCIM — lecture seule)"
                description="Enrichit l'inventaire des sites, équipements, adresses IP et VLANs depuis NetBox."
                status={connectorStatuses.netbox}
                testing={!!testingConn.netbox}
                syncing={!!syncingConn.netbox}
                feedback={connFeedback.netbox}
                onTest={() => testConnector("netbox")}
                onSync={() => syncConnector("netbox")}
              >
                <Toggle
                  label="Activer le connecteur NetBox"
                  checked={!!netbox.enabled}
                  onChange={(v) => updConnector("netbox", "enabled", v)}
                />
                <Toggle
                  label="Vérifier le certificat TLS"
                  checked={netbox.verify_tls !== false}
                  onChange={(v) => updConnector("netbox", "verify_tls", v)}
                />
                <Field label="URL de l'instance NetBox">
                  <Input
                    value={String(netbox.url ?? "")}
                    onChange={(e) => updConnector("netbox", "url", e.target.value)}
                    placeholder="https://netbox.exemple.local"
                  />
                </Field>
                <Field label="Jeton d'API lecture seule (coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.netbox_token}
                    onChange={(e) => setSecrets({ ...secrets, netbox_token: e.target.value })}
                  />
                </Field>
              </ConnectorCard>
                  )}

              {/* Zabbix */}
                  {selectedConnector === "zabbix" && (
              <ConnectorCard
                title="Zabbix (Supervision — lecture seule)"
                description="Récupère les hôtes, déclencheurs actifs et mesures de disponibilité depuis l'API Zabbix."
                status={connectorStatuses.zabbix}
                testing={!!testingConn.zabbix}
                syncing={!!syncingConn.zabbix}
                feedback={connFeedback.zabbix}
                onTest={() => testConnector("zabbix")}
                onSync={() => syncConnector("zabbix")}
              >
                <Toggle
                  label="Activer le connecteur Zabbix"
                  checked={!!zabbix.enabled}
                  onChange={(v) => updConnector("zabbix", "enabled", v)}
                />
                <Toggle
                  label="Vérifier le certificat TLS"
                  checked={zabbix.verify_tls !== false}
                  onChange={(v) => updConnector("zabbix", "verify_tls", v)}
                />
                <Field label="URL de l'API Zabbix">
                  <Input
                    value={String(zabbix.url ?? "")}
                    onChange={(e) => updConnector("zabbix", "url", e.target.value)}
                    placeholder="https://zabbix.exemple.local/api_jsonrpc.php"
                  />
                </Field>
                <Field label="Utilisateur (compte lecture seule)">
                  <Input
                    value={String(zabbix.username ?? "")}
                    onChange={(e) => updConnector("zabbix", "username", e.target.value)}
                    placeholder="naica-ro"
                  />
                </Field>
                <Field label="Jeton d'API Zabbix (recommandé — coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.zabbix_token}
                    onChange={(e) => setSecrets({ ...secrets, zabbix_token: e.target.value })}
                  />
                </Field>
                <Field label="Mot de passe Zabbix (si jeton non utilisé — coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.zabbix_password}
                    onChange={(e) => setSecrets({ ...secrets, zabbix_password: e.target.value })}
                  />
                </Field>
              </ConnectorCard>
                  )}

              {/* PRTG */}
                  {selectedConnector === "prtg" && (
              <ConnectorCard
                title="PRTG (Supervision — lecture seule)"
                description="Collecte les sondes et états de capteurs depuis votre serveur PRTG."
                status={connectorStatuses.prtg}
                testing={!!testingConn.prtg}
                syncing={!!syncingConn.prtg}
                feedback={connFeedback.prtg}
                onTest={() => testConnector("prtg")}
                onSync={() => syncConnector("prtg")}
              >
                <Toggle
                  label="Activer le connecteur PRTG"
                  checked={!!prtg.enabled}
                  onChange={(v) => updConnector("prtg", "enabled", v)}
                />
                <Toggle
                  label="Vérifier le certificat TLS"
                  checked={prtg.verify_tls !== false}
                  onChange={(v) => updConnector("prtg", "verify_tls", v)}
                />
                <Field label="URL du serveur PRTG">
                  <Input
                    value={String(prtg.url ?? "")}
                    onChange={(e) => updConnector("prtg", "url", e.target.value)}
                    placeholder="https://prtg.exemple.local"
                  />
                </Field>
                <Field label="Utilisateur (compte lecture seule)">
                  <Input
                    value={String(prtg.username ?? "")}
                    onChange={(e) => updConnector("prtg", "username", e.target.value)}
                    placeholder="naica-ro"
                  />
                </Field>
                <Field label="Jeton d'API PRTG (coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.prtg_token}
                    onChange={(e) => setSecrets({ ...secrets, prtg_token: e.target.value })}
                  />
                </Field>
                <Field label="Empreinte de mot de passe (coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.prtg_passhash}
                    onChange={(e) => setSecrets({ ...secrets, prtg_passhash: e.target.value })}
                  />
                </Field>
              </ConnectorCard>
                  )}

              {/* Ubiquiti UniFi Network v11.1.61 */}
                  {selectedConnector === "unifi" && (
              <ConnectorCard
                title="Ubiquiti UniFi Network (API v11.1.61 — lecture seule)"
                description="Synchronise sites, switchs, bornes Wi-Fi, clients et télémétrie via X-API-Key (mode Local ou Cloud Proxy) avec génération d'alertes API-first pour contourner le syslog CEF Ubiquiti."
                status={connectorStatuses.unifi}
                testing={!!testingConn.unifi}
                syncing={!!syncingConn.unifi}
                feedback={connFeedback.unifi}
                onTest={() => testConnector("unifi")}
                onSync={() => syncConnector("unifi")}
              >
                <Toggle
                  label="Activer le connecteur UniFi Network"
                  checked={!!unifiCfg.enabled}
                  onChange={(v) => updConnector("unifi", "enabled", v)}
                />
                <Toggle
                  label="Vérifier le certificat TLS"
                  checked={unifiCfg.verify_tls === true}
                  onChange={(v) => updConnector("unifi", "verify_tls", v)}
                />
                <Field label="Mode de connexion">
                  <select
                    className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                    value={String(unifiCfg.mode ?? "local")}
                    onChange={(e) => updConnector("unifi", "mode", e.target.value)}
                  >
                    <option value="local">Console locale (/proxy/network/integration/v1)</option>
                    <option value="cloud">UniFi Site Manager Cloud Proxy (api.ui.com)</option>
                  </select>
                </Field>
                <Field label="URL console ou proxy">
                  <Input
                    value={String(unifiCfg.url ?? "")}
                    onChange={(e) => updConnector("unifi", "url", e.target.value)}
                    placeholder="https://192.0.2.1 ou https://api.ui.com"
                  />
                </Field>
                <Field label="Console ID (mode Cloud uniquement)">
                  <Input
                    value={String(unifiCfg.console_id ?? "")}
                    onChange={(e) => updConnector("unifi", "console_id", e.target.value)}
                    placeholder="Optionnel en mode local"
                  />
                </Field>
                <Field label="Clé API UniFi X-API-Key (coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.unifi_api_key}
                    onChange={(e) => setSecrets({ ...secrets, unifi_api_key: e.target.value })}
                  />
                </Field>
                <Toggle
                  label="Collecter les statistiques temps réel (CPU/RAM/Uplink)"
                  checked={unifiCfg.include_stats !== false}
                  onChange={(v) => updConnector("unifi", "include_stats", v)}
                />
                <Toggle
                  label="Collecter les clients connectés"
                  checked={unifiCfg.include_clients !== false}
                  onChange={(v) => updConnector("unifi", "include_clients", v)}
                />
              </ConnectorCard>
                  )}

              {/* Cloud AWS */}
                  {selectedConnector === "cloud_aws" && (
              <ConnectorCard
                title="AWS — Infra Cloud & Hybride (lecture seule)"
                description="Inventaire multi-régions VPC, subnets, passerelles VPN site-to-site, Security Groups, EC2 et corrélation hybride avec votre réseau on-prem."
                status={connectorStatuses.cloud_aws}
                testing={!!testingConn.cloud_aws}
                syncing={!!syncingConn.cloud_aws}
                feedback={connFeedback.cloud_aws}
                onTest={() => testConnector("cloud_aws")}
                onSync={() => syncConnector("cloud_aws")}
              >
                <div className="sm:col-span-2">
                  <Toggle
                    label="Activer le connecteur AWS (lecture seule)"
                    checked={!!cloudAws.enabled}
                    onChange={(v) => updConnector("cloud_aws", "enabled", v)}
                  />
                </div>
                <Field label="Régions AWS (séparées par des virgules)">
                  <Input
                    value={Array.isArray(cloudAws.regions) ? cloudAws.regions.join(", ") : String(cloudAws.regions ?? "eu-west-3")}
                    onChange={(e) =>
                      updConnector(
                        "cloud_aws",
                        "regions",
                        e.target.value.split(",").map((s) => s.trim()).filter(Boolean)
                      )
                    }
                    placeholder="eu-west-3, eu-west-1"
                  />
                </Field>
                <Field label="AWS Access Key ID (coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.aws_access_key_id}
                    onChange={(e) => setSecrets({ ...secrets, aws_access_key_id: e.target.value })}
                  />
                </Field>
                <Field label="AWS Secret Access Key (coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.aws_secret_access_key}
                    onChange={(e) => setSecrets({ ...secrets, aws_secret_access_key: e.target.value })}
                  />
                </Field>
              </ConnectorCard>
                  )}

              {/* Cloud Azure */}
                  {selectedConnector === "cloud_azure" && (
              <ConnectorCard
                title="Microsoft Azure — Infra Cloud & Hybride (lecture seule)"
                description="Collecte VNets, passerelles VPN, NSGs et VMs via Azure ARM REST API avec détection de règles exposées et corrélation hybride."
                status={connectorStatuses.cloud_azure}
                testing={!!testingConn.cloud_azure}
                syncing={!!syncingConn.cloud_azure}
                feedback={connFeedback.cloud_azure}
                onTest={() => testConnector("cloud_azure")}
                onSync={() => syncConnector("cloud_azure")}
              >
                <Toggle
                  label="Activer le connecteur Microsoft Azure"
                  checked={!!cloudAzure.enabled}
                  onChange={(v) => updConnector("cloud_azure", "enabled", v)}
                />
                <Toggle
                  label="Vérifier le certificat TLS"
                  checked={cloudAzure.verify_tls !== false}
                  onChange={(v) => updConnector("cloud_azure", "verify_tls", v)}
                />
                <Field label="Subscription ID">
                  <Input
                    value={String(cloudAzure.subscription_id ?? "")}
                    onChange={(e) => updConnector("cloud_azure", "subscription_id", e.target.value)}
                    placeholder="00000000-0000-0000-0000-000000000000"
                  />
                </Field>
                <Field label="Tenant ID (OAuth2)">
                  <Input
                    value={String(cloudAzure.tenant_id ?? "")}
                    onChange={(e) => updConnector("cloud_azure", "tenant_id", e.target.value)}
                    placeholder="Optionnel si Bearer token direct"
                  />
                </Field>
                <Field label="Client ID (Service Principal)">
                  <Input
                    value={String(cloudAzure.client_id ?? "")}
                    onChange={(e) => updConnector("cloud_azure", "client_id", e.target.value)}
                    placeholder="Application (client) ID"
                  />
                </Field>
                <Field label="Client Secret ou Bearer Token (coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.azure_client_secret}
                    onChange={(e) => setSecrets({ ...secrets, azure_client_secret: e.target.value })}
                  />
                </Field>
              </ConnectorCard>
                  )}

              {/* Cloud GCP */}
                  {selectedConnector === "cloud_gcp" && (
              <ConnectorCard
                title="Google Cloud (GCP) — Infra Cloud & Hybride (lecture seule)"
                description="Collecte réseaux VPC, sous-réseaux, tunnels VPN, règles pare-feu et instances Compute Engine avec analyse de posture."
                status={connectorStatuses.cloud_gcp}
                testing={!!testingConn.cloud_gcp}
                syncing={!!syncingConn.cloud_gcp}
                feedback={connFeedback.cloud_gcp}
                onTest={() => testConnector("cloud_gcp")}
                onSync={() => syncConnector("cloud_gcp")}
              >
                <Toggle
                  label="Activer le connecteur Google Cloud"
                  checked={!!cloudGcp.enabled}
                  onChange={(v) => updConnector("cloud_gcp", "enabled", v)}
                />
                <Toggle
                  label="Vérifier le certificat TLS"
                  checked={cloudGcp.verify_tls !== false}
                  onChange={(v) => updConnector("cloud_gcp", "verify_tls", v)}
                />
                <Field label="GCP Project ID">
                  <Input
                    value={String(cloudGcp.project_id ?? "")}
                    onChange={(e) => updConnector("cloud_gcp", "project_id", e.target.value)}
                    placeholder="my-gcp-project-id"
                  />
                </Field>
                <Field label="Jeton OAuth2 Bearer GCP (coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.gcp_token}
                    onChange={(e) => setSecrets({ ...secrets, gcp_token: e.target.value })}
                  />
                </Field>
              </ConnectorCard>
                  )}

              {/* OpenNMS */}
                  {selectedConnector === "opennms" && (
              <ConnectorCard
                title="OpenNMS (Supervision — lecture seule)"
                description="Synchronise les alarmes, pannes actives (outages) et nœuds depuis votre serveur OpenNMS."
                status={connectorStatuses.opennms}
                testing={!!testingConn.opennms}
                syncing={!!syncingConn.opennms}
                feedback={connFeedback.opennms}
                onTest={() => testConnector("opennms")}
                onSync={() => syncConnector("opennms")}
              >
                <Toggle
                  label="Activer le connecteur OpenNMS"
                  checked={!!opennms.enabled}
                  onChange={(v) => upd("opennms", "enabled", v)}
                />
                <Toggle
                  label="Vérifier le certificat TLS"
                  checked={opennms.verify_tls !== false}
                  onChange={(v) => upd("opennms", "verify_tls", v)}
                />
                <Field label="URL de base OpenNMS">
                  <Input
                    value={String(opennms.base_url ?? "")}
                    onChange={(e) => upd("opennms", "base_url", e.target.value)}
                    placeholder="https://opennms.exemple.local:8980/opennms"
                  />
                </Field>
                <Field label="Chemin de l'API REST">
                  <Input
                    value={String(opennms.api_path ?? "/api/v2")}
                    onChange={(e) => upd("opennms", "api_path", e.target.value)}
                    placeholder="/api/v2"
                  />
                </Field>
                <Field label="Utilisateur (compte lecture seule)">
                  <Input
                    value={String(opennms.username ?? "")}
                    onChange={(e) => upd("opennms", "username", e.target.value)}
                    placeholder="naica-ro"
                  />
                </Field>
                <Field label="Mot de passe OpenNMS (coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.opennms_pass}
                    onChange={(e) => setSecrets({ ...secrets, opennms_pass: e.target.value })}
                  />
                </Field>
              </ConnectorCard>
                  )}

              {/* Wazuh */}
                  {selectedConnector === "wazuh" && (
              <ConnectorCard
                title="Wazuh (SIEM / XDR — lecture seule)"
                description="Synchronise les agents Wazuh et les alertes d'agents déconnectés via l'API Manager (JWT)."
                status={connectorStatuses.wazuh}
                testing={!!testingConn.wazuh}
                syncing={!!syncingConn.wazuh}
                feedback={connFeedback.wazuh}
                onTest={() => testConnector("wazuh")}
                onSync={() => syncConnector("wazuh")}
              >
                <Toggle
                  label="Activer le connecteur Wazuh"
                  checked={!!wazuh.enabled}
                  onChange={(v) => updConnector("wazuh", "enabled", v)}
                />
                <Toggle
                  label="Vérifier le certificat TLS"
                  checked={wazuh.verify_tls !== false}
                  onChange={(v) => updConnector("wazuh", "verify_tls", v)}
                />
                <Field label="URL de l'API Wazuh">
                  <Input
                    value={String(wazuh.url ?? "")}
                    onChange={(e) => updConnector("wazuh", "url", e.target.value)}
                    placeholder="https://wazuh.exemple.local:55000"
                  />
                </Field>
                <Field label="Utilisateur API Wazuh (lecture seule)">
                  <Input
                    value={String(wazuh.username ?? "")}
                    onChange={(e) => updConnector("wazuh", "username", e.target.value)}
                    placeholder="wazuh-wui"
                  />
                </Field>
                <Field label="Mot de passe Wazuh (coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.wazuh_password}
                    onChange={(e) => setSecrets({ ...secrets, wazuh_password: e.target.value })}
                  />
                </Field>
              </ConnectorCard>
                  )}

              {/* Elastic SIEM */}
                  {selectedConnector === "elastic_siem" && (
              <ConnectorCard
                title="Elastic SIEM (lecture seule)"
                description="Collecte les alertes sécurité ouvertes depuis Elasticsearch (authentification par clé API)."
                status={connectorStatuses.elastic_siem}
                testing={!!testingConn.elastic_siem}
                syncing={!!syncingConn.elastic_siem}
                feedback={connFeedback.elastic_siem}
                onTest={() => testConnector("elastic_siem")}
                onSync={() => syncConnector("elastic_siem")}
              >
                <Toggle
                  label="Activer le connecteur Elastic SIEM"
                  checked={!!elasticSiem.enabled}
                  onChange={(v) => updConnector("elastic_siem", "enabled", v)}
                />
                <Toggle
                  label="Vérifier le certificat TLS"
                  checked={elasticSiem.verify_tls !== false}
                  onChange={(v) => updConnector("elastic_siem", "verify_tls", v)}
                />
                <Field label="URL Elasticsearch">
                  <Input
                    value={String(elasticSiem.url ?? "")}
                    onChange={(e) => updConnector("elastic_siem", "url", e.target.value)}
                    placeholder="https://elastic.exemple.local:9200"
                  />
                </Field>
                <Field label="Index des alertes sécurité">
                  <Input
                    value={String(elasticSiem.index ?? ".alerts-security.alerts-*")}
                    onChange={(e) => updConnector("elastic_siem", "index", e.target.value)}
                    placeholder=".alerts-security.alerts-*"
                  />
                </Field>
                <Field label="Clé API Elastic (coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.elastic_api_key}
                    onChange={(e) => setSecrets({ ...secrets, elastic_api_key: e.target.value })}
                  />
                </Field>
              </ConnectorCard>
                  )}

              {/* Splunk */}
                  {selectedConnector === "splunk" && (
              <ConnectorCard
                title="Splunk (SIEM — lecture seule)"
                description="Récupère les alertes déclenchées depuis l'API REST Splunk (jeton Bearer en lecture seule)."
                status={connectorStatuses.splunk}
                testing={!!testingConn.splunk}
                syncing={!!syncingConn.splunk}
                feedback={connFeedback.splunk}
                onTest={() => testConnector("splunk")}
                onSync={() => syncConnector("splunk")}
              >
                <Toggle
                  label="Activer le connecteur Splunk"
                  checked={!!splunk.enabled}
                  onChange={(v) => updConnector("splunk", "enabled", v)}
                />
                <Toggle
                  label="Vérifier le certificat TLS"
                  checked={splunk.verify_tls !== false}
                  onChange={(v) => updConnector("splunk", "verify_tls", v)}
                />
                <Field label="URL de l'API Splunk">
                  <Input
                    value={String(splunk.url ?? "")}
                    onChange={(e) => updConnector("splunk", "url", e.target.value)}
                    placeholder="https://splunk.exemple.local:8089"
                  />
                </Field>
                <Field label="Requête de recherche (optionnel)">
                  <Input
                    value={String(splunk.search_query ?? "")}
                    onChange={(e) => updConnector("splunk", "search_query", e.target.value)}
                    placeholder="search index=security severity=high"
                  />
                </Field>
                <Field label="Jeton Bearer Splunk (coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.splunk_token}
                    onChange={(e) => setSecrets({ ...secrets, splunk_token: e.target.value })}
                  />
                </Field>
              </ConnectorCard>
                  )}

              {/* Export SIEM Syslog / CEF */}
                  {selectedConnector === "syslog_cef" && (
              <ConnectorCard
                title="Export SIEM Syslog / CEF (QRadar, FortiSIEM, Graylog, Sentinel)"
                description="Exporte les alertes critiques et hautes NAICA au format ArcSight CEF / RFC 5424 vers votre collecteur SIEM."
                status={connectorStatuses.syslog_cef}
                testing={!!testingConn.syslog_cef}
                syncing={!!syncingConn.syslog_cef}
                feedback={connFeedback.syslog_cef}
                onTest={() => testConnector("syslog_cef")}
                onSync={() => syncConnector("syslog_cef")}
              >
                <Toggle
                  label="Activer l'export Syslog CEF"
                  checked={!!syslogCef.enabled}
                  onChange={(v) => updConnector("syslog_cef", "enabled", v)}
                />
                <Field label="Hôte du collecteur SIEM">
                  <Input
                    value={String(syslogCef.host ?? "")}
                    onChange={(e) => updConnector("syslog_cef", "host", e.target.value)}
                    placeholder="siem.exemple.local"
                  />
                </Field>
                <Field label="Port Syslog">
                  <Input
                    type="number"
                    value={String(syslogCef.port ?? 514)}
                    onChange={(e) => updConnector("syslog_cef", "port", Number(e.target.value) || 514)}
                    placeholder="514"
                  />
                </Field>
                <Field label="Protocole de transport">
                  <select
                    className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm text-foreground"
                    value={String(syslogCef.protocol ?? "udp")}
                    onChange={(e) => updConnector("syslog_cef", "protocol", e.target.value)}
                  >
                    <option value="udp">UDP (RFC 5424 / CEF)</option>
                    <option value="tcp">TCP (RFC 5424 / CEF)</option>
                  </select>
                </Field>
                <Field label="Sévérité minimale à exporter">
                  <select
                    className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm text-foreground"
                    value={String(syslogCef.min_severity ?? "HAUTE")}
                    onChange={(e) => updConnector("syslog_cef", "min_severity", e.target.value)}
                  >
                    <option value="CRITIQUE">Critique uniquement</option>
                    <option value="HAUTE">Haute et Critique</option>
                    <option value="MOYENNE">Moyenne et supérieure</option>
                    <option value="BASSE">Basse et supérieure</option>
                    <option value="INFO">Toutes (Info et supérieure)</option>
                  </select>
                </Field>
              </ConnectorCard>
                  )}

              {/* GLPI */}
                  {selectedConnector === "glpi" && (
              <ConnectorCard
                title="GLPI (Billetterie bidirectionnelle)"
                description="Ouverture de tickets vers GLPI et synchronisation retour des statuts GLPI vers NAICA."
                status={connectorStatuses.glpi}
                testing={!!testingConn.glpi}
                syncing={!!syncingConn.glpi}
                feedback={connFeedback.glpi}
                onTest={() => testConnector("glpi")}
                onSync={() => syncConnector("glpi")}
              >
                <Toggle
                  label="Activer le connecteur GLPI"
                  checked={!!glpi.enabled}
                  onChange={(v) => updGlpi("enabled", v)}
                />
                <Toggle
                  label="Synchronisation bidirectionnelle (retour des statuts GLPI → NAICA)"
                  checked={!!glpi.bidirectional}
                  onChange={(v) => updGlpi("bidirectional", v)}
                />
                <Toggle
                  label="Vérifier le certificat TLS"
                  checked={glpi.verify_tls !== false}
                  onChange={(v) => updGlpi("verify_tls", v)}
                />
                <Toggle
                  label="Création automatique du ticket mensuel"
                  checked={!!glpi.auto_ticket_monthly}
                  onChange={(v) => updGlpi("auto_ticket_monthly", v)}
                />
                <Field label="URL de l'API REST GLPI">
                  <Input
                    value={String(glpi.api_url ?? "")}
                    onChange={(e) => updGlpi("api_url", e.target.value)}
                    placeholder="https://glpi.exemple.local/apirest.php"
                  />
                </Field>
                <Field label="Mode de liaison GLPI">
                  <select
                    value={String(glpi.mode ?? "api_rest")}
                    onChange={(e) => updGlpi("mode", e.target.value)}
                    className="w-full rounded-md border border-border bg-card px-2 py-1.5 text-sm outline-none focus:ring-1 focus:ring-primary"
                  >
                    <option value="api_rest">API REST GLPI (/apirest.php)</option>
                    <option value="mail">Courriel (collecteur Helpdesk)</option>
                  </select>
                </Field>
                <Field label="Jeton d'application GLPI (coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.glpi_app_token}
                    onChange={(e) => setSecrets({ ...secrets, glpi_app_token: e.target.value })}
                  />
                </Field>
                <Field label="Jeton utilisateur GLPI (coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.glpi_user_token}
                    onChange={(e) => setSecrets({ ...secrets, glpi_user_token: e.target.value })}
                  />
                </Field>
              </ConnectorCard>
                  )}

              {/* NVD */}
                  {selectedConnector === "nvd" && (
              <ConnectorCard
                title="NVD (Base CVE API v2.0)"
                description="Interroge la base nationale de vulnérabilités pour enrichir les équipements Cisco et Fortinet."
                status={connectorStatuses.nvd}
                testing={!!testingConn.nvd}
                syncing={!!syncingConn.nvd}
                feedback={connFeedback.nvd}
                onTest={() => testConnector("nvd")}
                onSync={() => syncConnector("nvd")}
              >
                <Toggle
                  label="Activer le connecteur NVD"
                  checked={!!nvd.enabled}
                  onChange={(v) => updConnector("nvd", "enabled", v)}
                />
                <Field label="Profondeur d'historique (jours)">
                  <Input
                    type="number"
                    min={1}
                    max={120}
                    value={String(nvd.days_back ?? 30)}
                    onChange={(e) => updConnector("nvd", "days_back", Number(e.target.value))}
                  />
                </Field>
                <Field label="Clé API NVD v2.0 (optionnelle, recommandée — coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.nvd_api_key}
                    onChange={(e) => setSecrets({ ...secrets, nvd_api_key: e.target.value })}
                  />
                </Field>
              </ConnectorCard>
                  )}

              {/* Annonces opérateurs */}
                  {selectedConnector === "operator_feeds" && (
              <ConnectorCard
                title="Annonces opérateurs (RSS / Atom / Page d'état)"
                description="Agrège les avis d'incidents et maintenances publiés par vos opérateurs télécoms et hébergeurs."
                status={connectorStatuses.operator_feeds}
                testing={!!testingConn.operator_feeds}
                syncing={!!syncingConn.operator_feeds}
                feedback={connFeedback.operator_feeds}
                onTest={() => testConnector("operator_feeds")}
                onSync={() => syncConnector("operator_feeds")}
              >
                <div className="sm:col-span-2">
                  <Toggle
                    label="Activer la collecte des annonces opérateurs"
                    checked={!!opFeedsCfg.enabled}
                    onChange={(v) => updConnector("operator_feeds", "enabled", v)}
                  />
                </div>

                <div className="space-y-2 sm:col-span-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-medium text-muted-foreground">
                      Flux configurés ({operatorFeeds.length})
                    </span>
                    <Button type="button" size="sm" variant="outline" onClick={addOperatorFeed}>
                      <Plus className="size-3.5" /> Ajouter un flux
                    </Button>
                  </div>

                  {operatorFeeds.length === 0 ? (
                    <p className="rounded-md border border-dashed border-border p-3 text-center text-xs text-muted-foreground">
                      Aucun flux d&apos;annonces opérateurs configuré. Cliquez sur « Ajouter un flux » pour en déclarer un.
                    </p>
                  ) : (
                    <div className="space-y-2">
                      {operatorFeeds.map((feed, idx) => (
                        <div
                          key={idx}
                          className="grid grid-cols-1 gap-2 rounded-lg border border-border bg-muted/20 p-2.5 sm:grid-cols-12 sm:items-center"
                        >
                          <div className="sm:col-span-3">
                            <Input
                              value={feed.name}
                              onChange={(e) => updOperatorFeed(idx, { name: e.target.value })}
                              placeholder="Nom du flux"
                            />
                          </div>
                          <div className="sm:col-span-2">
                            <Input
                              value={feed.operator}
                              onChange={(e) => updOperatorFeed(idx, { operator: e.target.value })}
                              placeholder="Opérateur"
                            />
                          </div>
                          <div className="sm:col-span-4">
                            <Input
                              value={feed.url}
                              onChange={(e) => updOperatorFeed(idx, { url: e.target.value })}
                              placeholder="https://status.operateur.tld/feed.rss"
                            />
                          </div>
                          <div className="sm:col-span-1">
                            <select
                              value={feed.format}
                              onChange={(e) =>
                                updOperatorFeed(idx, {
                                  format: e.target.value as OperatorFeed["format"],
                                })
                              }
                              aria-label="Format du flux"
                              className="w-full rounded-md border border-border bg-card px-1.5 py-1.5 text-xs outline-none focus:ring-1 focus:ring-primary"
                            >
                              <option value="rss">RSS</option>
                              <option value="atom">Atom</option>
                              <option value="json">JSON</option>
                            </select>
                          </div>
                          <div className="flex items-center justify-between gap-2 sm:col-span-2 sm:justify-end">
                            <label className="flex items-center gap-1.5 text-xs">
                              <input
                                type="checkbox"
                                checked={feed.enabled}
                                onChange={(e) => updOperatorFeed(idx, { enabled: e.target.checked })}
                              />
                              Actif
                            </label>
                            <Button
                              type="button"
                              size="icon"
                              variant="ghost"
                              onClick={() => removeOperatorFeed(idx)}
                              title="Supprimer ce flux"
                              aria-label="Supprimer ce flux"
                            >
                              <Trash2 className="size-4 text-muted-foreground hover:text-destructive" />
                            </Button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </ConnectorCard>
                  )}
                </div>
              )}
            </>
          )}

          {/* ONGLET 2 : VEILLE & PLANIFICATION */}
          {activeTab === "watch" && (
            <>
              <Section title="Planificateur de veille sécurité">
                <div className="space-y-2 sm:col-span-2">
                  <Toggle
                    label="Activer la collecte planifiée de veille"
                    checked={!!watchScheduler.enabled}
                    onChange={updWatchSchedulerEnabled}
                  />
                  <div className="flex items-start gap-2 rounded-md border border-border bg-muted/40 p-2.5 text-xs text-muted-foreground">
                    <Info className="mt-0.5 size-4 shrink-0 text-primary" />
                    <span>
                      Désactivé par défaut afin d&apos;éviter tout trafic sortant non sollicité. Une fois activé, NAICA
                      interroge périodiquement les sources de veille cochées ci-dessous selon leur cadence.
                    </span>
                  </div>
                </div>

                <div className="space-y-2 sm:col-span-2">
                  {WATCH_SOURCE_META.map((src) => {
                    const st = getWatchSourceState(src.key, src.defaultHours);
                    return (
                      <div
                        key={src.key}
                        className="flex flex-col justify-between gap-3 rounded-lg border border-border bg-muted/20 p-3 sm:flex-row sm:items-center"
                      >
                        <div className="space-y-0.5">
                          <Toggle
                            label={src.label}
                            checked={st.enabled}
                            onChange={(v) => updWatchSource(src.key, { enabled: v })}
                          />
                          <p className="pl-6 text-xs text-muted-foreground">{src.description}</p>
                        </div>
                        <div className="flex items-center gap-2 pl-6 sm:pl-0">
                          <label className="whitespace-nowrap text-xs text-muted-foreground">Cadence (heures)</label>
                          <Input
                            type="number"
                            min={1}
                            max={168}
                            className="w-24"
                            value={String(st.intervalHours)}
                            onChange={(e) =>
                              updWatchSource(src.key, { intervalHours: Math.max(1, Number(e.target.value) || 1) })
                            }
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </Section>

              <Section title="Planification des collectes et rapports">
                <Toggle
                  label="Collecte automatique du parc"
                  checked={!!sc.auto_collect}
                  onChange={(v) => upd("schedule", "auto_collect", v)}
                />
                <Field label="Rapport quotidien (heure)">
                  <Input
                    value={String(sc.daily_report_time ?? "07:00")}
                    onChange={(e) => upd("schedule", "daily_report_time", e.target.value)}
                    placeholder="07:00"
                  />
                </Field>
              </Section>

              <Section title="Vulnérabilités (Cisco PSIRT)">
                <Field label="Score CVSS minimum pour alerte">
                  <Input
                    type="number"
                    step="0.1"
                    min={0}
                    max={10}
                    value={String(ps.min_cvss_score ?? 7)}
                    onChange={(e) => upd("cisco_psirt", "min_cvss_score", Number(e.target.value))}
                  />
                </Field>
              </Section>
            </>
          )}

          {/* ONGLET 3 : FRAÎCHEUR DES DONNÉES */}
          {activeTab === "freshness" && (
            <>
              <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-800 dark:text-amber-300">
                <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                <div>
                  <strong className="font-semibold">Règle de vérité NAICA :</strong> Au-delà de ces seuils, une mesure
                  redevient <strong>Inconnue</strong> et n&apos;est jamais affichée en vert. Les durées sont enregistrées en
                  secondes.
                </div>
              </div>

              <Section title="Seuils de fraîcheur par source (en secondes)">
                {FRESHNESS_FIELDS.map((item) => {
                  const val = Number(fresh[item.key] ?? DEFAULT_FRESHNESS_SECONDS[item.key]);
                  return (
                    <div key={item.key} className="space-y-1 rounded-lg border border-border bg-muted/20 p-3">
                      <div className="flex items-center justify-between gap-2">
                        <label className="text-xs font-medium text-foreground">{item.label}</label>
                        <span className="rounded bg-muted px-1.5 py-0.5 text-[11px] font-medium text-muted-foreground">
                          {formatDurationHint(val)}
                        </span>
                      </div>
                      <Input
                        type="number"
                        min={30}
                        step={30}
                        value={String(val)}
                        onChange={(e) => updFreshness(item.key, Math.max(30, Number(e.target.value) || 30))}
                      />
                      <p className="text-[11px] text-muted-foreground">
                        {item.description} Défaut : {DEFAULT_FRESHNESS_SECONDS[item.key]} s (
                        {formatDurationHint(DEFAULT_FRESHNESS_SECONDS[item.key])}).
                      </p>
                    </div>
                  );
                })}
                <div className="flex justify-end sm:col-span-2">
                  <Button type="button" variant="outline" size="sm" onClick={resetFreshnessDefaults}>
                    <RotateCcw className="size-3.5" /> Réinitialiser les seuils par défaut
                  </Button>
                </div>
              </Section>
            </>
          )}

          {/* ONGLET 4 : ASSISTANT IA */}
          {activeTab === "ai" && (
            <Section title="Assistant IA (Ollama)">
              <div className="sm:col-span-2">
                <Toggle label="Activer l'assistant IA" checked={!!ol.enabled} onChange={(v) => upd("ollama", "enabled", v)} />
              </div>

              <div className="sm:col-span-2">
                {aiProviderMode(String(ol.base_url ?? "")) === "remote" ? (
                  <p className="rounded-md border border-amber-500/30 bg-amber-500/10 p-2.5 text-xs text-amber-700 dark:text-amber-400">
                    <strong>Mode DISTANT</strong> — les requêtes IA quittent le réseau local vers cet hébergeur. Les secrets
                    et configurations sont expurgés avant l&apos;envoi, mais le contexte NAICA (noms d&apos;équipements, IP,
                    constats) est transmis. Ne pas présenter ce mode comme « local ».
                  </p>
                ) : (
                  <p className="rounded-md border border-border bg-muted/40 p-2.5 text-xs text-muted-foreground">
                    <strong>Mode LOCAL</strong> — le modèle tourne sur le réseau local ; aucune donnée ne quitte le LAN via
                    l&apos;IA.
                  </p>
                )}
              </div>

              <Field label="URL de base">
                <Input
                  value={String(ol.base_url ?? "")}
                  onChange={(e) => upd("ollama", "base_url", e.target.value)}
                  placeholder="http://localhost:11434"
                />
              </Field>
              <Field label="Modèle">
                <Input
                  value={String(ol.model ?? "")}
                  onChange={(e) => upd("ollama", "model", e.target.value)}
                  placeholder="qwen2.5-coder:7b"
                />
              </Field>

              <div className="space-y-1.5 sm:col-span-2">
                <span className="text-xs text-muted-foreground">Modèles locaux recommandés (clic pour sélectionner) :</span>
                <div className="flex flex-wrap gap-2">
                  {LOCAL_MODEL_PRESETS.map((preset) => {
                    const selected = String(ol.model ?? "") === preset;
                    return (
                      <button
                        key={preset}
                        type="button"
                        onClick={() => upd("ollama", "model", preset)}
                        className={`rounded-md border px-2.5 py-1 font-mono text-xs transition-colors ${
                          selected
                            ? "border-primary bg-primary/10 font-semibold text-primary"
                            : "border-border bg-muted/30 text-muted-foreground hover:bg-muted hover:text-foreground"
                        }`}
                      >
                        {preset}
                      </button>
                    );
                  })}
                </div>
              </div>

              <Field label="Clé API (laisser vide pour ne pas modifier — coffre-fort)">
                <Input
                  type="password"
                  placeholder="•••••• (coffre)"
                  value={secrets.ollama_api_key}
                  onChange={(e) => setSecrets({ ...secrets, ollama_api_key: e.target.value })}
                />
              </Field>

              <div className="flex items-end">
                <Button type="button" variant="outline" onClick={testOllama} disabled={ollamaTesting}>
                  {ollamaTesting ? <Loader2 className="size-4 animate-spin" /> : <Wifi className="size-4" />}
                  Tester le modèle
                </Button>
              </div>

              {ollamaError && (
                <div className="flex items-start gap-2 rounded-md border border-red-500/30 bg-red-500/10 p-2.5 text-xs text-red-700 dark:text-red-400 sm:col-span-2">
                  <XCircle className="mt-0.5 size-4 shrink-0" />
                  <span>{ollamaError}</span>
                </div>
              )}

              {ollamaResult && (
                <div
                  className={`space-y-2 rounded-md border p-3 text-xs sm:col-span-2 ${
                    ollamaResult.ok
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300"
                      : "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400"
                  }`}
                >
                  <div className="flex items-center gap-2 font-medium">
                    {ollamaResult.ok ? <CheckCircle2 className="size-4 shrink-0" /> : <XCircle className="size-4 shrink-0" />}
                    <span>{ollamaResult.message}</span>
                  </div>
                  <div className="flex flex-wrap gap-3 text-[11px] opacity-90">
                    <span>Mode : {ollamaResult.mode === "remote" ? "Distant" : "Local"}</span>
                    <span>Modèle configuré : {ollamaResult.configured_model || "non défini"}</span>
                    {typeof ollamaResult.model_present === "boolean" && (
                      <span>
                        Présence sur le serveur : {ollamaResult.model_present ? "Disponible" : "Absent"}
                      </span>
                    )}
                  </div>
                  {Array.isArray(ollamaResult.available_models) && ollamaResult.available_models.length > 0 && (
                    <div className="space-y-1 pt-1">
                      <span className="text-[11px] font-medium">Modèles disponibles sur le serveur :</span>
                      <div className="flex flex-wrap gap-1.5">
                        {ollamaResult.available_models.map((m) => (
                          <button
                            key={m}
                            type="button"
                            onClick={() => upd("ollama", "model", m)}
                            className="rounded border border-current/25 bg-background/60 px-2 py-0.5 font-mono text-[11px] hover:bg-background"
                          >
                            {m}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </Section>
          )}

          {/* ONGLET 5 : COLLECTE, FORTIGATE & NOTIFICATIONS */}
          {activeTab === "system" && (
            <>
              <Section title="Collecte réseau">
                <Field label="Intervalle sauvegarde de configuration (heures)">
                  <Input
                    type="number"
                    value={String(co.config_interval_hours ?? 6)}
                    onChange={(e) => upd("collection", "config_interval_hours", Number(e.target.value))}
                  />
                </Field>
                <Field label="Intervalle interrogation SNMP (minutes)">
                  <Input
                    type="number"
                    value={String(co.snmp_interval_minutes ?? 5)}
                    onChange={(e) => upd("collection", "snmp_interval_minutes", Number(e.target.value))}
                  />
                </Field>
                <Field label="Processus de collecte parallèles">
                  <Input
                    type="number"
                    value={String(co.max_parallel_workers ?? 8)}
                    onChange={(e) => upd("collection", "max_parallel_workers", Number(e.target.value))}
                  />
                </Field>
              </Section>

              <Section title="FortiGate (API FortiOS)">
                <Toggle
                  label="Activer l'interrogation FortiGate"
                  checked={!!fg.enabled}
                  onChange={(v) => upd("fortigate", "enabled", v)}
                />
                <Toggle
                  label="Autoriser l'authentification par mot de passe (session web)"
                  checked={fg.allow_password_auth !== false}
                  onChange={(v) => upd("fortigate", "allow_password_auth", v)}
                />
                <Field label="Port d'administration HTTPS">
                  <Input
                    type="number"
                    value={String(fg.port ?? 11443)}
                    onChange={(e) => upd("fortigate", "port", Number(e.target.value))}
                  />
                </Field>
                <Field label="Utilisateur (compte lecture)">
                  <Input
                    value={String(fg.username ?? "adm-local")}
                    onChange={(e) => upd("fortigate", "username", e.target.value)}
                  />
                </Field>
                <Field label="Mot de passe FortiGate (coffre-fort NAICA)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.fortigate_pass}
                    onChange={(e) => setSecrets({ ...secrets, fortigate_pass: e.target.value })}
                  />
                </Field>
                <Field label="Jeton d'API FortiOS (optionnel, recommandé — coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.fortigate_token}
                    onChange={(e) => setSecrets({ ...secrets, fortigate_token: e.target.value })}
                  />
                </Field>
              </Section>

              <Section title="Billetterie & Effets externes">
                <Toggle
                  label="Activer la billetterie (création de tickets)"
                  checked={!!asRecord(cfg.ticketing).enabled}
                  onChange={(v) => upd("ticketing", "enabled", v)}
                />
                <Toggle
                  label="Mode réel (autorise l'envoi effectif vers GLPI)"
                  checked={!!asRecord(asRecord(cfg.deployment).external_effects).ticketing_live}
                  onChange={(v) => {
                    setCfg((c) => {
                      if (!c) return c;
                      const dep = asRecord(c.deployment);
                      const ext = asRecord(dep.external_effects);
                      return { ...c, deployment: { ...dep, external_effects: { ...ext, ticketing_live: v } } };
                    });
                  }}
                />
                <Toggle
                  label="Ticket mensuel automatique"
                  checked={!!glpi.auto_ticket_monthly}
                  onChange={(v) => updGlpi("auto_ticket_monthly", v)}
                />
                <Field label="Canal de livraison">
                  <select
                    value={String(asRecord(cfg.ticketing).delivery_mode ?? "mock")}
                    onChange={(e) => upd("ticketing", "delivery_mode", e.target.value)}
                    className="w-full rounded-md border border-border bg-card px-2 py-1.5 text-sm outline-none focus:ring-1 focus:ring-primary"
                  >
                    <option value="mock">Simulation locale (aucun appel sortant)</option>
                    <option value="api_rest">API REST GLPI (/apirest.php)</option>
                    <option value="smtp">Courriel / Collecteur Helpdesk (SMTP)</option>
                  </select>
                </Field>
                <p className="text-[11px] text-muted-foreground sm:col-span-2">
                  Lorsque la billetterie est désactivée ou en mode simulation, aucun ticket n&apos;est expédié vers GLPI.
                </p>
              </Section>

              <Section title="Notifications e-mail (SMTP)">
                <Field label="Serveur SMTP">
                  <Input
                    value={String(mail.smtp_host ?? "")}
                    onChange={(e) => updMail("smtp_host", e.target.value)}
                    placeholder="smtp.exemple.local"
                  />
                </Field>
                <Field label="Port SMTP">
                  <Input
                    type="number"
                    value={String(mail.smtp_port ?? 25)}
                    onChange={(e) => updMail("smtp_port", Number(e.target.value))}
                  />
                </Field>
                <Field label="Adresse d'expédition">
                  <Input
                    value={String(mail.from_addr ?? "")}
                    onChange={(e) => updMail("from_addr", e.target.value)}
                    placeholder="naica@exemple.tld"
                  />
                </Field>
                <Field label="Mot de passe SMTP (optionnel — coffre-fort)">
                  <Input
                    type="password"
                    placeholder="•••••• (coffre)"
                    value={secrets.smtp_pass}
                    onChange={(e) => setSecrets({ ...secrets, smtp_pass: e.target.value })}
                  />
                </Field>
                <div className="sm:col-span-2">
                  <Toggle
                    label="Chiffrement TLS (STARTTLS)"
                    checked={!!mail.smtp_tls}
                    onChange={(v) => updMail("smtp_tls", v)}
                  />
                </div>
                <div className="space-y-1 sm:col-span-2">
                  <label className="text-xs text-muted-foreground">
                    Destinataires — une adresse par ligne. Reçoivent : alertes sécurité, sites/liens WAN indisponibles,
                    rapports PDF, synthèses journalière, hebdomadaire et mensuelle.
                  </label>
                  <textarea
                    value={recipients ?? ""}
                    onChange={(e) => setRecipients(e.target.value)}
                    rows={4}
                    className="w-full rounded-md border border-border bg-card px-2 py-1.5 font-mono text-sm outline-none focus:ring-1 focus:ring-primary"
                    placeholder={"prenom.nom@exemple.tld\nnoc@exemple.tld"}
                  />
                </div>
                <p className="text-[11px] text-muted-foreground sm:col-span-2">
                  Tickets GLPI : un courriel est envoyé au <strong>collecteur configuré</strong> (variable
                  d&apos;environnement <code className="rounded bg-muted px-1">NAICA_GLPI_TICKET_EMAIL</code>,{" "}
                  <code className="rounded bg-muted px-1">ticketing.recipient</code> ou{" "}
                  <code className="rounded bg-muted px-1">notifications.glpi.ticket_email</code>) lorsque vous cochez «
                  Ouvrir un ticket GLPI » sur la page Rapports. Aucune adresse de production n&apos;est présumée ; sans
                  destinataire configuré, aucun ticket n&apos;est créé.
                </p>
              </Section>
            </>
          )}
        </div>
      </div>

      {/* Barre d'enregistrement fixe en bas */}
      <div className="sticky bottom-0 z-10 shrink-0 border-t border-border bg-background/95 px-4 py-3 backdrop-blur">
        <div className="mx-auto flex w-full max-w-4xl flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <Button onClick={save} disabled={busy}>
              {busy ? <Loader2 className="size-4 animate-spin" /> : <Save className="size-4" />}
              Enregistrer les paramètres
            </Button>
            {msg && (
              <span
                className={`flex items-center gap-1.5 text-sm ${
                  msg.tone === "success"
                    ? "text-emerald-700 dark:text-emerald-400"
                    : "text-red-700 dark:text-red-400"
                }`}
              >
                {msg.tone === "success" ? (
                  <CheckCircle2 className="size-4 shrink-0" />
                ) : (
                  <XCircle className="size-4 shrink-0" />
                )}
                {msg.text}
              </span>
            )}
          </div>
          <span className="text-xs text-muted-foreground">
            Les modifications s&apos;appliquent à l&apos;ensemble des onglets.
          </span>
        </div>
      </div>
    </div>
  );
}

function ConnectorCard({
  title,
  description,
  status,
  testing,
  syncing,
  feedback,
  onTest,
  onSync,
  children,
}: {
  title: string;
  description: string;
  status?: ConnectorStatusEntry;
  testing: boolean;
  syncing: boolean;
  feedback?: ActionFeedback;
  onTest: () => void;
  onSync: () => void;
  children: React.ReactNode;
}) {
  const badge = connectorBadge(status);
  const lastRun = status?.last_run;
  const lastSyncAge = formatLastSync(lastRun?.finished_at);

  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <div className="mb-3 flex flex-col justify-between gap-2 border-b border-border/60 pb-3 sm:flex-row sm:items-start">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold">{title}</h3>
            <span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${badge.className}`}>
              {badge.label}
            </span>
          </div>
          <p className="text-xs text-muted-foreground">{description}</p>
          {lastSyncAge && (
            <p className="text-[11px] text-muted-foreground">
              Dernière synchronisation : <strong>{lastSyncAge}</strong>
              {typeof lastRun?.items_fetched === "number" && (
                <> · {lastRun.items_fetched} élément(s) récupéré(s)</>
              )}
              {typeof lastRun?.items_matched === "number" && (
                <> · {lastRun.items_matched} associé(s)</>
              )}
            </p>
          )}
          {lastRun?.error && (
            <p className="text-[11px] text-red-700 dark:text-red-400">Dernière erreur : {lastRun.error}</p>
          )}
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Button type="button" size="sm" variant="outline" onClick={onTest} disabled={testing || syncing}>
            {testing ? <Loader2 className="size-3.5 animate-spin" /> : <Wifi className="size-3.5" />}
            Tester la connexion
          </Button>
          <Button type="button" size="sm" variant="secondary" onClick={onSync} disabled={testing || syncing}>
            {syncing ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}
            Synchroniser
          </Button>
        </div>
      </div>

      {feedback && (
        <div
          className={`mb-3 flex items-start gap-2 rounded-md border p-2.5 text-xs ${
            feedback.tone === "success"
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300"
              : "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400"
          }`}
        >
          {feedback.tone === "success" ? (
            <CheckCircle2 className="mt-0.5 size-4 shrink-0" />
          ) : (
            <XCircle className="mt-0.5 size-4 shrink-0" />
          )}
          <span>{feedback.text}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">{children}</div>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <h3 className="mb-3 text-sm font-semibold">{title}</h3>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">{children}</div>
    </div>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1">
      <label className="text-xs text-muted-foreground">{label}</label>
      {children}
    </div>
  );
}

function Toggle({ label, checked, onChange }: { label: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex cursor-pointer items-center gap-2 text-sm">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>{label}</span>
    </label>
  );
}

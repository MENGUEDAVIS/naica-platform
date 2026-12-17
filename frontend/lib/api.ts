// Client API NAICA — parle à FastAPI (/api/v1). Base configurable via NEXT_PUBLIC_API_BASE.

import {
  clearApiCache,
  getCacheTtl,
  getCachedSync,
  getInflight,
  invalidateAfterMutation,
  invalidateCachePath,
  isCacheFresh,
  prefetchApi,
  setCached,
  setInflight,
} from "@/lib/api-cache";

import { ApiError } from "@/lib/errors";
import { RETURN_TO_KEY, SESSION_EXPIRED_KEY } from "@/lib/session";

export { clearApiCache, getCachedSync, prefetchApi };
export { ApiError };

// En dev : NEXT_PUBLIC_API_BASE non défini → http://localhost:8000.
// En conteneur : NEXT_PUBLIC_API_BASE="" → même origine (Next relaie /api vers le backend).
export const API_BASE = (() => {
  const v = process.env.NEXT_PUBLIC_API_BASE;
  if (v === undefined || v === null) return "http://localhost:8000";
  return v.replace(/\/$/, "");
})();

const TOKEN_KEY = "naica_token";
const ROLE_KEY = "naica_role";
const USER_KEY = "naica_user";
const PERSONA_KEY = "naica_persona";
const ACCESS_KEY = "naica_access";

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(TOKEN_KEY);
}
export function getRole(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(ROLE_KEY);
}
export function getUsername(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(USER_KEY);
}
/** Persona (UX : ce que l'utilisateur voit en premier) — JAMAIS un droit ; voir hasRole pour la sécurité. */
export function getPersona(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(PERSONA_KEY);
}
/** Accès par vue renvoyé par l'API à la connexion (jamais une sécurité : l'API refuse en 403). */
export function getAccess(): { restricted: boolean; views: Record<string, "none" | "read" | "write"> } | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(ACCESS_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}
export function hasRole(min: "viewer" | "operator" | "admin"): boolean {
  const lvl: Record<string, number> = { viewer: 1, operator: 2, admin: 3 };
  return (lvl[getRole() ?? ""] ?? 0) >= lvl[min];
}
function setSession(token: string, role: string, username: string, persona?: string | null, access?: unknown) {
  if (access) window.localStorage.setItem(ACCESS_KEY, JSON.stringify(access));
  else window.localStorage.removeItem(ACCESS_KEY);
  if (persona) window.localStorage.setItem(PERSONA_KEY, persona);
  else window.localStorage.removeItem(PERSONA_KEY);
  window.localStorage.setItem(TOKEN_KEY, token);
  window.localStorage.setItem(ROLE_KEY, role);
  window.localStorage.setItem(USER_KEY, username);
}
export function clearSession() {
  window.localStorage.removeItem(ACCESS_KEY);
  window.localStorage.removeItem(TOKEN_KEY);
  window.localStorage.removeItem(ROLE_KEY);
  window.localStorage.removeItem(USER_KEY);
  window.localStorage.removeItem(PERSONA_KEY);
  window.localStorage.removeItem("naica_chat_session_id");
  clearApiCache();
}

function authHeaders(extra?: Record<string, string>): Record<string, string> {
  const t = getToken();
  return { ...(extra ?? {}), ...(t ? { Authorization: `Bearer ${t}` } : {}) };
}

// Une seule redirection même si plusieurs requêtes échouent en 401 en même temps.
let redirectingToLogin = false;

function handleUnauthorized(status: number) {
  if (status !== 401 || typeof window === "undefined" || window.location.pathname === "/login") return;
  if (redirectingToLogin) return;
  redirectingToLogin = true;
  try {
    window.sessionStorage.setItem(SESSION_EXPIRED_KEY, "1");
    window.sessionStorage.setItem(RETURN_TO_KEY, window.location.pathname + window.location.search);
  } catch {
    /* stockage indisponible : retour à l'accueil après reconnexion */
  }
  clearSession();
  window.location.href = "/login";
}

/** Délais par défaut : lecture 45 s, écriture 120 s (génération de rapport). Un dépassement devient une ApiError « timeout », jamais un écran figé. */
const READ_TIMEOUT_MS = 45_000;
const WRITE_TIMEOUT_MS = 120_000;

async function request(path: string, init: RequestInit = {}, timeoutMs = READ_TIMEOUT_MS): Promise<Response> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    return await fetch(`${API_BASE}${path}`, { ...init, signal: ctl.signal });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw new ApiError(path, 0, "timeout");
    throw new ApiError(path, 0); // pas de réponse : réseau coupé ou service injoignable
  } finally {
    clearTimeout(timer);
  }
}

export async function login(username: string, password: string): Promise<{ role: string; persona: string | null; home: string }> {
  const res = await request("/api/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  }).catch((e) => {
    throw new Error(e instanceof ApiError && e.kind === "timeout"
      ? "Le serveur met trop de temps à répondre. Réessayez."
      : "Service NAICA injoignable. Vérifiez votre connexion puis réessayez.");
  });
  if (!res.ok) throw new Error(res.status === 401 ? "Identifiants invalides" : `Connexion impossible (erreur ${res.status})`);
  const data = (await res.json()) as { token: string; role: string; username: string; persona?: string | null; home?: string; access?: unknown };
  setSession(data.token, data.role, data.username, data.persona, data.access);
  return { role: data.role, persona: data.persona ?? null, home: data.home ?? "/" };
}

export async function logout(): Promise<void> {
  try {
    await request("/api/v1/auth/logout", { method: "POST", headers: authHeaders() }, 5_000);
  } catch {
    /* ignore */
  }
  clearSession();
}

export async function fetchMe(): Promise<{ username: string; role: string; persona?: string | null; home?: string; access?: unknown }> {
  const res = await request("/api/v1/auth/me", { headers: authHeaders(), cache: "no-store" });
  if (!res.ok) {
    handleUnauthorized(res.status);
    throw new ApiError("/api/v1/auth/me", res.status);
  }
  return res.json();
}

/** Met à jour les métadonnées de session locales depuis /api/v1/auth/me ; renvoie true si elles ont changé. */
export function syncSessionMetadata(me: { username?: string; role?: string; persona?: string | null; access?: unknown }): boolean {
  if (typeof window === "undefined") return false;
  let changed = false;
  if (me.role && window.localStorage.getItem(ROLE_KEY) !== me.role) {
    window.localStorage.setItem(ROLE_KEY, me.role);
    changed = true;
  }
  if (me.username && window.localStorage.getItem(USER_KEY) !== me.username) {
    window.localStorage.setItem(USER_KEY, me.username);
    changed = true;
  }
  const nextPersona = me.persona ?? "";
  const curPersona = window.localStorage.getItem(PERSONA_KEY) ?? "";
  if (nextPersona !== curPersona) {
    if (nextPersona) window.localStorage.setItem(PERSONA_KEY, nextPersona);
    else window.localStorage.removeItem(PERSONA_KEY);
    changed = true;
  }
  if (me.access !== undefined) {
    const nextAccess = me.access ? JSON.stringify(me.access) : "";
    const curAccess = window.localStorage.getItem(ACCESS_KEY) ?? "";
    if (nextAccess !== curAccess) {
      if (nextAccess) window.localStorage.setItem(ACCESS_KEY, nextAccess);
      else window.localStorage.removeItem(ACCESS_KEY);
      changed = true;
    }
  }
  return changed;
}

export type ApiGetOptions = {
  /** Ignore le cache et force un appel reseau. */
  fresh?: boolean;
};

async function fetchJson<T>(path: string): Promise<T> {
  const res = await request(path, { headers: authHeaders() });
  if (!res.ok) {
    handleUnauthorized(res.status);
    throw new ApiError(path, res.status);
  }
  const data = (await res.json()) as T;
  setCached(path, data);
  return data;
}

function revalidateInBackground<T>(path: string): void {
  if (getInflight(path)) return;
  setInflight(
    path,
    fetchJson<T>(path).catch(() => undefined as unknown as T)
  );
}

export async function apiGet<T>(path: string, options?: ApiGetOptions): Promise<T> {
  const ttl = getCacheTtl(path);
  if (options?.fresh || ttl <= 0) {
    invalidateCachePath(path);
    const pending = getInflight<T>(path);
    if (pending) return pending;
    return setInflight(path, fetchJson<T>(path));
  }

  const cached = getCachedSync<T>(path);
  if (cached !== null) {
    if (!isCacheFresh(path)) revalidateInBackground<T>(path);
    return cached;
  }

  const pending = getInflight<T>(path);
  if (pending) return pending;

  return setInflight(path, fetchJson<T>(path));
}

// ---- Types (miroir des payloads api/rest.py) ----

export type Severity = "CRITIQUE" | "CRITICAL" | "HAUTE" | "HIGH" | "MOYENNE" | "MEDIUM" | "BASSE" | "LOW" | "INFO";

export interface OverviewKpis {
  /** null = aucune évaluation récente : score INCONNU, affiché « — » (jamais 0 %). */
  score: number | null;
  devices_total: number;
  devices_online?: number;
  devices_offline?: number;
  devices_reachable: number;
  devices_unreachable: number;
  devices_online_reachable?: number;
  devices_online_unreachable?: number;
  /** Équipements jamais mesurés : ni joignables ni hors ligne (GAP-001). */
  devices_unknown?: number;
  devices_stale?: number;
  cve_critical: number;
  critical_findings: number;
  high_findings: number;
  active_alerts: number;
  config_drifts_24h: number;
}

export interface SiteScore {
  site: string;
  score: number;
}

export interface TopFinding {
  rule_id: string;
  rule_name: string;
  severity: Severity;
  count: number;
}

export interface DeviceRow {
  id: number;
  hostname: string;
  site: string | null;
  ip: string | null;
  role?: string | null;
  vendor?: string | null;
  model?: string | null;
  os_version?: string | null;
  /** true | false = mesuré ; null = jamais mesuré (inconnu, jamais « sain »). */
  is_online?: boolean | null;
  is_reachable?: boolean | null;
  reachable: boolean | null;
  status?: "online_reachable" | "online_unreachable" | "online_console_unknown" | "offline" | "unknown" | string;
  reachability_state?: "UP" | "DOWN" | "UNKNOWN";
  freshness?: "fresh" | "stale" | "unknown" | string;
  last_observed_at?: string | null;
  observation_age_seconds?: number | null;
  last_seen?: string | null;
  ping_latency_ms?: number | null;
  last_ping?: string | null;
  in_service_since?: string | null;
  protocol?: string | null;
  username?: string | null;
  requires_jump?: boolean;
  jump_host_hostname?: string | null;
  note?: string | null;
  score: number | null;
}

export interface AlertRow {
  id: number;
  title: string;
  severity: Severity;
  hostname: string | null;
  site: string | null;
  type: string | null;
  created_at: string | null;
}

export interface Overview {
  kpis: OverviewKpis;
  scores_by_site: SiteScore[];
  severity_breakdown: Record<Severity, number>;
  top_findings: TopFinding[];
  top_devices_at_risk: DeviceRow[];
  recent_alerts: AlertRow[];
  /** Comptes canoniques : mêmes fonctions que /alertes et /incidents. */
  operations?: {
    alerts: { open: number; acknowledged: number; suppressed: number; resolved: number; critical: number; active: number };
    incidents: { active: number; resolved: number };
    tickets?: { total: number; open: number; failed: number; attention: number };
    evaluation: OperationsEvaluation;
    /** Comptes réels du centre d'action ; null = source absente (« non évalué »), jamais un zéro de substitution. */
    fleet_truth?: {
      trust_by_state: Record<string, number> | null;
      limited_or_unknown_sites: number | null;
      knowledge_gaps_open: number | null;
      cve_critical_by_applicability: Record<string, number> | null;
      treatments_blocked: number | null;
    };
  };
  last_collection: string | null;
}

export interface DevicesResponse {
  items: DeviceRow[];
  count: number;
  sites: string[];
}

export async function apiPost<T>(path: string, body: unknown): Promise<T> {
  const res = await request(path, {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(body),
  }, WRITE_TIMEOUT_MS);
  if (!res.ok) {
    handleUnauthorized(res.status);
    throw new ApiError(path, res.status);
  }
  const data = (await res.json()) as T;
  invalidateAfterMutation(path);
  return data;
}

export async function apiPut<T>(path: string, body: unknown): Promise<T> {
  const res = await request(path, {
    method: "PUT",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(body),
  }, WRITE_TIMEOUT_MS);
  if (!res.ok) {
    handleUnauthorized(res.status);
    throw new ApiError(path, res.status);
  }
  const data = (await res.json()) as T;
  invalidateAfterMutation(path);
  return data;
}

export interface CveRow {
  id: number;
  cve_id: string;
  cvss_score: number | null;
  severity: Severity;
  hostname: string;
  site: string | null;
  ios_version: string | null;
  description: string | null;
  advisory_url: string | null;
}

export interface CvesResponse {
  items: CveRow[];
  count: number;
  summary: { critical: number; high: number };
  top_devices: { hostname: string; count: number }[];
}

export interface FindingRow {
  id: number;
  hostname: string;
  site: string | null;
  rule_id: string;
  rule_name: string;
  severity: Severity;
  detail: string | null;
  detected_at: string | null;
}

export interface FindingsResponse {
  items: FindingRow[];
  count: number;
  severity_breakdown: Record<Severity, number>;
  scores_by_site: SiteScore[];
  top_rules: TopFinding[];
}

/** Incident opérationnel CANONIQUE (operational_incidents) — même modèle que Site Assurance. */
export interface Incident {
  id: string;
  incident_number?: number | null;
  site: string;
  title: string;
  kind: string;
  status: "OPEN" | "RESOLVED" | string;
  severity: string;
  priority_score?: number | null;
  primary_device?: string | null;
  first_seen: string | null;
  last_seen: string | null;
  resolved_at?: string | null;
  resolution_reason?: string | null;
  /** candidate | confirmed | rejected — « candidate » n'est jamais une cause racine confirmée. */
  correlation_state: string;
  correlation_confidence?: number | null;
  correlation_reason?: string | null;
  root_cause: string | null;
  root_cause_candidate?: string | null;
  root_cause_state: string;
  blast_radius: Record<string, unknown>;
  alerts: string[];
  alert_count: number;
  llm_summary?: string | null;
}

export interface OperationsEvaluation {
  ever_run: boolean;
  stale: boolean;
  last_run_age_seconds: number | null;
  last_run: { status: string; finished_at: string | null; sites_failed: number; errors: { stage: string; error: string }[] } | null;
}

export interface IncidentsResponse {
  generated_at: string;
  incidents: Incident[];
  count?: number;
  summary: {
    active_incidents: number;
    resolved_incidents: number;
    sites_impacted: number;
    devices_down: number;
    devices_console_down?: number;
  };
  /** Couverture de la mesure : « aucun incident » ne vaut que pour les équipements mesurés. */
  reachability?: { total: number; up: number; down: number; unknown: number; stale: number; all_measured: boolean };
  evaluation?: OperationsEvaluation;
}

/* ---------- Contrat de topologie canonique (miroir de backend/naica/topology.py + site_intel.py) ---------- */

/** État de la preuve : un lien/élément n'est jamais affiché sans dire d'où il vient. */
export type EvidenceState = "confirmed" | "inferred" | "declared" | "unknown";

export interface Evidence {
  state: EvidenceState;
  /** cdp | lldp | cdp+lldp | running-config | show_trunk | show_etherchannel | show_standby | show_vrrp | show_vlan | show_ip_route | arp | mac | mac_arp | subnet_match | vlan_id_match | probe_guess | fortigate_api | inventory | manual | none */
  source: string;
  observed_at: string | null;
  /** 0..1, null si non applicable */
  confidence: number | null;
  detail: string | null;
  stale?: boolean;
  reason?: string;
}

export type DeviceKind =
  | "firewall" | "router" | "core" | "distribution" | "access"
  | "server" | "ap" | "phone" | "unknown";

/** « unknown » : au moins un équipement jamais mesuré et aucune panne prouvée — jamais « ok ». */
export type SiteStatus = "ok" | "degraded" | "down" | "unknown";
export type WanState = "ok" | "degraded" | "down" | "unknown";
export type Posture = "ok" | "watch" | "critical" | "unknown";

export interface SiteWanLink {
  operator: string;
  target: string | null;
  status: string | null;
  latency_ms: number | null;
  loss_pct: number | null;
  iface: string | null;
  observed_at: string | null;
  /** Toujours null : la technologie (MPLS, fibre, FH, 4G…) n'est pas collectée. */
  technology: null;
  declared: boolean;
  observed: boolean;
}

export interface SiteRole {
  value: string | null;
  evidence: Evidence;
}

/** Carte de site (GET /api/v1/sites). Les champs historiques sont conservés. */
export interface SiteAgg {
  site: string;
  role: SiteRole;
  devices: number;
  online: number;
  offline: number;
  /** Équipements jamais mesurés (ni en ligne, ni hors ligne). */
  unknown?: number;
  reachable: number;
  unreachable: number;
  online_unreachable: number;
  by_kind: Partial<Record<DeviceKind, number>>;
  presence: {
    firewall: boolean; core: boolean; distribution: boolean; access: boolean; unclassified: number;
  };
  score: number | null;
  status: SiteStatus;
  outage: { kind: Incident["kind"]; severity: Severity } | null;
  incidents: { critical: number; high: number; medium: number; important: number };
  compliance: {
    score: number | null;
    measured_switches?: number;
    total_switches?: number;
    findings_critical: number; findings_high: number;
    cve_critical: number; posture: Posture;
  };
  wan: {
    state: WanState; operators: string[]; links: SiteWanLink[]; observed_at: string | null;
    technology: null; evidence: Evidence;
  };
}

export interface SitesResponse {
  sites: SiteAgg[];
  generated_at: string;
}

export interface TopoNode {
  id: string;
  label: string;
  site: string;
  role: string | null;
  kind: DeviceKind;
  tier: number;
  ip: string | null;
  /** false = voisin observé (CDP/LLDP) mais absent de l'inventaire NAICA */
  known: boolean;
  platform: string | null;
  is_online: boolean | null;
  is_reachable: boolean | null;
  status: string;
  freshness?: "fresh" | "stale" | "unknown" | string;
  last_observed_at?: string | null;
  observation_age_seconds?: number | null;
  ping_latency_ms: number | null;
  score: number | null;
  phones: number;
  linked?: boolean;
  degree?: number;
  stale?: boolean;
  inventory_name?: string;
  observed_hostname?: string;
  canonical_device_id?: number;
}

export interface TopoTrunk {
  mode: string | null; status: string | null; native_vlan: string | null; vlans: string | null;
  /** VLAN autorisés (allowed) ; `via` = interface qui porte la preuve (Po1 pour un membre de bundle) */
  allowed?: string | null; via?: string;
}

export type BundleProtocol = "lacp" | "pagp" | "static" | "conflict" | null;

export interface TopoBundleEnd {
  device: string; name: string; port: string; member_state: string; state: string; members: number; bundled: number;
}

export interface TopoBundle {
  id: string;
  /** null = non indiqué par la sortie CLI : jamais deviné */
  protocol: BundleProtocol;
  evidence: Evidence;
  ends: TopoBundleEnd[];
}

export interface TopoLink {
  id: string;
  from: string;
  to: string;
  from_port: string;
  to_port: string;
  /** l2 = lien physique ; port-channel-member = lien physique membre d'un bundle */
  kind: "l2" | "port-channel-member";
  evidence: Evidence;
  trunk: TopoTrunk | null;
  bundle?: TopoBundle | null;
  stale?: boolean;
  metadata?: Record<string, unknown> | null;
  source_session_id?: string | null;
  source_device?: string | string[] | null;
  source_observation_at?: string | null;
  state?: EvidenceState;
  provenance?: { session_id?: string | null; device?: string; observed_at?: string | null }[];
}

export interface PortChannel {
  device: string; name: string; group: string; protocol: Exclude<BundleProtocol, "conflict">; layer: string | null;
  state: string; members: { port: string; state: string; flags: string }[];
  remote_devices: string[]; remote_ports: string[]; remote_channel: string | null; multi_chassis: boolean;
  link_ids: string[]; evidence: Evidence;
}

export interface L3Adjacency {
  id: string; a_device: string; a_interface: string; a_ip: string; b_device: string; b_interface: string; b_ip: string;
  subnet: string; kind: "firewall" | "routed"; evidence: Evidence;
}

export type FhrpRoleOwner = { device: string | null; ip: string | null; reported_by?: string[]; conflict?: boolean;
  claims?: { device: string | null; ip: string | null }[]; evidence: Evidence };

export interface GatewayOperational {
  state: "observed" | "unknown" | "conflict" | "configured_only";
  active: { device?: string | null; ip?: string | null; reported_by?: string[]; conflict?: boolean } | null;
  standby: { device?: string | null; ip?: string | null; reported_by?: string[]; conflict?: boolean } | null;
  evidence: Evidence;
  observed_at?: string | null;
}

export interface SiteGateway {
  ip: string; type: "hsrp" | "vrrp" | "svi" | "firewall"; owners: string[]; vlan: string | null; subnet: string | null;
  group: string | null; interface?: string;
  /** null = pas de FHRP ; state "unknown" = configuré mais état actif/standby jamais observé */
  operational: GatewayOperational | null;
  evidence: Evidence; also_on_cisco?: boolean;
}

export interface SiteVlan {
  id: string;
  name: string | null;
  name_source: string | null;
  name_consistent: boolean;
  name_consistency: "consistent" | "conflict" | "unknown";
  names: Record<string, number> | null;
  defined_on: string[];
  observed_on: string[];
  carried_count: number;
  access_port_total: number;
  trunk_count: number;
  subnets: string[];
  secondary_subnets: string[];
  subnet_conflict: boolean;
  gateway: SiteGateway | null;
  gateways_other: SiteGateway[];
  gateway_count: number;
  gateway_owner: string[];
  firewall: { device: string; interface: string; ip: string | null; cidr: string | null; relation: "gateway" | "same_subnet";
    corroborated_by_mac?: boolean; evidence: Evidence } | null;
  hosts_observed: number;
  ips_observed: number;
  status: "resolved" | "partial" | "unresolved";
  evidence: Evidence;
  subnet_evidence: Evidence;
}

export interface SiteSubnet {
  cidr: string; vlan_ids: string[]; multi_vlan: boolean; evidence: Evidence;
  owners: { device: string; interface: string; ip: string; role: string; shutdown: boolean }[];
  gateway: { ip: string; type: string; owners: string[] } | null;
}

export interface FhrpGroup {
  protocol: "hsrp" | "vrrp"; group: string; interface: string; vlan: string | null; virtual_ip: string | null;
  vip_conflict: boolean; state: "configured_only" | "observed" | "conflict";
  configured_on: { device: string; priority: number | null; preempt: boolean | null }[];
  active: FhrpRoleOwner | null; standby: FhrpRoleOwner | null;
  observers: { device: string; local_state: string; priority: number | null; observed_at: string | null; state: EvidenceState }[];
  evidence: Evidence;
}

export interface FirewallInterface {
  name: string; type: string; alias: string | null; role: string | null; vlan_id: string | null; parent: string | null;
  members: string[]; ip: string | null; cidr: string | null; link: boolean | null; admin_status: string | null; evidence: Evidence;
}

export interface SiteFirewall {
  device: string; ip: string | null; state: "ok" | "stale" | "failed" | "no_snapshot"; collected_at: string | null;
  errors: string[]; model: string | null; version: string | null;
  ha: { mode: string | null; peers: { serial: string | null; hostname: string | null; priority: number | null; primary: boolean | null }[]; evidence: Evidence } | null;
  sdwan: { enabled: boolean | null; members: { seq: number | null; interface: string; zone: string; gateway: string | null; cost: number | null }[];
    zones: string[]; health_checks: { name: string; server: string | null }[]; evidence: Evidence } | null;
  interfaces: FirewallInterface[];
  default_exits: { interface: string | null; gateway: string | null; via: string }[];
  route_count: number; link_ids: string[]; adjacencies: string[];
  available: Record<string, boolean> | null;
}

export interface SiteWanModelLink {
  site: string; local_interface: string | null; iface: string | null;
  operator: string | null; operator_evidence: Evidence;
  /** Toujours null : aucune source explicite de technologie (MPLS, fibre, FH, 4G…) */
  technology: null; technology_evidence: Evidence;
  gateway: string | null; probe_target: string | null; target: string | null;
  status: string | null; latency_ms: number | null; jitter_ms: number | null; loss_pct: number | null;
  /** donnée DÉCLARÉE (wan_links) */
  declared: { operator: string; target: string | null; source_ip: string | null; evidence: Evidence } | null;
  /** donnée OBSERVÉE (SD-WAN FortiGate) */
  observed: { interface: string | null; target: string | null; status: string | null; latency_ms: number | null;
    jitter_ms: number | null; loss_pct: number | null; observed_at: string | null; evidence: Evidence } | null;
  interface_info: { alias: string | null; ip: string | null; cidr: string | null; link: boolean | null; firewall: string | null } | null;
  observed_at: string | null;
  evidence: Evidence;
}

export interface CoverageComponent {
  id: string; label: string; weight: number; numerator: number; denominator: number; ratio: number | null;
  applicable: boolean; detail: string;
}

export interface Coverage {
  label: string;
  score: number | null;
  governing_score?: number | null;
  applicable_coverage?: number | null;
  known_scope_coverage?: number | null;
  unresolved_expected_infrastructure?: string[];
  components: CoverageComponent[];
  not_applicable: string[];
  formula: string;
  caveat: string;
  fresh_hours: number;
}

export type SiteTrustState = "AUTHORITATIVE" | "PARTIAL" | "LIMITED" | "UNKNOWN";

export interface MultisiteSiteSummary {
  site: string;
  trust_state: SiteTrustState;
  trust_reason: string;
  governing_coverage: number | null;
  applicable_coverage: number | null;
  known_scope_coverage: number | null;
  unresolved_expected_infrastructure: string[];
  known_devices: number;
  modelled_devices: number;
  live_collected_devices: number;
  indirectly_observed_devices: number;
  unreachable_devices: number;
  stale_only_devices: number;
  devices_expected: number;
  devices_discovered: number;
  fresh_devices: number;
  stale_devices: number;
  confirmed_links: number;
  fresh_confirmed_links: number;
  stale_confirmed_links: number;
  inferred_links: number;
  fresh_inferred_links: number;
  stale_inferred_links: number;
  total_links: number;
  total_fresh_links: number;
  topology_unresolved_links: number;
  live_unresolved_or_stale_links: number;
  latest_discovery_session_id: string | null;
  latest_live_collection_at: string | null;
  evidence_sessions: string[];
  model_generated_at: string;
  fortigate_state: string;
  wan_evidence: {
    state: string;
    operator_count: number;
    operators: string[];
    technology: string;
  };
  critical_stale_evidence: string[];
  major_knowledge_gaps: { code?: string; subject: string; message: string }[];
}

export interface MultisiteSummaryResponse {
  multi_site_map_available: boolean;
  multi_site_map_authoritative: boolean;
  generated_at: string;
  authority_criteria: {
    all_critical_sites_authoritative: boolean;
    non_authoritative_count: number;
    reasons: string[];
  };
  operational_summary?: {
    active_incidents: number;
    critical_alerts: number;
    degraded_sites: string[];
    degraded_sites_count: number;
    acknowledged_alerts: number;
    unresolved_high_impact_findings: number;
    total_open_alerts: number;
  };
  sites: MultisiteSiteSummary[];
}

export interface KnowledgeGap {
  id: string;
  scope: "site" | "device" | "vlan" | "firewall" | "wan" | "routing" | "fhrp" | "port_channel";
  kind: string; subject: string; message: string;
  /** limits_analysis = empêche une conclusion ; info = simple précision. Jamais une alerte. */
  impact: "info" | "limits_analysis";
}

export interface RoutingDevice {
  device: string; has_route_table: boolean; route_count: number; counts: Record<string, number>;
  defaults: { ip: string | null; interface: string | null }[]; default_evidence: Evidence;
  static_in_config: number; dynamic_protocols_in_config: string[];
}

export interface EgressGroup {
  from: string; subnets: string[]; method: string;
  steps: { device: string; next_hop: string | null; interface?: string | null; alternatives?: (string | null)[] | null;
    next_hop_owner?: { device: string; interface: string; kind: string; evidence: Evidence } | null; evidence: Evidence }[];
  exit: { type: "firewall" | "external" | "unknown"; device: string | null; next_hop?: string;
    interfaces: { interface: string | null; gateway: string | null; via: string }[]; evidence?: Evidence };
}

export interface SitePosture {
  devices: number; online: number; offline: number; unknown?: number; unreachable: number; score: number | null; status: SiteStatus;
  incidents: { critical: number; high: number; medium: number; important: number };
  compliance: { score: number | null; findings_critical: number; findings_high: number; cve_critical: number; posture: Posture };
  outage: { kind: Incident["kind"]; severity: Severity } | null;
}

export interface SiteTopology {
  site: string;
  generated_at: string;
  role: SiteRole;
  posture: SitePosture | null;
  summary: {
    devices: number;
    by_kind: Partial<Record<DeviceKind, number>>;
    links: Partial<Record<EvidenceState, number>>;
    unlinked_devices: string[];
    devices_with_cdp: number;
    devices_with_config: number;
    external_links: number;
    port_channels: number; vlans: number; subnets: number; fhrp_groups: number; knowledge_gaps: number;
    coverage: number | null;
  };
  coverage: Coverage;
  nodes: TopoNode[];
  links: TopoLink[];
  external_links: TopoLink[];
  port_channels: PortChannel[];
  l3_adjacencies: L3Adjacency[];
  firewalls: SiteFirewall[];
  wan: {
    state: WanState; links: SiteWanModelLink[]; observed_at: string | null; technology: null; evidence: Evidence;
  };
  vlans: SiteVlan[];
  subnets: SiteSubnet[];
  fhrp: FhrpGroup[];
  trunks: { device: string; port: string; mode: string | null; status: string | null; native_vlan: string | null; vlans: string | null; allowed: string | null }[];
  routing: { devices: RoutingDevice[]; egress: EgressGroup[] };
  default_routes: { device: string; next_hop: string | null; interface?: string | null; observed_at: string | null; evidence: Evidence }[];
  knowledge_gaps: KnowledgeGap[];
  /** compat : messages des knowledge_gaps */
  evidence_gaps: string[];
}

export interface VlanDetail {
  site: string;
  vlan: SiteVlan;
  gateways: SiteGateway[];
  subnet_sources: { cidr: string; via: "svi" | "firewall"; device: string; interface: string; ip: string; shutdown: boolean;
    secondary: boolean; evidence: Evidence }[];
  carried_on: string[];
  access_ports: Record<string, string[]>;
  trunk_ports: { device: string; port: string }[];
  svis: { device: string; interface: string; ip: string; cidr: string; shutdown: boolean }[];
  firewall_interfaces: { device: string; interface: string; ip: string | null; cidr: string | null; parent: string | null }[];
  fhrp: (Omit<FhrpGroup, "observers"> & { observations: { device: string; local_state: string; priority: number | null;
    active_peer: string | null; standby_peer: string | null; observed_at: string | null; evidence: Evidence }[] })[];
  endpoints: { mac: string; ip: string | null; device: string; port: string; evidence: Evidence }[];
  endpoints_total: number;
}

export interface LifecycleItem {
  hostname: string;
  site: string | null;
  role: string;
  model: string;
  ios_version: string;
  age_years: number | null;
  software_status: "eol" | "eos_soon" | "supported" | "unknown";
  software_label: string;
  compliance_score: number | null;
  cve_critical: number;
  risk_index: number;
  priority: string;
  justification: string[];
  conclusion: string;
}

export interface LifecycleResponse {
  generated_at: string;
  items: LifecycleItem[];
  summary: {
    total: number;
    prioritaire: number;
    a_planifier: number;
    a_surveiller: number;
    maintien: number;
    eol: number;
  };
  by_site: Record<string, { prioritaire: number; total: number }>;
}

export interface AssistantSource {
  type?: string;
  hostname?: string | null;
  ip?: string | null;
  site?: string | null;
  score?: number | null;
  role?: string | null;
  is_reachable?: boolean;
  findings?: Array<{ rule_id: string; severity: string; description?: string }>;
  cves?: Array<{ cve_id: string; cvss: number }>;
  excerpt?: string;
  [key: string]: unknown;
}

export type ReportAudience = "OPERATOR" | "IT_MANAGER" | "MANAGEMENT" | "AUDITOR";

export interface SavedReport {
  period?: string;
  /** Public du rapport ; null/absent = rapport d'activité historique. */
  audience?: ReportAudience | null;
  name: string;
  size_kb: number;
  modified: string;
  format: string;
}

// Télécharge un fichier protégé (envoie le token) puis déclenche la sauvegarde navigateur.
export async function downloadFile(path: string, filename: string): Promise<void> {
  const res = await fetch(`${API_BASE}${path}`, { headers: authHeaders() });
  if (!res.ok) {
    handleUnauthorized(res.status);
    throw new Error(`Téléchargement ${path} → ${res.status}`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// POST qui renvoie un fichier binaire (ex. PDF) puis déclenche le téléchargement.
export async function downloadPost(path: string, body: unknown, filename: string): Promise<void> {
  const res = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    handleUnauthorized(res.status);
    throw new Error(`Export ${path} → ${res.status}`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// Ouvre un fichier protégé (HTML) dans un nouvel onglet.
export async function openFile(path: string): Promise<void> {
  const res = await fetch(`${API_BASE}${path}`, { headers: authHeaders() });
  if (!res.ok) {
    handleUnauthorized(res.status);
    throw new Error(`Ouverture ${path} → ${res.status}`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  window.open(url, "_blank");
}

/** Honnêteté IA (GAP-005) : champs communs à toute sortie du moteur de langage. */
export interface AiMeta {
  ai_generated?: boolean;
  /** DETERMINISTIC | GROUNDED | PARTIALLY_GROUNDED | UNGROUNDED | GROUNDING_NOT_VERIFIED */
  grounding_state?: string;
  ai_label?: string | null;
  sources_label?: string;
  ai_fallback?: boolean;
  ai_fallback_reason?: string | null;
  model?: string | null;
  provider_mode?: "local" | "remote" | null;
  data_leaves_network?: boolean | null;
  generated_at?: string;
}

export interface AssistantResponse extends AiMeta {
  answer: string;
  sources: AssistantSource[];
  grounded: boolean;
  llm_used: boolean;
  session_id?: number;
}

/** Billetterie (RC2) : référence LOCALE NAICA ; external_reference reste null (collecteur GLPI sans retour). */
export interface TicketItem {
  id: string;
  local_reference: string;
  incident_id: string | null;
  alert_id: string | null;
  ticket_type: string;
  site: string;
  provider: string | null;
  provider_source: string | null;
  provider_confidence?: string | number | null;
  title: string;
  severity: string;
  recipient_email: string;
  subject: string;
  status: string;
  delivery_state: string;
  delivery_mode: string | null;
  send_attempts: number;
  last_attempt_at: string | null;
  sent_at: string | null;
  failure_reason: string | null;
  source: string | null;
  external_reference: string | null;
  external_status: string | null;
  created_by: string;
  created_at: string;
}

export interface TicketsListing {
  tickets: TicketItem[];
  recipient: string | null;
  recipient_source: string | null;
  error: string | null;
  recipient_configured?: boolean;
  capabilities?: { enabled: boolean; delivery_mode: string; auto_create: { enabled: boolean }; glpi_api_integration: boolean };
}

export interface TicketCreateResponse {
  ok: boolean;
  created_new: boolean;
  existing_ticket_id: string | null;
  ticket: TicketItem;
  delivery_state: string;
  failure_reason: string | null;
  message: string;
}

/** GET /api/v1/ai/status — local ou distant, jamais la clé d'API. */
export interface AiProviderStatus {
  enabled: boolean;
  provider_mode: "local" | "remote";
  base_host: string;
  model: string;
  data_leaves_network: boolean;
  api_key_configured: boolean;
  redaction_enforced: boolean;
  /** Profil IA du déploiement : A = désactivée (repli déterministe), B = activée après approbation. */
  deployment_profile?: "A" | "B";
  /** true = « IA désactivée par la politique de déploiement » (≠ IA en panne). */
  disabled_by_policy?: boolean;
  status_label?: string;
}

export interface ChatSessionItem {
  id: number;
  username?: string | null;
  title: string;
  created_at: string;
  message_count?: number;
  last_message_at?: string | null;
}

export interface ChatSessionsResponse {
  items: ChatSessionItem[];
  count: number;
}

export interface ChatMessageItem {
  id?: number;
  role: "user" | "assistant";
  content: string;
  created_at?: string;
  sources?: AssistantSource[];
  /** Métadonnées d'origine IA ; null = non enregistrées (message antérieur à RC2 Phase 0). */
  ai?: (AiMeta & { grounded?: boolean }) | null;
}

export interface ChatSessionDetailResponse {
  session: ChatSessionItem;
  messages: ChatMessageItem[];
}

export interface PortData {
  port: string;
  name?: string;
  port_short: string;
  status: string;
  vlan?: string;
  duplex?: string;
  type?: string;
  trunk: boolean;
  protected: string;
  destination: string;
  dest_kind: string;
  dest_detail: string;
  dest_desc: string;
  mac_count: number;
}

export interface CdpNeighbor {
  device_id?: string;
  local_port?: string;
  remote_port?: string;
  platform?: string;
  [k: string]: unknown;
}

export interface DeviceFinding {
  id: number;
  rule_id: string;
  rule_name: string;
  severity: Severity;
  description?: string | null;
  remediation_cmd?: string | null;
  llm_context?: string | null; // JSON: { summary, additional_risks, priority_action }
  reference_label?: string | null;
  reference_url?: string | null;
}

export interface LlmAnalysisContent {
  summary?: string;
  priority_action?: string;
  additional_risks?: Array<{ risk?: string; severity?: string } | string>;
}

export interface DeviceCve {
  id: number;
  cve_id: string;
  cvss_score: number;
  advisory_url?: string | null;
  description?: string | null;
  ios_version?: string | null;
}

export interface DeviceDetail {
  device: DeviceRow & {
    vendor?: string | null;
    score_color: string;
    identity_label?: string;
  };
  findings: DeviceFinding[];
  cves: DeviceCve[];
  score_history: { time: string; score: number }[];
  config: { collected_at: string | null; running_config: string; show_version: string } | null;
  diff: ConfigDiff | null;
  ports: PortData[];
  vlans: Array<Record<string, unknown> & { id?: string; name?: string }>;
  trunks: Array<Record<string, unknown>>;
  stp_mode: string;
  cdp_neighbors: CdpNeighbor[];
  lldp_neighbors: LldpNeighbor[];
  services: ServiceInfo[];
  routing: DeviceRouting;
  edit_jobs: Array<Record<string, unknown>>;
}

export interface LldpNeighbor {
  local_port: string;
  system_name: string;
  port_id: string;
  port_desc: string;
  system_desc: string;
  capabilities: string[];
  mgmt_ip: string;
}

export interface RouteEntry {
  proto: string;
  network: string;
  via: string | null;
  iface: string | null;
  default: boolean;
}
export interface StaticRoute {
  network: string;
  mask: string;
  next_hop: string;
  default: boolean;
}
export interface DeviceRouting {
  is_l3: boolean;
  no_default_route: boolean;
  has_default_static: boolean;
  ospf: { process: string; networks: string[]; router_id: string | null } | null;
  bgp: { asn: string; neighbors: { ip: string; remote_as: string }[] } | null;
  eigrp: { asn: string } | null;
  static_routes: StaticRoute[];
  blackholes: StaticRoute[];
  table: {
    gateway_of_last_resort: string | null;
    routes: RouteEntry[];
    counts: Record<string, number>;
    has_default: boolean;
    total: number;
  };
}

export interface IpamHost {
  ip: string | null;
  mac: string | null;
  vlan: string | null;
  device: string;
  port: string | null;
  site?: string | null;
  port_desc: string | null;
  vendor: string | null;
  vendor_short?: string | null;
  type: string;
  name?: string | null;
  via: string;
  access_maccount: number | null;
  mgmt: boolean;
}
export interface SubnetDetail {
  cidr: string;
  used: number;
  capacity: number;
  free: number;
  occupancy: number;
  free_sample: string[];
  vlans: string[];
  gateway: string | null;
  sites?: string[];
}
export interface IpamAnomalies {
  duplicate_ips: { ip: string; macs: string[] }[];
  mac_multi_port: { mac: string; ports: string[] }[];
  inter_site_moves?: { mac: string; ports: string[]; sites: string[] }[];
  subnets_no_gateway: string[];
  subnets_multi_vlan: { cidr: string; vlans: string[] }[];
  total: number;
}
export interface BaselineRule {
  rule_id: string;
  rule_name: string;
  severity: Severity;
  remediation_cmd?: string | null;
  reference?: { label: string; url: string };
}
export interface TypeBaseline {
  role: string;
  label: string;
  device_count: number;
  rules: BaselineRule[];
  template: string;
}
export interface DeviceConformity {
  hostname: string;
  site: string | null;
  role: string;
  applicable: number;
  failed: number;
  conformity: number;
  failed_rules: string[];
}
export interface BaselinesResponse {
  types: TypeBaseline[];
  conformity: DeviceConformity[];
  other_roles: string[];
  avg_conformity: number | null;
}

export interface IpamResponse {
  hosts: IpamHost[];
  subnets: Record<string, number>;
  subnets_detail: SubnetDetail[];
  vlans: Record<string, number>;
  types: Record<string, number>;
  anomalies: IpamAnomalies;
  sites?: string[];
  count: number;
  arp_count?: number;
  error?: string;
}

export interface DhcpScope {
  id: string;
  site: string;
  server_hostname: string;
  server_ip: string;
  interface: string;
  subnet: string;
  netmask: string;
  default_router: string;
  dns_servers: string[];
  ranges: string[];
  total_dynamic_capacity: number;
  active_leases_count: number;
  utilization_pct: number;
  source: string;
  observed_at: string;
}

export interface DhcpLease {
  ip: string;
  mac: string;
  site: string;
  scope_id: string | null;
  scope_interface: string;
  server_ip: string;
  lease_type: "DYNAMIC" | "STATIC_IN_SUBNET" | "EXTERNAL_OR_MGMT" | "UNKNOWN";
  device: string;
  port: string;
  vlan: string;
  vendor: string;
  hostname: string;
  type: string;
  first_seen: string;
  last_seen: string;
  churn_count: number;
  status: "ACTIVE" | "EXPIRED" | "CONFLICT";
}

export interface DhcpSwitchAudit {
  device_id: number;
  hostname: string;
  site: string;
  model: string;
  role: string;
  has_dhcp_snooping: boolean;
  snooping_vlans: string[];
  trusted_interfaces: string[];
  uplinks_detected: string[];
  status: "PROTECTED" | "VULNERABLE";
  severity: "OK" | "CRITICAL" | "HIGH";
  vulnerability: string;
  remediation_cli: string;
}

export interface DhcpRogueAlert {
  detected_at: string;
  site: string;
  severity: "CRITICAL" | "HIGH" | "WARNING";
  type: string;
  suspect_ip: string;
  suspect_mac: string;
  suspect_vendor?: string;
  authorized_server: string;
  connected_on_device: string;
  connected_on_port: string;
  description: string;
}

export interface DhcpSecurityAudit {
  total_switches_audited: number;
  protected_switches: number;
  unprotected_switches: number;
  compliance_score_pct: number;
  authorized_dhcp_servers: string[];
  legitimate_gateways_observed: {
    ip: string;
    mac: string;
    server_hostname: string;
    connected_on_device: string;
    connected_on_port: string;
    site: string;
    status: string;
  }[];
  active_rogue_alerts: DhcpRogueAlert[];
  switch_audits: DhcpSwitchAudit[];
  remediation_scripts: { hostname: string; site: string; cli: string }[];
}

export interface DhcpConflictItem {
  ip: string;
  mac_count: number;
  macs: string[];
  hosts: IpamHost[];
  severity: string;
  impact: string;
  recommendation: string;
}

export interface DhcpHighChurnItem {
  ip: string;
  mac: string;
  site: string;
  device: string;
  port: string;
  vlan: string;
  vendor: string;
  hostname: string;
  churn_count: number;
  last_seen: string;
  severity: string;
  impact: string;
}

export interface DhcpFullStatusResponse {
  summary: {
    total_scopes: number;
    total_leases: number;
    dynamic_leases: number;
    static_allocations: number;
    active_conflicts: number;
    unprotected_switches: number;
    snooping_compliance_pct: number;
    rogue_alerts_count: number;
    last_scan_at: string;
  };
  scopes: DhcpScope[];
  leases: DhcpLease[];
  security_audit: DhcpSecurityAudit;
  conflicts: {
    duplicate_ips_count: number;
    duplicate_ips: DhcpConflictItem[];
    high_churn_count: number;
    high_churn_leases: DhcpHighChurnItem[];
    mac_multi_port: { mac: string; ports: string[] }[];
    inter_site_moves: { mac: string; ports: string[]; sites: string[] }[];
  };
}

export interface WanUnderlayLink {
  site: string;
  firewall: string;
  interface: string;
  operator: string;
  sdwan_zone: string;
  ip: string;
  gateway: string;
  priority: number;
  cost: number;
  status: string;
  latency_ms: number | null;
  loss_pct: number | null;
  probed_at: string | null;
  routes_count: number;
  evidence_state: string;
}

export interface WanOverlayTunnel {
  id: string;
  site: string;
  firewall: string;
  name: string;
  role: string;
  vdom: string;
  tunnel_ip: string;
  remote_gw: string;
  underlay_interface: string;
  sdwan_zone: string;
  admin_status: string;
  operational_state: string;
  routes_total: number;
  bgp_routes: number;
  bytes_in: number | null;
  bytes_out: number | null;
  crypto: {
    proposal: string;
    dh_group: string;
    ike_version: string;
    grade: "STRONG" | "ACCEPTABLE" | "WEAK" | "UNCOLLECTED";
    issues: string[];
    audit_cli: string | null;
  };
  evidence_state: string;
  observed_at: string | null;
}

export interface WanSteeringZone {
  site: string;
  firewall: string;
  zone: string;
  layer: "UNDERLAY" | "OVERLAY";
  members_count: number;
  healthy_members_count: number;
  preferred_path: string;
  preferred_operator: string;
  backup_path: string;
  failover_status: "REDUNDANT_READY" | "SINGLE_PATH_RISK" | "CRITICAL_NO_HEALTHY_PATH" | "UNKNOWN";
  health_checks: string[];
  members: {
    interface: string;
    operator_or_role: string;
    priority: number;
    cost: number;
    status: string;
    latency_ms: number | null;
    loss_pct: number | null;
    routes_count: number;
    is_healthy: boolean;
  }[];
}

export interface WanSdwanIntelResponse {
  summary: {
    sites_total: number;
    sites_collected: number;
    sites_uncollected: number;
    underlay_links_total: number;
    overlay_tunnels_total: number;
    overlay_tunnels_active: number;
    sdwan_zones_total: number;
    sdwan_zones_redundant: number;
    crypto_weak_count: number;
    crypto_uncollected_count: number;
    generated_at: string;
  };
  sites: {
    site: string;
    firewall: string;
    collected_at: string | null;
    evidence_state: string;
    sdwan_enabled: boolean;
    posture: string;
    underlay_count: number;
    overlay_tunnels_count: number;
    active_tunnels_count: number;
    underlays: WanUnderlayLink[];
    tunnels: WanOverlayTunnel[];
    steering: WanSteeringZone[];
  }[];
  underlays: WanUnderlayLink[];
  tunnels: WanOverlayTunnel[];
  steering: WanSteeringZone[];
  error?: string;
}

export interface L3RoutingPeer {
  protocol: "BGP" | "OSPF";
  device: string;
  site: string;
  peer_ip: string;
  remote_as: string;
  egress_interface: string;
  session_state: string;
  prefixes_received: number;
  uptime: string;
  distance: number | null;
  sample_prefixes: string[];
  evidence_state: string;
  observed_at: string | null;
}

export interface L3VrfVdomDomain {
  device: string;
  site: string;
  kind: "VRF" | "VDOM";
  domain_name: string;
  interfaces_count: number;
  subnets_count: number;
  routes_count: number;
  sample_interfaces: string[];
  evidence_state: string;
}

export interface L3InterVlanMatrix {
  site: string;
  firewall: string;
  zones_count: number;
  zones: {
    interface: string;
    cidr: string;
    ip: string;
    vlan_id: number | null;
    tier: string;
    admin_status: string;
  }[];
  policy_summary: {
    scanned_at: string | null;
    total: number;
    accept: number;
    deny: number;
    all_to_all: number;
    service_any: number;
    temporary: number;
  };
  segmentation_posture: "STRICT" | "WARNING" | "PERMISSIVE_RISK" | "UNKNOWN";
  risk_note: string;
  evidence_state: string;
}

export interface L3NextHopResolution {
  site: string;
  source_device: string;
  nexthop_ip: string;
  egress_interface: string;
  protocol: string;
  sample_prefix: string;
  resolution_status: "RESOLVED_L2" | "EXTERNAL_ISP_PEER" | "UNRESOLVED";
  mac: string;
  vendor: string;
  resolved_switch: string;
  resolved_port: string;
  vlan: string;
}

export interface L3TopologyIntelResponse {
  summary: {
    routing_peers_total: number;
    bgp_peers_count: number;
    ospf_peers_count: number;
    total_bgp_prefixes_learned: number;
    vrf_vdom_domains_count: number;
    intervlan_sites_count: number;
    intervlan_permissive_sites: number;
    nexthops_total: number;
    nexthops_resolved: number;
    hsrp_vrrp_groups_count: number;
    generated_at: string;
  };
  routing_peers: L3RoutingPeer[];
  vrf_vdom_domains: L3VrfVdomDomain[];
  intervlan_matrices: L3InterVlanMatrix[];
  nexthop_resolutions: L3NextHopResolution[];
  hsrp_vrrp_gateways: {
    protocol: string;
    device: string;
    site: string;
    interface: string;
    group: number | null;
    state: string;
    virtual_ip: string;
    active_router: string;
    standby_router: string;
    priority: number | null;
  }[];
  error?: string;
}

export interface ServerItem {
  id: number;
  hostname: string;
  ip: string | null;
  site: string | null;
  /** Console SSH/Telnet. Ne veut pas dire « hors ligne ». */
  reachable: boolean | null;
  is_online?: boolean | null;
  is_reachable?: boolean | null;
  status?: "online_reachable" | "online_unreachable" | "online_console_unknown" | "offline" | "unknown" | string;
  freshness?: "fresh" | "stale" | "unknown" | string;
  observation_age_seconds?: number | null;
  ping_latency_ms?: number | null;
  vendor: string | null;
  model: string | null;
  cpu: number | null;
  mem: number | null;
  last_metric_at: string | null;
}
export interface ServerMapInfo {
  state: "ONLINE" | "OFFLINE" | "UNKNOWN";
  network: { mac: string; vlan: string | null; switch: string | null; port: string | null; vendor: string | null; attachment_confidence: string | null; source: string } | null;
  profile: { os: string | null; os_version: string | null; kind: string | null; function: string | null; owner: string | null; notes: string | null };
  declared_note: string | null;
  lifecycle: { status: "ACTIVE" | "DECOMMISSIONED"; decommissioned_at: string | null; decommissioned_by: string | null; reason: string | null };
  availability: { last_alive: string | null; offline_since: string | null; journal_since: string | null; journal_window_days: number };
  suspected_gone: boolean;
  evidence: "arp_mac" | "ping_only";
  gaps: string[];
}
export interface ServersResponse {
  servers: Array<ServerItem & ServerMapInfo>;
  count: number;
  monitored: number;
  traced_on_network: number;
  suspected_gone: number;
  unregistered: Array<{ ip: string; mac: string | null; name: string | null; switch: string | null; port: string | null; type_basis: string | null }>;
  note: string;
}

export interface ServiceInfo {
  name: string;
  port: number | null;
  status: "on" | "off" | "warn";
  detail: string;
}

export interface ConfigDiff {
  id: number;
  detected_at: string;
  diff_text: string;
  affected_sections: string; // JSON array string
  severity: Severity;
}

export interface ShowResult {
  ok: boolean;
  output?: string;
  error?: string;
}

export interface ExecResult {
  job_id?: number;
  status?: string;
  ok?: boolean;
  errors?: string[];
  warnings?: string[];
  diff?: string;
  [k: string]: unknown;
}

/** GET /api/v1/topology — graphe global (même contrat de nœud/lien que le drill-down). */
export interface Topology {
  nodes: TopoNode[];
  edges: TopoLink[];
  sites?: string[];
  site_links?: { from: string; to: string; count: number; technology: null; evidence: Evidence }[];
  error?: string;
}

export interface MetricPoint {
  t: string;
  in_bps: number;
  out_bps: number;
  status?: string;
}
export interface SystemPoint {
  t: string;
  cpu: number | null;
  mem: number | null;
}
export interface DeviceMetrics {
  interfaces: Record<string, MetricPoint[]>;
  system: SystemPoint[];
  hours: number;
}

export interface CollectionEvent {
  started_at: string;
  total: number;
  ok_count: number;
  error_count: number;
  drifts: number;
}

export interface LlmAnalysis {
  hostname: string | null;
  site: string | null;
  rule_id: string;
  rule_name?: string;
  analysis: Record<string, unknown>;
}

export interface LineWeather {
  available: boolean;
  links?: Array<Record<string, unknown>>;
  counts?: Record<string, number>;
  ai_summary?: string;
  error?: string;
  [k: string]: unknown;
}

export interface GlobalStats {
  total_devices: number;
  reachable: number;
  unreachable: number;
  online?: number;
  offline?: number;
  online_reachable?: number;
  online_unreachable?: number;
  critical_findings: number;
  high_findings: number;
  active_alerts: number;
  config_drifts_24h: number;
  cve_critical: number;
  avg_score: number;
  /** false = aucune évaluation sur 7 jours : afficher « — ». */
  avg_score_known?: boolean;
}

export async function apiDelete<T>(path: string): Promise<T> {
  const res = await request(path, { method: "DELETE", headers: authHeaders() }, WRITE_TIMEOUT_MS);
  if (!res.ok) {
    handleUnauthorized(res.status);
    throw new ApiError(path, res.status);
  }
  const data = (await res.json()) as T;
  invalidateAfterMutation(path);
  return data;
}

export interface AlertAuditEntry {
  action: string;
  action_code?: string;
  actor: string;
  previous_state: string | null;
  new_state: string;
  reason: string | null;
  note: string | null;
  timestamp: string;
}

export interface DetailedAlert {
  id: string | number;
  fingerprint?: string;
  site: string;
  device_hostname: string | null;
  device_role: string | null;
  finding_type: string;
  target: string | null;
  title: string;
  description?: string;
  source_severity: string;
  operational_priority: string;
  priority_score: number;
  priority_components?: Record<string, unknown>;
  status: string;
  evidence_state?: string;
  evidence_timestamp?: string | null;
  evidence_freshness?: string | null;
  /** Confiance du site AU MOMENT de la détection (immuable) — alias de `trust_at_detection`. Ne pas présenter comme la confiance courante. */
  site_trust?: string;
  trust_at_detection?: string | null;
  /** Confiance du site au dernier cycle d'évaluation (peut différer) ; null si le site n'a jamais été évalué. */
  current_site_trust?: string | null;
  current_site_trust_evaluated_at?: string | null;
  eligibility_reason?: string;
  suppression_reason?: string | null;
  suppression_note?: string | null;
  suppressed_until?: string | null;
  first_seen?: string | null;
  last_seen?: string | null;
  occurrence_count?: number;
  acknowledged_at?: string | null;
  acknowledged_by?: string | null;
  acknowledged_note?: string | null;
  resolved_at?: string | null;
  resolved_by?: string | null;
  resolution_reason?: string | null;
  resolution_note?: string | null;
  blast_radius?: {
    scope_type?: string;
    confidence?: number;
    impacted_devices?: string[];
    impact_tiers?: {
      observed?: string[];
      inferred?: string[];
      possible?: string[];
    };
    rationale?: string;
  };
  change_correlation?: Record<string, unknown>;
  evidence_payload?: Record<string, unknown>;
  incident_id?: string | null;
  verification_source?: string | null;
  audit_trail?: AlertAuditEntry[];
}

export interface AlertItem {
  id: number | string;
  title: string;
  severity: Severity;
  alert_type: string | null;
  hostname: string | null;
  site: string | null;
  created_at: string | null;
  is_acked: number;
  status?: string;
  operational_priority?: string;
  priority_score?: number;
  finding_type?: string;
  first_seen?: string | null;
  last_seen?: string | null;
  occurrence_count?: number;
  acknowledged_at?: string | null;
  acknowledged_by?: string | null;
  resolved_at?: string | null;
  resolved_by?: string | null;
  resolution_reason?: string | null;
  suppression_reason?: string | null;
  suppressed_until?: string | null;
  eligibility_reason?: string | null;
}
export interface AlertsResponse {
  items: AlertItem[];
  count: number;
  sites: string[];
  counts?: { open: number; acknowledged: number; suppressed: number; resolved: number; critical: number; active: number };
  evaluation?: OperationsEvaluation;
}

export interface CollectionsResponse {
  history: CollectionEvent[];
  sites: string[];
  running: boolean;
  log: string[];
  /** Scan CVE (PSIRT) de la dernière collecte. `count` est null quand le scan n'a pas abouti : afficher « Indisponible », jamais 0. */
  cve_scan?: CveScanState;
}

export interface CveScanState {
  status: "success" | "partial" | "unavailable" | "error" | "not_run";
  count: number | null;
  reason: string;
  /** Périmètre réellement interrogé : device | site | fleet | none. */
  scope?: string | null;
}

export interface FortiInfo {
  files: { file: string; site: string }[];
  firewalls: { hostname: string; ip: string; site: string | null }[];
  enabled: boolean;
}
export interface FortiReport {
  ok: boolean;
  error?: string;
  policy_count?: number;
  findings?: Array<Record<string, unknown>>;
  counts?: Record<string, number>;
  history?: Record<string, unknown>;
  [k: string]: unknown;
}

export interface UserItem {
  username: string;
  role: string;
  active: number;
  last_login?: string | null;
  created_at?: string | null;
}
export interface UsersResponse {
  users: UserItem[];
  roles: string[];
  me: string;
}

export interface WanLink {
  operator: string;
  target: string;
  status: "ok" | "degraded" | "down";
  up: boolean;
  latency_ms: number | null;
  jitter_ms: number;
  loss_pct: number;
  failover?: boolean;
  baseline_ms?: number | null;
  source_ip?: string | null;
  path_fingerprint?: string | null;
  path_hops?: string[];
  observed_operator?: string | null;
  path_mismatch?: boolean;
  probe_source?: "fortigate" | "ping" | string;
  iface?: string | null;
  /** Horodatage de la mesure affichée (la plus récente du lien, toutes sources). */
  observed_at?: string | null;
  /** Qualité de preuve — distincte de la récence : une source plus riche n'est pas plus récente. */
  evidence_quality?: string;
  latest_fortigate_observation?: WanObservation | null;
  latest_icmp_observation?: WanObservation | null;
}
export interface WanObservation {
  id: number;
  observed_at: string | null;
  status: string | null;
  latency_ms: number | null;
  loss_pct: number | null;
  probe_source: string;
  iface?: string | null;
}
export interface WanSite {
  site: string;
  status: "ok" | "degraded" | "down";
  links: WanLink[];
}
export interface FortiSdwanLink {
  interface: string;
  operator?: string | null;
  status: string;
  latency_ms?: number | null;
  jitter_ms?: number | null;
  loss_pct?: number | null;
  probes_up?: number;
  probes_total?: number;
  gateway?: string | null;
  tx_bandwidth?: number | null;
  rx_bandwidth?: number | null;
}
export interface FortiWanSite {
  host?: string;
  hostname?: string;
  site?: string;
  wan_uplinks?: Array<{
    name: string;
    alias?: string;
    operator?: string | null;
    link_up?: boolean;
    ip?: string | null;
  }>;
  sdwan_links?: FortiSdwanLink[];
  errors?: string[];
}
export interface FortiWanBlock {
  available: boolean;
  sites: Record<string, FortiWanSite>;
  errors?: string[];
  note?: string | null;
}
export interface WanWeather {
  generated_at: string | null;
  sites: WanSite[];
  summary: {
    links_ok: number;
    links_degraded: number;
    links_down: number;
    sites_isolated: number;
    failover: number;
    path_mismatch?: number;
    sourced?: number;
  };
  probing?: boolean;
  error?: string;
  sdwan_warning?: string | null;
  fortigate?: FortiWanBlock;
  /** Source des latences affichées sur les cartes : fortigate (préféré) | ping */
  metric_source?: "fortigate" | "ping" | "none" | string;
  note?: string | null;
}
export interface WanHistoryAll {
  sites: Record<string, WanHistory>;
}
export interface WanLinkConfig {
  id: number;
  site: string;
  operator: string;
  target: string;
  source_ip?: string | null;
  enabled: boolean;
  updated_at?: string | null;
}
export interface WanLinksResponse {
  items: WanLinkConfig[];
  count: number;
  sites: string[];
  operators: string[];
}

export type WanHistoryPoint = { t: string } & Record<string, number | boolean | string | null>;
export interface WanHistory {
  site: string;
  operators: string[];
  series: WanHistoryPoint[];
  targets: Record<string, string | null>;
  metric_source?: string;
  /** Nombre de points temporels (1 sonde = 1 point). */
  points?: number;
  /** true si courbe Forti encore trop courte pour un tracé dense. */
  building?: boolean;
}

export interface FluxIdentity {
  ip: string;
  name: string;
  type: string | null;
  site: string | null;
  device: string | null;
  port: string | null;
  known: boolean;
}
export interface FluxTalker extends FluxIdentity {
  bytes: number;
  packets: number;
  flows: number;
}
export interface FluxApp {
  app: string;
  bytes: number;
  packets: number;
  flows: number;
}
export interface FluxSite {
  site: string;
  bytes: number;
  packets: number;
  flows: number;
  exporters: number;
}
export interface FluxConversation {
  src: FluxIdentity;
  dst: FluxIdentity;
  app: string;
  dst_port: number | null;
  bytes: number;
  packets: number;
}
export interface FluxResponse {
  hours: number;
  collector: { enabled: boolean; running: boolean; listen_port: number; stats: Record<string, unknown> | null };
  summary: { bytes: number; records: number; talkers: number; exporters: number; last_seen: string | null };
  sites: FluxSite[];
  top_apps: FluxApp[];
  top_talkers: FluxTalker[];
  conversations: FluxConversation[];
}

export interface ReportSchedule {
  period: string;
  label: string;
  enabled: boolean;
  time: string;
  when: string;
}

export interface AudienceScheduleStatus {
  audience: ReportAudience;
  enabled: boolean;
  schedule: string;
  recipient_count: number;
  recipients_source: "audience" | "generic" | "none";
  sites: string[];
  include_ai: boolean;
  format: string;
  configuration_ok: boolean;
}

export interface ReportPeriod {
  key: string;
  label: string;
  days: number;
}

export interface ReportsResponse {
  stats: GlobalStats;
  scores_by_site: SiteScore[];
  top_findings: TopFinding[];
  collection_history: CollectionEvent[];
  llm_analyses: LlmAnalysis[];
  line_weather: LineWeather;
  saved_reports: SavedReport[];
  schedules?: ReportSchedule[];
  periods?: ReportPeriod[];
  audiences?: Array<{ key: ReportAudience; label: string }>;
  audience_schedules?: AudienceScheduleStatus[];
  week_number: number;
  generated_at: string;
}

export async function pingDevice(hostname: string): Promise<{
  ok: boolean;
  hostname: string;
  ip: string;
  is_online: boolean;
  is_reachable: boolean;
  status_label: string;
  latency_ms: number | null;
  loss_pct: number;
  error?: string;
}> {
  return apiPost(`/api/v1/device/${encodeURIComponent(hostname)}/ping`, {});
}

export async function pingAllDevices(site?: string): Promise<{
  ok: boolean;
  total: number;
  online: number;
  offline: number;
  online_reachable: number;
  online_unreachable: number;
  results: Array<{ hostname: string; ip: string; is_online: boolean; is_reachable: boolean; status: string; latency_ms: number | null }>;
  checked_at: string;
}> {
  const q = site ? `?site=${encodeURIComponent(site)}` : "";
  return apiPost(`/api/v1/devices/ping${q}`, {});
}


// ---------------------------------------------------------------------------
// Compliance Knowledge Engine (v3)
// ---------------------------------------------------------------------------
export type EvalState = "PASS" | "FAIL" | "UNKNOWN" | "NOT_APPLICABLE" | "ERROR";
export type GovernanceStatus = "NONE" | "ACCEPTED_EXCEPTION" | "EXCEPTION_EXPIRED";
export type EvalCounts = Record<EvalState, number>;

export interface ComplianceFamily {
  id: string; title: string; objective: string;
  policies: { id: string; title: string; severity: Severity; counts: EvalCounts }[];
  policy_count: number; counts: EvalCounts; affected_devices: number; affected_sites: string[];
  severity: Severity | null;
  trend: { days: number; fail_before: number; fail_now: number; delta: number; direction: "up" | "down" | "flat" };
  framework_mappings: Record<string, { policies: number; controls: string[]; topics: string[] }>;
  treatment_status: Record<string, number>;
  governance: { accepted_exceptions: number; expired_exceptions: number };
  coverage_note: string | null;
}
export interface ComplianceFamiliesResponse { generated_at: string; families: ComplianceFamily[]; catalog_version: number }

export interface EvidenceItemT { kind: string; collected_at: string | null; summary: string; excerpt: string[] }
export interface ComplianceExceptionRow {
  id: number; policy_id: string; scope_type: string; scope_value: string; justification: string; compensating_controls: string[];
  owner: string; status: string; approved_by: string | null; approved_at: string | null; expires_at: string | null;
}
export interface PolicyDetail {
  id: string; title: string; description: string; security_objective: string; rationale: string; severity: Severity;
  family: string; family_title: string; version: number; status: string; legacy_ids: string[];
  framework_mappings: { framework: string; framework_name: string; framework_url: string; control_id: string | null; topic: string | null;
    relationship: string; confidence: string; review_status: string; note: string | null;
    control: { identifier: string; short_title: string; interpretation: string; verified: boolean } | null }[];
  references: { kind: string; label: string; url: string; source_type: string; retrieved_at: string | null }[];
  applicability: { vendors: string[]; platforms: string[]; roles: string[]; capabilities: string[] };
  how_evaluated: { evaluator: string; evaluator_version: string; unknown_rule: string;
    evidence_requirements: { kind: string; required: boolean; max_age_hours: number | null }[] };
  results: { counts: EvalCounts; total: number };
  affected_assets: { hostname: string; site: string | null; state: EvalState; reason: string; since: string | null;
    governance_status: GovernanceStatus; exception: { owner: string; expires_at: string; days_left: number } | null; evidence: EvidenceItemT[] }[];
  exceptions: ComplianceExceptionRow[];
  treatments: { policy_id: string; scope_value: string; option_id: string; status: string; owner: string | null; updated_at: string }[];
  treatment_planner: string | null;
}

export interface TreatmentPrerequisite { id: string; description: string; status: "met" | "unmet" | "unknown"; evidence: string[]; source: string; how_to_establish: string | null }
export interface TreatmentOptionT {
  id: string; title: string; objective: string; risk_reduction: string; risk_reduction_note: string; operational_impact: string;
  prerequisites: TreatmentPrerequisite[]; affected_assets: string[]; dependencies: string[]; validation_steps: string[];
  rollback_strategy: string; commands: { device: string; commands: string[]; phase: string; parameters: string[]; note: string | null }[];
  automation_level: "advisory" | "assisted" | "approval_required"; why: string[]; recommended: boolean; ready: boolean; blockers: string[];
  guardrails: { checked: number; violations: string[]; open_parameters: string[]; submittable: boolean } | null;
}
export interface TreatmentPlanT {
  policy_id: string; hostname: string; assessment: Record<string, unknown>; options: TreatmentOptionT[];
  recommended_option_id: string | null; recommendation: string[]; unknowns: string[]; safety: Record<string, unknown>;
}

export interface DeviceEvaluation {
  policy_id: string; title: string; family: string | null; severity: Severity | null; state: EvalState; reason: string;
  evidence: EvidenceItemT[]; evaluator_version: string; evaluated_at: string | null; since: string | null; stale: boolean;
  governance_status: GovernanceStatus; exception: { owner: string; expires_at: string; days_left: number } | null; planner: string | null;
}

export interface FrameworkView {
  framework: { id: string; name: string; url: string; license_note: string };
  controls: { control_id: string | null; topic: string | null; short_title: string; verified: boolean;
    policies: { id: string; title: string; relationship: string; confidence: string; review_status: string; counts: EvalCounts }[] }[];
  unique_policies: number; evaluation_counts: EvalCounts; note: string;
}

// ---------------------------------------------------------------------------
// Infrastructure Assurance v4 — identité d'actif, cycle de vie, avis, mise à niveau, renouvellement, couverture, validation
// (types volontairement souples : le contrat fait foi côté API, voir docs/architecture/asset-intelligence-implementation.md)
// ---------------------------------------------------------------------------
export interface EvFact { value: string | null; state: EvidenceState; source: string; observed_at: string | null; confidence: number | null; detail: string | null }
export interface AssetIdentityResponse {
  hostname: string;
  identity: null | {
    identity_state: EvidenceState; identity_confidence: number; observed_at: string | null; vendor: string;
    product: { exact_pid: EvFact; product_family: EvFact; model_label: EvFact; hardware_revision: EvFact; form_factor: string | null };
    chassis_serial: EvFact; member_serials: { member: number | null; pid: string | null; serial: string | null }[];
    stack_members: { member: number; pid: string | null; serial: string | null; role?: string; state?: string }[];
    software: { os_family: EvFact; version_raw: string | null; train: string | null; image: string | null; rommon: string | null; license: Record<string, unknown>; evidence: { state: EvidenceState } };
    commands: Record<string, string>; gaps: string[]; conflicts: { field: string; confirmed: string; other: string }[];
  };
  reason?: string;
}
export interface MilestoneT { name: string; date: string | null; state: EvidenceState; source: string; retrieved_at: string | null; confidence: number | null; source_url: string | null; note: string | null; alternatives: unknown[] }
export interface LifecyclePart { record: null | { milestones: Record<string, MilestoneT>; hints?: { text: string; confidence: number }[]; stale: boolean }; presentation: { status: string; reliability: string; unknown_milestones: string[]; next_milestone: null | { name: string; date: string; days: number }; note: string | null } }
export interface AssetLifecycleResponse { hostname: string; hardware: LifecyclePart; software: LifecyclePart & { hints: { text: string; confidence: number; state: string }[] }; overall_status: string; errors: { provider: string; error: string }[]; sources: { provider: string; status: string; retrieved_at: string | null }[] }
export interface VulnItem { advisory_id: string; title: string; cvss: number | null; vendor_severity: string | null; cve_ids: string[]; applicability: "confirmed" | "possible" | "not_applicable" | "unknown"; confidence: number; vendor_says_release_affected: boolean | null; reasons: { code: string; text: string }[]; first_fixed: string[]; url: string | null }
export interface AssetVulnResponse { hostname: string; summary: Record<string, number>; items: VulnItem[]; note: string }
export interface UpgradeResponse { readiness: string; installed: { release: string | null; train: string | null }; candidate: null | { release: string; basis: string }; vendor_recommended: null | { release: string }; minimum_fixed_in_train: string | null; first_fixed: { advisory_id: string; first_fixed: string[]; in_installed_train: string[] }[]; prerequisites: { id: string; status: string; detail: string }[]; blockers: string[]; unknowns: string[]; why: string[]; operational: Record<string, unknown>; automation_level: string; note?: string }
export interface RenewalComponent { id: string; label: string; weight: number; known: boolean; points: number; basis: string[]; evidence_state: EvidenceState }
export interface RenewalItem { hostname: string; site: string | null; role: string | null; score: number; score_range: [number, number]; horizon: string; horizon_basis?: string[]; priority_may_be_underestimated: boolean; unknown_components: string[]; components?: RenewalComponent[]; rationale?: string[] }
export interface RenewalPlanResponse { items: RenewalItem[]; summary: { total: number; by_horizon: Record<string, number>; priority_may_be_underestimated: number }; formula: string; horizons: string[] }
export interface CoverageComponent { id: string; label: string; layer: number; weight: number; numerator: number; denominator: number; ratio: number | null; applicable: boolean }
export interface SiteCoverage { site: string; score: number | null; caveat: string; components: CoverageComponent[]; by_layer: { layer: number; name: string; ratio: number | null }[]; gap_summary: { total: number; limits_analysis: number } }
export interface KnowledgeGapT { code: string; scope: string; subject: string; message: string; layer: number; layer_name: string; impact: string; how_to_resolve: string | null }
export interface LayerStatus { layer: number; name: string; evidence_source: string; required_access: string; last_collection: string | null; status: string; coverage_ratio: number | null; gap_codes: string[]; gap_count: number }
export interface DiscoveryDevice { hostname: string; status: string; auth?: Record<string, unknown>; attempted?: number; supported?: number; unsupported?: number; empty?: number; errors?: number; response_ms_avg?: number | null; evidence_updated?: string[]; parser_errors?: { key: string; error: string }[]; gaps_resolved?: string[]; gaps_remaining?: string[]; commands: { command?: string; status: string; duration_ms?: number }[]; parser_results?: Record<string, { status: string; count: number }> }
export interface DiscoverySession { id: string; mode: string; status: string; created_at: string; progress: { total?: number; done?: number; failed?: number; current?: string[] }; devices?: DiscoveryDevice[]; totals?: Record<string, number>; guarantees?: string[] }

// ---------------------------------------------------------------------------
// Site Assurance Workspace v1 (GET /api/v1/sites/{site}/assurance)
// ---------------------------------------------------------------------------

export interface SiteAssuranceCards {
  truth: {
    title: string;
    status: string;
    count: number;
    unit: string;
    details: {
      nodes: number;
      links: number;
      confirmed_links: number;
      inferred_links: number;
      stale_links: number;
      vlans: number;
      subnets: number;
      fhrp_groups: number;
      wan_state: string;
      knowledge_gaps: number;
    };
    freshness: string;
  };
  compliance: {
    title: string;
    status: string;
    count: number;
    unit: string;
    distribution: Record<string, number>;
    severities: Record<string, number>;
    stale_count: number;
    freshness: string;
  };
  vulnerabilities: {
    title: string;
    status: string;
    count: number;
    unit: string;
    distribution: {
      confirmed: number;
      possible: number;
      critical_confirmed: number;
      not_applicable: number;
    };
    freshness: string;
  };
  lifecycle: {
    title: string;
    status: string;
    count: number;
    unit: string;
    distribution: {
      past_eol: number;
      past_eos: number;
      approaching_eos: number;
      supported: number;
      unknown: number;
    };
    freshness: string;
  };
  renewal: {
    title: string;
    status: string;
    count: number;
    unit: string;
    distribution: Record<string, number>;
    freshness: string;
  };
  treatment: {
    title: string;
    status: string;
    count: number;
    unit: string;
    distribution: {
      ready: number;
      blocked: number;
      approval_required: number;
      assisted: number;
      advisory: number;
    };
    freshness: string;
  };
  operations?: {
    title: string;
    status: string;
    count: number;
    unit: string;
    distribution: Record<string, number>;
    freshness: string;
  };
}

export interface SiteAssuranceComplianceFinding {
  policy_id: string;
  title: string;
  severity: Severity;
  family: string;
  state: "PASS" | "FAIL" | "UNKNOWN" | "NOT_APPLICABLE" | "ERROR";
  original_state: string;
  governance_status: string;
  stale: boolean;
  reason: string;
  alert_id?: string | null;
  alert_status?: string | null;
  has_alert?: boolean;
  evidence_items: {
    kind: string;
    summary: string;
    excerpt: string[];
    collected_at: string | null;
  }[];
  device_id: number | null;
  hostname: string;
  role: string;
  tier: string;
  site_trust: string;
  evaluated_at: string | null;
}

export interface SiteAssuranceVulnerability {
  cve_id: string;
  advisory_id: string;
  title: string;
  severity: Severity;
  cvss_score: number;
  applicability_state: "confirmed" | "possible" | "not_applicable" | "unknown";
  /** @deprecated heuristique d'applicabilité, pas une confiance de preuve : utiliser applicability_confidence. */
  confidence: number;
  applicability_confidence?: number;
  confidence_kind?: "heuristic_applicability";
  affected_devices: {
    device_id?: number;
    hostname: string;
    role?: string;
    ios_version?: string | null;
    applicability_state: string;
  }[];
  advisory_url: string;
  first_fixed: string | null;
  workaround_available: boolean;
}

export interface SiteAssuranceLifecycleAsset {
  hostname: string;
  role: string;
  tier: string;
  pid: string;
  pid_state: string;
  serial: string;
  hardware_status: string;
  software_status: string;
  overall_status: string;
  milestones: {
    end_of_sale: { date: string | null; state: string; confidence: number };
    end_of_software_maintenance: { date: string | null; state: string; confidence: number };
    security_support_end: { date: string | null; state: string; confidence: number };
    end_of_support: { date: string | null; state: string; confidence: number };
  };
  unknown_milestones: string[];
  reliability: string;
  stale: boolean;
  notes: string | null;
}

export interface SiteAssuranceRenewalAsset {
  hostname: string;
  site: string;
  role: string;
  tier?: string;
  score: number;
  score_range: [number, number];
  horizon: string;
  horizon_basis?: string[];
  components: {
    id: string;
    label: string;
    weight: number;
    known: boolean;
    points: number;
    fraction: number | null;
    value: unknown;
    basis: string[];
    evidence_state: string;
  }[];
  unknown_components: string[];
  priority_may_be_underestimated: boolean;
}

export interface SiteAssuranceTreatmentOption {
  treatment_id?: string;
  id: string;
  title: string;
  target_device?: string;
  objective?: string;
  risk?: string;
  risk_reduction: string;
  risk_reduction_note?: string;
  rollback_strategy?: string;
  operational_impact?: string;
  automation_level: "advisory" | "assisted" | "approval_required";
  ready: boolean;
  submittable: boolean;
  readiness?: "ready" | "blocked" | "advisory";
  status: "ready" | "blocked" | "advisory";
  submission_blockers: string[];
  prerequisites?: {
    id: string;
    description: string;
    status: string;
    evidence: string[];
    source: string;
    how_to_establish: string | null;
  }[];
  blockers: string[];
  commands?: {
    device: string;
    phase: string;
    commands: string[];
    parameters: string[];
    note: string | null;
  }[];
  open_parameters: string[];
  guardrails?: unknown;
}

export interface SiteAssuranceTreatmentPlan {
  policy_id: string;
  policy_title: string;
  target_device: string;
  device_id?: number;
  role: string;
  tier: string;
  options: SiteAssuranceTreatmentOption[];
}

export async function fetchSiteTreatmentDetail(
  site: string,
  hostname: string,
  policyId: string,
): Promise<SiteAssuranceTreatmentPlan> {
  return apiGet<SiteAssuranceTreatmentPlan>(
    `/api/v1/sites/${encodeURIComponent(site)}/assurance/treatments/${encodeURIComponent(hostname)}/${encodeURIComponent(policyId)}`,
  );
}

export interface IdentityConflict {
  code: "IDENTITY_CONFLICT";
  inventory_identity: { hostname: string; ip: string | null; device_id: number | null };
  observed_identity: { hostname: string };
  source_evidence: { source: string; corroborated_by: string[]; config_id: number | null };
  observed_at: string | null;
  resolution_state: "unresolved" | string;
  action_required: string;
}

export interface SiteAssuranceResponse {
  site: string;
  /** Désaccords inventaire ↔ configuration observée — jamais fusionnés ni renommés automatiquement. */
  identity_conflicts?: IdentityConflict[];
  trust_state: SiteTrustState;
  trust_reason: string;
  fleet_authoritative: boolean;
  devices_by_id?: Record<
    string,
    {
      device_id: number;
      hostname: string;
      role: string;
      tier: string;
      ip: string | null;
      model: string | null;
      ios_version: string | null;
      site_trust: string;
    }
  >;
  provenance: {
    latest_discovery_session_id: string | null;
    latest_live_collection_at: string | null;
    evidence_sessions: string[];
    model_generated_at: string;
  };
  counters: {
    known_devices: number;
    modelled_devices: number;
    live_collected_devices: number;
    indirectly_observed_devices: number;
    unreachable_devices: number;
    stale_only_devices: number;
    confirmed_links: number;
    fresh_confirmed_links: number;
    stale_confirmed_links: number;
    inferred_links: number;
    fresh_inferred_links: number;
    stale_inferred_links: number;
    total_links: number;
    total_fresh_links: number;
    stale_links: number;
  };
  knowledge_coverage: {
    governing_score: number;
    applicable_coverage: number;
    known_scope_coverage: number;
    unresolved_expected_infrastructure: string[];
    active_knowledge_gaps: KnowledgeGap[];
    note: string;
  };
  cards: SiteAssuranceCards;
  network_truth: {
    nodes: TopoNode[];
    links: TopoLink[];
    vlans: {
      id: string;
      name: string | null;
      subnets: string[];
      gateway: string | null;
      fhrp_groups: string[];
      ports_count: number;
    }[];
    subnets: SiteSubnet[];
    fhrp: FhrpGroup[];
    wan: unknown;
    firewalls: unknown[];
    critical_stale_evidence: string[];
    knowledge_gaps: KnowledgeGap[];
  };
  compliance: {
    catalog_version: string;
    counts: Record<string, number>;
    severities: Record<string, number>;
    stale_evaluations_count: number;
    findings: SiteAssuranceComplianceFinding[];
  };
  vulnerabilities: {
    summary: {
      total_advisories: number;
      confirmed_exposures: number;
      possible_exposures: number;
      critical_exposures: number;
      not_applicable: number;
      unknown: number;
    };
    items: SiteAssuranceVulnerability[];
  };
  lifecycle: {
    summary: {
      past_eol: number;
      past_eos: number;
      approaching_eos: number;
      supported: number;
      unknown: number;
    };
    assets: SiteAssuranceLifecycleAsset[];
  };
  renewal: {
    summary: {
      total: number;
      by_horizon: Record<string, number>;
      priority_may_be_underestimated: number;
    };
    assets: SiteAssuranceRenewalAsset[];
  };
  treatment: {
    summary: {
      total_plans: number;
      total_options: number;
      ready_count: number;
      blocked_count: number;
      approval_required_count: number;
      assisted_count: number;
      advisory_count: number;
      submittable_count: number;
    };
    plans: SiteAssuranceTreatmentPlan[];
  };
  operations?: SiteOperationsData;
}

export interface SiteOperationalAlert {
  id: string;
  fingerprint: string;
  site: string;
  hostname: string;
  device_hostname: string;
  role: string;
  device_role?: string;
  finding_type: string;
  target: string;
  title: string;
  description: string;
  source_severity: string;
  operational_priority: string;
  priority_score: number;
  priority_components?: Record<string, unknown>;
  status: "OPEN" | "ACKNOWLEDGED" | "SUPPRESSED" | "RESOLVED" | "REOPENED";
  evidence_state: string;
  evidence_timestamp: string | null;
  evidence_freshness: string;
  /** Confiance AU MOMENT de la détection (immuable). */
  site_trust: string;
  trust_at_detection?: string | null;
  current_site_trust?: string | null;
  current_site_trust_evaluated_at?: string | null;
  eligibility_reason: string;
  suppression_reason: string | null;
  suppression_note?: string | null;
  first_seen: string;
  last_seen: string;
  occurrence_count: number;
  acknowledged_at?: string | null;
  acknowledged_by?: string | null;
  resolved_at?: string | null;
  resolved_by?: string | null;
  resolution_reason?: string | null;
  blast_radius?: {
    scope_type: string;
    confidence: number;
    uncertainty_note?: string;
    observed_impact?: { devices: string[]; summary: string };
    inferred_impact?: { downstream_devices: string[]; summary: string };
    possible_impact?: { services: string[]; summary: string };
  };
  change_correlation?: {
    possible_recent_change_correlation: boolean;
    drift_detected?: boolean;
    change_detected_at?: string;
    details?: string;
  };
}

export interface SiteOperationalIncident {
  id: string;
  incident_number: number;
  site: string;
  title: string;
  kind: string;
  status: string;
  severity: string;
  priority_score: number;
  primary_device: string | null;
  correlation_state?: string;
  created_at: string;
  updated_at: string;
  alerts: string[];
  scope: {
    scope_type: string;
    confidence: number;
    uncertainty_note?: string;
    observed_impact?: { devices: string[]; summary: string };
    inferred_impact?: { downstream_devices: string[]; summary: string };
    possible_impact?: { services: string[]; summary: string };
  };
  timeline: {
    timestamp: string;
    source: string;
    event: string;
    state_transition: string;
    evidence: string;
    confidence: number;
  }[];
  llm_summary?: string | null;
}

export interface SiteOperationsData {
  site: string;
  trust_state: string;
  campus_topology_state?: string;
  governing_coverage?: number | null;
  open_alerts: SiteOperationalAlert[];
  acknowledged_alerts: SiteOperationalAlert[];
  active_incidents: SiteOperationalIncident[];
  recently_resolved: {
    id: string;
    title: string;
    finding_type: string;
    target: string;
    resolution_reason: string;
    resolved_at: string;
    resolved_by: string | null;
    device_hostname: string;
  }[];
  suppressed: SiteOperationalAlert[];
  summary: {
    open_alerts_count: number;
    acknowledged_alerts_count: number;
    active_incidents_count: number;
    critical_alerts_count: number;
    suppressed_count: number;
    recently_resolved_count: number;
  };
}


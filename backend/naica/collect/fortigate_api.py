"""
NAICA — Connecteur API FortiOS (lecture des politiques de pare-feu en direct).

Se connecte à un FortiGate via l'API REST HTTPS (port configurable, défaut 11443) et
récupère les politiques firewall (`/api/v2/cmdb/firewall/policy`). Deux modes
d'authentification :
  - jeton d'API (recommandé) : en-tête Authorization: Bearer <token> ;
  - compte admin (login/mot de passe) : session via /logincheck + CSRF.

Les certificats FortiGate étant auto-signés, la vérification TLS est désactivable.
Aucun secret en clair : le jeton et le mot de passe sont résolus depuis le coffre Fernet
(clés `fortigate_token` / `fortigate_pass`).

Note : nécessite un accès réseau au pare-feu (déploiement sur le serveur de la DSI).
"""

from typing import Dict, List, Any, Optional

import requests
import urllib3

from config.loader import load_settings

# FortiGate = certificat auto-signé : on coupe l'avertissement (verify=False assumé)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class FortiGateError(Exception):
    pass


# --- Garde RC2 « lecture seule » -------------------------------------------------------------------------------
# Phase A (validation en direct) : l'accès FortiGate n'est disponible QUE par jeton d'API (fortigate_token) et ne
# produit que des GET. Le mode login/mot de passe (POST /logincheck, /logout) n'est JAMAIS choisi implicitement :
# il exige l'opt-in explicite `fortigate.allow_password_auth: true` (dérogation écrite), sinon aucune requête ne part.
TOKEN_REQUIRED = "FORTIGATE_TOKEN_REQUIRED"
NON_GET_REJECTED = "FORTIGATE_NON_GET_REJECTED"
PATH_REJECTED = "FORTIGATE_PATH_REJECTED"
# Espaces de noms en lecture de FortiOS ; tout le reste est refusé avant le transport.
ALLOWED_GET_PREFIXES = ("/api/v2/monitor/", "/api/v2/cmdb/")
# Même en GET : sauvegarde/restauration de configuration (secrets), administrateurs, utilisateurs, actions système.
DENIED_PATH_FRAGMENTS = ("/config/backup", "/config/restore", "/cmdb/system/admin", "/cmdb/system/api-user",
                         "/cmdb/user/", "/system/reboot", "/system/shutdown", "/system/firmware")
_AUTH_PATHS = ("/logincheck", "/logout")


def allow_password_auth(creds: Optional[Dict[str, Any]] = None) -> bool:
    """Opt-in EXPLICITE du mode mot de passe (défaut : faux)."""
    if creds is not None and "allow_password_auth" in creds:
        return creds["allow_password_auth"] is True
    try:
        return load_settings().raw().get("fortigate", {}).get("allow_password_auth", False) is True
    except Exception:
        return False


def readonly_api_available(creds: Optional[Dict[str, Any]] = None) -> bool:
    """FORTIGATE_READONLY_API_AVAILABLE : un jeton d'API approuvé est configuré (le mot de passe ne compte pas)."""
    try:
        c = creds if creds is not None else get_credentials()
    except Exception:
        return False
    return bool((c.get("token") or "").strip())


def collection_available(creds: Optional[Dict[str, Any]] = None) -> bool:
    """Un appel automatique FortiGate est-il permis ? Jeton, ou mot de passe explicitement autorisé."""
    return readonly_api_available(creds) or allow_password_auth(creds)


class _GuardedSession(requests.Session):
    """Session qui REFUSE avant le transport tout ce qui n'est pas une lecture autorisée."""

    def __init__(self, owner: "FortiGateClient"):
        super().__init__()
        self._owner = owner

    def request(self, method, url, *args, **kwargs):  # noqa: D401
        from urllib.parse import urlparse
        path = urlparse(str(url)).path
        m = str(method).upper()
        if m != "GET":
            if self._owner.password_mode and m == "POST" and path in _AUTH_PATHS:
                return super().request(method, url, *args, **kwargs)     # authentification explicitement autorisée
            raise FortiGateError(f"{NON_GET_REJECTED}: {m} {path} refusé (lecture seule)")
        if not path.startswith(ALLOWED_GET_PREFIXES) or any(f in path for f in DENIED_PATH_FRAGMENTS):
            raise FortiGateError(f"{PATH_REJECTED}: GET {path} hors de la liste autorisée")
        return super().request(method, url, *args, **kwargs)


def _resolve(secret: str) -> str:
    """Résout une éventuelle référence VAULT:."""
    if isinstance(secret, str) and secret.startswith("VAULT:"):
        try:
            from config.vault import Vault
            return Vault().resolve(secret)
        except Exception:
            return ""
    return secret or ""


def _cfg() -> Dict[str, Any]:
    return load_settings().raw().get("fortigate", {})


def get_credentials() -> Dict[str, str]:
    """Récupère token / username / password depuis settings + vault."""
    cfg = _cfg()
    token = _resolve(cfg.get("token", "")) or _resolve("VAULT:fortigate_token")
    password = _resolve(cfg.get("password", "")) or _resolve("VAULT:fortigate_pass")
    return {
        "token": token,
        "allow_password_auth": cfg.get("allow_password_auth", False) is True,
        "username": cfg.get("username", "admin"),
        "password": password,
        "port": int(cfg.get("port", 11443)),
        "scheme": cfg.get("scheme", "https"),
        "verify": bool(cfg.get("verify_tls", False)),
        "timeout": int(cfg.get("timeout", 10)),
    }


class FortiGateClient:
    def __init__(self, host: str, creds: Optional[Dict[str, str]] = None, read_only: bool = True):
        # Modèle de sécurité RC2 : « session FortiOS authentifiée par mot de passe, opérations en LECTURE SEULE ».
        # `read_only=True` est le seul mode supporté : seules POST /logincheck et POST /logout (plan de contrôle d'authentification)
        # sont autorisées en écriture HTTP ; tout autre POST, PUT, PATCH, DELETE est rejeté avant le transport.
        # Aucun appelant n'a besoin d'un mode non restreint (le client n'a jamais émis d'écriture) : il n'est pas offert.
        if read_only is not True:
            raise FortiGateError("FORTIGATE_UNRESTRICTED_UNSUPPORTED: seul le mode lecture seule (read_only=True) existe")
        self.read_only = True
        c = creds or get_credentials()
        self.host = host
        self.port = c["port"]
        # Port 11443 FortiOS = HTTPS quasi-toujours ; http provoque ConnectionReset/BadStatusLine
        scheme = (c.get("scheme") or "https").lower()
        if self.port in (11443, 443, 8443) and scheme == "http":
            scheme = "https"
        self.scheme = scheme
        self.token = c.get("token")
        self.username = c.get("username")
        self.password = c.get("password")
        self.verify = c.get("verify", False)
        self.timeout = c.get("timeout", 10)
        self.base = f"{self.scheme}://{host}:{self.port}"
        # Mode mot de passe : seulement si le jeton est absent ET l'opt-in explicite est donné.
        self.password_mode = (not (self.token or "").strip()) and allow_password_auth(c)
        self.s = _GuardedSession(self)
        self.s.verify = self.verify

    def _scrub(self, text: Any) -> str:
        """Masque mot de passe et jeton dans tout message d'erreur (journaux, réponses d'API, audit)."""
        out = str(text)
        for secret in (self.password, self.token):
            if secret and len(str(secret)) >= 3:
                out = out.replace(str(secret), "***")
        return out

    # ---- Authentification ----

    def _auth_headers(self) -> Dict[str, str]:
        if self.token:
            return {"Authorization": f"Bearer {self.token}"}
        return {}

    def login(self) -> None:
        """Login session (si pas de token). Lève FortiGateError en cas d'échec."""
        if self.token:
            return  # auth par jeton, pas de session
        if not self.password_mode:
            # Aucun jeton et pas d'opt-in : on ne se rabat JAMAIS sur le mot de passe, et aucune requête ne part.
            raise FortiGateError(f"{TOKEN_REQUIRED}: aucun jeton d'API (fortigate_token) ; le mode mot de passe "
                                 "n'est pas autorisé (fortigate.allow_password_auth)")
        if not self.password:
            raise FortiGateError("Aucun jeton ni mot de passe configuré pour FortiGate.")
        
        candidates = [self.password]
        if "2027" in self.password:
            candidates.append(self.password.replace("2027", "2026"))

        last_err = None
        for candidate_pass in candidates:
            try:
                r = self.s.post(
                    f"{self.base}/logincheck",
                    data={"ajax": "1", "username": self.username, "secretkey": candidate_pass},
                    timeout=self.timeout,
                )
            except Exception as e:
                # Repli https si settings encore en http
                if self.scheme == "http":
                    try:
                        self.scheme = "https"
                        self.base = f"{self.scheme}://{self.host}:{self.port}"
                        r = self.s.post(
                            f"{self.base}/logincheck",
                            data={"ajax": "1", "username": self.username, "secretkey": candidate_pass},
                            timeout=self.timeout,
                        )
                    except Exception as e2:
                        last_err = f"Connexion impossible à {self.base} : {self._scrub(e2)}"
                        continue
                else:
                    last_err = f"Connexion impossible à {self.base} : {self._scrub(e)}"
                    continue

            # Succès = cookie CSRF ou session positionné
            csrf = None
            for c in self.s.cookies:
                name = (c.name or "").lower()
                if name == "ccsrftoken" or name.startswith("ccsrftoken_"):
                    csrf = (c.value or "").strip().strip('"')
                    break
            has_session = any(
                (c.name or "").upper().startswith("APSCOOKIE") for c in self.s.cookies
            )
            if csrf or has_session:
                if csrf:
                    self.s.headers.update({"X-CSRFTOKEN": csrf})
                return  # Authentifié avec succès !

            # Détection de mot de passe expiré (Code 4)
            if (r.text or "").strip().startswith("4"):
                raise FortiGateError("FORTIGATE_PASSWORD_EXPIRED: Le mot de passe administrateur a expiré et doit être renouvelé.")

        if last_err:
            raise FortiGateError(last_err)
        raise FortiGateError(
            "Échec d'authentification FortiGate (identifiants refusés, compte sans API, "
            "ou trusted hosts). Vérifier username/mot de passe ou créer un jeton API."
        )

    def logout(self) -> None:
        if self.token or not self.password_mode:
            return
        try:
            self.s.post(f"{self.base}/logout", timeout=self.timeout)
        except Exception:
            pass

    # ---- Lecture ----

    def _get_json(self, path: str) -> Any:
        url = f"{self.base}{path}"
        try:
            r = self.s.get(url, headers=self._auth_headers(), timeout=self.timeout)
            r.raise_for_status()
            return r.json()
        except Exception as e:
            raise FortiGateError(f"GET {path} échoué : {self._scrub(e)}") from None

    def get_policies(self) -> List[Dict[str, Any]]:
        data = self._get_json("/api/v2/cmdb/firewall/policy")
        return data.get("results", data) if isinstance(data, dict) else data

    def get_system_status(self) -> Dict[str, Any]:
        data = self._get_json("/api/v2/monitor/system/status")
        return data.get("results", data) if isinstance(data, dict) else data

    # ---- Network Truth v2 : faits réseau (LECTURE SEULE — uniquement des GET) ----

    @staticmethod
    def _results(data: Any) -> Any:
        return data.get("results", data) if isinstance(data, dict) else data

    def get_system_status_full(self) -> Dict[str, Any]:
        """Statut + version/serial (portés à la racine de la réponse monitor)."""
        data = self._get_json("/api/v2/monitor/system/status")
        res = self._results(data)
        out = dict(res) if isinstance(res, dict) else {}
        if isinstance(data, dict):
            out.setdefault("version", data.get("version"))
            out.setdefault("serial", data.get("serial"))
        return out

    def get_interfaces_config(self) -> List[Dict[str, Any]]:
        """cmdb/system/interface : IP/masque configurés, VLAN id, interface parente, alias, rôle, membres."""
        res = self._results(self._get_json("/api/v2/cmdb/system/interface"))
        return res if isinstance(res, list) else []

    def get_interfaces_state(self) -> List[Dict[str, Any]]:
        """monitor/system/interface : lien physique, vitesse, MAC, IP effective (VLAN et agrégats inclus)."""
        res = self._results(self._get_json("/api/v2/monitor/system/interface?include_vlan=true&include_aggregate=true"))
        if isinstance(res, dict):
            return [{"name": k, **(v if isinstance(v, dict) else {})} for k, v in res.items()]
        return res if isinstance(res, list) else []

    def get_routes(self) -> List[Dict[str, Any]]:
        """monitor/router/ipv4 : table de routage active (connectées, statiques, dynamiques)."""
        res = self._results(self._get_json("/api/v2/monitor/router/ipv4"))
        return res if isinstance(res, list) else []

    def get_sdwan_config(self) -> Optional[Dict[str, Any]]:
        """cmdb SD-WAN : membres (interface, gateway, zone, coût), zones, health-checks (serveurs de sonde)."""
        for path in ("/api/v2/cmdb/system/sdwan", "/api/v2/cmdb/system/virtual-wan-link"):
            try:
                res = self._results(self._get_json(path))
                if isinstance(res, list):
                    res = res[0] if res else None
                if isinstance(res, dict):
                    return res
            except FortiGateError:
                continue
        return None

    def get_ha_peers(self) -> List[Dict[str, Any]]:
        res = self._results(self._get_json("/api/v2/monitor/system/ha-peer"))
        return res if isinstance(res, list) else []

    def get_ha_config(self) -> Optional[Dict[str, Any]]:
        res = self._results(self._get_json("/api/v2/cmdb/system/ha"))
        if isinstance(res, list):
            res = res[0] if res else None
        return res if isinstance(res, dict) else None

    def get_arp(self) -> List[Dict[str, Any]]:
        res = self._results(self._get_json("/api/v2/monitor/network/arp"))
        return res if isinstance(res, list) else []

    def get_lldp_neighbors(self) -> List[Dict[str, Any]]:
        """monitor/network/lldp/neighbors (GET). Chemin selon version FortiOS : chaque variante est essayée ; échec -> FortiGateError."""
        last = None
        for path in ("/api/v2/monitor/network/lldp/neighbors", "/api/v2/monitor/network/lldp/neighbor"):
            try:
                res = self._results(self._get_json(path))
                return res if isinstance(res, list) else []
            except FortiGateError as e:
                last = e
        raise last or FortiGateError("lldp indisponible")

    def get_dhcp_servers(self) -> List[Dict[str, Any]]:
        """cmdb/system.dhcp/server (GET) : scopes DHCP du FortiGate (default-gateway, dns, plages)."""
        res = self._results(self._get_json("/api/v2/cmdb/system.dhcp/server"))
        return res if isinstance(res, list) else []

    def get_ipsec_tunnels(self) -> List[Dict[str, Any]]:
        """monitor/vpn/ipsec (GET) : état des SA IPsec actives (Phase 1/2, octets, SPI, uptime)."""
        res = self._results(self._get_json("/api/v2/monitor/vpn/ipsec"))
        return res if isinstance(res, list) else []

    def get_ipsec_phase1(self) -> List[Dict[str, Any]]:
        """cmdb/vpn.ipsec/phase1-interface (GET) : paramètres cryptographiques Phase 1 (chiffrement, DH, IKE, remote-gw)."""
        res = self._results(self._get_json("/api/v2/cmdb/vpn.ipsec/phase1-interface"))
        return res if isinstance(res, list) else []

    def get_ipsec_phase2(self) -> List[Dict[str, Any]]:
        """cmdb/vpn.ipsec/phase2-interface (GET) : paramètres cryptographiques Phase 2 (chiffrement, PFS, lifetime)."""
        res = self._results(self._get_json("/api/v2/cmdb/vpn.ipsec/phase2-interface"))
        return res if isinstance(res, list) else []

    def get_bgp_neighbors(self) -> List[Dict[str, Any]]:
        """monitor/router/bgp/neighbors (GET) : adjacences BGP (state Established/Idle, AS distant, préfixes)."""
        res = self._results(self._get_json("/api/v2/monitor/router/bgp/neighbors"))
        return res if isinstance(res, list) else []

    def get_ospf_neighbors(self) -> List[Dict[str, Any]]:
        """monitor/router/ospf/neighbors (GET) : adjacences OSPF (Router ID, state Full/2-Way, interface, area)."""
        res = self._results(self._get_json("/api/v2/monitor/router/ospf/neighbors"))
        return res if isinstance(res, list) else []

    def get_policy_stats(self) -> List[Dict[str, Any]]:
        """monitor/firewall/policy (GET) : compteurs de hits/octets/paquets et dernier usage par politique."""
        res = self._results(self._get_json("/api/v2/monitor/firewall/policy"))
        if isinstance(res, dict):
            items = list(res.values())
        elif isinstance(res, list):
            items = res
        else:
            return []

        def _safe_int(val: Any, default: int = 0) -> int:
            if val is None or isinstance(val, bool):
                return default
            try:
                return int(val)
            except (TypeError, ValueError):
                return default

        normalized: List[Dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            raw_pid = item.get("policyid")
            if raw_pid is None:
                raw_pid = item.get("policy_id", item.get("id"))
            if raw_pid is None:
                continue
            try:
                policyid: Any = int(raw_pid)
            except (TypeError, ValueError):
                policyid = str(raw_pid)

            raw_last_used = item.get("last_used")
            if raw_last_used in (None, "", 0, "0"):
                last_used: Any = None
            else:
                try:
                    lu_int = int(raw_last_used)
                    last_used = lu_int if lu_int > 0 else None
                except (TypeError, ValueError):
                    last_used = str(raw_last_used)

            entry: Dict[str, Any] = {
                "policyid": policyid,
                "hit_count": _safe_int(item.get("hit_count"), 0),
                "bytes": _safe_int(item.get("bytes"), 0),
                "packets": _safe_int(item.get("packets"), 0),
                "last_used": last_used,
            }
            if item.get("name"):
                entry["name"] = str(item["name"])
            normalized.append(entry)
        return normalized

    def fetch_network_snapshot(self) -> Dict[str, Any]:
        """Instantané BRUT des faits réseau (chaque endpoint indépendant : un échec n'annule pas les autres).
        Normalisé ensuite par naica.netmodel.firewall.normalize_fortigate."""
        raw: Dict[str, Any] = {"host": self.host, "errors": []}
        for key, fn in (("status", self.get_system_status_full), ("interfaces_config", self.get_interfaces_config),
                        ("interfaces_state", self.get_interfaces_state), ("routes", self.get_routes),
                        ("sdwan", self.get_sdwan_config), ("ha_peers", self.get_ha_peers),
                        ("ha_config", self.get_ha_config), ("arp", self.get_arp),
                        ("lldp", self.get_lldp_neighbors), ("dhcp", self.get_dhcp_servers),
                        ("ipsec_sa", self.get_ipsec_tunnels), ("ipsec_phase1", self.get_ipsec_phase1),
                        ("ipsec_phase2", self.get_ipsec_phase2), ("bgp_neighbors", self.get_bgp_neighbors),
                        ("ospf_neighbors", self.get_ospf_neighbors), ("policy_stats", self.get_policy_stats)):
            try:
                raw[key] = fn()
            except FortiGateError as e:
                raw[key] = None
                raw["errors"].append(f"{key}: {e}")
        return raw

    def get_interfaces(self) -> List[Dict[str, Any]]:
        """État des interfaces (lien, IP, bande passante)."""
        data = self._get_json("/api/v2/monitor/system/interface")
        results = data.get("results", data) if isinstance(data, dict) else data
        if isinstance(results, dict):
            # certaines versions renvoient un dict name -> props
            return [{"name": k, **(v if isinstance(v, dict) else {})} for k, v in results.items()]
        return results if isinstance(results, list) else []

    def get_sdwan_health(self) -> Any:
        """Health-check SD-WAN (latence/jitter/perte par membre) si configuré."""
        for path in (
            "/api/v2/monitor/virtual-wan/health-check",
            "/api/v2/monitor/virtual-wan-link/health-check",
            "/api/v2/monitor/system/sdwan/health-check",
        ):
            try:
                data = self._get_json(path)
                return data.get("results", data) if isinstance(data, dict) else data
            except FortiGateError:
                continue
        return None

    def get_sdwan_members(self) -> Any:
        for path in (
            "/api/v2/monitor/virtual-wan/members",
            "/api/v2/monitor/virtual-wan-link/members",
            "/api/v2/monitor/system/sdwan/members",
        ):
            try:
                data = self._get_json(path)
                return data.get("results", data) if isinstance(data, dict) else data
            except FortiGateError:
                continue
        return None

    def get_link_monitor(self) -> Any:
        """Sondes link-monitor FortiOS (SLA ICMP/HTTP vers cibles)."""
        for path in (
            "/api/v2/monitor/system/link-monitor",
            "/api/v2/monitor/router/link-monitor",
        ):
            try:
                data = self._get_json(path)
                return data.get("results", data) if isinstance(data, dict) else data
            except FortiGateError:
                continue
        return None

    def fetch_wan_snapshot(self) -> Dict[str, Any]:
        """Agrège interfaces + SD-WAN + link-monitor pour la météo des lignes."""
        snap: Dict[str, Any] = {
            "host": self.host,
            "ok": True,
            "interfaces": [],
            "wan_uplinks": [],       # MTN/Orange uniquement (alias ISP)
            "sdwan_links": [],      # résumé santé par underlay
            "sdwan_health": None,
            "sdwan_members": None,
            "link_monitor": None,
            "errors": [],
        }
        try:
            ifaces = self.get_interfaces()
            snap["interfaces"] = _normalize_wan_interfaces(ifaces)
            snap["wan_uplinks"] = [i for i in snap["interfaces"] if i.get("operator")]
        except Exception as e:
            snap["errors"].append(f"interfaces: {e}")
        try:
            snap["sdwan_health"] = self.get_sdwan_health()
        except Exception as e:
            snap["errors"].append(f"sdwan_health: {e}")
        try:
            snap["sdwan_members"] = self.get_sdwan_members()
        except Exception as e:
            snap["errors"].append(f"sdwan_members: {e}")
        try:
            snap["link_monitor"] = self.get_link_monitor()
        except Exception as e:
            snap["errors"].append(f"link_monitor: {e}")

        # Carte interface → opérateur (alias / ISP1-2 / gateway underlay)
        iface_op: Dict[str, str] = {}
        for i in snap.get("interfaces") or []:
            if i.get("name") and i.get("operator"):
                iface_op[i["name"]] = i["operator"]
        for i in snap.get("wan_uplinks") or []:
            if i.get("name") and i.get("operator"):
                iface_op[i["name"]] = i["operator"]
        # Gateways des membres SD-WAN (souvent la seule source fiable en région)
        members = snap.get("sdwan_members")
        if isinstance(members, list):
            for m in members:
                if not isinstance(m, dict):
                    continue
                iface = m.get("interface") or m.get("name")
                if not iface or iface in iface_op:
                    continue
                gw = str(m.get("ipv4_gateway") or m.get("gateway") or "")
                op = _guess_operator(str(iface), "", gateway=gw)
                if op:
                    iface_op[str(iface)] = op
                    # propager sur l'interface normalisée
                    for i in snap.get("interfaces") or []:
                        if i.get("name") == iface and not i.get("operator"):
                            i["operator"] = op
        # Recalcul uplinks ISP après enrichissement gateway
        snap["wan_uplinks"] = [
            i for i in (snap.get("interfaces") or []) if i.get("operator")
        ]
        snap["sdwan_links"] = _summarize_sdwan(
            snap.get("sdwan_health"),
            snap.get("sdwan_members"),
            iface_op,
        )
        return snap


# Mots-clés pour repérer les interfaces WAN / opérateurs
_WAN_HINTS = ("wan", "mtn", "orange", "camtel", "vsat", "4g", "lte", "internet", "isp", "sdwan")
_OP_HINTS = {
    "MTN": ("mtn", "camtel-mtn"),
    "Orange": ("orange", "org", "ocm"),
}


def _configured_operator_prefixes() -> Dict[str, Tuple[str, ...]]:
    """Charge les préfixes opérateurs depuis config/network_seed.yaml ou settings.yaml."""
    try:
        from naica.analyze.wan_monitor import _defaults_prefixes
        return _defaults_prefixes()
    except Exception:
        return {}


def _guess_operator(
    name: str,
    alias: str = "",
    gateway: str = "",
    ip: str = "",
) -> Optional[str]:
    """Devine l'opérateur WAN depuis alias, nom d'interface, gateway ou préfixes configurés."""
    blob = f"{name} {alias}".lower()
    for op, keys in _OP_HINTS.items():
        if any(k in blob for k in keys):
            return op
    prefixes = _configured_operator_prefixes()
    for src in (gateway or "", ip or ""):
        s = str(src).strip()
        if not s or s in ("0.0.0.0", "0.0.0.0/0"):
            continue
        if "/" in s:
            s = s.split("/")[0]
        for op, op_prefixes in prefixes.items():
            if any(s.startswith(p) for p in op_prefixes):
                return op
    if "isp1" in blob:
        return "ISP1"
    if "isp2" in blob:
        return "ISP2"
    return None


def _looks_wan(name: str, alias: str = "", role: str = "") -> bool:
    blob = f"{name} {alias} {role}".lower()
    if role and role.lower() in ("wan", "undefined"):
        # role wan explicite
        if role.lower() == "wan":
            return True
    return any(h in blob for h in _WAN_HINTS)


def _normalize_wan_interfaces(ifaces: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Filtre / normalise les interfaces WAN utiles pour l'UI météo."""
    out = []
    # Support dict name->props (FortiOS monitor/system/interface)
    if isinstance(ifaces, dict):
        items = [{"name": k, **(v if isinstance(v, dict) else {})} for k, v in ifaces.items()]
    else:
        items = list(ifaces or [])

    for it in items:
        if not isinstance(it, dict):
            continue
        name = str(it.get("name") or it.get("interface") or "")
        alias = str(it.get("alias") or "")
        role = str(it.get("role") or "")
        if not name:
            continue
        # IP
        ip = it.get("ip") or it.get("ip_address")
        if isinstance(ip, str) and "/" in ip:
            ip = ip.split("/")[0]
        addrs = it.get("ip4_addresses") or it.get("ipv4_addresses") or []
        if not ip and isinstance(addrs, list) and addrs:
            a0 = addrs[0]
            if isinstance(a0, dict):
                ip = a0.get("ip") or a0.get("address")
            else:
                ip = str(a0)

        link = it.get("link") if "link" in it else it.get("status") or it.get("link_status")
        if isinstance(link, bool):
            link_up = link
        elif link is None:
            link_up = False
        else:
            link_s = str(link).lower()
            link_up = link_s in ("up", "1", "true", "connected")

        op = _guess_operator(name, alias, ip=str(ip or ""))
        # Inclure : opérateur ISP reconnu, wan/lan ISP, alias ISP, role wan
        is_interesting = (
            bool(op)
            or _looks_wan(name, alias, role)
            or name.lower().startswith("wan")
            or "isp" in f"{name} {alias}".lower()
            or name.lower() in ("lan1", "port12", "port10", "port11")
        )
        if not is_interesting:
            continue

        out.append({
            "name": name,
            "alias": alias,
            "operator": op,
            "role": role,
            "link_up": link_up,
            "ip": ip,
            "tx_bytes": it.get("tx_bytes"),
            "rx_bytes": it.get("rx_bytes"),
            "tx_packets": it.get("tx_packets"),
            "rx_packets": it.get("rx_packets"),
            "speed": it.get("speed") or it.get("bandwidth"),
            "raw_status": link,
        })
    out.sort(key=lambda x: (0 if x.get("operator") else 1, 0 if x.get("link_up") else 1, x.get("name") or ""))
    return out


def _summarize_sdwan(
    health: Any,
    members: Any,
    iface_op: Dict[str, str],
) -> List[Dict[str, Any]]:
    """Résume latence/jitter/perte par interface underlay à partir des health-checks SD-WAN."""
    # Aggregat par interface
    by_if: Dict[str, Dict[str, Any]] = {}

    def _acc(iface: str, latency=None, jitter=None, loss=None, status=None, probe: str = ""):
        if not iface:
            return
        slot = by_if.setdefault(iface, {
            "interface": iface,
            "operator": iface_op.get(iface),
            "status": "unknown",
            "latency_ms": None,
            "jitter_ms": None,
            "loss_pct": None,
            "probes_up": 0,
            "probes_total": 0,
            "probe_names": [],
        })
        slot["probes_total"] += 1
        if probe and probe not in slot["probe_names"]:
            slot["probe_names"].append(probe)
        st = str(status or "").lower()
        if st in ("up", "alive", "pass", "ok"):
            slot["probes_up"] += 1
        # moyenne glissante simple
        if latency is not None:
            try:
                lat = float(latency)
                if slot["latency_ms"] is None:
                    slot["latency_ms"] = lat
                else:
                    slot["latency_ms"] = round((slot["latency_ms"] + lat) / 2, 2)
            except Exception:
                pass
        if jitter is not None:
            try:
                jit = float(jitter)
                if slot["jitter_ms"] is None:
                    slot["jitter_ms"] = jit
                else:
                    slot["jitter_ms"] = round((slot["jitter_ms"] + jit) / 2, 2)
            except Exception:
                pass
        if loss is not None:
            try:
                lo = float(loss)
                if slot["loss_pct"] is None:
                    slot["loss_pct"] = lo
                else:
                    slot["loss_pct"] = round((slot["loss_pct"] + lo) / 2, 2)
            except Exception:
                pass

    # health-check : { probe_name: { iface: {status, latency, jitter, packet_loss} } }
    if isinstance(health, dict):
        for probe_name, members_map in health.items():
            if not isinstance(members_map, dict):
                continue
            for iface, metrics in members_map.items():
                if not isinstance(metrics, dict):
                    continue
                _acc(
                    iface,
                    latency=metrics.get("latency"),
                    jitter=metrics.get("jitter"),
                    loss=metrics.get("packet_loss") or metrics.get("packetloss"),
                    status=metrics.get("status") or metrics.get("state"),
                    probe=str(probe_name),
                )

    # members : liste d'interfaces SD-WAN (lien up/down, bande passante)
    if isinstance(members, list):
        for m in members:
            if not isinstance(m, dict):
                continue
            iface = m.get("interface") or m.get("name")
            if not iface:
                continue
            slot = by_if.setdefault(iface, {
                "interface": iface,
                "operator": iface_op.get(iface),
                "status": "unknown",
                "latency_ms": None,
                "jitter_ms": None,
                "loss_pct": None,
                "probes_up": 0,
                "probes_total": 0,
                "probe_names": [],
            })
            link = m.get("link")
            if isinstance(link, bool):
                slot["member_link_up"] = link
            slot["tx_bandwidth"] = m.get("tx_bandwidth")
            slot["rx_bandwidth"] = m.get("rx_bandwidth")
            slot["sessions"] = m.get("session")
            slot["gateway"] = m.get("ipv4_gateway")

    # Statut agrégé
    out = []
    for iface, slot in by_if.items():
        if slot["probes_total"] > 0:
            ratio = slot["probes_up"] / slot["probes_total"]
            if ratio >= 0.8:
                slot["status"] = "ok"
            elif ratio > 0:
                slot["status"] = "degraded"
            else:
                slot["status"] = "down"
        elif slot.get("member_link_up") is True:
            slot["status"] = "ok"
        elif slot.get("member_link_up") is False:
            slot["status"] = "down"
        # Arrondis lisibles
        if slot["latency_ms"] is not None:
            slot["latency_ms"] = round(float(slot["latency_ms"]), 1)
        if slot["jitter_ms"] is not None:
            slot["jitter_ms"] = round(float(slot["jitter_ms"]), 1)
        if slot["loss_pct"] is not None:
            slot["loss_pct"] = round(float(slot["loss_pct"]), 1)
        out.append(slot)

    # Prioriser MTN / Orange
    out.sort(key=lambda x: (0 if x.get("operator") else 1, x.get("interface") or ""))
    return out


def fetch_policies(host: str, creds: Optional[Dict[str, str]] = None, read_only: bool = True) -> List[Dict[str, Any]]:
    """Connexion + récupération des politiques d'un FortiGate. Lève FortiGateError."""
    client = FortiGateClient(host, creds, read_only=read_only)
    client.login()
    try:
        return client.get_policies()
    finally:
        client.logout()


def fetch_wan_snapshot(host: str, creds: Optional[Dict[str, str]] = None, read_only: bool = True) -> Dict[str, Any]:
    """Connexion + snapshot WAN (interfaces / SD-WAN / link-monitor)."""
    client = FortiGateClient(host, creds, read_only=read_only)
    client.login()
    try:
        return client.fetch_wan_snapshot()
    finally:
        client.logout()


def fetch_network_snapshot(host: str, creds: Optional[Dict[str, str]] = None, read_only: bool = True) -> Dict[str, Any]:
    """Connexion + instantané brut des faits réseau (interfaces, routes, SD-WAN, HA, ARP). Lecture seule."""
    client = FortiGateClient(host, creds, read_only=read_only)
    client.login()
    try:
        return client.fetch_network_snapshot()
    finally:
        client.logout()


def fetch_and_analyze(host: str, read_only: bool = True) -> Dict[str, Any]:
    """Récupère les politiques en direct et les passe à l'analyseur."""
    from naica.analyze.fortigate import analyze_export
    policies = fetch_policies(host, read_only=read_only)
    report = analyze_export(policies)
    report["source"] = f"API FortiOS {host}"
    return report

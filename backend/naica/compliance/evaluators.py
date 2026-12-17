"""
Évaluateurs NOMMÉS et de confiance (pas de code arbitraire dans le catalogue).

Contrat : `fn(ctx) -> Outcome`. Un évaluateur ne décide jamais « PASS » faute de preuve :
- preuve ambiguë ou dépendante d'une valeur par défaut de la version -> UNKNOWN ;
- il cite les lignes réellement lues (`EvidenceItem.excerpt`) ;
- il n'appelle aucun LLM (testé) et ne fait aucun accès réseau.
Les erreurs d'évaluateur sont capturées par le moteur et deviennent ERROR (jamais FAIL).
"""

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from naica.compliance.model import (
    PASS, FAIL, UNKNOWN, EvidenceItem,
)
from naica.parsers import expand_vlan_list, normalize_ifname, parse_l3_interfaces, parse_trunks


@dataclass
class Outcome:
    state: str
    reason: str
    evidence: List[EvidenceItem] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)


EVALUATORS: Dict[str, Callable[..., Outcome]] = {}


def evaluator(name: str, version: str):
    def deco(fn):
        fn.evaluator_name, fn.version = name, version
        EVALUATORS[name] = fn
        return fn
    return deco


# ---------------------------------------------------------------------------
# Lecture structurée du running-config
# ---------------------------------------------------------------------------

def _clip(line: str, n: int = 160) -> str:
    line = line.rstrip()
    return line if len(line) <= n else line[: n - 1] + "…"


def blocks(config: str, header: str) -> List[Tuple[str, List[str]]]:
    """[(ligne d'en-tête, lignes du corps)] pour chaque bloc dont l'en-tête (non indenté) correspond à `header`."""
    rx = re.compile(header, re.IGNORECASE)
    out: List[Tuple[str, List[str]]] = []
    cur: Optional[Tuple[str, List[str]]] = None
    for raw in config.splitlines():
        if raw and not raw[0].isspace() and raw.strip() != "!":
            if cur:
                out.append(cur)
            cur = (raw.strip(), []) if rx.match(raw.strip()) else None
        elif cur is not None:
            if raw.strip() == "!":
                out.append(cur)
                cur = None
            elif raw.strip():
                cur[1].append(raw.strip())
    if cur:
        out.append(cur)
    return out


def _ev(ctx, kind: str, summary: str, excerpt: List[str]) -> EvidenceItem:
    return EvidenceItem(kind=kind, collected_at=ctx.collected_at, summary=summary,
                        excerpt=[_clip(x) for x in excerpt[:6]])


# ---------------------------------------------------------------------------
# Plan de gestion
# ---------------------------------------------------------------------------

@evaluator("vty_transport_no_telnet", "2.0")
def vty_transport_no_telnet(ctx) -> Outcome:
    vty = blocks(ctx.running_config, r"line vty\b")
    if not vty:
        return Outcome(UNKNOWN, "Aucun bloc « line vty » dans le running-config : configuration partielle ou plateforme sans VTY — transport non déterminable.",
                       [_ev(ctx, "running_config", "aucun bloc line vty", [])])
    telnet, implicit, ok = [], [], []
    for header, body in vty:
        lines = [b for b in body if b.lower().startswith("transport input")]
        if not lines:
            implicit.append(header)
            continue
        toks = {t for l in lines for t in l.lower().split()[2:]}
        (telnet if toks & {"telnet", "all"} else ok).append((header, lines))
    ex = [f"{h} → {' | '.join(l)}" for h, l in telnet + ok]
    if telnet:
        names = ", ".join(h for h, _ in telnet)
        return Outcome(FAIL, f"Telnet autorisé sur {names} (« transport input … telnet/all »), même si ssh est aussi listé.",
                       [_ev(ctx, "running_config", "transport input des lignes VTY", ex)],
                       {"telnet_lines": [h for h, _ in telnet]})
    if implicit:
        return Outcome(UNKNOWN, f"Pas de « transport input » explicite sur {', '.join(implicit)} : la valeur par défaut dépend de la version du logiciel.",
                       [_ev(ctx, "running_config", "transport input des lignes VTY", ex or [f"{h} : (aucune ligne transport input)" for h in implicit])],
                       {"implicit_lines": implicit})
    return Outcome(PASS, "Toutes les lignes VTY n'acceptent que des transports sans Telnet.",
                   [_ev(ctx, "running_config", "transport input des lignes VTY", ex)])


def _acl_entries(config: str, name: str) -> Optional[List[str]]:
    for h, body in blocks(config, r"ip access-list (standard|extended) "):
        if h.split()[-1] == name:
            return body
    nums = [l.strip() for l in config.splitlines() if re.match(rf"^access-list {re.escape(name)}\s", l.strip(), re.I)]
    return nums or None


@evaluator("vty_access_class", "2.0")
def vty_access_class(ctx) -> Outcome:
    vty = blocks(ctx.running_config, r"line vty\b")
    if not vty:
        return Outcome(UNKNOWN, "Aucun bloc « line vty » dans le running-config : filtrage VTY non déterminable.",
                       [_ev(ctx, "running_config", "aucun bloc line vty", [])])
    missing, permissive, unseen, ex = [], [], [], []
    for header, body in vty:
        ac = next((re.match(r"access-class (\S+) in", b, re.I) for b in body if re.match(r"access-class \S+ in", b, re.I)), None)
        if not ac:
            missing.append(header)
            continue
        entries = _acl_entries(ctx.running_config, ac.group(1))
        ex.append(f"{header} → access-class {ac.group(1)} in")
        if entries is None:
            unseen.append((header, ac.group(1)))
        elif any(re.search(r"\bpermit\s+(ip\s+)?any(\s+any)?\s*$", e, re.I) for e in entries):
            permissive.append((header, ac.group(1)))
    ev = [_ev(ctx, "running_config", "access-class des lignes VTY", ex or [h for h in missing])]
    if missing:
        return Outcome(FAIL, f"Pas d'ACL entrante sur {', '.join(missing)}.", ev, {"missing": missing})
    if permissive:
        return Outcome(FAIL, "ACL VTY présente mais permissive (« permit any ») : " + ", ".join(f"{h}/{a}" for h, a in permissive), ev)
    if unseen:
        return Outcome(UNKNOWN, "ACL VTY référencée mais absente du running-config : " + ", ".join(a for _, a in unseen), ev)
    return Outcome(PASS, "Toutes les lignes VTY appliquent une ACL entrante restrictive.", ev)


@evaluator("snmp_default_community", "2.0")
def snmp_default_community(ctx) -> Outcome:
    lines = [l.strip() for l in ctx.running_config.splitlines() if re.match(r"^snmp-server community\s", l.strip(), re.I)]
    bad = [l for l in lines if re.match(r"^snmp-server community\s+(public|private)\b", l, re.I)]
    ev = [_ev(ctx, "running_config", f"{len(lines)} communauté(s) SNMP configurée(s)", bad or lines)]
    if bad:
        return Outcome(FAIL, "Communauté SNMP par défaut (public/private) configurée.", ev, {"count": len(bad)})
    return Outcome(PASS, "Aucune communauté SNMP par défaut." if lines else "Aucune communauté SNMP v1/v2c configurée.", ev)


@evaluator("http_server_disabled", "2.0")
def http_server_disabled(ctx) -> Outcome:
    on = [l.strip() for l in ctx.running_config.splitlines() if re.match(r"^ip http server\s*$", l.strip(), re.I)]
    off = [l.strip() for l in ctx.running_config.splitlines() if re.match(r"^no ip http server\s*$", l.strip(), re.I)]
    ev = [_ev(ctx, "running_config", "état du serveur HTTP clair", on or off or ["(aucune ligne ip http server)"])]
    if on:
        return Outcome(FAIL, "Serveur HTTP clair activé (« ip http server »).", ev)
    return Outcome(PASS, "Serveur HTTP clair désactivé.", ev)


@evaluator("enable_secret_only", "2.0")
def enable_secret_only(ctx) -> Outcome:
    cfg = ctx.running_config
    pw = ["enable password <masqué>" for l in cfg.splitlines() if re.match(r"^enable password\s", l.strip(), re.I)]
    secret = [l for l in cfg.splitlines() if re.match(r"^enable secret\s", l.strip(), re.I)]
    aaa = [l.strip() for l in cfg.splitlines() if re.match(r"^aaa authentication enable\s", l.strip(), re.I)]
    ev = [_ev(ctx, "running_config", "protection du mode enable",
              (pw or []) + (["enable secret <masqué>"] if secret else []) + aaa)]
    if pw:
        return Outcome(FAIL, "« enable password » présent (stockage non haché).", ev)
    if secret:
        return Outcome(PASS, "enable secret utilisé.", ev)
    if aaa:
        return Outcome(UNKNOWN, "Mode enable délégué à AAA : robustesse du mécanisme non évaluée ici.", ev)
    return Outcome(FAIL, "Aucun enable secret ni AAA enable configuré.", ev)


# ---------------------------------------------------------------------------
# Couche 2 / segmentation
# ---------------------------------------------------------------------------

_ALL_VLANS = frozenset(range(1, 4095))


def allowed_vlans(spec_lines: List[str]) -> Set[int]:
    """VLAN autorisés d'un trunk d'après ses lignes `switchport trunk allowed vlan …` (all/none/except/add/remove/liste).
    Sans ligne : tous les VLAN (valeur par défaut IOS)."""
    cur: Set[int] = set(_ALL_VLANS)
    for line in spec_lines:
        m = re.match(r"switchport trunk allowed vlan\s+(.*)$", line, re.I)
        if not m:
            continue
        arg = m.group(1).strip().lower()
        if arg == "all":
            cur = set(_ALL_VLANS)
        elif arg == "none":
            cur = set()
        elif arg.startswith("except "):
            cur = set(_ALL_VLANS) - expand_vlan_list(arg[7:])
        elif arg.startswith("add "):
            cur |= expand_vlan_list(arg[4:])
        elif arg.startswith("remove "):
            cur -= expand_vlan_list(arg[7:])
        else:
            cur = set(expand_vlan_list(arg))
    return cur


def _trunk_interfaces(config: str) -> List[Tuple[str, List[str]]]:
    out = []
    for h, body in blocks(config, r"interface\s+\S+"):
        if any(re.match(r"switchport mode trunk\s*$", b, re.I) for b in body):
            out.append((normalize_ifname(h.split(None, 1)[1]), body))
    return out


@evaluator("vlan1_not_on_trunks", "2.0")
def vlan1_not_on_trunks(ctx) -> Outcome:
    trunks = _trunk_interfaces(ctx.running_config)
    carrying, clean, ex = [], [], []
    for name, body in trunks:
        allowed = [b for b in body if b.lower().startswith("switchport trunk allowed vlan")]
        carries1 = 1 in allowed_vlans(allowed)
        if carries1 and not allowed:
            reason = "aucune liste « allowed vlan » (défaut : tous les VLAN, dont le 1)"
        elif carries1:
            reason = allowed[0]
        else:
            reason = allowed[0] if allowed else ""
        (carrying if carries1 else clean).append(name)
        ex.append(f"{name}: {reason or 'allowed vlan sans VLAN 1'}")
    evs = [_ev(ctx, "running_config", f"{len(trunks)} trunk(s) statique(s) examiné(s)", ex)]
    observed: List[str] = []
    if ctx.show_trunk:
        for t in parse_trunks(ctx.show_trunk):
            if 1 in expand_vlan_list(t.get("active_vlans") or ""):
                observed.append(t["port"])
        evs.append(EvidenceItem("show_trunk", ctx.show_trunk_at or ctx.collected_at,
                                f"{len(parse_trunks(ctx.show_trunk))} trunk(s) opérationnel(s) lus",
                                [f"VLAN 1 actif sur {p}" for p in observed[:6]]))
    if carrying or observed:
        who = sorted(set(carrying) | set(observed))
        return Outcome(FAIL, f"VLAN 1 porté par {len(who)} trunk(s) : {', '.join(who[:6])}.", evs,
                       {"trunks_with_vlan1": who, "static_trunks": [n for n, _ in trunks]})
    if not trunks and not ctx.show_trunk:
        return Outcome(PASS, "Aucun trunk statique configuré (trunks dynamiques non observés).", evs)
    return Outcome(PASS, "Aucun trunk examiné ne transporte le VLAN 1.", evs, {"static_trunks": [n for n, _ in trunks]})


@evaluator("trunks_explicit_vlans", "2.0")
def trunks_explicit_vlans(ctx) -> Outcome:
    trunks = _trunk_interfaces(ctx.running_config)
    bad, ex = [], []
    for name, body in trunks:
        allowed = [b for b in body if b.lower().startswith("switchport trunk allowed vlan")]
        explicit = bool(allowed) and not re.match(r"switchport trunk allowed vlan\s+(all|except)\b", allowed[0], re.I)
        ex.append(f"{name}: {allowed[0] if allowed else '(aucune liste allowed vlan)'}")
        if not explicit:
            bad.append(name)
    ev = [_ev(ctx, "running_config", f"{len(trunks)} trunk(s) statique(s) examiné(s)", ex)]
    if bad:
        return Outcome(FAIL, f"Liste de VLAN non explicite sur : {', '.join(bad[:6])}.", ev, {"trunks": bad})
    return Outcome(PASS, "Tous les trunks statiques ont une liste de VLAN explicite." if trunks
                   else "Aucun trunk statique configuré.", ev)


@evaluator("management_not_on_vlan1", "2.0")
def management_not_on_vlan1(ctx) -> Outcome:
    ip = (ctx.device or {}).get("ip")
    ifs = parse_l3_interfaces(ctx.running_config)
    hit = next((i for i in ifs if i["ip"] == ip or any(s["ip"] == ip for s in i.get("secondary", []))), None)
    inv = EvidenceItem("inventory_ip", None, f"adresse de gestion d'inventaire : {ip}", [])
    if hit is None:
        vlan1 = next((i for i in ifs if i["vlan"] == "1"), None)
        extra = f" (Vlan1 porte {vlan1['ip']}, sans lien établi avec l'adresse d'inventaire)" if vlan1 else ""
        return Outcome(UNKNOWN, f"L'adresse de gestion {ip} n'est portée par aucune interface L3 du running-config{extra} : VLAN de gestion indéterminé.",
                       [_ev(ctx, "running_config", f"{len(ifs)} interface(s) L3 avec adresse", [f"{i['name']} {i['ip']}" for i in ifs]), inv])
    line = f"interface {hit['name']} — ip address {hit['ip']} {hit['mask']}"
    ev = [_ev(ctx, "running_config", "interface portant l'adresse de gestion", [line]), inv]
    if hit["kind"] == "svi" and hit["vlan"] == "1":
        return Outcome(FAIL, f"L'adresse de gestion {ip} est portée par Vlan1.", ev, {"interface": hit["name"], "vlan": "1"})
    return Outcome(PASS, f"L'adresse de gestion {ip} est portée par {hit['name']} (hors VLAN 1).", ev,
                   {"interface": hit["name"], "vlan": hit["vlan"]})


@evaluator("stp_rapid_mode", "2.0")
def stp_rapid_mode(ctx) -> Outcome:
    m = re.search(r"^spanning-tree mode\s+(\S+)", ctx.running_config, re.I | re.M)
    if not m:
        return Outcome(UNKNOWN, "Aucune ligne « spanning-tree mode » : le mode par défaut dépend de la version du logiciel.",
                       [_ev(ctx, "running_config", "mode Spanning Tree", ["(aucune ligne spanning-tree mode)"])])
    mode = m.group(1).lower()
    ev = [_ev(ctx, "running_config", "mode Spanning Tree", [f"spanning-tree mode {mode}"])]
    if mode in ("rapid-pvst", "mst", "rstp"):
        return Outcome(PASS, f"Mode Spanning Tree rapide ({mode}).", ev)
    return Outcome(FAIL, f"Mode Spanning Tree classique ({mode}).", ev)


# ---------------------------------------------------------------------------
# Cycle de vie / vulnérabilités (faits d'actif — Infrastructure Assurance v4)
# Un manque de preuve de cycle de vie est UNKNOWN (lacune de connaissance), jamais FAIL.
# ---------------------------------------------------------------------------

_BAD = ("end_of_support", "end_of_security_support")


def _lifecycle_outcome(ctx, part: str, label: str) -> Outcome:
    lc = (ctx.assurance or {}).get("lifecycle")
    if not lc:
        return Outcome(UNKNOWN, f"Cycle de vie {label} non établi (identité absente).")
    pres = lc[part]["presentation"]
    st = pres["status"]
    ev = [_ev(ctx, "asset_identity", f"statut {label} calculé : {st}; jalons inconnus : {', '.join(pres.get('unknown_milestones') or []) or 'aucun'}",
              [f"basis={pres.get('basis')}", f"reliability={pres.get('reliability')}"])]
    if st == "unknown":
        return Outcome(UNKNOWN, f"Aucun jalon de cycle de vie daté pour le {label} : inconnu (aucune date n'est déduite de l'âge ni de la version).", ev)
    if st in _BAD:
        if pres.get("reliability") == "low":
            return Outcome(UNKNOWN, f"Jalon {label} inféré uniquement (fiabilité faible) : non retenu comme échec.", ev)
        return Outcome(FAIL, f"Le {label} est hors support de sécurité constructeur ({st}).", ev, {"status": st})
    return Outcome(PASS, f"Le {label} est dans une période de support constructeur ({st}).", ev, {"status": st})


@evaluator("software_release_supported", "1.0")
def software_release_supported(ctx) -> Outcome:
    return _lifecycle_outcome(ctx, "software", "logiciel")


@evaluator("hardware_supported", "1.0")
def hardware_supported(ctx) -> Outcome:
    return _lifecycle_outcome(ctx, "hardware", "matériel")


@evaluator("no_applicable_vulnerability", "1.0")
def no_applicable_vulnerability(ctx) -> Outcome:
    a = (ctx.assurance or {}).get("assessment")
    rows = (a or {}).get("applicability") or []
    if not rows:
        return Outcome(UNKNOWN, "Applicabilité des avis non évaluée (PSIRT non interrogé ou identité insuffisante).")
    conf = [r for r in rows if r["state"] == "confirmed"]
    poss = [r for r in rows if r["state"] == "possible"]
    unk = [r for r in rows if r["state"] == "unknown"]
    ev = [_ev(ctx, "asset_identity", f"{len(conf)} confirmé(s), {len(poss)} possible(s), {len(unk)} inconnu(s), "
              f"{sum(r['state'] == 'not_applicable' for r in rows)} non applicable(s)", [r["advisory_id"] for r in (conf or poss or unk)][:6])]
    if conf:
        return Outcome(FAIL, f"{len(conf)} avis applicable(s) confirmé(s) (release affectée ET fonction exposée).", ev, {"confirmed": len(conf)})
    if poss or unk:
        return Outcome(UNKNOWN, f"Aucun avis confirmé, mais {len(poss)} possible(s) et {len(unk)} indéterminé(s) : exposition non tranchée.", ev)
    return Outcome(PASS, "Tous les avis connus pour cette release sont non applicables à cet équipement.", ev)

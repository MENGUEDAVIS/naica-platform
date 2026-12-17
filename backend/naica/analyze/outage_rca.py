"""Localisation de panne d'un site (R4) : QUI est en panne, QUI en est la cause probable, QUI en subit l'impact.

Fonction PURE sur la topologie observée (`site_intel.build_site_topology`) : aucune base, aucun réseau, aucun ping.
Elle ne fait que raisonner sur des faits déjà stockés (ping des 2 dernières minutes + liens CDP/LLDP).

Principes d'honnêteté :
  - l'état d'un nœud vient du PING seul (`is_online`) ; « joint mais console en échec » n'est PAS une panne réseau ;
  - une mesure périmée ou absente = UNKNOWN, jamais « UP » ni « DOWN » ;
  - un nœud qui répond au ping alors que la topologie dit qu'il est coupé du cœur est signalé (`alive_despite_cut`) :
    c'est une lacune de preuve (lien alternatif non observé), pas une certitude de panne ;
  - la confiance est une étiquette (HIGH/MEDIUM/LOW) avec sa règle, pas un pourcentage inventé.
"""
from collections import deque
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Set

from naica.status import stale_after_seconds

UP, DOWN, UNKNOWN = "UP", "DOWN", "UNKNOWN"


def _parse(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace(" ", "T")[:19])
    except ValueError:
        return None


def node_state(node: Dict[str, Any], now: datetime, fresh_seconds: Optional[float] = None) -> str:
    fresh_seconds = stale_after_seconds() if fresh_seconds is None else fresh_seconds
    online = node.get("is_online")
    if online is None:
        return UNKNOWN
    stamp = _parse(node.get("last_ping"))
    if stamp is None or (now - stamp).total_seconds() > fresh_seconds:
        return UNKNOWN
    return UP if online else DOWN


class _Graph:
    def __init__(self, nodes: List[Dict[str, Any]], links: List[Dict[str, Any]]):
        self.nodes = {n["id"]: n for n in nodes}
        self.adj: Dict[str, Set[str]] = {i: set() for i in self.nodes}
        self.links: Dict[frozenset, List[Dict[str, Any]]] = {}
        for l in links:
            a, b = l.get("from"), l.get("to")
            if a in self.nodes and b in self.nodes and a != b:
                self.adj[a].add(b)
                self.adj[b].add(a)
                self.links.setdefault(frozenset((a, b)), []).append(l)
        tiers = [n.get("tier") for n in nodes if n.get("tier") is not None]
        self.root_tier = min(tiers) if tiers else None
        self.roots = [i for i, n in self.nodes.items() if n.get("tier") == self.root_tier] if tiers else []

    def tier(self, i: str) -> int:
        t = self.nodes[i].get("tier")
        return 99 if t is None else t

    @property
    def depth(self) -> Dict[str, int]:
        """Distance en sauts depuis la racine : le sens « vers le haut » ne dépend pas du niveau déclaré
        (cœurs interconnectés au même niveau, commutateurs d'accès chaînés)."""
        if not hasattr(self, "_depth"):
            d = {r: 0 for r in self.roots}
            queue = deque(self.roots)
            while queue:
                cur = queue.popleft()
                for nxt in self.adj[cur]:
                    if nxt not in d:
                        d[nxt] = d[cur] + 1
                        queue.append(nxt)
            self._depth = d
        return self._depth

    def upstream(self, i: str) -> List[str]:
        d = self.depth
        return sorted(j for j in self.adj[i] if i in d and j in d and d[j] < d[i])

    def reach(self, removed: Iterable[str]) -> Set[str]:
        """Nœuds encore reliés à une racine quand `removed` disparaît (connectivité structurelle, sans état)."""
        gone = set(removed)
        seen = {r for r in self.roots if r not in gone}
        queue = deque(seen)
        while queue:
            cur = queue.popleft()
            for nxt in self.adj[cur]:
                if nxt not in gone and nxt not in seen:
                    seen.add(nxt)
                    queue.append(nxt)
        return seen

    def cut_by(self, removed: Iterable[str]) -> Set[str]:
        """Nœuds reliés à la racine AVANT la panne et plus APRÈS. Un nœud déjà sans lien observé vers la racine
        n'est pas « isolé par » cette panne : il est simplement non placé (lacune de topologie)."""
        gone = set(removed)
        return self.reach([]) - self.reach(gone) - gone

    def unplaced(self) -> Set[str]:
        return set(self.nodes) - self.reach([])


def _kinds(graph: _Graph, ids: Iterable[str]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for i in ids:
        k = graph.nodes[i].get("kind") or "unknown"
        out[k] = out.get(k, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))


def _link_quality(graph: _Graph, candidate: str, alive_upstream: List[str]) -> Dict[str, Any]:
    pairs = [graph.links.get(frozenset((candidate, u)), []) for u in alive_upstream]
    flat = [l for group in pairs for l in group]
    stale = sum(1 for l in flat if (l.get("evidence") or {}).get("stale"))
    inferred = sum(1 for l in flat if (l.get("evidence") or {}).get("state") != "confirmed")
    return {"links": len(flat), "stale": stale, "not_confirmed": inferred}


def _confidence(quality: Dict[str, Any], alive_upstream: List[str]) -> str:
    if not alive_upstream or quality["links"] == 0:
        return "LOW"          # cause supposée mais aucun lien vivant observé vers le haut
    if quality["stale"] or quality["not_confirmed"]:
        return "MEDIUM"       # lien(s) ancien(s) ou seulement inférés
    return "HIGH"             # liens confirmés et récents vers un amont vivant


def analyze(topology: Dict[str, Any], now: Optional[datetime] = None,
            fresh_seconds: Optional[float] = None) -> Dict[str, Any]:
    now = now or datetime.now()
    fresh_seconds = int(stale_after_seconds()) if fresh_seconds is None else fresh_seconds
    graph = _Graph(topology.get("nodes", []), topology.get("links", []))
    states = {i: node_state(n, now, fresh_seconds) for i, n in graph.nodes.items()}
    down = {i for i, s in states.items() if s == DOWN}
    unknown = {i for i, s in states.items() if s == UNKNOWN}
    counts = {"UP": sum(1 for s in states.values() if s == UP), "DOWN": len(down), "UNKNOWN": len(unknown),
              "total": len(states)}
    base = {"site": topology.get("site"), "evaluated_at": now.strftime("%Y-%m-%d %H:%M:%S"),
            "fresh_seconds": fresh_seconds, "counts": counts, "wan": (topology.get("wan") or {}).get("state")}
    if not graph.nodes:
        return {**base, "state": "NO_DATA", "headline": "Aucun équipement dans la topologie", "domains": []}
    if not down:
        state = "UNKNOWN" if counts["UP"] == 0 else "NO_OUTAGE"
        head = ("Aucune mesure de ping récente : l'état du site est inconnu" if state == "UNKNOWN"
                else "Aucun équipement injoignable au ping")
        return {**base, "state": state, "headline": head, "domains": [], "unverified": sorted(unknown)}

    # Cause probable : DOWN dont au moins un amont est vivant (ou inconnu), ou sans amont du tout.
    unplaced = graph.unplaced()
    candidates, consequences = [], []
    for i in sorted(down - unplaced):
        ups = graph.upstream(i)
        if not ups or any(states[u] != DOWN for u in ups):
            candidates.append(i)
        else:
            consequences.append(i)

    if not candidates:
        return {**base, "state": "UNLOCALIZED", "domains": [], "down": sorted(down), "consequences": consequences,
                "unverified": sorted(unknown), "unplaced_down": sorted(down & unplaced),
                "headline": "%d équipement(s) injoignable(s) mais sans lien observé vers le site : cause non localisable"
                            % len(down)}

    # Domaines de panne : candidats liés s'ils sont voisins ou s'ils isolent des nœuds communs.
    cut_single = {c: graph.cut_by([c]) for c in candidates}
    parent = {c: c for c in candidates}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a in candidates:
        for b in candidates:
            if a >= b:
                continue
            # Même domaine : voisins, impact commun, ou impact qui n'existe que si les DEUX tombent
            # (équipement double-attaché : coupé uniquement quand ses deux amonts sont morts).
            solo = (cut_single[a] | cut_single[b]) - {a, b}
            if b in graph.adj[a] or (cut_single[a] & cut_single[b]) or (graph.cut_by([a, b]) - solo):
                parent[find(a)] = find(b)
    groups: Dict[str, List[str]] = {}
    for c in candidates:
        groups.setdefault(find(c), []).append(c)

    domains = []
    for members in sorted(groups.values(), key=lambda m: m[0]):
        isolated = graph.cut_by(members)
        alive_up = sorted({u for m in members for u in graph.upstream(m) if states[u] == UP})
        quality = {"links": 0, "stale": 0, "not_confirmed": 0}
        for m in members:
            q = _link_quality(graph, m, [u for u in graph.upstream(m) if states[u] == UP])
            for k in quality:
                quality[k] += q[k]
        down_isolated = sorted(isolated & down)
        unknown_isolated = sorted(isolated & unknown)
        alive_cut = sorted(i for i in isolated if states[i] == UP)
        domains.append({
            "root_candidates": [{"id": m, "tier": graph.nodes[m].get("tier"), "kind": graph.nodes[m].get("kind"),
                                 "ip": graph.nodes[m].get("ip"), "alive_upstream": [u for u in graph.upstream(m) if states[u] == UP]}
                                for m in members],
            "confidence": _confidence(quality, alive_up),
            "confidence_rule": "HIGH: liens confirmés et récents vers un amont vivant; MEDIUM: liens anciens/inférés; LOW: aucun amont vivant observé",
            "link_evidence": quality,
            "isolated_down": down_isolated,
            "isolated_unverified": unknown_isolated,
            "alive_despite_cut": alive_cut,
            "impact_by_kind": _kinds(graph, isolated),
            "isolated_count": len(isolated),
            # A node that answers ping is NOT isolated whatever the topology says (it has a path we did not observe).
            "effective_isolated_count": len(isolated) - len(alive_cut),
        })
    domains.sort(key=lambda d: -d["effective_isolated_count"])

    names = ", ".join(c["id"] for d in domains[:2] for c in d["root_candidates"][:4])
    total_isolated = sum(d["effective_isolated_count"] for d in domains)
    root_down = [r for r in graph.roots if r in down]
    if root_down:
        head = "Équipement racine (%s) injoignable : site probablement isolé du reste du réseau (WAN: %s)" % (
            ", ".join(root_down), base["wan"] or "inconnu")
        state = "SITE_ISOLATED"
    else:
        head = "Panne probable : %s — %d équipement(s) isolé(s) ou non vérifiables (hors ceux qui répondent au ping)" % (names, total_isolated)
        state = "OUTAGE"
    return {**base, "state": state, "headline": head, "domains": domains,
            "down": sorted(down), "consequences": consequences, "unverified": sorted(unknown),
            "unplaced_down": sorted(down & unplaced),
            "unplaced_note": "Équipements sans lien observé vers la racine : injoignables mais non localisables (lacune de topologie)."}


def single_points_of_failure(topology: Dict[str, Any], limit: int = 20) -> Dict[str, Any]:
    """Anticipation : quels équipements, s'ils tombaient seuls, couperaient d'autres équipements de la racine du site.

    Se base sur les liens OBSERVÉS : un lien non observé (redondance existante mais jamais vue par CDP/LLDP)
    fait apparaître un faux point unique ; le résultat est donc une liste à vérifier, pas un verdict."""
    graph = _Graph(topology.get("nodes", []), topology.get("links", []))
    out = []
    for i in graph.nodes:
        if i in graph.roots:
            continue
        cut = graph.cut_by([i])
        if cut:
            out.append({"id": i, "tier": graph.nodes[i].get("tier"), "kind": graph.nodes[i].get("kind"),
                        "isolates": len(cut), "isolates_by_kind": _kinds(graph, cut), "isolated": sorted(cut)[:50]})
    out.sort(key=lambda r: (-r["isolates"], r["id"]))
    unreachable = sorted(graph.unplaced())
    return {"site": topology.get("site"), "count": len(out), "spof": out[:limit],
            "already_disconnected_from_root": unreachable,
            "caveat": "Calculé sur les liens CDP/LLDP observés ; une redondance jamais observée apparaît comme point unique."}


def detect_flapping(events: List[Dict[str, Any]], now: Optional[datetime] = None, window_minutes: int = 60,
                    min_transitions: int = 4) -> List[Dict[str, Any]]:
    """Équipements qui changent d'état trop souvent (« ça venait, ça repartait »).

    `events` = lignes du journal `device_state_events`. Une transition = une ligne avec `previous_state` connu
    (la première observation d'un équipement n'est pas une transition). Seuil par défaut : 4 changements en 1 h."""
    now = now or datetime.now()
    since = (now.timestamp() - window_minutes * 60)
    per: Dict[str, List[Dict[str, Any]]] = {}
    for e in events:
        stamp = _parse(e.get("changed_at"))
        if stamp is None or stamp.timestamp() < since or e.get("previous_state") is None:
            continue
        per.setdefault(e["hostname"], []).append(e)
    out = []
    for host, rows in per.items():
        if len(rows) >= min_transitions:
            rows.sort(key=lambda r: r["changed_at"])
            out.append({"hostname": host, "site": rows[0].get("site"), "transitions": len(rows),
                        "first": rows[0]["changed_at"], "last": rows[-1]["changed_at"],
                        "last_state": rows[-1]["state"], "window_minutes": window_minutes})
    return sorted(out, key=lambda r: (-r["transitions"], r["hostname"]))

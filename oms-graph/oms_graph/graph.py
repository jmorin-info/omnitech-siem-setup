"""Jumeau d'attaque — graphe de propagation de compromission (DEFENSIF).

Modèle (orienté « ce qu'un attaquant gagne ») :
  - HasSession(compte A, hôte H)  ->  arête  H -> A   (contrôler H = moissonner les
    identifiants de A cachés sur H).
  - AdminTo(compte A, hôte H)     ->  arête  A -> H   (contrôler A = contrôler H).

Un CHEMIN D'EXPOSITION = pied-à-terre (poste) -> ... -> JOYAU. Sert à PRIORISER le
durcissement (chokepoints, violations de tiering) et le PLACEMENT DES LEURRES.

Pertinence (v2) :
  - noms normalisés (domaine retiré, minuscules) : « NinjaOne » = « ninjaone » ;
  - un joyau est un TERMINUS : l'atteindre suffit, on ne propage pas au travers
    (sinon le DC devient un « chokepoint » et tout atteint tout) ;
  - joyaux regroupés par libellé (4 serveurs Veeam = 1 cible), avec un niveau (tier) ;
  - chemins diversifiés : au moins une route par groupe de joyaux, routes agrégées
    (« 19 postes -> adm-x -> Contrôleurs de domaine ») ;
  - cause racine mise en avant : comptes d'administration des joyaux Tier 0 ouvrant
    des sessions interactives hors Tier 0 (violations de tiering) ;
  - graphe prêt à dessiner (path_graph) pour la console.

Anti-bruit : comptes machine ($) et système exclus en amont ; comptes de GESTION
ubiquitaires (RMM/sync admin de > N hôtes) sortis des chemins latéraux et rapportés
à part comme points uniques catastrophiques.
"""
from __future__ import annotations

import re
from collections import deque
from typing import Any

H = "H:"   # préfixe nœud hôte
A = "A:"   # préfixe nœud compte

_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _low(s: str) -> str:
    return (s or "").strip().lower()


def norm_account(name: str) -> str:
    """DOMAINE\\compte, compte@domaine, Compte -> compte."""
    n = (name or "").strip()
    if "\\" in n:
        n = n.split("\\")[-1]
    if "@" in n:
        n = n.split("@")[0]
    return n.lower()


def norm_host(name: str) -> str:
    """HOTE.domaine.local -> hote (les adresses IP restent entières)."""
    n = _low(name)
    if n and not _IP.match(n):
        n = n.split(".")[0]
    return n


def classify(name: str, cfg: dict) -> str:
    n = _low(name)
    cl = cfg["classes"]
    for c in ("privileged", "management"):
        spec = cl.get(c, {})
        if n in [_low(x) for x in spec.get("exact", [])]:
            return c
        if any(n.startswith(_low(p)) for p in spec.get("prefixes", [])):
            return c
    return "user"


def _match_jewel(host: str, cfg: dict) -> dict | None:
    n = _low(host)
    for j in cfg["crown_jewels"]:
        if _low(j["match"]) in n:
            return j
    return None


def _is_foothold(host: str, cfg: dict) -> bool:
    n = _low(host)
    return any(_low(f) in n for f in cfg["footholds"])


def _name(node: str) -> str:
    return node[len(H):] if node.startswith(H) else node[len(A):]


def _kind(node: str) -> str:
    return "host" if node.startswith(H) else "account"


class Graph:
    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg
        self.adj: dict[str, set[str]] = {}          # graphe de compromission (latéral)
        self.hosts: set[str] = set()
        self.accounts: set[str] = set()
        self.acct_class: dict[str, str] = {}
        self.admin_hosts: dict[str, set[str]] = {}  # compte -> hôtes administrés
        self.session_hosts: dict[str, set[str]] = {}  # compte -> hôtes avec session
        self.ubiquitous: dict[str, int] = {}        # comptes de gestion ubiquitaires
        self.jewels: dict[str, str] = {}            # nœud hôte -> label joyau
        self.jewel_tier: dict[str, int] = {}        # nœud hôte -> niveau (0 = domaine)
        self.footholds: set[str] = set()

    def _edge(self, u: str, v: str) -> None:
        self.adj.setdefault(u, set()).add(v)
        self.adj.setdefault(v, set())

    def _host(self, name: str) -> str:
        node = H + norm_host(name)
        if node not in self.hosts:
            self.hosts.add(node)
            self.adj.setdefault(node, set())
            j = _match_jewel(_name(node), self.cfg)
            if j:
                self.jewels[node] = j["label"]
                self.jewel_tier[node] = int(j.get("tier", 1))
            elif _is_foothold(_name(node), self.cfg):
                self.footholds.add(node)
        return node

    def _acct(self, name: str) -> str:
        node = A + norm_account(name)
        if node not in self.accounts:
            self.accounts.add(node)
            self.adj.setdefault(node, set())
            self.acct_class[node] = classify(_name(node), self.cfg)
        return node


def build(sessions: list[tuple[str, str, int]],
          admins: list[tuple[str, str, int]], cfg: dict) -> Graph:
    g = Graph(cfg)
    # Inventaire des relations brutes (avant filtre ubiquité).
    for acct, host, _w in sessions:
        if not norm_account(acct) or not norm_host(host):
            continue
        an, hn = g._acct(acct), g._host(host)
        g.session_hosts.setdefault(an, set()).add(hn)
    for acct, host, _w in admins:
        if not norm_account(acct) or not norm_host(host):
            continue
        an, hn = g._acct(acct), g._host(host)
        g.admin_hosts.setdefault(an, set()).add(hn)

    # Détection des comptes de GESTION ubiquitaires (admin de trop d'hôtes) : on les
    # sort des chemins latéraux (sinon hub reliant tout), on les rapporte à part.
    thr = int(cfg["graph"]["ubiquitous_admin_hosts"])
    for an, hs in g.admin_hosts.items():
        if g.acct_class.get(an) == "management" and len(hs) > thr:
            g.ubiquitous[an] = len(hs)

    # Construction du graphe de compromission (hors arêtes admin des ubiquitaires).
    for an, hs in g.session_hosts.items():
        for hn in hs:
            g._edge(hn, an)          # contrôler l'hôte -> moissonner le compte
    for an, hs in g.admin_hosts.items():
        if an in g.ubiquitous:
            continue
        for hn in hs:
            g._edge(an, hn)          # contrôler le compte -> contrôler l'hôte
    return g


def _stop(g: Graph) -> bool:
    return bool(g.cfg.get("graph", {}).get("stop_at_jewels", True))


def bfs_tree(g: Graph, start: str, max_hops: int) -> tuple[dict[str, int], dict[str, str | None]]:
    """Distances + parents depuis `start`. Un joyau atteint est un terminus."""
    stop = _stop(g)
    dist: dict[str, int] = {start: 0}
    parent: dict[str, str | None] = {start: None}
    q = deque([start])
    while q:
        u = q.popleft()
        if dist[u] >= max_hops:
            continue
        if stop and u != start and u in g.jewels:
            continue
        for v in sorted(g.adj.get(u, ())):   # ordre stable -> résultats reproductibles
            if v not in dist:
                dist[v] = dist[u] + 1
                parent[v] = u
                q.append(v)
    return dist, parent


def bfs(g: Graph, start: str, max_hops: int) -> dict[str, int]:
    """Distance (en sauts) de `start` vers chaque nœud atteignable."""
    return bfs_tree(g, start, max_hops)[0]


def _path(parent: dict[str, str | None], goal: str) -> list[str]:
    out: list[str] = []
    cur: str | None = goal
    while cur is not None:
        out.append(cur)
        cur = parent[cur]
    return list(reversed(out))


def _fix_hint(node: str, g: Graph, tier0_admin: bool) -> str:
    if node.startswith(H):
        return ("Hôte relais : des comptes à privilèges y ouvrent une session. Le traiter "
                "comme un serveur d'administration (Tier 0) ou y interdire ces sessions.")
    k = g.acct_class.get(node, "user")
    if tier0_admin or k == "privileged":
        return ("Compte d'administration exposé : interdire ses ouvertures de session "
                "interactives/RDP hors serveurs d'administration (GPO « Interdire "
                "l'ouverture de session… », Protected Users, poste d'administration dédié).")
    if k == "management":
        return "Compte de gestion : restreindre ses droits (moindre privilège) et ses sessions."
    return ("Compte ordinaire administrateur d'un hôte relais : retirer ses droits "
            "d'administration locale (LAPS, groupe d'admins locaux restreint).")


def analyze(g: Graph) -> dict[str, Any]:
    cfg = g.cfg
    max_hops = int(cfg["graph"]["max_path_hops"])
    out_cfg = cfg["output"]
    topn = int(out_cfg["top"])
    max_routes = int(out_cfg.get("routes", 24))

    groups: dict[str, list[str]] = {}
    for jn, lbl in sorted(g.jewels.items()):
        groups.setdefault(lbl, []).append(jn)
    gtier = {lbl: min(g.jewel_tier.get(j, 1) for j in js) for lbl, js in groups.items()}
    tier0_nodes = {j for j, t in g.jewel_tier.items() if t == 0}

    # 1) Un BFS par pied-à-terre ; pour chaque groupe de joyaux, le plus court chemin.
    trees = {f: bfs_tree(g, f, max_hops) for f in sorted(g.footholds)}
    pairs: list[tuple[str, str, list[str]]] = []          # (foothold, groupe, chemin)
    reach_node: dict[str, list[tuple[str, int]]] = {}      # joyau -> [(foothold, sauts)]
    for f, (dist, parent) in trees.items():
        for jn in g.jewels:
            if jn in dist:
                reach_node.setdefault(jn, []).append((f, dist[jn]))
        for lbl, js in groups.items():
            best = min((j for j in js if j in dist), key=lambda j: (dist[j], j), default=None)
            if best is not None:
                pairs.append((f, lbl, _path(parent, best)))

    # Exposition par joyau (compatibilité) et par groupe.
    jewel_exposure: list[dict] = []
    for jn, rs in reach_node.items():
        rs.sort(key=lambda x: (x[1], x[0]))
        jewel_exposure.append({
            "jewel": _name(jn), "label": g.jewels[jn], "tier": g.jewel_tier.get(jn, 1),
            "reachable_from": len(rs), "min_hops": rs[0][1],
            "nearest_foothold": _name(rs[0][0]),
        })
    jewel_exposure.sort(key=lambda d: (d["min_hops"], -d["reachable_from"], d["jewel"]))

    # 2) Routes agrégées par chaîne d'intermédiaires (tous les postes d'une route ont
    #    une session du 1er intermédiaire, donc chacun atteint toutes ses cibles) + chokepoints.
    routes_map: dict[tuple, dict] = {}
    choke: dict[str, dict] = {}
    for f, lbl, p in pairs:
        mids = tuple(p[1:-1])
        r = routes_map.setdefault(mids, {"mids": mids, "targets": {}, "hops": len(p) - 1,
                                         "footholds": set()})
        r["targets"].setdefault(lbl, p[-1])
        r["footholds"].add(f)
        for m in mids:
            c = choke.setdefault(m, {"pairs": 0, "footholds": set(), "groups": set()})
            c["pairs"] += 1
            c["footholds"].add(f)
            c["groups"].add(lbl)

    def _rtier(r: dict) -> int:
        return min(gtier.get(lbl, 1) for lbl in r["targets"])

    def _rkey(r: dict) -> tuple:
        return (_rtier(r), r["hops"], -len(r["footholds"]), -len(r["targets"]), r["mids"])

    routes_all = sorted(routes_map.values(), key=_rkey)
    picked: list[dict] = []
    covered: set[str] = set()
    for r in routes_all:                      # au moins une route par cible
        if set(r["targets"]) - covered:
            picked.append(r)
            covered |= set(r["targets"])
    for r in routes_all:
        if len(picked) >= max_routes:
            break
        if all(r is not p for p in picked):
            picked.append(r)
    picked.sort(key=_rkey)

    tier0_admins = {an for an, hs in g.admin_hosts.items()
                    if an not in g.ubiquitous and hs & tier0_nodes}

    def _labels(r: dict) -> list[str]:
        return sorted(r["targets"], key=lambda lbl: (gtier.get(lbl, 1), lbl))

    routes = [{
        "labels": _labels(r), "label": ", ".join(_labels(r)), "tier": _rtier(r),
        "hops": r["hops"],
        "via": [_name(m) for m in r["mids"]], "via_kinds": [_kind(m) for m in r["mids"]],
        "footholds_count": len(r["footholds"]),
        "footholds": sorted(_name(f) for f in r["footholds"])[:12],
        "jewels": [_name(r["targets"][lbl]) for lbl in _labels(r)],
    } for r in picked]

    # Échantillon de chemins (compatibilité console + GELF) : un exemple par route et cible.
    paths_found = []
    for r in picked:
        f0 = sorted(r["footholds"])[0]
        for lbl in _labels(r):
            jn = r["targets"][lbl]
            paths_found.append({
                "from": _name(f0), "to": _name(jn), "label": lbl, "hops": r["hops"],
                "path": [_name(f0)] + [_name(m) for m in r["mids"]] + [_name(jn)],
                "path_kinds": ["host"] + [_kind(m) for m in r["mids"]] + ["host"],
                "footholds_count": len(r["footholds"]),
            })

    chokepoints = [{
        "entity": _name(n), "kind": _kind(n), "klass": g.acct_class.get(n, "host"),
        "on_paths": c["pairs"], "footholds": len(c["footholds"]),
        "jewels": sorted(c["groups"]), "tier0_admin": n in tier0_admins,
        "fix": _fix_hint(n, g, n in tier0_admins),
    } for n, c in sorted(choke.items(), key=lambda kv: (-kv[1]["pairs"], kv[0]))]

    # 3) Violations de tiering : admins de joyaux Tier 0 avec session hors Tier 0.
    tier_violations: list[dict] = []
    for an in sorted(tier0_admins):
        exposed = sorted(h for h in g.session_hosts.get(an, set()) if h not in tier0_nodes)
        if not exposed:
            continue
        fh = [h for h in exposed if h in g.footholds]
        admin_lbls = sorted({g.jewels[h] for h in g.admin_hosts[an] if h in tier0_nodes})
        tier_violations.append({
            "account": _name(an), "klass": g.acct_class.get(an, "user"),
            "admin_of": admin_lbls, "exposed_on_count": len(exposed),
            "footholds_count": len(fh),
            "exposed_on": [_name(h) for h in (fh + [h for h in exposed if h not in fh])][:15],
            "on_paths": choke.get(an, {}).get("pairs", 0),
        })
    tier_violations.sort(key=lambda d: (-d["footholds_count"], -d["exposed_on_count"], d["account"]))

    # 4) Pieds-à-terre les plus proches du Tier 0 (identifiants à privilèges moissonnables).
    sess_by_host: dict[str, set[str]] = {}
    for an, hs in g.session_hosts.items():
        for h in hs:
            sess_by_host.setdefault(h, set()).add(an)
    foothold_risk: list[dict] = []
    for f, (dist, _p) in trees.items():
        lbls = sorted({g.jewels[j] for j in g.jewels if j in dist})
        if not lbls:
            continue
        t0 = [dist[j] for j in tier0_nodes if j in dist]
        priv = sorted(_name(a) for a in sess_by_host.get(f, set())
                      if a in tier0_admins or g.acct_class.get(a) == "privileged")
        foothold_risk.append({"host": _name(f), "tier0_hops": min(t0) if t0 else None,
                              "privileged_sessions": priv, "jewels_reached": lbls})
    foothold_risk.sort(key=lambda d: (d["tier0_hops"] if d["tier0_hops"] is not None else 99,
                                      -len(d["privileged_sessions"]), -len(d["jewels_reached"]),
                                      d["host"]))

    # 5) Rayon de souffle (compatibilité réponse graduée) + distance au Tier 0.
    blast: list[dict] = []
    for node in sorted(g.accounts) + sorted(g.hosts):
        d = bfs(g, node, max_hops)
        reached_hosts = [n for n in d if n.startswith(H) and n != node]
        reached_jewels = [g.jewels[n] for n in d if n in g.jewels and n != node]
        if reached_hosts:
            t0 = [d[j] for j in tier0_nodes if j in d and j != node]
            blast.append({
                "entity": _name(node), "kind": _kind(node),
                "klass": g.acct_class.get(node, "host"),
                "hosts_reached": len(reached_hosts),
                "jewels_reached": sorted(set(reached_jewels)),
                "tier0_hops": min(t0) if t0 else None,
            })
    blast.sort(key=lambda d: (len(d["jewels_reached"]), d["hosts_reached"]), reverse=True)

    # 6) Points uniques catastrophiques (comptes de gestion ubiquitaires).
    spof = [{"account": _name(a), "admin_on_hosts": n}
            for a, n in sorted(g.ubiquitous.items(), key=lambda kv: (-kv[1], kv[0]))]

    # 7) Exposition par groupe de joyaux.
    jewel_groups = []
    for lbl, js in groups.items():
        rs = [(f, n) for j in js for f, n in reach_node.get(j, [])]
        fset = {f for f, _ in rs}
        firsts = sorted({r["mids"][0] for r in routes_map.values()
                         if lbl in r["targets"] and r["mids"]})
        jewel_groups.append({
            "label": lbl, "tier": gtier[lbl], "members": [_name(j) for j in js],
            "reachable_from": len(fset), "min_hops": min((n for _, n in rs), default=None),
            "first_hops": [_name(m) for m in firsts][:8],
        })
    jewel_groups.sort(key=lambda d: (d["min_hops"] is None, d["tier"], d["min_hops"] or 0,
                                     -d["reachable_from"], d["label"]))

    reached_t0 = {f for f, (dist, _p) in trees.items() if any(j in dist for j in tier0_nodes)}

    return {
        "jewel_exposure": jewel_exposure,
        "jewel_groups": jewel_groups,
        "blast_radius": blast[:topn],
        "chokepoints": chokepoints[:topn],
        "single_points_of_failure": spof,
        "attack_paths": paths_found,
        "routes": routes,
        "tier_violations": tier_violations,
        "foothold_risk": foothold_risk[:topn],
        "path_graph": _path_graph(g, picked, gtier, tier0_admins, choke),
        "stats": {
            "hosts": len(g.hosts), "accounts": len(g.accounts),
            "jewels": len(g.jewels), "jewel_groups": len(groups),
            "tier0_jewels": len(tier0_nodes), "footholds": len(g.footholds),
            "footholds_reaching_tier0": len(reached_t0),
            "routes": len(routes_map), "tier_violations": len(tier_violations),
            "min_hops": min((d["min_hops"] for d in jewel_exposure), default=None),
            "ubiquitous_admin_accounts": len(g.ubiquitous),
        },
    }


def _path_graph(g: Graph, picked: list[dict], gtier: dict[str, int],
                tier0_admins: set[str], choke: dict[str, dict]) -> dict:
    """Graphe des routes retenues, prêt à dessiner : pieds-à-terre regroupés par
    premier relais, joyaux regroupés par libellé, colonne = position sur la route."""
    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str], dict] = {}

    def add_node(nid: str, col: int, members: list[str] | None = None, **kw: Any) -> None:
        n = nodes.get(nid)
        if n is None:
            n = nodes[nid] = {"id": nid, "col": col, "members": []}
        else:
            n["col"] = min(n["col"], col)
        for m in members or []:
            if m not in n["members"]:
                n["members"].append(m)
        n.update(kw)

    def add_edge(s: str, t: str, kind: str, w: int) -> None:
        e = edges.setdefault((s, t), {"source": s, "target": t, "kind": kind, "weight": 0})
        e["weight"] += w

    maxcol = max((len(r["mids"]) + 1 for r in picked), default=1)
    for r in picked:
        mids, fs = r["mids"], sorted(r["footholds"])
        first = mids[0] if mids else next(iter(r["targets"].values()))
        fid = "F:" + _name(first)
        add_node(fid, 0, [_name(f) for f in fs], kind="footholds")
        prev = fid
        for i, m in enumerate(mids, start=1):
            nid = ("A:" if m.startswith(A) else "H:") + _name(m)
            add_node(nid, i, kind=_kind(m), name=_name(m),
                     klass=g.acct_class.get(m, "host"), tier0_admin=m in tier0_admins,
                     chokepoint=choke.get(m, {}).get("pairs", 0))
            add_edge(prev, nid, "session" if _kind(m) == "account" else "admin", len(fs))
            prev = nid
        for lbl, jn in r["targets"].items():
            jid = "J:" + lbl
            add_node(jid, maxcol, [_name(jn)], kind="jewel", name=lbl, tier=gtier.get(lbl, 1))
            add_edge(prev, jid, "admin", len(fs))
    for n in nodes.values():
        if n["kind"] == "footholds":
            c = len(n["members"])
            n["name"] = n["members"][0] if c == 1 else f"{c} postes"
        if n["kind"] == "jewel":
            n["col"] = maxcol
    return {"nodes": list(nodes.values()), "edges": list(edges.values()), "columns": maxcol + 1}


def _decoy_token(host: str) -> str:
    n = re.sub(r"^(bx|iv|lc|in)-", "", _low(host))
    n = re.sub(r"(-it)?-(vm|pc|lt|sv)$", "", n)
    return re.sub(r"[^a-z0-9-]", "", n) or "hote"


def recommend_decoys(g: Graph, analysis: dict, existing_keys: set[str]) -> list[dict]:
    """Suggère où poser un leurre pour intercepter le plus de chemins : sur les
    chokepoints HÔTES (hors joyaux) et près des groupes de joyaux les plus exposés,
    s'ils ne sont pas déjà couverts par un leurre (registre omni-deception)."""
    recs: list[dict] = []
    seen: set[str] = set()
    jewel_names = {_name(j) for j in g.jewels}
    # a) Chokepoints hôtes : un compte-leurre dont les identifiants seront moissonnés là.
    for cp in analysis["chokepoints"]:
        if cp["kind"] != "host" or cp["entity"] in jewel_names:
            continue
        name = f"svc-{_decoy_token(cp['entity'])}-bkp"
        if name in seen:
            continue
        seen.add(name)
        recs.append({
            "type": "decoy_identity",
            "place_on_host": cp["entity"],
            "suggested_key": name,
            "rationale": f"Hôte relais sur {cp['on_paths']} chemin(s) vers un joyau : un "
                         f"compte-leurre dont la session est exposée ici piège l'attaquant "
                         f"qui moissonne les identifiants.",
            "already_covered": name in existing_keys,
        })
    # b) Groupes de joyaux atteignables en <= 2 sauts : un hôte-leurre adjacent.
    for je in analysis.get("jewel_groups") or []:
        if je["min_hops"] is None or je["min_hops"] > 2:
            continue
        target = je["members"][0]
        key = f"{target}-dr$".lower()
        if key in seen:
            continue
        seen.add(key)
        recs.append({
            "type": "decoy_host",
            "near_jewel": target,
            "suggested_key": key,
            "rationale": f"« {je['label']} » atteignable en {je['min_hops']} saut(s) depuis "
                         f"{je['reachable_from']} pied(s)-à-terre : un hôte-leurre adjacent "
                         f"capte la reconnaissance latérale avant le joyau réel.",
            "already_covered": key in existing_keys,
        })
    return recs

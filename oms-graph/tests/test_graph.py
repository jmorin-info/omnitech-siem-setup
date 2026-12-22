"""Tests de la logique du jumeau d'attaque (données synthétiques, pas d'OpenSearch)."""
from oms_graph import graph, opensearch


def test_is_machine_acct():
    # Exclut les comptes machine (bare $ ET suffixe $@DOMAINE) ; garde les humains.
    assert opensearch._is_machine_acct("BX-AD-01-IT-VM$") is True
    assert opensearch._is_machine_acct("BX-DEV-JTH-LT$@OMNITECH.SECURITY") is True
    assert opensearch._is_machine_acct("adm-jmorin@OMNITECH.SECURITY") is False
    assert opensearch._is_machine_acct("hlarney") is False

CFG = {
    "graph": {"session_logon_types": ["2"], "ubiquitous_admin_hosts": 3, "max_path_hops": 6},
    "system_accounts": ["SYSTEM"],
    "classes": {
        "privileged": {"prefixes": ["adm-"], "exact": ["administrateur"]},
        "management": {"prefixes": ["svc_"], "exact": ["ninjaone"]},
    },
    "crown_jewels": [{"match": "bx-ad-01", "label": "DC1"}],
    "footholds": ["bx-dev-"],
    "output": {"top": 12, "decoy_registry": "/nonexistent.csv",
               "artifact": "/tmp/x.json", "push_threshold_hops": 3},
}


def test_classify():
    assert graph.classify("adm-jmorin", CFG) == "privileged"
    assert graph.classify("ninjaone", CFG) == "management"
    assert graph.classify("jmorin", CFG) == "user"


def test_path_foothold_to_jewel():
    # bob a une session sur le poste dev ; bob est admin de DC1 -> chemin en 2 sauts.
    sessions = [("bob", "bx-dev-pc1", 5)]
    admins = [("bob", "bx-ad-01-it-vm", 9)]
    g = graph.build(sessions, admins, CFG)
    a = graph.analyze(g)
    assert a["stats"]["jewels"] == 1
    assert a["stats"]["footholds"] == 1
    assert a["jewel_exposure"], "le joyau doit être atteignable depuis le foothold"
    je = a["jewel_exposure"][0]
    assert je["label"] == "DC1"
    assert je["min_hops"] == 2          # foothold -> bob -> DC1
    # bob est un chokepoint (sur le chemin).
    assert any(cp["entity"] == "bob" for cp in a["chokepoints"])


def test_ubiquitous_management_excluded_from_paths():
    # ninjaone (management) admin de 4 hôtes (> seuil 3) -> sorti des chemins latéraux.
    sessions = [("ninjaone", "bx-dev-pc1", 1)]
    admins = [("ninjaone", f"h{i}", 1) for i in range(4)] + [("ninjaone", "bx-ad-01-it-vm", 1)]
    g = graph.build(sessions, admins, CFG)
    a = graph.analyze(g)
    assert a["single_points_of_failure"], "ninjaone doit être un point unique catastrophique"
    assert a["single_points_of_failure"][0]["account"] == "ninjaone"
    # Comme ses arêtes admin sont exclues, le joyau n'est PAS atteignable via lui.
    assert a["jewel_exposure"] == []


def test_no_path_when_disconnected():
    sessions = [("alice", "bx-dev-pc1", 1)]
    admins = [("carol", "bx-ad-01-it-vm", 1)]   # carol ≠ alice : pas de pont
    g = graph.build(sessions, admins, CFG)
    a = graph.analyze(g)
    assert a["jewel_exposure"] == []


def test_decoy_reco_marks_existing():
    sessions = [("bob", "bx-dev-pc1", 5)]
    admins = [("bob", "bx-ad-01-it-vm", 9)]
    g = graph.build(sessions, admins, CFG)
    a = graph.analyze(g)
    recos = graph.recommend_decoys(g, a, existing_keys={"bx-ad-01-it-vm-dr$"})
    # le joyau atteignable en 2 sauts -> reco decoy_host près du joyau, marquée couverte
    host_recos = [r for r in recos if r["type"] == "decoy_host"]
    assert host_recos and host_recos[0]["already_covered"] is True


CFG2 = {
    **CFG,
    "crown_jewels": [
        {"match": "bx-ad-01", "label": "DC", "tier": 0},
        {"match": "bx-ad02", "label": "DC", "tier": 0},
        {"match": "bx-files", "label": "Fichiers", "tier": 1},
        {"match": "bx-veeam", "label": "Veeam", "tier": 0},
    ],
    "footholds": ["bx-dev-", "iv-tech-"],
    "output": {**CFG["output"], "routes": 10},
}


def _lab():
    # adm-x (admin DC + Fichiers) ouvre une session sur 3 postes : violation de tiering.
    # dev1 -> carl (admin de relais) -> relais -> adm-y (admin Veeam) : chemin en 4 sauts.
    sessions = [("OMNI\\ADM-X", "iv-tech-a.omni.local", 1), ("adm-x@OMNI.LOCAL", "iv-tech-b", 1),
                ("adm-x", "bx-dev-c", 1), ("carl", "bx-dev-d", 1), ("adm-y", "bx-relais", 1),
                ("adm-x", "bx-ad-01-it-vm", 1)]
    admins = [("adm-x", "bx-ad-01-it-vm", 1), ("adm-x", "bx-ad02-it-vm", 1),
              ("adm-x", "bx-files-it-vm", 1), ("carl", "bx-relais", 1),
              ("adm-y", "bx-veeam-1", 1), ("adm-y", "bx-veeam-2", 1)]
    g = graph.build(sessions, admins, CFG2)
    return g, graph.analyze(g)


def test_names_normalized():
    g, _a = _lab()
    assert "A:adm-x" in g.accounts and len([a for a in g.accounts if "adm-x" in a]) == 1
    assert "H:iv-tech-a" in g.hosts


def test_jewel_is_terminus_not_chokepoint():
    _g, a = _lab()
    assert all(cp["entity"] not in ("bx-ad-01-it-vm", "bx-ad02-it-vm") for cp in a["chokepoints"])


def test_every_jewel_group_has_a_route():
    _g, a = _lab()
    assert {lbl for r in a["routes"] for lbl in r["labels"]} == {"DC", "Fichiers", "Veeam"}
    veeam = [r for r in a["routes"] if "Veeam" in r["labels"]][0]
    assert veeam["hops"] == 4 and veeam["via"] == ["carl", "bx-relais", "adm-y"]
    # une seule route pour adm-x, qui mène aux deux cibles (pas de doublon par joyau)
    dc = [r for r in a["routes"] if "DC" in r["labels"]]
    assert len(dc) == 1 and dc[0]["labels"] == ["DC", "Fichiers"]
    assert dc[0]["footholds_count"] == 3 and dc[0]["via"] == ["adm-x"]
    assert len(a["attack_paths"]) == 3      # un exemple par (route, cible)


def test_tier_violation_reported():
    _g, a = _lab()
    v = {x["account"]: x for x in a["tier_violations"]}
    assert "adm-x" in v and v["adm-x"]["footholds_count"] == 3
    assert "DC" in v["adm-x"]["admin_of"]
    assert "adm-y" in v                        # session sur un hôte relais hors Tier 0
    assert a["stats"]["footholds_reaching_tier0"] == 4


def test_path_graph_is_layered():
    _g, a = _lab()
    pg = a["path_graph"]
    ids = {n["id"]: n for n in pg["nodes"]}
    assert ids["F:adm-x"]["kind"] == "footholds" and ids["F:adm-x"]["name"] == "3 postes"
    assert ids["J:DC"]["col"] == pg["columns"] - 1 and ids["J:DC"]["tier"] == 0
    assert all(e["source"] in ids and e["target"] in ids for e in pg["edges"])
    assert {e["kind"] for e in pg["edges"]} == {"session", "admin"}


def test_decoy_names_unique_and_not_on_jewels():
    g, a = _lab()
    recos = graph.recommend_decoys(g, a, existing_keys=set())
    keys = [r["suggested_key"] for r in recos]
    assert len(keys) == len(set(keys))
    jewel_names = {n[2:] for n in g.jewels}
    assert all(r.get("place_on_host") not in jewel_names for r in recos)
    assert any(r["suggested_key"] == "svc-relais-bkp" for r in recos)

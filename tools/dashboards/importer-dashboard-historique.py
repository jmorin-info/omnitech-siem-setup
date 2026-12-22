"""Convertit le dashboard historique OMNI - SOC (vue Graylog exportée) en pages du catalogue socle.

Usage : python3 importer.py omni-soc.json streams.json pages.json fields.json
"""
import json
import re
import sys

STREAM_CAP = {"OMNI - FortiGate": "fortigate", "OMNI - Windows Security": "windows_security", "OMNI - Sysmon": "sysmon",
              "OMNI - M365": "m365", "OMNI - Windows autres": "windows", "OMNI - Interne SIEM": "interne_siem",
              "All events": "detections", "OMNI - vSphere": "vsphere", "OMNI - BunkerWeb": "bunkerweb", "OMNI - ESET": "eset",
              "OMNI - Aruba": "aruba", "OMNI - Linux": "linux", "OMNI - FortiClient EMS": "fortiems"}
SERIES = re.compile(r"(count)\(\)|(card|latest|max|min|avg|sum)\(([A-Za-z_][A-Za-z0-9_.]*)\)")
# Réparations : widgets trop lourds (délai dépassé quand l'onglet s'exécute en entier)
REPAIRS = {("Hunting", "Nouveaux hôtes - 1re apparition récente (30j)"): {"range": 604800, "title": "Nouveaux hôtes - 1re apparition récente (7 j)"},
           ("Direction", "Matrice ATT&CK — détections par tactique (30j)"): {"range": 604800, "title": "Matrice ATT&CK — détections par tactique (7 j)"}}
PAGE_RANGE = {"Investigation": 3600}

view_doc, streams_doc, out_pages, out_fields = sys.argv[1:5]
d = json.load(open(view_doc)); view, search = d["view"], d["search"]
sname = {s["id"]: s["title"] for s in json.load(open(streams_doc))}
pages, fields_by_cap, warnings = [], {}, []


def field_names(query):
    text = re.sub(r'"(?:[^"\\]|\\.)*"', '""', query or "")
    found = set(re.findall(r"_exists_:([A-Za-z_][A-Za-z0-9_]*)", text))
    found |= {n for n in re.findall(r"(?<![\w.\\])([A-Za-z_][A-Za-z0-9_]*):", text) if n != "_exists_"}
    return found


for q in search["queries"]:
    st = view["state"][q["id"]]
    tab = st["titles"]["tab"]["title"]
    titles = [sname[f["id"]] for f in (q.get("filter") or {}).get("filters", []) or [] if f.get("id") in sname]
    caps = list(dict.fromkeys(STREAM_CAP[t] for t in titles if t in STREAM_CAP))
    if not caps:
        warnings.append(f"onglet sans source connue ignoré : {tab}")
        continue
    stypes = {t["id"]: t for t in q["search_types"]}
    widgets = []
    order = sorted(st["widgets"], key=lambda w: (st["positions"].get(w["id"], {}).get("row", 99), st["positions"].get(w["id"], {}).get("col", 99)))
    for w in order:
        title = st["titles"]["widget"].get(w["id"], "Widget")
        t = stypes.get((st["widget_mapping"].get(w["id"]) or [None])[0], {})
        query = (t.get("query") or w.get("query") or {}).get("query_string", "") or ""
        if "$" in query:
            warnings.append(f"paramètre dans la requête : {tab} / {title}")
        pos = st["positions"].get(w["id"], {"col": 1, "row": 1, "width": 6, "height": 4})
        item = {"title": title, "pos": [pos["col"], pos["row"], pos["width"], pos["height"]]}
        tr = t.get("timerange") or w.get("timerange")
        if tr and tr.get("type") == "relative" and tr.get("range"):
            item["range"] = tr["range"]
        if query:
            item["query"] = query
        if w.get("description"):
            item["description"] = w["description"]
        if w["type"].lower() == "messages":   # Graylog stores "MESSAGES" in saved views
            item["type"] = "messages"
            item["fields"] = w.get("config", {}).get("fields") or ["timestamp", "source", "message"]
        else:
            cfg = w.get("config", {})
            rows, cols = cfg.get("row_pivots", []), cfg.get("column_pivots", [])
            if rows and rows[0].get("type") == "time":
                item["type"] = "timeline"
            elif rows:
                item["type"] = "terms"
                item["field"] = rows[0]["fields"][0]
                item["limit"] = (rows[0].get("config") or {}).get("limit", 15)
                if len(rows) > 1 and rows[1].get("type") == "values":
                    item["field2"] = rows[1]["fields"][0]
                    item["limit2"] = (rows[1].get("config") or {}).get("limit", 5)
            else:
                item["type"] = "count"
            if cols:
                if cols[0].get("type") == "time":
                    item["split_time"] = True
                else:
                    item["split"] = cols[0]["fields"][0]
                    item["split_limit"] = (cols[0].get("config") or {}).get("limit", 5)
            series = [s.get("function") for s in cfg.get("series", []) if SERIES.fullmatch(s.get("function") or "")]
            if not series:
                series = ["count()"]
            if series != ["count()"]:
                item["series"] = series
            item["viz"] = cfg.get("visualization") or None
            if not item["viz"]:
                item.pop("viz")
        item.update(REPAIRS.get((tab, title), {}))
        widgets.append(item)
        used = field_names(query) | {item.get(k) for k in ("field", "field2", "split") if item.get(k)} | set(item.get("fields", []))
        used |= {m.group(3) for s in item.get("series", []) for m in [SERIES.fullmatch(s)] if m and m.group(3)}
        primary = next((c for c in caps if c != "detections"), caps[0])
        for u in used:
            if not u or u == "timestamp":
                continue
            # champ préfixé par une source de l'onglet (m365_, aruba_, eset_…) : rattaché à cette source
            owner = next((c for c in caps if u.startswith(c.split("_")[0] + "_")), None)
            if owner is None and u.startswith(("event_definition", "priority")) and "detections" in caps:
                owner = "detections"
            fields_by_cap.setdefault(owner or primary, set()).add(u)
    page = {"title": tab, "requires": caps, "stream_titles": titles, "keep_positions": True, "widgets": widgets}
    if PAGE_RANGE.get(tab) or (q.get("timerange") or {}).get("range"):
        page["range"] = PAGE_RANGE.get(tab) or q["timerange"]["range"]
    if q.get("query", {}).get("query_string"):
        for item in widgets:
            item["query"] = " AND ".join(f"({x})" for x in (q["query"]["query_string"], item.get("query", "")) if x)
            fields_by_cap.setdefault(caps[0], set()).update(field_names(q["query"]["query_string"]))
    used_all = set()
    for item in widgets:
        used_all |= field_names(item.get("query", "")) | {item.get(k) for k in ("field", "field2", "split") if item.get(k)}
        used_all |= set(item.get("fields", []))
        used_all |= {m.group(3) for s in item.get("series", []) for m in [SERIES.fullmatch(s)] if m and m.group(3)}
    page["fields"] = sorted(f for f in used_all if f and f != "timestamp")
    pages.append(page)

json.dump(pages, open(out_pages, "w"), indent=1, ensure_ascii=False)
json.dump({k: sorted(v) for k, v in fields_by_cap.items()}, open(out_fields, "w"), indent=1, ensure_ascii=False)
print("onglets", len(pages), "widgets", sum(len(p["widgets"]) for p in pages))
for w in warnings:
    print("AVERTISSEMENT", w)

"""Site-aware SOC dashboards: catalog of sources, offline contract, filtering and deployment.

The catalog (integrations/sources.json and integrations/socle/dashboards.json) declares
which source or SOC feature every page and widget depends on. A site enables sources in
the ``site`` key of /etc/omni-siem/integrations.json; nothing that depends on a disabled
source is published, so a dashboard never shows an empty widget for data the site does
not collect, nor a widget silently widened to every stream.
"""
from __future__ import annotations

import json
from pathlib import Path
import re

from .core import (CATALOG, GRAYLOG_FIELDS, WIDGET_TYPES, _pivot, load_module, palette_chart_colours, palette_highlighting,
                   produced_fields, query_fields, stable_id)
from .client import _keep_visible_copy, _new_object_id, execute_tab, view_titles

SOURCES_FILE = CATALOG / "sources.json"
SOCLE_FILE = CATALOG / "socle" / "dashboards.json"
MIGRATION_FILE = CATALOG / "socle" / "dashboards-v2-migration.json"
EVENTS_STREAM = "000000000000000000000002"   # Graylog "All events" stream (fixed identifier)
SYSTEM_STREAM = "000000000000000000000003"   # Graylog "All system events" stream (fixed identifier)
SOCLE_TYPES = WIDGET_TYPES - {"map"}
SERIES = re.compile(r"(count)\(\)|(card|latest|max|min|avg|sum)\(([A-Za-z_][A-Za-z0-9_.]*)\)")
SCOPES = {"sources", "all", "events", "system"}
FATES = {"carried", "merged", "retired"}
VISUALIZATIONS = {"numeric", "table", "bar", "line", "area", "pie", "heatmap", "scatter", "map"}
OBJECT_ID = re.compile(r"[a-f0-9]{24}")
IDENT = re.compile(r"[a-z][a-z0-9_]{0,63}")
# Fenêtre annoncée dans un titre : « (24 h) », « (7 j, détail) », « (dernier message, 24 h) » ; « >26 h » est un seuil.
TITLE_RANGE = re.compile(r"(?<![<>\d])(\d+) (h|j)\b")
UNITS = {"h": 3600, "j": 86400}
DEFAULT_RANGE = 86400
TRENDS = {"lower", "higher", "neutral"}   # sens favorable de la tendance (trend_preference Graylog)
SLOW_TAB_SECONDS = 20      # au-delà, soc-check signale l'onglet comme lent (OpenSearch abandonne à 60 s)


def title_ranges(title):
    """Time windows (seconds) announced between parentheses in a widget title."""
    found = []
    for group in re.findall(r"\(([^()]*)\)", title):
        found += [int(number) * UNITS[unit] for number, unit in TITLE_RANGE.findall(group)]
    return found


def effective_range(page, widget):
    return widget.get("range") or page.get("range") or DEFAULT_RANGE


def load_capabilities(path=SOURCES_FILE):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise ValueError("Unsupported sources catalog schema")
    if set(data["sources"]) & set(data["features"]):
        raise ValueError("A capability cannot be both a source and a feature")
    for key in list(data["sources"]) + list(data["features"]):
        if not IDENT.fullmatch(key):
            raise ValueError("Invalid capability identifier: " + key)
    known = set(data["sources"]) | set(data["features"])
    for page, spec in data["console_pages"].items():
        if set(spec.get("requires_any", [])) - known or set(spec.get("notice_unless_any", [])) - known:
            raise ValueError("Console page requires an unknown capability: " + page)
        if spec.get("notice_unless_any") and not spec.get("notice"):
            raise ValueError("Console page notice text missing: " + page)
    for kpi, needs in data.get("kpis", {}).items():
        if set(needs) - known:
            raise ValueError("KPI requires an unknown capability: " + kpi)
    return data


def load_socle(path=SOCLE_FILE):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("schema_version") != 1 or data.get("id") != "socle" or type(data.get("revision")) is not int:
        raise ValueError("Unsupported socle dashboards catalog")
    keys = [spec["key"] for spec in data["dashboards"]]
    if len(keys) != len(set(keys)) or any(not re.fullmatch(r"[a-z][a-z0-9-]*", key) for key in keys):
        raise ValueError("Socle dashboards need unique lowercase keys")
    # Une page {"include": clé, "title": titre} reprend la page de même titre d'un autre dashboard du catalogue ;
    # "as" la renomme dans le dashboard qui l'inclut (même contenu, intitulé propre à son parcours).
    specs = {spec["key"]: spec for spec in data["dashboards"]}
    for spec in data["dashboards"]:
        pages = []
        for page in spec["pages"]:
            if "include" in page:
                source = specs.get(page["include"])
                found = [p for p in (source or {}).get("pages", []) if p["title"] == page["title"] and "include" not in p]
                if len(found) != 1:
                    raise ValueError("Included socle page not found: " + str(page.get("include")) + " / " + str(page.get("title")))
                page = dict(found[0], title=page.get("as", found[0]["title"]))
            pages.append(page)
        titles = [p["title"] for p in pages]
        if len(titles) != len(set(titles)):
            raise ValueError("Duplicate page titles in socle dashboard " + spec["key"])
        spec["pages"] = pages
    return data


def source_fields(capabilities, capability):
    """Fields a source (or SOC feature) can write, used by the offline contract."""
    spec = capabilities["sources"].get(capability) or capabilities["features"].get(capability)
    fields = set(capabilities.get("common_fields", [])) | set(spec.get("fields", []))
    if spec.get("integration"):
        fields |= produced_fields(load_module(spec["integration"]))
    return fields, tuple(spec.get("field_prefixes", []))


def widget_series(widget):
    series = widget.get("series", ["count()"])
    parsed = []
    for item in series:
        match = SERIES.fullmatch(item)
        if not match:
            raise ValueError("Unsupported widget series: " + str(item))
        parsed.append((item, match.group(1) or match.group(2), match.group(3)))
    return parsed


def widget_used_fields(widget):
    fields = query_fields(widget.get("query", ""))
    fields |= {widget[key] for key in ("field", "field2", "split") if widget.get(key)}
    fields |= set(widget.get("fields", []))
    fields |= {field for _, _, field in widget_series(widget) if field}
    return fields - {"timestamp"}


def _requires(page, widget):
    return widget.get("requires", page.get("requires", []))


def check_socle(capabilities, socle):
    """Offline contract: known capabilities, known types, fields produced by the required sources."""
    known = set(capabilities["sources"]) | set(capabilities["features"])
    # Champs rares (détections, threat intel) : une agrégation sans requête sélective parcourt tous les messages.
    sparse_fields = {"alert_tag"}.union(*(set(spec.get("fields", [])) for spec in capabilities["features"].values()))
    problems = []
    for spec in socle["dashboards"]:
        for page in spec["pages"]:
            if set(page.get("requires", [])) - known:
                problems.append((spec["title"], page["title"], "page requires unknown capability"))
            for widget in page["widgets"]:
                where = (spec["title"], page["title"] + " / " + widget["title"])
                needs = _requires(page, widget)
                scope = widget.get("scope", "sources")
                if widget["type"] not in SOCLE_TYPES:
                    problems.append(where + ("unknown widget type " + str(widget["type"]),))
                    continue
                if scope not in SCOPES:
                    problems.append(where + ("unknown scope " + scope,))
                if set(needs) - known:
                    problems.append(where + ("unknown capability " + ", ".join(sorted(set(needs) - known)),))
                    continue
                if scope != "all" and not needs:
                    problems.append(where + ("widget scoped to sources must declare requires",))
                if widget["type"] in ("terms",) and not widget.get("field"):
                    problems.append(where + ("terms widget without field",))
                if len(widget.get("pos", [])) != 4:
                    problems.append(where + ("pos must be [col, row, width, height]",))
                if widget.get("viz") and widget["viz"] not in VISUALIZATIONS:
                    problems.append(where + ("unknown visualization " + str(widget["viz"]),))
                titles = widget.get("stream_titles", page.get("stream_titles"))
                if titles is not None and (not isinstance(titles, list) or not titles):
                    problems.append(where + ("stream_titles must list stream titles",))
                try:
                    used = widget_used_fields(widget)
                except ValueError as exc:
                    problems.append(where + (str(exc),))
                    continue
                allowed, prefixes = set(GRAYLOG_FIELDS) | {"event_source"}, ()
                if scope == "all" and not needs:
                    allowed |= {"host"}
                for capability in needs:
                    fields, more = source_fields(capabilities, capability)
                    allowed |= fields
                    prefixes += more
                if page.get("stream_titles"):
                    # Onglet repris d'un dashboard historique : champs relevés sur ses streams, déclarés par la page.
                    allowed |= set(page.get("fields", []))
                for field in sorted(used - allowed):
                    if not (prefixes and field.startswith(prefixes)):
                        problems.append(where + ("field never produced by its required sources: " + field,))
                if widget.get("sort_by") and widget["sort_by"] not in [name for name, _, _ in widget_series(widget)]:
                    problems.append(where + ("sort_by must name one of the widget series",))
                if widget.get("trend") and (widget["trend"] not in TRENDS or widget["type"] != "count"
                                            or widget.get("viz", "numeric") != "numeric"):
                    problems.append(where + ("trend is for single numbers: lower, higher or neutral",))
                if widget.get("sort_dir", "desc") not in ("asc", "desc"):
                    problems.append(where + ("sort_dir must be asc or desc",))
                for announced in title_ranges(widget["title"]):
                    if announced != effective_range(page, widget):
                        problems.append(where + ("title announces %d s but the widget covers %d s"
                                                 % (announced, effective_range(page, widget)),))
                sparse = sorted({widget.get("field"), widget.get("split")} & sparse_fields)
                # Le flux des alertes Graylog (scope events) ne contient que des événements : pas de champ rare.
                if widget["type"] in ("terms", "timeline") and sparse and not widget.get("query") and scope != "events":
                    problems.append(where + ("aggregation on a sparse field without a selective query (add _exists_:"
                                             + sparse[0] + ")",))
    return problems


# ----------------------------------------------------------------- migration table (historic widgets -> consolidated set)
def load_migration(path=MIGRATION_FILE):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("schema_version") != 1 or not isinstance(data.get("rows"), list):
        raise ValueError("Unsupported dashboards migration table")
    return data


def _measure(page, widget):
    """What a widget measures, whatever its title: used to prove that a widget was carried over unchanged."""
    query = re.sub(r"[()\s]+", "", widget.get("query", "")).lower()
    series = [] if widget["type"] == "messages" else sorted(widget.get("series", ["count()"]))
    return (widget["type"] == "messages", widget["type"] == "timeline", "" if query == "*" else query, widget.get("field"), widget.get("field2"),
            widget.get("split"), bool(widget.get("split_time")), series, effective_range(page, widget))


def check_migration(socle, migration):
    """Offline proof that nothing is lost: every widget of the historic dashboards has one row saying where it went.

    A row is carried (same measure, one target), merged (targets and a note) or retired (a note saying why). Rows of the
    catalog dashboards are checked against the catalog; rows of the views that only exist in Graylog are checked against
    the widget count recorded when the views were read (plan_socle compares them with the live views, GET only)."""
    specs = {spec["key"]: spec for spec in socle["dashboards"]}
    new = {(spec["key"], page["title"], widget["title"]): (page, widget)
           for spec in socle["dashboards"] if "replaces" in spec for page in spec["pages"] for widget in page["widgets"]}
    problems, seen, holders = [], {}, {}
    for row in migration["rows"]:
        where = " / ".join(str(row.get(k)) for k in ("from", "tab", "widget"))
        identity = (row.get("from"), row.get("tab"), row.get("widget"), row.get("occurrence", 1))
        if identity in seen:
            problems.append(where + ": listed twice")
        seen[identity] = row
        fate, targets = row.get("fate"), [(t.get("dashboard"), t.get("tab"), t.get("widget")) for t in row.get("to", [])]
        if fate not in FATES:
            problems.append(where + ": unknown fate " + str(fate))
            continue
        for target in targets:
            if target not in new:
                problems.append(where + ": target not in the consolidated set: " + " / ".join(map(str, target)))
        targets = [t for t in targets if t in new]
        if fate == "retired" and (row.get("to") or not row.get("note")):
            problems.append(where + ": a retired widget has no target and says why")
        if fate == "merged" and (not targets or not row.get("note")):
            problems.append(where + ": a merged widget names its targets and says how to read them")
        if fate == "carried" and len(row.get("to", [])) != 1:
            problems.append(where + ": a carried widget has exactly one target")
        if row.get("window") == "tab" and any(new[t][1].get("range") for t in targets):
            problems.append(where + ": window=tab needs targets that follow the time selector of their tab")
        holders.setdefault(row.get("from"), set()).update(t[0] for t in targets)
        if fate == "carried" and targets and row.get("from") in migration.get("catalog", []):
            source = specs.get(row["from"], {"pages": []})
            found = [(p, w) for p in source["pages"] if p["title"] == row["tab"] for w in p["widgets"] if w["title"] == row["widget"]]
            if found and _measure(*found[0]) != _measure(*new[targets[0]]):
                problems.append(where + ": carried but the target measures something else")
    for key in migration.get("catalog", []):
        if key not in specs:
            problems.append(key + ": unknown catalog dashboard")
            continue
        widgets = {(page["title"], widget["title"]) for page in specs[key]["pages"] for widget in page["widgets"]}
        listed = {(tab, widget) for source, tab, widget, _ in seen if source == key}
        problems += ["%s / %s / %s: historic widget without a row" % ((key,) + item) for item in sorted(widgets - listed)]
        problems += ["%s / %s / %s: row for a widget that no longer exists" % ((key,) + item) for item in sorted(listed - widgets)]
        # covers: the dashboards that hold the widgets of a historic dashboard, declared only when nothing of it was retired.
        declared = {spec["key"] for spec in socle["dashboards"] if key in spec.get("covers", [])}
        retired = [row for row in migration["rows"] if row.get("from") == key and row.get("fate") == "retired"]
        if declared and retired:
            problems.append("%s: declared as covered while %d of its widgets are retired" % (key, len(retired)))
        if declared and declared != holders.get(key, set()):
            problems.append("%s: covers says %s, the table says %s" % (key, sorted(declared), sorted(holders.get(key, set()))))
        if not declared and not retired:
            problems.append(key + ": fully carried but no dashboard declares that it covers it")
    replaced = {old: spec["key"] for spec in socle["dashboards"] for old in spec.get("replaces", [])}
    for title, view in migration.get("views", {}).items():
        count = sum(1 for source, _, _, _ in seen if source == title)
        if count != view.get("widgets"):
            problems.append("%s: %d rows for %s widgets" % (title, count, view.get("widgets")))
        if replaced.get(title) != view.get("replaced_by"):
            problems.append(title + ": replaced_by does not match the catalog")
    problems += [title + ": replaced view without rows" for title in sorted(set(replaced) - set(migration.get("views", {})))]
    known = set(migration.get("catalog", [])) | set(migration.get("views", {}))
    problems += [str(source) + ": rows from an undeclared source" for source in sorted({str(i[0]) for i in seen} - known)]
    return problems


def migrated_widgets(migration, socle, title):
    """(tab, widget) pairs the table knows for a Graylog view title (its own rows, or those of the catalog dashboards so titled)."""
    sources = {title} | {spec["key"] for spec in socle["dashboards"] if spec["title"] == title}
    return {(row["tab"], row["widget"]) for row in migration["rows"] if row["from"] in sources}


def validate_socle():
    capabilities, socle = load_capabilities(), load_socle()
    problems = check_socle(capabilities, socle)
    if problems:
        raise ValueError("socle dashboards: " + "; ".join(" / ".join(item) for item in problems))
    lost = check_migration(socle, load_migration())
    if lost:
        raise ValueError("dashboards migration table: " + "; ".join(lost[:20]) + (" (+%d)" % (len(lost) - 20) if len(lost) > 20 else ""))
    widgets = sum(len(page["widgets"]) for spec in socle["dashboards"] for page in spec["pages"])
    return {"id": "socle", "revision": socle["revision"], "dashboards": len(socle["dashboards"]), "widgets": widgets,
            "sources": len(capabilities["sources"]), "features": len(capabilities["features"]),
            "console_pages": len(capabilities["console_pages"])}


# ----------------------------------------------------------------- site profile
def load_site_profile(path, capabilities=None):
    """Enabled capabilities of a site. Without a ``site`` key every capability stays enabled (legacy)."""
    capabilities = capabilities or load_capabilities()
    data = json.loads(Path(path).read_text(encoding="utf-8")) if Path(path).exists() else {"schema_version": 1}
    if data.get("schema_version") != 1:
        raise ValueError("Unsupported site configuration schema")
    site = data.get("site")
    every = set(capabilities["sources"]) | set(capabilities["features"])
    if site is None:
        return {"legacy": True, "enabled": every, "sources": sorted(capabilities["sources"]),
                "features": sorted(capabilities["features"]), "dashboards": {}, "inputs": {}, "location": None,
                "publish": [], "retired": []}
    if not isinstance(site, dict):
        raise ValueError("site must be an object")
    sources, features = site.get("sources", []), site.get("features", [])
    if not isinstance(sources, list) or set(sources) - set(capabilities["sources"]):
        raise ValueError("site.sources lists unknown sources: " + ", ".join(sorted(set(sources) - set(capabilities["sources"]))))
    if not isinstance(features, list) or set(features) - set(capabilities["features"]):
        raise ValueError("site.features lists unknown features: " + ", ".join(sorted(set(features) - set(capabilities["features"]))))
    bindings = site.get("dashboards", {})
    if not isinstance(bindings, dict) or any(not OBJECT_ID.fullmatch(str(v)) for v in bindings.values()):
        raise ValueError("site.dashboards must map socle keys to Graylog view IDs")
    # 24/12/2026 (demande jmorin) : publier un tableau optionnel sans lier de vue existante, et mettre de côté les anciens.
    lists = {name: site.get(name, []) for name in ("publish_dashboards", "retired_dashboards")}
    for name, value in lists.items():
        if not isinstance(value, list) or any(not isinstance(key, str) or not re.fullmatch(r"[a-z][a-z0-9-]*", key) for key in value):
            raise ValueError("site.%s must list socle dashboard keys" % name)
    if set(lists["retired_dashboards"]) & (set(lists["publish_dashboards"]) | set(bindings)):
        raise ValueError("site.retired_dashboards cannot list a dashboard that the site publishes or binds")
    inputs = site.get("inputs", {})
    if not isinstance(inputs, dict) or any(not OBJECT_ID.fullmatch(str(k)) or not isinstance(v, str) or len(v) > 80
                                           for k, v in inputs.items()):
        raise ValueError("site.inputs must map Graylog input IDs to short labels")
    location = site.get("location")
    if location is not None and (not isinstance(location, dict)
                                 or not all(isinstance(location.get(k), (int, float)) and not isinstance(location.get(k), bool)
                                            for k in ("lat", "lng"))
                                 or not -90 <= location["lat"] <= 90 or not -180 <= location["lng"] <= 180
                                 or not isinstance(location.get("label", ""), str) or len(location.get("label", "")) > 80):
        raise ValueError("site.location must be {lat, lng, label}")
    # A source normalized by an integration module is enabled with it.
    enabled = set(sources) | set(features)
    for key, spec in capabilities["sources"].items():
        if (spec.get("integration") and spec["integration"] in data.get("integrations", {})) or \
                (spec.get("module") and spec["module"] in (site.get("modules") or [])):
            enabled.add(key)
    return {"legacy": False, "enabled": enabled, "sources": sorted(enabled & set(capabilities["sources"])),
            "features": sorted(enabled & set(capabilities["features"])), "dashboards": bindings, "inputs": inputs,
            "location": location, "publish": list(lists["publish_dashboards"]), "retired": list(lists["retired_dashboards"])}


def select_pages(spec, enabled):
    """Pages and widgets kept for a site (input order preserved)."""
    pages = []
    for page in spec["pages"]:
        if page.get("requires") and not set(page["requires"]) & enabled:
            continue
        widgets = [w for w in page["widgets"] if not _requires(page, w) or set(_requires(page, w)) & enabled]
        if widgets:
            pages.append(dict(page, widgets=widgets))
    return pages


def _layout(widgets):
    """Shelf packing on a 12-column grid: removed widgets leave no hole."""
    col, row, height, out = 1, 1, 0, []
    for widget in widgets:
        width, wheight = widget["pos"][2], widget["pos"][3]
        if col + width - 1 > 12:
            col, row, height = 1, row + height, 0
        out.append((col, row, width, wheight))
        col += width
        height = max(height, wheight)
    return out


def resolve_scope(capabilities, page, widget, enabled, stream_ids):
    """(streams, extra query) of a widget on a site; None when nothing on the site can feed it."""
    scope = widget.get("scope", "sources")
    if scope == "all":
        return [], ""
    if scope == "events":
        return [EVENTS_STREAM], ""
    if scope == "system":
        return [SYSTEM_STREAM], ""
    titles = widget.get("stream_titles", page.get("stream_titles"))
    if titles:
        # Page reprise d'un dashboard historique : ses streams, limités à ceux qui existent sur le site.
        streams = [stream_ids[t] for t in titles if t in stream_ids]
        return (streams, "") if streams else None
    needs =[c for c in _requires(page, widget) if c in enabled and c in capabilities["sources"]]
    streams, values = [], []
    for capability in needs:
        spec = capabilities["sources"][capability]
        found = [stream_ids[t] for t in spec.get("streams", []) if t in stream_ids]
        if found:
            streams += [s for s in found if s not in streams]
        else:
            values += spec.get("event_source", [])
    if values:
        # A source without its own stream on this site: every stream, narrowed by event_source.
        return [], "event_source:(" + " OR ".join(sorted(set(values))) + ")"
    if not streams:
        return None
    return streams, ""


def build_socle_dashboard(capabilities, socle, spec, enabled, stream_ids):
    """Native Graylog 7.2 search and view (API format) for one socle dashboard on one site."""
    slug, key = "socle", spec["key"]
    queries, states, kept = [], {}, []
    for page in select_pages(spec, enabled):
        page_number = next(i for i, original in enumerate(spec["pages"]) if original["title"] == page["title"])
        query_id = stable_id(slug, f"catalog:{key}:{page_number}:query")
        widgets, searches, positions, mapping, titles, placed = [], [], {}, {}, {}, []
        for item in page["widgets"]:
            scope = resolve_scope(capabilities, page, item, enabled, stream_ids)
            if scope is None:
                continue
            placed.append((item, scope))
        layout = ([tuple(p[0]["pos"]) for p in placed] if page.get("keep_positions")
                  else _layout([p[0] for p in placed]))
        for (item, (streams, extra)), (col, row, width, height) in zip(placed, layout):
            number = next(i for i, original in enumerate(spec["pages"][page_number]["widgets"]) if original["title"] == item["title"])
            wid = stable_id(slug, f"catalog:{key}:{page_number}:{number}:widget")
            sid = stable_id(slug, f"catalog:{key}:{page_number}:{number}:search")
            text = " AND ".join(f"({q})" for q in (extra, item.get("query", "")) if q)
            query = {"type": "elasticsearch", "query_string": text}
            timerange = {"type": "relative", "range": item["range"]} if item.get("range") else None
            common = {"query": query, "streams": streams, "filter": None, "filters": [], "timerange": timerange}
            described = {"description": item["description"]} if item.get("description") else {}
            if item["type"] == "messages":
                fields = list(dict.fromkeys(item.get("fields", ["timestamp", "source", "message"])))
                widgets.append({"id": wid, "type": "messages", **common, **described,
                                "config": {"fields": fields,
                                           "show_message_row": item.get("show_message_row", "message" not in fields),
                                           "decorators": [], "sort": []}})
                searches.append({"id": sid, "type": "messages", "name": "messages", **common,
                                 "limit": item.get("limit", 50), "offset": 0,
                                 "sort": [{"field": "timestamp", "order": "DESC"}], "decorators": []})
            else:
                rows, row_groups, cols, col_groups = [], [], [], []
                visualization = item.get("viz") or {"count": "numeric", "terms": "table", "timeline": "bar"}[item["type"]]
                time_pivot = ({"type": "time", "fields": ["timestamp"], "config": {"interval": {"type": "auto", "scaling": 1}}},
                              {"type": "time", "fields": ["timestamp"], "interval": {"type": "auto", "scaling": 1.0}})
                if item["type"] == "timeline":
                    rows, row_groups = [time_pivot[0]], [time_pivot[1]]
                elif item["type"] == "terms":
                    pivot, group = _pivot(item["field"], item.get("limit", 15))
                    rows, row_groups = [pivot], [group]
                    if item.get("field2"):
                        pivot, group = _pivot(item["field2"], item.get("limit2", 5))
                        rows.append(pivot)
                        row_groups.append(group)
                if item.get("split"):
                    pivot, group = _pivot(item["split"], item.get("split_limit", 8))
                    cols, col_groups = [pivot], [group]
                elif item.get("split_time"):
                    cols, col_groups = [time_pivot[0]], [time_pivot[1]]
                series = widget_series(item)
                st_series = [{"type": kind, "id": name, **({"field": field} if field else {})} for name, kind, field in series]
                # Tri d'un tableau : première série décroissante par défaut ; sort_by/sort_dir pour « plus ancien d'abord ».
                direction = "Ascending" if item.get("sort_dir") == "asc" else "Descending"
                sort = ([{"type": "series", "field": item.get("sort_by", series[0][0]), "direction": direction}]
                        if item["type"] == "terms" else [])
                config = {"visualization": visualization, "row_pivots": rows, "column_pivots": cols,
                          "series": [{"config": {}, "function": name} for name, _, _ in series],
                          "sort": [dict(s) for s in sort], "rollup": True, "event_annotation": False}
                if palette_chart_colours(item.get("split") or ""):
                    config["formatting_settings"] = {"chart_colors": palette_chart_colours(item["split"])}
                chart = {"id": sid, "type": "pivot", "name": "chart", **common, "series": st_series,
                         "row_groups": row_groups, "column_groups": col_groups, "sort": sort, "rollup": True}
                searches.append(chart)
                mapping[wid] = [sid]
                if item.get("trend"):
                    # Tendance native Graylog : même agrégation sur la période précédente (intervalle « offset »),
                    # nommée « trend », comme la crée l'interface pour un nombre avec tendance.
                    config["visualization_config"] = {"trend": True, "trend_preference": item["trend"].upper()}
                    trend_id = stable_id(slug, f"catalog:{key}:{page_number}:{number}:trend")
                    searches.append(dict(chart, id=trend_id, name="trend",
                                         timerange={"type": "offset", "source": "search_type", "id": sid}))
                    mapping[wid] = [sid, trend_id]
                widgets.append({"id": wid, "type": "aggregation", **common, "stream_categories": [], **described,
                                "config": config})
            positions[wid] = {"col": col, "row": row, "width": width, "height": height}
            mapping.setdefault(wid, [sid])
            titles[wid] = item["title"]
            kept.append((page["title"], item, query_id, sid))
        if not widgets:
            continue
        queries.append({"id": query_id, "timerange": {"type": "relative", "range": page.get("range", 86400)},
                        "filter": None, "filters": [], "query": {"type": "elasticsearch", "query_string": ""},
                        "search_types": searches})
        # Couleurs de la console : sévérités, refus, échecs… surlignés dans les listes et tableaux de l'onglet.
        shown = set().union(*(widget_used_fields(item) for item, _ in placed))
        states[query_id] = {"selected_fields": None, "static_message_list_id": None,
                            "titles": {"tab": {"title": page["title"]}, "widget": titles},
                            "widgets": widgets, "widget_mapping": mapping, "positions": positions,
                            "formatting": {"highlighting": palette_highlighting(shown)},
                            "display_mode_settings": {"positions": {}}}
    view = {"type": "DASHBOARD", "title": spec["title"], "summary": spec.get("summary", ""),
            "description": spec.get("description", "") + " Sources du site : " + ", ".join(sorted(enabled)) +
            ". Généré par le catalogue socle révision " + str(socle["revision"]) + " ; ne pas modifier à la main.",
            "properties": [], "requires": {}, "state": states}
    return {"search": {"queries": queries, "parameters": []}, "view": view, "widgets": kept}


# ----------------------------------------------------------------- Graylog (API)
def _streams_by_title(client):
    found = {}
    for item in client.call("GET", "/streams")["streams"]:
        found.setdefault(item["title"], item["id"])
    return found


def plan_socle(client, profile):
    """GET only: socle dashboards to create, to replace in place when the site binds a view, and views to set aside."""
    capabilities, socle = load_capabilities(), load_socle()
    response = client.call("GET", "/views?per_page=1000")
    views = {item["id"]: item for item in response.get("views", response.get("elements", []))}
    specs = {spec["key"]: spec for spec in socle["dashboards"]}
    unknown = (set(profile["dashboards"]) | set(profile.get("publish", [])) | set(profile.get("retired", []))) - set(specs)
    if unknown:
        raise ValueError("Unknown socle dashboard keys in site configuration: " + ", ".join(sorted(unknown)))
    stream_ids = _streams_by_title(client)
    items = []
    publish, retired = set(profile.get("publish", [])), set(profile.get("retired", []))
    # 24/12/2026 (demande jmorin) : on ne met pas de côté un tableau dont les onglets n'ont pas de remplaçant publié.
    kept = publish | set(profile["dashboards"])
    for key in sorted(retired):
        covering = [spec["key"] for spec in socle["dashboards"] if key in spec.get("covers", [])]
        uncovered = sorted(set(covering) - kept)
        if uncovered:
            raise ValueError("site.retired_dashboards lists %s but some of its tabs only exist in %s: add them to site.publish_dashboards"
                             % (key, ", ".join(uncovered)))
        # A dashboard that nothing covers may only be listed to keep it unpublished (its same-titled variant is the one on screen).
        twin = any(other["title"] == specs[key]["title"] and other["key"] in retired and other["key"] != key
                   and any(other["key"] in spec.get("covers", []) for spec in socle["dashboards"]) for other in socle["dashboards"])
        if not covering and (not twin or _is_displayed(client, views, socle, specs[key], profile["enabled"])):
            raise ValueError("site.retired_dashboards lists %s but no published dashboard replaces its tabs%s: keep it"
                             % (key, ", and it is the dashboard displayed on this site" if twin else ""))
    bound_titles = {spec["title"] for spec in socle["dashboards"] if spec["key"] in profile["dashboards"]}
    for spec in socle["dashboards"]:
        target = profile["dashboards"].get(spec["key"])
        if spec["key"] in retired:
            continue
        # Dashboard optionnel : publié seulement s'il est lié ou demandé par le site (site.publish_dashboards) ;
        # un autre dashboard de même titre déjà lié (variante choisie par le site) n'est jamais publié en double.
        if not target and ((spec.get("opt_in") and spec["key"] not in publish) or spec["title"] in bound_titles):
            continue
        if target and target not in views:
            raise ValueError("View bound in the site configuration not found: " + target)
        if not target:
            same = [item["id"] for item in views.values() if item.get("title") == spec["title"]]
            if len(same) > 1:
                raise ValueError("Several views are titled " + spec["title"])
            target = same[0] if same else None
        if target and views[target].get("type") != "DASHBOARD":
            raise ValueError("Bound view is not a dashboard: " + target)
        built = build_socle_dashboard(capabilities, socle, spec, profile["enabled"], stream_ids)
        if not built["widgets"]:
            # A dashboard with no tab on this site would be created empty (or would empty the bound view) and would still
            # push the old view aside: refuse when the site asked for it, otherwise leave it out of the plan.
            if spec["key"] in publish or spec["key"] in profile["dashboards"]:
                needed = sorted({c for page in spec["pages"] for c in (page.get("requires") or [])}
                                | {c for page in spec["pages"] for w in page["widgets"] for c in (w.get("requires") or [])})
                raise ValueError("Dashboard %s has no tab for this site: enable one of its sources or modules (%s)"
                                 % (spec["key"], ", ".join(needed) or "none declared"))
            continue
        dropped = [(page["title"], w["title"]) for page in spec["pages"] for w in page["widgets"]
                   if (page["title"], w["title"]) not in {(p, i["title"]) for p, i, _, _ in built["widgets"]}]
        vanishing = sorted(view_titles(views[target]) - view_titles(built["view"]), key=str) if target else []
        items.append({"key": spec["key"], "title": spec["title"], "action": "update" if target else "create",
                      "view_id": target, "current_title": views[target].get("title") if target else None,
                      "pages": [s["titles"]["tab"]["title"] for s in built["view"]["state"].values()],
                      "widgets": len(built["widgets"]), "omitted": len(dropped),
                      "vanishing": [" / ".join(map(str, v)) for v in vanishing]})
    renames = _plan_renames(views, specs, items, retired)
    return {"catalog": "socle", "revision": socle["revision"], "legacy_site": profile["legacy"],
            "sources": profile["sources"], "features": profile["features"], "dashboards": items,
            "renames": renames, "unmapped_widgets": _unmapped_widgets(client, socle, renames)}


def _tab_titles(view):
    return {state.get("titles", {}).get("tab", {}).get("title") for state in (view.get("state") or {}).values()} - {None}


def _is_displayed(client, views, socle, spec, enabled):
    """GET only: does the view titled like this dashboard show its tabs, rather than those of a same-titled variant?"""
    same = [view_id for view_id, view in views.items() if view.get("title") == spec["title"] and view.get("type") == "DASHBOARD"]
    if len(same) != 1:
        return False
    shown = _tab_titles(client.call("GET", "/views/" + same[0]))
    if not shown:
        return False

    def likeness(candidate):
        tabs = {page["title"] for page in select_pages(candidate, enabled)}
        return len(tabs & shown) / len(tabs | shown)
    variants = [candidate for candidate in socle["dashboards"] if candidate["title"] == spec["title"]]
    return likeness(spec) > 0 and likeness(spec) == max(likeness(candidate) for candidate in variants)


def _unmapped_widgets(client, socle, renames):
    """GET only: widgets of the views about to be set aside that the migration table does not know (added by hand since)."""
    if not renames:
        return []
    migration, unknown = load_migration(), []
    for rename in renames:
        known = migrated_widgets(migration, socle, rename["title"])
        view = client.call("GET", "/views/" + rename["view_id"])
        for state in (view.get("state") or {}).values():
            tab = state.get("titles", {}).get("tab", {}).get("title")
            for widget in state.get("widgets", []):
                title = state.get("titles", {}).get("widget", {}).get(widget.get("id"))
                if (tab, title) not in known:
                    unknown.append({"view": rename["title"], "tab": tab, "widget": title})
    return unknown


def _plan_renames(views, specs, items, retired):
    """Views kept visible under « <title> (ancien) » : retired socle dashboards and the old views a published one replaces."""
    published = {item["view_id"] for item in items if item["view_id"]}
    titles = {view.get("title") for view in views.values()}
    wanted = [(specs[key]["title"], "retired: " + key) for key in sorted(retired)]
    wanted += [(old, "replaced by " + item["key"]) for item in items for old in specs[item["key"]].get("replaces", [])]
    renames, seen = [], set()
    for title, reason in wanted:
        same = [view_id for view_id, view in views.items() if view.get("title") == title and view.get("type") == "DASHBOARD"]
        if len(same) > 1:
            raise ValueError("Several views are titled " + title)
        if not same or same[0] in published or same[0] in seen:
            continue
        seen.add(same[0])
        new_title = title + " (ancien)"
        renames.append({"view_id": same[0], "title": title, "new_title": new_title, "reason": reason,
                        "action": "exists" if new_title in titles else "rename"})
    return renames
def deploy_socle(client, profile, *, apply=False, backup_dir=None, keep_copy=False):
    plan = plan_socle(client, profile)
    if not apply:
        return plan
    if profile["legacy"]:
        raise ValueError("Declare the site sources (key 'site' of the site configuration) before publishing the socle")
    if not backup_dir:
        raise ValueError("--backup-dir is required with --apply")
    backup = Path(backup_dir)
    backup.mkdir(mode=0o700, parents=True, exist_ok=False)
    state = dict(plan, module="socle", items=[], backup_dir=str(backup))

    def save():
        (backup / "state.json").write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    capabilities, socle = load_capabilities(), load_socle()
    stream_ids = _streams_by_title(client)
    originals, searches = {}, {}
    for item in plan["dashboards"]:
        if item["view_id"]:
            original = client.call("GET", "/views/" + item["view_id"])
            search = client.call("GET", "/views/search/" + original["search_id"])
            originals[item["view_id"]], searches[item["view_id"]] = original, search
            (backup / ("view-" + item["view_id"] + ".json")).write_text(
                json.dumps({"view": original, "search": search}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    save()
    response = client.call("GET", "/views?per_page=1000")
    titles = {view.get("title") for view in response.get("views", response.get("elements", []))}
    specs = {spec["key"]: spec for spec in socle["dashboards"]}
    for item in plan["dashboards"]:
        if item["view_id"]:
            # Never reduce or replace a view without a visible copy of the old one.
            _keep_visible_copy(client, state, item, originals[item["view_id"]], searches[item["view_id"]], keep_copy, titles)
            save()
        built = build_socle_dashboard(capabilities, socle, specs[item["key"]], profile["enabled"], stream_ids)
        search_id = _new_object_id()
        client.call("POST", "/views/search", dict(built["search"], id=search_id))
        view = dict(built["view"], search_id=search_id)
        if item["view_id"]:
            if originals[item["view_id"]].get("owner"):
                view["owner"] = originals[item["view_id"]]["owner"]
            client.call("PUT", "/views/" + item["view_id"], {"entity": dict(view, id=item["view_id"])})
            state["items"].append({"key": item["key"], "view_id": item["view_id"], "action": "updated",
                                   "search_id": search_id, "backup": "view-" + item["view_id"] + ".json"})
        else:
            created = client.call("POST", "/views", {"entity": view})
            state["items"].append({"key": item["key"], "view_id": created["id"], "action": "created", "search_id": search_id})
        save()
    # The old views are renamed last, once their replacement exists; each one is saved first (restore-dashboards puts it back).
    for rename in plan["renames"]:
        if rename["action"] != "rename":
            continue
        original = client.call("GET", "/views/" + rename["view_id"])
        search = client.call("GET", "/views/search/" + original["search_id"])
        (backup / ("view-" + rename["view_id"] + ".json")).write_text(
            json.dumps({"view": original, "search": search}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        entity = {key: value for key, value in original.items() if key != "favorite"}
        client.call("PUT", "/views/" + rename["view_id"], {"entity": dict(entity, title=rename["new_title"])})
        state["items"].append({"key": rename["reason"], "view_id": rename["view_id"], "action": "updated",
                               "search_id": original["search_id"], "backup": "view-" + rename["view_id"] + ".json",
                               "renamed_to": rename["new_title"]})
        save()
    return state


def check_socle_site(client, profile, *, wait_seconds=120):
    """Post-deployment control: every published widget runs, empty widgets and hidden capabilities reported."""
    plan = plan_socle(client, profile)
    capabilities, socle = load_capabilities(), load_socle()
    stream_ids = _streams_by_title(client)
    specs = {spec["key"]: spec for spec in socle["dashboards"]}
    report, failures, absent = [], 0, 0
    # Names of every indexed field (one GET): an empty widget whose field was never indexed is not "empty as expected".
    try:
        indexed = set(client.call("GET", "/system/fields").get("fields") or [])
    except Exception:   # the field list is a refinement: without it the check still reports, as before
        indexed = set()
    for item in plan["dashboards"]:
        if not item["view_id"]:
            report.append({"dashboard": item["title"], "status": "not-deployed"})
            failures += 1
            continue
        built = build_socle_dashboard(capabilities, socle, specs[item["key"]], profile["enabled"], stream_ids)
        view = client.call("GET", "/views/" + item["view_id"])
        published = {w["id"] for state in view.get("state", {}).values() for w in state.get("widgets", [])}
        expected = {w["id"] for state in built["view"]["state"].values() for w in state["widgets"]}
        if published != expected:
            report.append({"dashboard": item["title"], "status": "drift",
                           "detail": f"{len(expected - published)} widget(s) attendus absents, {len(published - expected)} widget(s) en trop "
                                     "(dashboard modifié à la main ou sources du site changées : relancer soc-dashboards)"})
            failures += 1
        # One tab at a time, as the web interface runs them: tab timings show where the cost is.
        jobs, tabs = {}, []
        for page, _, query_id, _ in built["widgets"]:
            if query_id not in jobs:
                jobs[query_id], seconds = execute_tab(client, view["search_id"], query_id, wait_seconds)
                tabs.append({"page": page, "seconds": round(seconds, 1)})
        slow = [tab for tab in tabs if tab["seconds"] > SLOW_TAB_SECONDS]
        report.append({"dashboard": item["title"], "status": "timing", "tabs": tabs,
                       "total_seconds": round(sum(tab["seconds"] for tab in tabs), 1), "slow_tabs": slow})
        for page, widget, query_id, search_type in built["widgets"]:
            job = jobs[query_id]
            errors = {error.get("search_type_id") for error in job.get("errors", [])}
            result = (job.get("results", {}).get(query_id) or {}).get("search_types", {}).get(search_type)
            total = None if result is None else result.get("total_results", result.get("total"))
            if result is not None and widget["type"] == "terms" and isinstance(result.get("rows"), list):
                total = sum(1 for row in result["rows"] if row.get("key"))
            if search_type in errors or result is None:
                status = "error"
            elif total:
                status = "ok"
            else:
                status = "expected-empty" if widget.get("may_be_empty") else "empty"
            missing = sorted(widget_used_fields(widget) - indexed) if indexed and status in ("empty", "expected-empty") else []
            entry = {"dashboard": item["title"], "page": page, "widget": widget["title"], "status": status, "total": total}
            if missing:
                # Distinct from an empty result: the source (or the collection step that writes the field) is not there.
                entry.update(status="field-absent", missing_fields=missing)
                absent += 1
            if status == "expected-empty":
                entry["reason"] = widget["may_be_empty"]
            if status in ("error", "empty"):
                failures += 1
            report.append(entry)
    return {"catalog": "socle", "sources": profile["sources"], "features": profile["features"],
            "failures": failures, "field_absent": absent, "widgets": report}


def discover_sources(client, *, days=7):
    """GET only: capabilities observed on the site (proposal for site.sources), and inputs with data."""
    capabilities = load_capabilities()
    inputs = {item["id"]: item.get("title", item["id"]) for item in client.call("GET", "/system/inputs").get("inputs", [])}

    def counts(field):
        # Graylog scripting API (read-only aggregation); errors propagate instead of guessing.
        result = client.call("POST", "/search/aggregate", {
            "query": "*", "timerange": {"type": "relative", "range": days * 86400},
            "group_by": [{"field": field, "limit": 50}], "metrics": [{"function": "count"}]})
        return {str(row[0]): row[-1] for row in result.get("datarows", [])}
    observed, per_input = counts("event_source"), counts("gl2_source_input")
    unnormalized = observed.pop("(Empty Value)", 0)
    proposal = sorted(key for key, spec in capabilities["sources"].items()
                      if any(observed.get(value) for value in spec.get("event_source", [])))
    by_title = {title: key for key, title in inputs.items()}
    rows = []
    for key, count in sorted(per_input.items(), key=lambda kv: -kv[1]):
        # The scripting API decorates input IDs with their titles; deleted inputs keep their ID.
        identifier = key if key in inputs or OBJECT_ID.fullmatch(key) else by_title.get(key, key)
        rows.append({"id": identifier, "title": inputs.get(identifier, "(entrée supprimée)"), "messages": count})
    return {"days": days, "event_sources": observed, "unnormalized_messages": unnormalized,
            "proposed_sources": proposal, "inputs": rows}

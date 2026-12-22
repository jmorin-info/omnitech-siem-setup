"""Input and output of the engine: read-only OpenSearch search, and GELF HTTP with one connection per message.

Reading: only `_search`, sent as a GET with a body (read verb), against the platform indices, never against dlp_*.
Writing: only the dedicated GELF HTTP input of the module. One HTTP connection per message with `Connection: close`:
on 17/12/2026 a reused connection toward a Graylog input that receives in bulk lost 100 percent of the messages
while answering 202. Nothing else is written outside the engine's own state directory.
"""
from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.parse
import urllib.request

from .common import DHCP_TABLE, SOURCE_INDICES, index_ts, parse_ts

DEFAULT_GELF_URL = "http://127.0.0.1:12236/gelf"
FILE_FIELDS = ["timestamp", "gl2_receive_timestamp", "user", "source", "event_id", "event_category", "file_path", "file_share",
               "file_access_read", "file_access_delete", "file_access_acl", "file_perm_changed", "file_removable",
               "winlogbeat_winlog_event_data_ProcessName"]
M365_FIELDS = ["timestamp", "gl2_receive_timestamp", "user", "upn", "src_ip", "event_action", "m365_type", "m365_workload",
               "m365_activity_class", "m365_site_url", "m365_relative_url", "m365_file_name", "m365_file_ext",
               "m365_target_name", "m365_target_type", "m365_target_external", "m365_sharing_id", "m365_permission",
               "m365_client_kind", "m365_item_count", "external_share"]
M365_CLASSES = ["file_access", "download", "sync", "share", "delete", "ai_interaction"]
# Firewall: every query is bounded in time and filtered on the catalogue domains, the catalogue applications or the GenAI
# category. `sentbyte` is a keyword in the index: `bytes_sent` (integer) is read first and the keyword converted.
NETWORK_FIELDS = ["timestamp", "gl2_receive_timestamp", "subtype", "app", "appcat", "hostname", "sni", "qname", "src_ip",
                  "bytes_sent", "sentbyte"]
NETWORK_HOST_FIELDS = ("hostname", "sni", "qname")
ENDPOINT_FIELDS = ["timestamp", "gl2_receive_timestamp", "user", "host", "event_id", "account_class", "process_name",
                   "winlogbeat_winlog_computer_name", "winlogbeat_winlog_event_data_QueryName",
                   "winlogbeat_winlog_event_data_QueryStatus", "winlogbeat_winlog_event_data_Image",
                   "winlogbeat_winlog_event_data_User"]
LOGON_FIELDS = ["timestamp", "gl2_receive_timestamp", "user", "host", "account_class", "winlogbeat_winlog_computer_name",
                "winlogbeat_winlog_event_data_LogonType"]
QUERY_TYPES = ("ai", "personal_cloud", "file_sharing")


class SearchError(RuntimeError):
    pass


class OpenSearchReader:
    def __init__(self, url, timeout=60):
        self.url, self.timeout = url.rstrip("/"), timeout
        self.tiebreak = True

    def _search(self, index, body):
        request = urllib.request.Request(f"{self.url}/{index}/_search", data=json.dumps(body).encode("utf-8"),
                                         method="GET", headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise SearchError(f"HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise SearchError(type(exc).__name__) from None

    @staticmethod
    def domain_clauses(destinations, fields, types=QUERY_TYPES):
        """Filter clauses on the catalogue domains (exact and suffix), case-insensitive, for the given index fields."""
        exact, suffix, _ = destinations.terms(types)
        clauses = []
        for field in fields:
            clauses += [{"term": {field: {"value": d, "case_insensitive": True}}} for d in exact + suffix]
            clauses += [{"wildcard": {field: {"value": "*." + d, "case_insensitive": True}}} for d in suffix]
        return clauses

    @staticmethod
    def query(source, since, until, destinations=None):
        window = {"range": {"gl2_receive_timestamp": {"gt": index_ts(since), "lte": index_ts(until)}}}
        if source == "network":
            should = ([{"term": {"appcat": {"value": "GenAI", "case_insensitive": True}}}]
                      + (OpenSearchReader.domain_clauses(destinations, NETWORK_HOST_FIELDS) if destinations else []))
            apps = destinations.terms(QUERY_TYPES)[2] if destinations else []
            if apps:
                should.append({"terms": {"app": apps}})
            return {"bool": {"filter": [window], "should": should, "minimum_should_match": 1}}
        if source == "endpoint":
            should = OpenSearchReader.domain_clauses(destinations, ["winlogbeat_winlog_event_data_QueryName"]) if destinations else []
            return {"bool": {"filter": [window, {"term": {"event_id": "22"}}], "should": should or [{"match_none": {}}],
                             "minimum_should_match": 1}}
        if source == "logon":
            return {"bool": {"filter": [window, {"term": {"event_id": "4624"}},
                                        {"terms": {"winlogbeat_winlog_event_data_LogonType": ["2", "10", "11"]}},
                                        {"term": {"account_class": "user"}}]}}
        if source in ("windows_security", "windows_other"):
            return {"bool": {"filter": [window, {"term": {"event_category": "acces_fichier"}},
                                        {"terms": {"event_id": ["4663", "4660", "4670"]}}],
                             "should": [{"term": {"file_access_read": True}}, {"term": {"file_access_delete": True}},
                                        {"term": {"file_access_acl": True}}, {"term": {"file_perm_changed": True}}],
                             "minimum_should_match": 1,
                             "must_not": [{"prefix": {"file_path": "\\Device\\"}}]}}
        return {"bool": {"filter": [window, {"term": {"m365_type": "activity"}},
                                    {"terms": {"m365_activity_class": M365_CLASSES}}]}}

    def fetch(self, source, since, until, page=2000, limit=200000, destinations=None):
        """Yield source dicts (with `_doc_id` and `_recv`) in receive order. The firewall and endpoint sources need the
        destination catalogue: without it nothing is read (an unfiltered scan of those indices is never issued)."""
        if source in ("network", "endpoint") and (destinations is None or not destinations.services):
            return
        fields = {"m365": M365_FIELDS, "network": NETWORK_FIELDS, "endpoint": ENDPOINT_FIELDS,
                  "logon": LOGON_FIELDS}.get(source, FILE_FIELDS)
        after, total = None, 0
        while total < limit:
            body = {"size": page, "_source": fields, "query": self.query(source, since, until, destinations),
                    "sort": [{"gl2_receive_timestamp": "asc"}] + ([{"_id": "asc"}] if self.tiebreak else [])}
            if after:
                body["search_after"] = after
            try:
                result = self._search(SOURCE_INDICES[source], body)
            except SearchError as exc:
                if self.tiebreak and "400" in str(exc):
                    self.tiebreak = False       # sorting on _id refused: fall back on the receive time alone
                    continue
                raise
            hits = result.get("hits", {}).get("hits", [])
            for hit in hits:
                src = dict(hit.get("_source") or {})
                src["_doc_id"] = hit.get("_id", "")
                src["_recv"] = parse_ts(src.get("gl2_receive_timestamp")) or 0.0
                yield src
            total += len(hits)
            if len(hits) < page:
                return
            after = hits[-1].get("sort")


def read_dhcp_table(path=None):
    """Text of the address -> host lookup table (read only); empty when the file is absent or unreadable."""
    try:
        with open(path or DHCP_TABLE, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(4 * 1024 * 1024)
    except OSError:
        return ""


class GelfSender:
    """Posts one event per HTTP connection. `simulate` writes nothing and sends nothing."""

    def __init__(self, url=DEFAULT_GELF_URL, timeout=10, retries=2):
        parts = urllib.parse.urlsplit(url)
        if parts.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("the DLP GELF input is local only")
        self.host, self.port, self.path = parts.hostname, parts.port or 80, parts.path or "/gelf"
        self.timeout, self.retries = timeout, retries

    @staticmethod
    def message(event):
        stamp = parse_ts(event.get("timestamp")) or time.time()
        msg = {"version": "1.1", "host": event.get("source") or "omni-dlp",
               "short_message": event.get("message") or event.get("dlp_signal") or "dlp", "timestamp": round(stamp, 3)}
        for key, value in event.items():
            if key in ("timestamp", "message", "source") or value in (None, ""):
                continue
            msg["_" + key] = value
        return msg

    def send(self, event):
        body = json.dumps(self.message(event)).encode("utf-8")
        last = None
        for attempt in range(self.retries + 1):
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            try:
                conn.request("POST", self.path, body, {"Content-Type": "application/json", "Connection": "close"})
                response = conn.getresponse()
                response.read()
                if 200 <= response.status < 300:
                    return
                last = f"HTTP {response.status}"
            except (OSError, http.client.HTTPException) as exc:
                last = type(exc).__name__
            finally:
                conn.close()
            time.sleep(0.2 * (attempt + 1))
        raise OSError(f"GELF send failed: {last}")

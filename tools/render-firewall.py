#!/usr/bin/env python3
"""Render namespaced nftables rules from the site's environment; never apply them.

Module inputs (WatchGuard, UniFi, Palo Alto...) get a rule only when the module is active on
the site (/etc/omni-siem/integrations.json, historical mode included) AND its source network
NET_<MODULE> is set; otherwise the port stays closed and a comment says why.
"""
import ipaddress
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Graylog input type -> transport protocol of the listening port.
INPUT_PROTOCOLS = {"syslog_udp": "udp", "raw_udp": "udp", "gelf_udp": "udp",
                   "syslog_tcp": "tcp", "raw_tcp": "tcp", "gelf_http": "tcp", "beats": "tcp"}


def module_ports(manifest):
    """[(protocol, port)] declared by a module manifest (inputs, or the parser's syslog UDP port)."""
    ports = []
    for item in manifest.get("inputs") or []:
        protocol = INPUT_PROTOCOLS.get(item.get("type"))
        if protocol and item.get("default_port"):
            ports.append((protocol, int(item["default_port"])))
    if manifest.get("parser") and manifest.get("default_port"):
        ports.append(("udp", int(manifest["default_port"])))
    return list(dict.fromkeys(ports))  # an input and the parser may declare the same port


def active_module_ports(site_path=None, catalog=None):
    """[(module id, [(protocol, port)])] of the modules active on the site."""
    sys.path.insert(0, str(ROOT))
    from omni_integrations import modules
    catalog = Path(catalog or modules.CATALOG)
    mods = modules.manifests(catalog)
    resolved = modules.resolve_site(modules.load_site(site_path or modules.SITE_CONFIG), mods)
    result = []
    for mid, entry in sorted(resolved["modules"].items()):
        if entry["enabled"]:
            ports = module_ports(json.loads((catalog / mid / "manifest.json").read_text(encoding="utf-8")))
            if ports:
                result.append((mid, ports))
    return result


def render(env, modules=()):
    def network(key, default=""):
        value = env.get(key, default)
        return ipaddress.ip_network(value, strict=False) if value else None
    def allow(protocol, port, source, label):
        net = source
        if net is None:
            return None
        family = "ip6" if net.version == 6 else "ip"
        return f'        {protocol} dport {port} {family} saddr {net} accept comment "{label}"'
    admin = network("NET_ADMIN")
    if not admin:
        raise ValueError("NET_ADMIN must be configured")
    rules = [allow("tcp", "22", admin, "SSH administration"),
             allow("tcp", "{ 80, 443 }", network("WEB_NET", str(admin)), "SIEM web"),
             allow("tcp", "5044", network("NET_BEATS"), "Beats TLS")]
    sources = [("IP_FAZ", "1514", ("tcp", "udp")), ("VSPHERE_NET", "1516", ("tcp", "udp")),
               ("NET_BEATS", "1519", ("tcp",)), ("NET_ARUBA", "1520", ("tcp", "udp")),
               ("IP_FORTIMANAGER", "1517", ("tcp", "udp")), ("IP_CENTREON", "161", ("udp",))]
    covered = {(proto, int(port)): key for key, port, protocols in sources for proto in protocols}
    for key, port, protocols in sources:
        rules.extend(allow(proto, port, network(key), key) for proto in protocols)
    for key, port_key, default in [("IP_ESET", "ESET_PORT", "1515"), ("IP_EMS", "EMS_PORT", "1518")]:
        port = int(env.get(port_key, default))
        if not 1024 <= port <= 65535:
            raise ValueError(f"{port_key} must be an unprivileged TCP port")
        covered[("tcp", port)] = key
        rules.append(allow("tcp", str(port), network(key), key))
    for module_id, ports in modules:
        key = "NET_" + module_id.upper()
        source = network(key)
        for protocol, port in ports:
            if not 1024 <= int(port) <= 65535:
                raise ValueError(f"module {module_id}: port {port} must be unprivileged")
            if (protocol, int(port)) in covered:
                rules.append(f"        # module {module_id}: {protocol} {port} handled by {covered[(protocol, int(port))]}")
            elif source is None:
                rules.append(f"        # module {module_id}: {protocol} {port} closed ({key} not set)")
            else:
                rules.append(allow(protocol, str(port), source, f"module {module_id}"))
    lines = ["#!/usr/sbin/nft -f", "# Managed SIEM table; unrelated firewall tables are retained.",
             "add table inet omni_siem", "flush table inet omni_siem", "table inet omni_siem {",
             "    chain input {", "        type filter hook input priority 0; policy drop;",
             '        iif "lo" accept', "        ct state established,related accept", "        ct state invalid drop",
             "        ip protocol icmp limit rate 10/second accept",
             "        meta l4proto ipv6-icmp limit rate 10/second accept", *filter(None, rules), "    }", "}"]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    try:
        try:
            active = active_module_ports(os.environ.get("OMNI_SITE_CONFIG"))
        except Exception as exc:  # noqa: BLE001 - the base table must still render
            print(f"warning: active modules unknown ({exc}); no module port opened", file=sys.stderr)
            active = []
        print(render(os.environ, active), end="")
    except ValueError as exc:
        raise SystemExit(str(exc))

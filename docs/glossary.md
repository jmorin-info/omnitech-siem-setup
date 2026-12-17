# Glossary

> Every term and acronym used in the Omni SIEM documentation, with the meaning it has in this project.

| | |
|---|---|
| **Audience** | Everyone |
| **Components** | – |
| **Configuration** | – |

## Contents

- [Security operations](#security-operations)
- [Threats and techniques](#threats-and-techniques)
- [Log formats and transport](#log-formats-and-transport)
- [Graylog and storage](#graylog-and-storage)
- [Omni SIEM concepts](#omni-siem-concepts)
- [Identity and directory](#identity-and-directory)
- [Network and security products](#network-and-security-products)
- [Platform and cryptography](#platform-and-cryptography)
- [Endpoint telemetry](#endpoint-telemetry)
- [Resilience and compliance](#resilience-and-compliance)
- [Metrics](#metrics)

## Security operations

<a id="siem"></a>**SIEM**: Security Information and Event Management. A platform that collects, normalizes, stores and
correlates security logs to detect incidents. Omni SIEM is one, built on [Graylog](#graylog).

<a id="soc"></a>**SOC**: Security Operations Center. The team, and by extension the tools, that monitor alerts and
respond to incidents. See [SOC console](soc-console.md).

<a id="soar"></a>**SOAR**: Security Orchestration, Automation and Response. Automated actions triggered by detections.
In Omni SIEM, `omni-soar` maintains a guarded [blocklist](#blocklist). See [Response and SOAR](response-and-soar.md).

<a id="xdr"></a>**XDR**: Extended Detection and Response. Correlation of signals across endpoints, network, identity and
cloud. The `oms-xdr` component correlates events from several sources into incidents.

<a id="edr"></a>**EDR**: Endpoint Detection and Response. An agent that detects and blocks threats on workstations and
servers, for example ESET or Bitdefender, integrated as [modules](#module).

<a id="mdr"></a>**MDR**: Managed Detection and Response. A vendor service in which the vendor's analysts investigate
EDR alerts. The Bitdefender module ingests MDR incidents.

<a id="ueba"></a>**UEBA**: User and Entity Behavior Analytics. Detection of unusual behavior per user or host, such as a
logon from a new country or an abnormal volume. Implemented by the `omni-ueba-*` robots.

<a id="ndr"></a>**NDR**: Network Detection and Response. Detection from network metadata: [beaconing](#beaconing),
scans, DNS anomalies, [exfiltration](#exfiltration), [lateral movement](#lateral-movement). Implemented by the
`omni-ndr-*` robots.

<a id="ti"></a>**TI**: Threat Intelligence. Information about known malicious addresses, domains, hashes and actors,
loaded into [lookup tables](#lookup-table). See [Threat intelligence](threat-intelligence.md).

<a id="triage"></a>**Triage**: the decision, for every alert, of whether a human must be told now, later in a
[digest](#digest), or not at all. Performed by `omni-alert-triage`. See [Triage and alerting](triage-and-alerting.md).

<a id="digest"></a>**Digest**: a scheduled summary mail that groups alerts which do not need immediate attention,
including detections in [burn-in](#burn-in).

<a id="false-positive"></a>**False positive**: an alert raised on legitimate activity. Omni SIEM suppresses known false
positives with site-defined signatures and allow-lists rather than by disabling detections.

<a id="burn-in"></a>**Burn-in**: the observation period of a new detection. It runs and is counted, but its results go to
the digest instead of an immediate mail until its noise level is known.

<a id="honeytoken"></a>**Honeytoken**: a fake credential, account or file that no legitimate process uses. Any use of it is
a high-confidence alert.

<a id="deception"></a>**Deception**: the set of decoys (honeytokens, canary accounts and files) planted to detect an
intruder.

## Threats and techniques

<a id="attack"></a>**ATT&CK**: MITRE ATT&CK, a public knowledge base of adversary tactics and techniques. Detections carry
an ATT&CK technique and tactic. See [Detections](detections.md).

<a id="ttp"></a>**TTP**: Tactics, Techniques and Procedures. How an adversary operates, as described by
[ATT&CK](#attack).

<a id="ioc"></a>**IOC**: Indicator of Compromise. An observable such as an IP address, domain or file hash associated
with malicious activity.

<a id="cve"></a>**CVE**: Common Vulnerabilities and Exposures. The public identifier of a vulnerability.

<a id="kev"></a>**KEV**: Known Exploited Vulnerabilities. The CISA catalog of [CVEs](#cve) exploited in the wild, used to
raise the priority of related alerts.

<a id="kerberoasting"></a>**Kerberoasting**: requesting Kerberos service tickets for accounts with a service principal
name in order to crack their passwords offline.

<a id="dcsync"></a>**DCSync**: abuse of directory replication rights to request password hashes from a domain controller.

<a id="lsass"></a>**LSASS**: Local Security Authority Subsystem Service, the Windows process that holds credentials in
memory; a frequent target of credential theft.

<a id="beaconing"></a>**Beaconing**: regular, periodic connections from a host to an external address, typical of
malware calling its command-and-control server.

<a id="lateral-movement"></a>**Lateral movement**: an intruder moving from one internal host to another, for example with
remote administration protocols.

<a id="exfiltration"></a>**Exfiltration**: unauthorized transfer of data out of the organization, often visible as an
abnormal outbound volume.

<a id="attack-path"></a>**Attack path**: a chain of relations (group membership, administrative rights, sessions) that
lets an attacker go from a compromised account to a sensitive asset. See [Attack paths](attack-paths.md).

<a id="tiering"></a>**Tiering**: the administrative tier model that separates accounts and hosts of tier 0 (identity
infrastructure), tier 1 (servers) and tier 2 (workstations). A tiering violation is a path that crosses tiers.

## Log formats and transport

<a id="syslog"></a>**Syslog**: the standard protocol for sending log messages over UDP, TCP or TLS. Most network devices
send syslog to a Graylog [input](#input).

<a id="cef"></a>**CEF**: Common Event Format, a key-value log format used by several security vendors over syslog.

<a id="gelf"></a>**GELF**: Graylog Extended Log Format, a structured JSON log format. Omni robots and collectors send GELF
to a loopback input.

<a id="api"></a>**API**: Application Programming Interface. Vendor consoles without syslog are polled through their API
by collector timers.

## Graylog and storage

<a id="graylog"></a>**Graylog**: the open-source log management server at the core of Omni SIEM. It receives, processes,
routes and alerts on messages.

<a id="opensearch"></a>**OpenSearch**: the search engine that stores and indexes messages for Graylog.

<a id="mongodb"></a>**MongoDB**: the database that stores Graylog's configuration: streams, pipelines, dashboards, users.

<a id="input"></a>**Input**: a Graylog listener that receives messages on a port and protocol (Beats, syslog, GELF).

<a id="pipeline"></a>**Pipeline**: an ordered set of Graylog rules that parse, normalize and enrich messages.

<a id="stream"></a>**Stream**: a Graylog routing rule that assigns messages to a category and to an [index set](#index-set).

<a id="index-set"></a>**Index set**: a group of OpenSearch indices with its own rotation and [retention](#retention).

<a id="lookup-table"></a>**Lookup table**: a key-value table that pipelines use for enrichment, for example GeoIP or
threat-intelligence lists. Omni ships its CSV sources in `lookups/`.

<a id="event-definition"></a>**Event definition**: a Graylog detection: a query or aggregation evaluated on a schedule
that creates an event, and optionally a notification, when it matches.

<a id="content-pack"></a>**Content pack**: a Graylog bundle of inputs, pipelines, streams and dashboards installed as one
unit. Several modules are delivered as content packs.

<a id="dashboard"></a>**Dashboard**: a Graylog view made of widgets (charts, tables, counters). See [Dashboards](dashboards.md).

<a id="snapshot"></a>**Snapshot**: an incremental copy of OpenSearch indices to a repository, used to restore message
history. See [Backup and restore](backup-and-restore.md).

<a id="retention"></a>**Retention**: how long messages are kept before deletion, set per index set.

## Omni SIEM concepts

<a id="module"></a>**Module**: an integration packaged with a manifest that declares its sources, inputs, collectors, site
parameters, secrets, fields, detections and dashboards. See [Integration modules](modules.md).

<a id="site-configuration"></a>**Site configuration**: every value specific to one installation: `00-vars.env`,
`/etc/omni-siem/integrations.json` and the other files in `/etc/omni-siem/`. See [Site configuration](site-configuration.md).

<a id="deployment-manifest"></a>**Deployment manifest**: `manifeste-deploye.txt`, the list of every file the repository
installs on a server, as `target<TAB>source` lines. Generated by `generer-manifeste.sh`.

<a id="transaction"></a>**Transaction**: a deployment or module change applied as one unit, with a backup taken first and
an automatic rollback if any step or health check fails. See [Updating](updating.md).

<a id="blocklist"></a>**Blocklist**: the list of hostile public addresses maintained by `omni-soar` and read by the
firewalls, with expiry, exclusions and a size limit.

<a id="dlp"></a>**DLP**: Data Loss (or Leakage) Prevention. In Omni SIEM, OMNI-DLP is a detection-only layer: it observes movements of classified data and never blocks. See [OMNI-DLP technical design](dlp/OMNI-DLP-TECHNICAL-DESIGN.md).

<a id="evidence-level"></a>**Evidence level (N1 to N4)**: how strong the proof of a data movement is: N1 connection, N2 transfer volume, N3 file associated, N4 content observed (not reachable without TLS inspection).

<a id="sni"></a>**SNI**: Server Name Indication, the host name a client sends at the start of a TLS connection. A firewall that logs sessions can read it without decrypting anything, but it never sees the URL or the content.

<a id="sacl"></a>**SACL**: System Access Control List, the part of a Windows security descriptor that defines which accesses to a file are audited.

<a id="dpia"></a>**DPIA**: Data Protection Impact Assessment, the GDPR analysis required before large-scale monitoring of employees.

## Identity and directory

<a id="ad"></a>**AD**: Active Directory, the Microsoft directory service for Windows domains.

<a id="ad-cs"></a>**AD CS**: Active Directory Certificate Services, the Microsoft certificate authority role. Its
misconfigurations (template abuse) are a known escalation path.

<a id="gpo"></a>**GPO**: Group Policy Object, the mechanism used to configure Windows hosts in a domain; one of the
channels of the [endpoint agent kit](agent-kit.md).

<a id="ldaps"></a>**LDAPS**: LDAP over TLS. Graylog authenticates analysts against the directory over LDAPS.

<a id="laps"></a>**LAPS**: Local Administrator Password Solution, which rotates local administrator passwords on
domain-joined hosts.

<a id="mfa"></a>**MFA**: Multi-Factor Authentication.

<a id="sso"></a>**SSO**: Single Sign-On.

<a id="saml"></a>**SAML**: Security Assertion Markup Language, a single sign-on protocol.

<a id="oauth"></a>**OAuth**: an authorization protocol used by cloud APIs; collectors use OAuth client credentials.

<a id="entra-id"></a>**Entra ID**: Microsoft's cloud identity service, formerly Azure Active Directory.

<a id="m365"></a>**M365**: Microsoft 365. Its audit and sign-in logs are collected through the Microsoft Graph and
management APIs.

<a id="rbac"></a>**RBAC**: Role-Based Access Control. Graylog roles and the console's administrator list restrict what
each analyst can see and do.

## Network and security products

<a id="vpn"></a>**VPN**: Virtual Private Network.

<a id="ike"></a>**IKE**: Internet Key Exchange, the negotiation protocol of IPsec VPNs. Repeated failed negotiations from
one address indicate a scan.

<a id="dhcp"></a>**DHCP**: Dynamic Host Configuration Protocol. DHCP leases map addresses to host names for enrichment.

<a id="dns"></a>**DNS**: Domain Name System. DNS queries reveal malicious domains and tunneling.

<a id="nac"></a>**NAC**: Network Access Control, which authenticates devices before giving them network access.

<a id="ems"></a>**EMS**: FortiClient Endpoint Management Server, which manages FortiClient agents and sends their logs.

<a id="fortianalyzer"></a>**FortiAnalyzer**: Fortinet's log collector; it forwards FortiGate logs to Omni SIEM.

<a id="fortimanager"></a>**FortiManager**: Fortinet's central management console for FortiGate firewalls.

<a id="waf"></a>**WAF**: Web Application Firewall.

<a id="rmm"></a>**RMM**: Remote Monitoring and Management, a tool to administer endpoints remotely, such as NinjaOne.

<a id="nftables"></a>**nftables**: the Linux packet filter. Omni SIEM manages its own table `inet omni_siem`.

<a id="nginx"></a>**nginx**: the web server and reverse proxy in front of Graylog, the console and its API.

## Platform and cryptography

<a id="tls"></a>**TLS**: Transport Layer Security, the encryption of connections such as HTTPS and Beats.

<a id="pki"></a>**PKI**: Public Key Infrastructure, the set of certificate authorities and certificates of an organization.

<a id="ca"></a>**CA**: Certificate Authority, which signs certificates.

<a id="hmac"></a>**HMAC**: Hash-based Message Authentication Code. Omni's integrity chain signs exported logs with an HMAC key.

<a id="luks"></a>**LUKS**: Linux Unified Key Setup, the standard Linux disk encryption format.

<a id="tpm"></a>**TPM**: Trusted Platform Module, a hardware chip that can hold the key that unlocks a LUKS volume at boot.

<a id="csp"></a>**CSP**: Content Security Policy, an HTTP header that restricts which scripts and resources a page can load.

<a id="pwa"></a>**PWA**: Progressive Web App, a web application that can be installed and works offline. The SOC console is one.

<a id="systemd"></a>**systemd**: the Linux service manager. Every Omni service and timer is a systemd unit.

<a id="venv"></a>**venv**: a Python virtual environment, an isolated set of packages for one service.

## Endpoint telemetry

<a id="winlogbeat"></a>**Winlogbeat**: Elastic's agent that ships Windows event logs to the Beats input.

<a id="sysmon"></a>**Sysmon**: Microsoft Sysinternals System Monitor, which logs process creation, network connections,
DNS queries and more.

<a id="auditd"></a>**auditd**: the Linux audit daemon, which records system calls and file access.

<a id="logstash"></a>**Logstash**: Elastic's data processing pipeline. Omni SIEM uses it only as an optional relay.

## Resilience and compliance

<a id="rpo"></a>**RPO**: Recovery Point Objective, the maximum acceptable data loss, measured in time.

<a id="rto"></a>**RTO**: Recovery Time Objective, the maximum acceptable time to restore service.

<a id="drp"></a>**DRP**: Disaster Recovery Plan, the documented procedure to rebuild the platform after a major loss.

<a id="iso-27001"></a>**ISO 27001**: ISO/IEC 27001, the international standard for information security management
systems. See [Security model](security-model.md#compliance-mapping).

<a id="gdpr"></a>**GDPR**: General Data Protection Regulation, the European Union regulation on personal data. Logs contain
personal data and fall under it.

## Metrics

<a id="mttd"></a>**MTTD**: Mean Time To Detect, the average delay between an event and its alert.

<a id="mttr"></a>**MTTR**: Mean Time To Respond, the average delay between an alert and its resolution.

<a id="kpi"></a>**KPI**: Key Performance Indicator. The console's indicators page computes SOC KPIs.

## Related

- [Documentation hub](README.md)
- [Architecture](architecture.md)

---
<p align="center"><a href="testing.md">← Previous: Testing</a> · <a href="README.md">Documentation hub</a></p>

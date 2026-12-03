# CASE-006: SIEM-Style Web Server Compromise Investigation

**Analyst:** Omkar Harkulkar
**Severity:** High

> Splunk was assessed but not installed or used. This case is a SIEM-style
> investigation using selected BOTS v1 exported telemetry.

## Executive Summary

Analysis of selected BOTS v1 security telemetry identified automated
vulnerability scanning against a Joomla/PHP web application and subsequent
host-level evidence of command execution.

HTTP telemetry shows a Joomla file-manager directory listing that included
`3791.exe` in the web root at `21:52:47 UTC`. Sysmon recorded that executable
running from the same web directory at `21:56:18 UTC` under
`NT AUTHORITY\IUSR`. The executable subsequently spawned command-shell
processes and initiated an outbound network connection.

Sysmon also records `php-cgi.exe` spawning command shells and initiating
outbound connections. These observations support a confirmed web-server
compromise. The available evidence does not establish the executable's
upload mechanism, confirmed command-and-control, data exfiltration or the
full scope of impact.

**Verdict:** Confirmed web-server compromise, likely involving exploitation
of the public-facing Joomla/PHP application.

**Priority:** High
**Confidence:** High for compromise and command execution; undetermined for
the full scope and impact.

## Scope and Data Sources

This investigation used selected CSV-by-sourcetype exports from the public
Splunk BOTS v1 dataset:

- IIS web-server logs.
- Stream HTTP telemetry.
- Sysmon operational events, primarily process creation and network
  connection events.

The targeted Stream HTTP review selected 20,882 events associated with source 40.80.148.42, site imreallynotbatman.com and destination 192.168.250.70. The review covered request methods, paths, parameters, scanner indicators, vulnerability-testing patterns and response codes.

The analysis focused on activity involving the web server at
`192.168.250.70`, particularly on 10 August 2016.

The raw exports and focused Sysmon extraction were retained outside the Git
repository. They are not included in this portfolio case. Evidence hashes
and storage details are recorded in `evidence/manifest.csv`.

## Tool Feasibility and Method

Splunk was considered as the intended SIEM platform. A resource assessment
on the available Windows system found approximately 1.43 GB of available
RAM with virtual machines and other applications closed. Splunk deployment
was therefore not pursued because available memory was insufficient for a
reliable local investigation environment.

The case was completed using selected BOTS v1 CSV exports and Python-based
parsing and analysis. This is documented as a SIEM-style investigation
using exported telemetry; Splunk was not installed or used, and no SPL
queries are claimed.

The analysis included:
- Profiling selected IIS, HTTP and Sysmon exports.
- Identifying unusual HTTP methods, request paths, status codes and scanner
  indicators.
- Reviewing HTTP request parameters for vulnerability-testing patterns.
- Correlating web activity with host-level process and network telemetry.
- Reviewing process ancestry, executable paths, user context and outbound
  connection direction.

## Sysmon Event Volume

The selected Sysmon export contains 830,389 events across the six
event IDs represented in the analysis. The 10 August 2016 subset
contains 122,302 events.

| Sysmon Event ID | Event type | Entire export | 10 August 2016 |
|---|---|---:|---:|
| 1 | Process creation | 767 | 388 |
| 2 | File creation time changed | 1,434 | 254 |
| 3 | Network connection | 659,112 | 62,406 |
| 5 | Process terminated | 684 | 357 |
| 6 | Driver loaded | 18 | 8 |
| 7 | Image loaded | 168,374 | 59,189 |
| **Total** | | **830,389** | **122,302** |

These are event-record counts, not unique process counts or malicious-event
counts. The 10 August subset includes all hosts in the selected export.

## Findings

### 1. Automated vulnerability scanning

IIS and HTTP telemetry show concentrated activity from `40.80.148.42`
against the Joomla application hosted at `192.168.250.70`.

The matching HTTP events include repeated POST requests to:

`/joomla/index.php/component/search/`

The activity includes Acunetix scanner indicators, file and path-access
probes, XSS test patterns, and PHP/command-execution-related probes.
IIS and HTTP records align on source, destination, request path, method,
user-agent and timestamps.

This supports a finding of automated vulnerability scanning and attempted
exploitation. HTTP 200 and 303 responses alone do not establish that a
test or exploit succeeded.

**Evidence:** E-006-01 and E-006-02.

### 2. Joomla file-manager access and executable presence

At `21:52:47.246 UTC`, a POST request from `40.80.148.42` invoked the
Joomla `com_extplorer` file-manager action `getdircontents` for `/joomla`.

The HTTP 200 response included a directory listing containing
`3791.exe`, shown as a 72.07 KB executable with read/write permissions.
The listing also included `agent.php`.

This confirms that `3791.exe` was present and visible in the web directory
at that time. It does not establish who uploaded it, when it was first
placed there, or the method used to introduce it.

**Evidence:** E-006-02.

### 3. Command execution and executable launch

Sysmon records `php-cgi.exe` spawning `cmd.exe` processes under the
application's process context. Selected commands include system and
network discovery activity such as `ifconfig`, `net user`,
`net view /domain`, `net session`, `net share`, `nslookup`, `ping`
and `tasklist`.

At `21:56:18.142 UTC`, approximately 3 minutes and 31 seconds after the
directory-listing response, Sysmon recorded:

`C:\inetpub\wwwroot\joomla\3791.exe`

The process ran as `NT AUTHORITY\IUSR`, with `cmd.exe` as its parent.
Sysmon then recorded `3791.exe` spawning command-shell processes at
`21:58:23.896 UTC` and `22:08:13.902 UTC`.

The executable SHA256 was:

`EC78C938D8453739CA2A370B9C275971EC46CAF6E479DE2B2D04E97CC47FA45D`

The HTTP directory listing and host process event strongly connect the
presence of the executable in the web root with its subsequent execution.
The file's origin and upload mechanism remain undetermined.

**Evidence:** E-006-02 and E-006-03.

### 4. IIS activity from 23.22.63.114

The IIS pivot identified 1,430 requests from `23.22.63.114` between
`21:45:10 UTC` and `22:21:34 UTC`.

The requests included:
- 1,236 requests to `/joomla/administrator/index.php`.
- 194 requests to `/joomla/agent.php`.
- 1,018 GET requests and 412 POST requests.
- 1,017 status-200 responses, 412 status-303 responses and one
  status-500 response.

Sysmon separately records outbound connections to this IP from
`php-cgi.exe` on port 1337 and from `3791.exe` on port 3791.

The relationship between the IIS client activity and outbound host
connections is noteworthy. The available evidence does not establish
that this IP was the operator, the source of the executable, or a
confirmed command-and-control server.

**Evidence:** E-006-01 and E-006-03.

### 5. Suspicious outbound communications

Sysmon records outbound connections initiated by `php-cgi.exe` from the
web server to:
- `23.22.63.114:1337`
- `108.161.187.134:80`

It also records an outbound connection initiated by `3791.exe` to
`23.22.63.114:3791`.

These connections are suspicious in the context of the observed command
execution and executable launch. The available evidence is insufficient
to confirm command-and-control or determine the purpose of every
connection.

**Evidence:** E-006-03.

## Unified Timeline (UTC)

| Timestamp (UTC) | Source | Event | Assessment |
|---|---|---|---|
| 2016-08-10 21:36:45.624 | Stream HTTP | Activity from `40.80.148.42` against `imreallynotbatman.com` begins in the selected scan window. | Automated scanning activity. |
| 2016-08-10 21:45:10 | IIS | Requests from `23.22.63.114` begin against Joomla administrator endpoint. | Separate client activity; relationship to scanning is not established. |
| 2016-08-10 21:48:10–21:48:12 | Sysmon EID 3 | `php-cgi.exe` initiates connections to `108.161.187.134:80`. | Suspicious outbound activity. |
| 2016-08-10 21:52:47.246 | Stream HTTP | `com_extplorer` returns a `/joomla` directory listing containing `3791.exe`. | Executable is present and visible before execution. |
| 2016-08-10 21:55:22–21:55:33 | Sysmon EID 1 | `php-cgi.exe` spawns command shells running commands including `echo`, `dir`, `ls` and `ifconfig`. | Application-associated command execution. |
| 2016-08-10 21:56:18.142 | Sysmon EID 1 | `3791.exe` starts from the Joomla web root under `NT AUTHORITY\IUSR`. | Executable launch confirmed. |
| 2016-08-10 21:56:19.251 | Sysmon EID 3 | `3791.exe` initiates a connection to `23.22.63.114:3791`. | Suspicious outbound connection. |
| 2016-08-10 21:58:23.896 | Sysmon EID 1 | `3791.exe` spawns `cmd.exe`. | Child command-shell execution. |
| 2016-08-10 22:06:22.718 | Sysmon EID 3 | `php-cgi.exe` connects to `23.22.63.114:1337`. | Suspicious outbound connection. |
| 2016-08-10 22:08:13.902 | Sysmon EID 1 | `3791.exe` spawns another `cmd.exe`. | Further child command-shell execution. |
| 2016-08-10 22:13:48.095 | Sysmon EID 3 | `php-cgi.exe` connects to `23.22.63.114:1337`. | Repeated outbound connection. |
| 2016-08-10 22:19:11.509 | Sysmon EID 3 | `php-cgi.exe` connects to `23.22.63.114:1337`. | Repeated outbound connection. |
| 2016-08-10 22:21:34 | IIS | Last observed request in the selected `23.22.63.114` IIS pivot. | End of this pivot's observed activity. |
| 2016-08-10 22:22:27.612 | Stream HTTP | End of the selected `40.80.148.42` HTTP activity window. | End of selected scan window. |

The scanning, IIS client activity and host process activity overlap.
The evidence does not support describing host execution as occurring
only after scanning had ended.

## ATT&CK Technique Candidates

Technique IDs checked against MITRE ATT&CK Enterprise v20.1 on 1 December 2026.


These mappings describe observed behavior or investigative hypotheses;
they are not proof of a specific exploit or actor.

| Technique | Name | Assessment |
|---|---|---|
| T1190 | Exploit Public-Facing Application | Hypothesis: the public-facing Joomla/PHP application may have been exploited. The exact vulnerability and exploit path are not established. |
| T1059.003 | Windows Command Shell | Observed: Sysmon records `cmd.exe` spawned by `php-cgi.exe` and `3791.exe`. |
| T1016 | System Network Configuration Discovery | Supported by the observed `ifconfig` command. |
| T1018 | Remote System Discovery | Supported by the observed `net view /domain` command. |

No ATT&CK mapping for confirmed ingress tool transfer or confirmed
command-and-control is made because the available evidence does not
establish those behaviors.

### IOC Normalization

Five indicators (three IPv4 addresses, one domain and one SHA256 hash) were processed using the SOC-Casebook IOC enrichment utility on 3 December 2026. All five were successfully normalized. Results are saved in `analysis/ioc-normalization-2026-12-03.json`.

Live VirusTotal reputation lookups were not performed because an API key was unavailable. No external reputation verdict is claimed.

## Detection Opportunities

Recommended defensive detections based on the observed activity:

1. Alert when IIS worker processes or `php-cgi.exe` spawn command shells
   such as `cmd.exe`.
2. Alert on executable launches from writable web application directories.
3. Monitor web-server processes initiating outbound connections to
   uncommon external destinations or ports.
4. Correlate web file-manager access and directory enumeration with
   subsequent process creation in the same web root.
5. Review repeated requests to administrative endpoints and file-manager
   actions, especially when followed by unusual process or network events.

These are detection recommendations derived from this case, not claims
that a production detection rule was deployed or tested.

## Impact Assessment

The evidence confirms execution of commands on the web server and
execution of an additional binary from the Joomla web directory. This
indicates that the web application environment was compromised.

The observed discovery commands suggest activity beyond simple
vulnerability scanning. Suspicious outbound connections indicate
possible external communication from the compromised host.

The available exports do not establish:
- Whether sensitive information was accessed or exfiltrated.
- Whether additional hosts were compromised.
- Whether persistence was established.
- The identity of the operator.
- Whether the observed outbound connections represent confirmed
  command-and-control.

## Indicators Observed

| Indicator | Type | Context |
|---|---|---|
| `40[.]80[.]148[.]42` | IPv4 | Source of concentrated HTTP scanning and Joomla file-manager request. |
| `23[.]22[.]63[.]114` | IPv4 | IIS client and destination of outbound Sysmon connections. |
| `108[.]161[.]187[.]134` | IPv4 | Destination of outbound connections initiated by `php-cgi.exe`. |
| `imreallynotbatman[.]com` | Domain | Joomla site in the HTTP telemetry. |
| `C:\inetpub\wwwroot\joomla\3791.exe` | File path | Executable observed in web directory and executed by the host. |
| `EC78C938D8453739CA2A370B9C275971EC46CAF6E479DE2B2D04E97CC47FA45D` | SHA256 | Hash recorded for `3791.exe` in Sysmon telemetry. |

No external reputation lookup is claimed in this case. The indicators are
reported from the supplied dataset, not presented as independently
validated threat-intelligence verdicts.

## Recommended Response

1. Isolate the affected web server from untrusted networks while
   preserving relevant evidence.
2. Preserve a forensic image and relevant web, application, Windows and
   network logs.
3. Investigate the executable and its hash in an approved malware-analysis
   environment.
4. Review web application files, plugins, accounts and configuration for
   unauthorized changes.
5. Rotate credentials and secrets accessible to the affected application
   or server.
6. Review outbound connections and related activity across other systems.
7. Rebuild the server from a trusted baseline if integrity cannot be
   established.

## Limitations and Confidence

- This investigation used selected public BOTS v1 CSV exports, not a
  complete enterprise SIEM environment.
- Splunk was not deployed; analysis was performed on exported telemetry.
- The available data does not establish the full scope of compromise or
  confirm data exfiltration.
- The HTTP directory listing confirms the executable's presence at
  21:52:47 UTC, not its upload time or method.
- Suspicious outbound connections are not, by themselves, proof of
  command-and-control.
- No actor attribution or external reputation verdict is made.
- Findings are limited to the records and time periods available in the
  selected exports.

**What could change this assessment:** additional file-system or application
audit logs could establish how `3791.exe` arrived; memory or network
payload evidence could clarify the purpose of outbound connections; and
broader host and network telemetry could establish persistence, lateral
movement or data access.

## Final Assessment

The combined web and host telemetry supports a **high-confidence finding
of web-server compromise**, likely involving exploitation of the
public-facing Joomla/PHP application. The file-manager response listed
`3791.exe` in the web root shortly before Sysmon recorded its execution.
Command execution, host-discovery activity and suspicious outbound
communications were also observed.

**Final verdict: Confirmed web-server compromise — High priority, escalate
for incident response.**


## References

- [PB-006 — Web-server compromise investigation](../../../playbooks/PB-006-web-server-compromise.md)

- **Dataset:** Splunk Boss of the SOC (BOTS) v1, selected CSV-by-sourcetype
  exports. Source location and CC0 licence information are documented in
  [`evidence/source-register.md`](../evidence/source-register.md).
- **MITRE ATT&CK:** Enterprise knowledge base,
  [MITRE ATT&CK](https://attack.mitre.org/). Technique IDs checked against
  Enterprise v20.1 on 1 December 2026.
- **Analysis tools:** Python 3 and Linux command-line utilities.
- **Host telemetry:** Windows Sysmon events supplied in the BOTS v1 dataset.

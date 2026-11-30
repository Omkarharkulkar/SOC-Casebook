# CASE-006: SIEM-Style Web Server Compromise Investigation

## Executive Summary

Analysis of selected Splunk BOTS v1 security telemetry identified automated vulnerability scanning against a Joomla/PHP web application, followed by evidence of command execution on the web server.

Sysmon process telemetry records `php-cgi.exe` spawning Windows command-shell processes. It also records an executable, `3791.exe`, running from the Joomla web directory under the IIS worker identity. The executable subsequently spawned command-shell processes and initiated an outbound network connection.

Additional outbound connections were observed from `php-cgi.exe` to external IP addresses. These communications are suspicious in the context of the preceding application activity, but the available evidence does not establish confirmed command-and-control activity or attribute the activity to a specific actor.

**Verdict:** Confirmed web-server compromise, likely following exploitation of the public-facing Joomla/PHP application.

**Priority:** High
**Confidence:** High for compromise and command execution; undetermined for the full scope and impact.

## Scope and Data Sources

This investigation used selected CSV-by-sourcetype exports from the public Splunk BOTS v1 dataset:

- IIS web-server logs.
- Stream HTTP telemetry.
- Sysmon operational events, primarily process creation and network connection events.

The analysis focused on activity involving the web server at `192.168.250.70`, particularly on 10 August 2016.

The raw exports and focused Sysmon extraction were retained outside the Git repository. They are not included in this portfolio case.

## Tool Feasibility and Method

Splunk was considered as the intended SIEM platform. A resource assessment on the available Windows system found approximately 1.43 GB of available RAM with virtual machines and other applications closed. Splunk deployment was therefore not pursued because the available memory was insufficient for a reliable local investigation environment.

The case was completed using selected BOTS v1 CSV exports and Python-based parsing and analysis. This is documented as a SIEM-style investigation using exported telemetry; Splunk was not installed or used, and no SPL queries are claimed.

The analysis included:
- Profiling the selected IIS, HTTP and Sysmon exports.
- Identifying unusual HTTP methods, request paths, status codes and scanner indicators.
- Reviewing HTTP request parameters for vulnerability-testing patterns.
- Correlating web activity with host-level process and network telemetry.
- Reviewing process ancestry, executable paths, user context and outbound connection direction.

## Findings

### 1. Automated vulnerability scanning

IIS and HTTP telemetry show concentrated activity from `40.80.148.42` against the Joomla application hosted at `192.168.250.70`.

The matching HTTP events include repeated POST requests to:

`/joomla/index.php/component/search/`

The activity includes Acunetix scanner indicators, file and path-access probes, XSS test patterns, and PHP/command-execution-related probes. The IIS and HTTP records align on source, destination, request path, method, user-agent and timestamps.

This supports a finding of automated vulnerability scanning and attempted exploitation. HTTP 200 and 303 responses alone do not establish that a test or exploit succeeded.

### 2. Command execution on the web server

Sysmon process telemetry records `php-cgi.exe` spawning `cmd.exe` processes. The associated command activity includes system and environment discovery commands.

This is host-level evidence of command execution associated with the web application process context. It is materially stronger than interpreting HTTP request payloads alone.

### 3. Executable launched from the web directory

Sysmon records the execution of:

`C:\inetpub\wwwroot\joomla\3791.exe`

The process was observed on 10 August 2016 at `21:56:18.142 UTC`, running as `NT AUTHORITY\IUSR`, with `cmd.exe` as its parent.

The executable subsequently spawned `cmd.exe` processes. Sysmon also records an outbound connection initiated by `3791.exe` to `23.22.63.114:3791` shortly after its execution.

The executable's presence and execution from the web directory, its process ancestry and its network activity strongly support compromise. The available dataset does not independently establish the executable's origin or operator.

### 4. Suspicious outbound communications

Sysmon records outbound connections initiated by `php-cgi.exe` from the web server to:

- `23.22.63.114:1337`
- `108.161.187.134:80`

It also records an outbound connection initiated by `3791.exe` to `23.22.63.114:3791`.

These connections are suspicious when considered alongside the observed command execution and executable launch. However, the available evidence is insufficient to confirm command-and-control or determine the purpose of every connection.

## Timeline

The HTTP/IIS activity window is reported in MDT (UTC-6). Sysmon event timestamps are reported in UTC. See `analysis/timeline.csv` for selected event times.

## Impact Assessment

The evidence confirms execution of commands on the web server and execution of an additional binary from the Joomla web directory. This indicates that the web application environment was compromised.

The observed discovery commands suggest activity beyond simple vulnerability scanning. Suspicious outbound connections indicate possible external communication from the compromised host.

The available exports do not establish:
- Whether sensitive information was accessed or exfiltrated.
- Whether additional hosts were compromised.
- Whether persistence was established.
- The identity of the operator.
- Whether the observed outbound connections represent confirmed command-and-control.

## Recommended Response

1. Isolate the affected web server from untrusted networks while preserving relevant evidence.
2. Preserve a forensic image and relevant web, application, Windows and network logs.
3. Investigate the executable and its hash in an approved malware-analysis environment.
4. Review web application files, plugins, accounts and configuration for unauthorized changes.
5. Rotate credentials and secrets accessible to the affected application or server.
6. Review outbound connections and related activity across other systems.
7. Rebuild the server from a trusted baseline if integrity cannot be established.

## Limitations

- This investigation used selected public BOTS v1 CSV exports, not a complete enterprise SIEM environment.
- Splunk was not deployed; the analysis was performed on exported telemetry.
- The available data does not establish the full scope of compromise or confirm data exfiltration.
- Suspicious outbound connections are not, by themselves, proof of command-and-control.
- No actor attribution is made.
- Findings are limited to the records and time periods available in the selected exports.

## Final Assessment

The combined web and host telemetry supports a **high-confidence finding of web-server compromise**, likely following exploitation of the public-facing Joomla/PHP application. Command execution, execution of `3791.exe` from the web directory, host-discovery activity and suspicious outbound communications were observed.

**Final verdict: Confirmed web-server compromise — High priority, escalate for incident response.**

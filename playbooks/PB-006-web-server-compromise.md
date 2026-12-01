# PB-006: Web-server Compromise Investigation

## Purpose

Provide an L1 workflow for investigating suspicious web-server activity and identifying possible compromise through web application, process and network telemetry.

**Scope:** IIS/PHP web servers, HTTP access logs, Windows Sysmon and related host/network telemetry.

**Audience:** SOC L1 analysts performing initial triage and evidence collection.

## Quick Triage

1. Identify the affected web server, application and investigation time window.
2. Review HTTP requests for scanning, unusual methods, suspicious paths and application-management endpoints.
3. Identify requests involving file managers, upload functionality or unexpected executable files.
4. Review host telemetry for web-server processes spawning command interpreters or unexpected executables.
5. Correlate process creation with executable paths, user context and network connections.
6. Preserve relevant logs and escalate credible evidence of command execution.

Do not conclude that a server is compromised from scanning activity alone.

## Decision Table

| Observation | Initial assessment | Action |
|---|---|---|
| Repeated probes or vulnerability scans | Reconnaissance may be occurring | Review source, targets and subsequent requests |
| Unexpected executable listed in a web directory | Potential unauthorized file presence | Correlate with file-system and process telemetry |
| Web-server process spawns `cmd.exe` or PowerShell | Suspicious server-side command execution | Escalate for host investigation |
| Executable runs from a web-accessible directory | High-risk execution context | Preserve process and file evidence |
| Web-server process initiates unusual outbound connections | Possible command-and-control or other external communication | Correlate destination, timing and process |
| Only scanning indicators are present | Compromise not established | Continue monitoring and document limitations |

## Investigation Steps

### 1. Review HTTP and IIS activity

Collect:

- Source and destination IP addresses.
- Request timestamps and HTTP methods.
- Requested paths and query parameters.
- HTTP status codes and user-agent strings.
- Requests to administrative, file-management or upload endpoints.
- References to unexpected files or executable names.

Look for concentrated scanning, repeated probes, suspicious parameters and requests immediately preceding host-level activity.

### 2. Correlate web activity with host events

Review Sysmon process-creation events and identify:

- Parent process and child process.
- Process image and command line.
- User account and logon context.
- Event timestamp.
- Executable path.

Pay particular attention to web-server worker processes or PHP interpreters spawning command interpreters or unexpected binaries.

A process relationship is stronger evidence when supported by matching timestamps, paths and user context.

### 3. Review executable presence and execution

For unexpected executables:

- Record the full path and filename.
- Record available file hashes.
- Identify the process that launched the executable.
- Correlate execution time with HTTP requests.
- Preserve the relevant event records.

A directory listing can establish that a file was present at a particular time. It does not independently establish when or how the file arrived.

### 4. Review outbound network activity

Identify network connections associated with suspicious processes.

Record:

- Process image and process identifier.
- Destination IP and port.
- Connection timestamp.
- Direction and available connection status.
- Related HTTP or DNS observations.

Distinguish observed outbound communication from confirmed command-and-control. A suspicious destination or unusual port alone is insufficient to establish C2.

### 5. Assess scope and impact

Check available telemetry for:

- Additional suspicious processes.
- Unexpected accounts or privilege changes.
- Persistence indicators.
- Connections to other internal systems.
- Evidence of file access or data transfer.
- Similar activity on other servers.

Document unavailable telemetry as a limitation rather than treating the absence of records as proof that activity did not occur.

## Evidence to Preserve

- Relevant IIS and application logs.
- Relevant HTTP request and response records.
- Sysmon process-creation and network-connection events.
- Process ancestry and command-line details.
- Executable paths and available hashes.
- DNS and network telemetry.
- Source file hashes and evidence acquisition notes.
- A UTC-normalized event timeline.

Preserve original evidence before performing investigative transformations. Keep raw exports separate from derived analysis.

## Escalation Criteria

Escalate to L2 or incident response when evidence supports:

- Command execution by a web-server process.
- Execution of an unexpected binary from a web-accessible directory.
- Unauthorized changes to application files or configuration.
- Suspicious outbound communication associated with a compromised process.
- Possible persistence, credential access or lateral movement.

Include the affected host, timeline, process relationships, relevant indicators, evidence references and unresolved questions.

## Closure Guidance

A case may be closed as scanning activity when the available evidence shows probing without corroborating host-level compromise.

When process telemetry confirms suspicious command execution, do not close the case as routine scanning. Escalate and document the confirmed behavior separately from unconfirmed C2, exfiltration or attribution.

## Case Example

**CASE-006 — Web Server Compromise Investigation**

The BOTS v1 telemetry showed a Joomla file-manager directory listing that included `3791.exe` in the web root. Sysmon subsequently recorded execution of that binary under the IIS-related `IUSR` account, followed by command-shell activity.

This supports a high-confidence finding of web-server compromise and command execution. Outbound connections were observed, but the available evidence did not confirm command-and-control or data exfiltration.

## References

- CASE-006: `cases/CASE-006-web-server-compromise/report/incident-report.md`
- MITRE ATT&CK Enterprise: technique references should be checked against the version used in the case report.
- Sysmon event documentation and Microsoft IIS logging documentation.

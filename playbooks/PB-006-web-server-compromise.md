# PB-006: Web-server Compromise Investigation

| Field | Value |
|---|---|
| Playbook ID | PB-006 |
| Version | 1.1 |
| Status | Final |
| Category | Web-server compromise |
| Related Case | CASE-006 |
| Platform | IIS, PHP and Windows |
| Audience | SOC L1 Analyst |
| Owner | SOC-Casebook |
| Last Updated | 2 December 2026 |

## 1. Purpose

Provide an L1 workflow for investigating suspicious web-server activity and identifying possible compromise through web application, process and network telemetry.

**Scope:** IIS/PHP web servers, HTTP access logs, Windows Sysmon and related host/network telemetry.

**Audience:** SOC L1 analysts performing initial triage and evidence collection.

## 2. Quick Triage

1. Identify the affected web server, application and investigation time window.
2. Review HTTP requests for scanning, unusual methods, suspicious paths and application-management endpoints.
3. Identify requests involving file managers, upload functionality or unexpected executable files.
4. Review host telemetry for web-server processes spawning command interpreters or unexpected executables.
5. Correlate process creation with executable paths, user context and network connections.
6. Identify possible indicators of compromise (IOCs) and check them using approved enrichment sources.
7. Preserve relevant logs and escalate credible evidence of command execution.

Do not conclude that a server is compromised from scanning activity alone.

## 3. Initial Assessment and Decision Table

| Observation | Initial assessment | Action |
|---|---|---|
| Repeated probes or vulnerability scans | Reconnaissance may be occurring | Review source, targets and subsequent requests |
| Unexpected executable listed in a web directory | Potential unauthorized file presence | Correlate with file-system and process telemetry |
| Web-server process spawns `cmd.exe` or PowerShell | Suspicious server-side command execution | Escalate for host investigation |
| Executable runs from a web-accessible directory | High-risk execution context | Preserve process and file evidence |
| Web-server process initiates unusual outbound connections | Possible external communication | Correlate destination, timing and process |
| Only scanning indicators are present | Compromise not established | Continue monitoring and document limitations |

## 4. Investigation Steps

### 4.1 Review HTTP and IIS Activity

Collect:

- Source and destination IP addresses.
- Request timestamps and HTTP methods.
- Requested paths and query parameters.
- HTTP status codes and user-agent strings.
- Requests to administrative, file-management or upload endpoints.
- References to unexpected files or executable names.

Look for concentrated scanning, repeated probes, suspicious parameters and requests immediately preceding host-level activity.

For IIS, confirm the configured log directory and field layout before interpreting records. Common IIS W3C fields include:

- `date` and `time`
- `c-ip`
- `cs-method`
- `cs-uri-stem`
- `cs-uri-query`
- `sc-status`
- `cs(User-Agent)`

IIS timestamps are commonly recorded in UTC. Confirm the log configuration and normalize timestamps before correlating with host events.

### 4.2 Correlate Web Activity with Host Events

Review Sysmon process-creation events and identify:

- Parent process and child process.
- Process image and command line.
- User account and logon context.
- Event timestamp.
- Executable path.
- Process identifiers and parent process identifiers.

Pay particular attention to web-server worker processes or PHP interpreters spawning command interpreters or unexpected binaries.

Examples of processes to investigate include:

- IIS worker process: `w3wp.exe`
- PHP interpreter: `php-cgi.exe` or `php.exe`
- Command interpreter: `cmd.exe`
- PowerShell: `powershell.exe`

A process relationship is stronger evidence when supported by matching timestamps, paths and user context. A web-server process launching a child process is suspicious in context, but should be assessed against the application's expected behavior.

### 4.3 Review Executable Presence and Execution

For unexpected executables:

1. Record the full path and filename.
2. Record available file hashes, particularly SHA-256.
3. Identify the process that launched the executable.
4. Correlate execution time with HTTP requests.
5. Check whether the file is expected for the application.
6. Preserve the relevant event records and file metadata.

Pay attention to unexpected executables in web roots, upload directories and other web-accessible paths.

A directory listing can establish that a file was present at a particular time. It does not independently establish when or how the file arrived.

### 4.4 Review Outbound Network Activity

Identify network connections associated with suspicious processes.

Record:

- Process image and process identifier.
- Destination IP and port.
- Connection timestamp.
- Direction and available connection status.
- Related HTTP or DNS observations.

Use Sysmon network-connection events where available. Correlate process identifiers and timestamps with process-creation records.

Distinguish observed outbound communication from confirmed command-and-control. A suspicious destination or unusual port alone is insufficient to establish C2.

### 4.5 Assess Scope and Impact

Check available telemetry for:

- Additional suspicious processes.
- Unexpected accounts or privilege changes.
- Persistence indicators.
- Connections to other internal systems.
- Evidence of file access or data transfer.
- Similar activity on other servers.
- Changes to application files or configuration.

Document unavailable telemetry as a limitation rather than treating the absence of records as proof that activity did not occur.

## 5. IOC Identification and Enrichment

### 5.1 Extract Potential Indicators

Identify relevant indicators from the investigation:

| Indicator type | Examples |
|---|---|
| Network | Source IP, destination IP, domain, URL |
| File | Executable path, filename, SHA-256 hash |
| Process | Image name, command line, parent-child relationship |
| Web | Suspicious URI, upload endpoint, unusual request pattern |
| Account | Unexpected account or service identity |

Do not treat every source IP, URL or filename as malicious. Separate confirmed observations from suspected indicators.

### 5.2 Validate and Enrich Indicators

1. Preserve the original indicator and its evidence reference.
2. Normalize values where appropriate, including timestamps and domain formats.
3. Defang URLs and domains when recording them in reports.
4. Calculate file hashes using approved tools where file access is authorized.
5. Check indicators using approved internal enrichment tools and reputable threat-intelligence sources.
6. Record the source, lookup time and result.
7. Consider indicator age, reputation limitations and possible shared hosting.
8. Correlate enrichment results with local evidence before assigning a verdict.

An external reputation result is supporting context, not proof of compromise.

### 5.3 Record IOC Results

| Field | Value |
|---|---|
| Indicator | |
| Indicator type | |
| Evidence reference | |
| Enrichment source | |
| Lookup time (UTC) | |
| Result | |
| Analyst assessment | |
| Confidence | |

Do not submit private files, internal URLs or sensitive organizational data to public scanning or enrichment services unless explicitly authorized.

## 6. Severity and Confidence Assessment

Assess severity and confidence separately. Severity describes potential impact; confidence describes how strongly the available evidence supports the finding.

| Severity | Guidance | Example |
|---|---|---|
| Critical | Confirmed or strongly supported compromise with major impact, such as privileged access or broad internal impact | Web-server compromise followed by confirmed lateral movement |
| High | Credible evidence of unauthorized command execution or executable activity | Web worker launches an unexpected binary and command interpreter |
| Medium | Suspicious web or host activity without sufficient confirmation of compromise | Unexpected executable present, but execution is not established |
| Low | Reconnaissance or isolated suspicious requests without corroborating host evidence | Repeated vulnerability probes only |

| Confidence | Guidance |
|---|---|
| High | Multiple independent telemetry sources support the same finding |
| Medium | Relevant evidence exists, but important details remain unconfirmed |
| Low | Finding is based on a single indicator, incomplete telemetry or an unverified alert |

Do not raise confidence solely because an external reputation source labels an indicator suspicious.

## 7. False Positives and Legitimate Activity

Consider legitimate explanations before escalation or closure.

| Activity | Possible benign explanation | Validation |
|---|---|---|
| Repeated HTTP requests | Authorized vulnerability scanner | Verify scanner ownership, approved scope and test window |
| Suspicious web paths | Authorized penetration test | Confirm authorization, target and activity window |
| Web worker spawning a child process | Expected application or maintenance behavior | Check application documentation, deployment records and process context |
| Executable in a web directory | Approved application component or deployment artifact | Verify owner, deployment record and file hash |
| Outbound web-server connection | Application update, API call or monitoring | Confirm destination and expected application behavior |

An authorized scanner or penetration test can generate activity resembling an attack. Verify the approved change or test record, source systems, scope and time window.

Authorization does not automatically make every observed action harmless. Unexpected activity outside the approved scope or time window should still be investigated.

## 8. MITRE ATT&CK Mapping Candidates

Map only behavior supported by evidence. These are investigation candidates, not automatic conclusions.

| Technique | Name | Evidence to support mapping |
|---|---|---|
| T1190 | Exploit Public-Facing Application | Evidence that a public-facing application vulnerability was exploited; suspicious requests alone are insufficient |
| T1059.003 | Windows Command Shell | Evidence of command-shell execution, such as `cmd.exe` process creation and relevant command-line context |
| T1033 | System Owner/User Discovery | Evidence of commands or activity identifying logged-on users or system owners |
| T1082 | System Information Discovery | Evidence of commands or activity collecting operating-system or host information |
| T1016 | System Network Configuration Discovery | Evidence of commands or activity collecting network configuration |
| T1057 | Process Discovery | Evidence of process enumeration |
| T1007 | System Service Discovery | Evidence of service enumeration |
| T1049 | System Network Connections Discovery | Evidence of network-connection enumeration |
| T1087.001 | Account Discovery: Local Account | Evidence of local-account enumeration |

Do not assign T1190 simply because a web server received suspicious requests. Do not assign discovery techniques based only on the presence of a command interpreter.

Record the observed command, event reference and reasoning for each mapping.

Technique IDs and names checked against MITRE ATT&CK Enterprise v20.1 on 1 December 2026.

## 9. Detection and Monitoring Improvements

Consider the following defensive detection opportunities.

### 9.1 Web Worker Spawning a Command Interpreter

Monitor process creation where:

- `w3wp.exe` launches `cmd.exe` or PowerShell.
- `php-cgi.exe` or `php.exe` launches a command interpreter.
- A web application worker launches an unexpected scripting or system utility process.

Review parent image, child image, command line, user context and application behavior.

### 9.2 Executable Created or Executed in a Web Root

Monitor for:

- New executable files in web-accessible directories.
- Executable file creation in upload directories.
- Execution of binaries from web roots or temporary application directories.
- Unexpected changes to application scripts or configuration.

Correlate file-creation telemetry with process execution and nearby HTTP requests.

### 9.3 Outbound Connections from Web Processes

Monitor network connections associated with:

- `w3wp.exe`
- `php-cgi.exe`
- `php.exe`

Investigate unexpected external destinations, unusual ports and connections that do not match the application's normal behavior.

### 9.4 Detection Quality

- Establish a baseline for normal web-worker process behavior.
- Document approved administrative tools and deployment activity.
- Correlate IIS, Sysmon, DNS and network telemetry.
- Test detections against authorized scanner and penetration-test activity.
- Record missing event coverage and logging limitations.
- Tune alerts using validated benign activity without suppressing relevant evidence.

## 10. Example Investigation Queries

These examples are read-only and intended for authorized defensive investigation. Adjust paths, time windows and event sources to the environment.

### 10.1 IIS Log Review with PowerShell

IIS logs are normally stored as W3C text files. Confirm the actual log directory and field layout first.

Example: find requests containing selected suspicious-looking terms in a known IIS log file:

```powershell
$Log = "C:\inetpub\logs\LogFiles\W3SVC1\u_ex260120.log"

Select-String -Path $Log `
  -Pattern 'cmd.exe|powershell|3791\.exe|filemanager|upload'
```

This is a preliminary text search, not a verdict. Review the complete matching records, surrounding requests, timestamps and configured IIS fields.

Example: review requests returning HTTP 500 or 404 responses:

```powershell
Select-String -Path $Log `
  -Pattern '\s(404|500)\s'
```

Confirm the position of `sc-status` in the log format before relying on this simple text filter. For structured analysis, parse the W3C header fields and filter the status column.

### 10.2 Sysmon Process-Creation Query

Sysmon Event ID 1 records process creation when the relevant event collection is enabled.

Example: retrieve recent process-creation events:

```powershell
$StartTime = (Get-Date).AddHours(-24)

Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 1
    StartTime = $StartTime
} | Where-Object {
    $_.Message -match 'w3wp\.exe|php-cgi\.exe|php\.exe|cmd\.exe|powershell\.exe'
} | Select-Object TimeCreated, Id, Message
```

Review the full event details, particularly `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `User`, `ProcessId` and `ParentProcessId`, where available.

### 10.3 Sysmon Network-Connection Query

Sysmon Event ID 3 records network connections when enabled in the Sysmon configuration.

```powershell
$StartTime = (Get-Date).AddHours(-24)

Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 3
    StartTime = $StartTime
} | Where-Object {
    $_.Message -match 'w3wp\.exe|php-cgi\.exe|php\.exe'
} | Select-Object TimeCreated, Id, Message
```

Correlate the process identifier and timestamp with Event ID 1. Event ID 3 may not be collected in every environment.

### 10.4 Sysmon File-Creation Query

Sysmon Event ID 11 records file creation when enabled.

```powershell
$StartTime = (Get-Date).AddHours(-24)

Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 11
    StartTime = $StartTime
} | Where-Object {
    $_.Message -match 'inetpub|wwwroot|htdocs'
} | Select-Object TimeCreated, Id, Message
```

Review the target filename, process image and event time. Event ID 11 records file creation activity; it does not independently establish maliciousness.

**Query limitations:**

- These examples depend on available logs and event collection settings.
- A query returning no results does not prove that activity did not occur.
- Validate the time window, event source and field availability.
- Preserve relevant original event records before performing further analysis.

## 11. Evidence to Preserve

- Relevant IIS and application logs.
- Relevant HTTP request and response records.
- Sysmon process-creation and network-connection events.
- Relevant Sysmon file-creation events.
- Process ancestry and command-line details.
- Executable paths and available hashes.
- DNS and network telemetry.
- Source file hashes and evidence acquisition notes.
- A UTC-normalized event timeline.
- Scanner or penetration-test authorization records, if applicable.

Preserve original evidence before performing investigative transformations. Keep raw exports separate from derived analysis.

## 12. Escalation Criteria

Escalate to L2 or incident response when evidence supports:

- Command execution by a web-server process.
- Execution of an unexpected binary from a web-accessible directory.
- Unauthorized changes to application files or configuration.
- Suspicious outbound communication associated with a compromised process.
- Possible persistence, credential access or lateral movement.
- Multiple independent indicators supporting web-server compromise.

Include the affected host, timeline, process relationships, relevant indicators, evidence references and unresolved questions.

Do not independently delete files, terminate processes, block infrastructure or modify the affected server unless the action is authorized by the incident-response process.

## 13. L2 Handoff Template

```text
CASE / ALERT ID:
PB-006 — Web-server Compromise Investigation

Affected host:
IP address:
Web server / application:
Investigation time window (UTC):

Initial alert or reason for investigation:

Observed HTTP activity:
Relevant source IPs:
Relevant request paths:

Process evidence:
Parent process:
Child process:
Command line:
User context:
Event references:

Executable evidence:
File path:
Filename:
SHA-256:

Network evidence:
Process:
Destination IP/domain:
Destination port:
Connection timestamp:

IOC enrichment:
Indicators checked:
Sources and results:

Severity:
Confidence:
ATT&CK mappings and evidence:

Benign explanations considered:
Scanner / penetration-test authorization checked:

Confirmed findings:
Unconfirmed findings:
Evidence references:
Telemetry limitations:
Actions already taken:
Recommended L2 follow-up:
Analyst:
Handoff timestamp (UTC):
```

## 14. Closure Guidance and Template

A case may be closed as scanning activity when the available evidence shows probing without corroborating host-level compromise and the investigation has documented its telemetry limitations.

When process telemetry confirms suspicious command execution, do not close the case as routine scanning. Escalate and document confirmed behavior separately from unconfirmed C2, exfiltration or attribution.

### Closure Template

```text
CASE / ALERT ID:
PB-006 — Web-server Compromise Investigation

Affected host:
Investigation period (UTC):

Final disposition:
[ ] Benign / authorized activity
[ ] Suspicious activity — not confirmed
[ ] Confirmed compromise
[ ] Escalated to L2 / incident response

Summary of observed activity:

Evidence reviewed:
- IIS / application logs:
- Sysmon events:
- File evidence:
- Network / DNS telemetry:

Confirmed findings:

Unconfirmed findings:

False positives considered:
Authorization / change record checked:

Severity:
Confidence:

ATT&CK mappings supported by evidence:

Evidence preserved:
Evidence references:

Containment or remediation:
[ ] Not performed by L1
[ ] Performed under approved authorization
Details:

Reason for closure or escalation:

Remaining limitations:
Analyst:
Closure timestamp (UTC):
```

## 15. Case Example — CASE-006

The BOTS v1 telemetry showed a Joomla file-manager directory listing that included `3791.exe` in the web root. Sysmon subsequently recorded execution of that binary under the IIS-related `IUSR` account, followed by command-shell activity.

This supports a high-confidence finding of web-server compromise and command execution.

Outbound connections were observed, but the available evidence did not confirm command-and-control or data exfiltration.

Keep the distinction between confirmed execution and unconfirmed network impact in the final incident report.

## 16. References

- CASE-006: `cases/CASE-006-web-server-compromise/report/incident-report.md`
- MITRE ATT&CK Enterprise: technique references should be checked against the version used in the case report.
- Microsoft Sysmon documentation.
- Microsoft IIS logging documentation.

- Project tool reference: `docs/tools.md`.
- Windows event and process review: Windows Security/System logs and Sysmon event data.
- Project analysis scripts: `cases/CASE-006-web-server-compromise/scripts/profile_bots.py` and `cases/CASE-006-web-server-compromise/scripts/pivot_bots.py`.
- Evidence integrity: `sha256sum` for checking evidence manifests.

## 17. Changelog

| Version | Date | Changes |
|---|---|---|
| 1.1 | 2 December 2026 | Added structured sections, IOC handling, severity and confidence guidance, false-positive handling, ATT&CK candidates, detection improvements, IIS and Sysmon queries, and L2 handoff and closure templates. |

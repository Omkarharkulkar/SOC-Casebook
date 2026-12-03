# PB-002: FTP-Related Process Activity Investigation

| Field | Value |
|---|---|
| Playbook ID | PB-002 |
| Version | 1.1 |
| Status | Final |
| Related Case | CASE-002 |
| Category | Windows process investigation |
| Intended Audience | SOC L1 |
| Owner | SOC-Casebook |
| Last Reviewed | 2 December 2026 |

## 1. Purpose and Scope

This playbook provides a SOC L1 workflow for investigating Windows process-creation alerts involving the built-in FTP client (`ftp.exe`), FTP-related command-line activity, or detections involving possible indirect command execution through FTP.

A notable process relationship is:

`ftp.exe` → `cmd.exe`

Windows FTP supports a local shell escape through the `!` command. This allows an FTP session to invoke a local command interpreter. The FTP client also supports the `-s:<filename>` argument, which reads FTP commands from a script file.

These behaviors can be legitimate, but unexpected use requires investigation.

The presence of an FTP-related process or command does not independently prove that a file was transferred, that the transfer succeeded, or that the activity was malicious.

**Primary objectives:**
- Validate the alert and its detection logic.
- Establish the process, user, host and time context.
- Investigate FTP-related command-line arguments and child processes.
- Correlate process activity with available network and file evidence.
- Distinguish authorized administration from unexplained activity.
- Document findings and escalate when necessary.

## 2. Quick Triage

Record the following before investigating:

| Field | Information to collect |
|---|---|
| Alert | Name, severity and detection source |
| Time | Event timestamp and timezone |
| Host | Hostname and relevant asset context |
| User | Account associated with the process |
| Process | Image name and full executable path |
| Command | Available command-line details |
| Parent | Parent process and process ID |
| Child | Child process and process ID |
| FTP script | Script path supplied through `-s:`, if present |
| Destination | FTP server address, if available |
| Event | Event ID or record identifier |
| Rule | Rule name, version and status |

Check whether the detection rule is experimental, disabled, or marked `test`.

A test rule can be useful for investigation, but its alert should not be treated as a confirmed detection of malicious activity.

## 3. Investigation Workflow

### Step 1 — Validate the Detection

- Review the rule name, description, conditions and available metadata.
- Identify the exact process relationship or command pattern that triggered it.
- Confirm the event timestamp, hostname and event record ID.
- Check whether the rule is intended for production detection or testing.
- Identify missing or unavailable telemetry.

For an FTP-related detection, determine whether the rule identifies:
- `ftp.exe` as the parent of `cmd.exe`.
- An FTP command-line argument such as `-s:`.
- A suspicious FTP destination or transfer pattern.
- Another process relationship associated with FTP activity.

Do not assume that a rule match establishes the full activity described by its name.

### Step 2 — Review Process Activity

Examine the process event and its surrounding process tree.

Collect, where available:
- Process image and full executable path.
- Command-line arguments.
- Parent and child process relationships.
- Process ID and parent process ID.
- User and logon context.
- Event timestamp.
- File hash and signature information, if available through approved internal tools.

Pay particular attention to:

**FTP client (`ftp.exe`)**
- Full executable path.
- Parent process and launch context.
- User account and logon session.
- Command-line arguments.
- Whether `-s:<filename>` is present.

**Command interpreter (`cmd.exe`)**
- Whether its parent image is `ftp.exe`.
- Full command line.
- Commands or child processes associated with it.
- Whether the activity is expected for the host and user.

A `cmd.exe` process with `ftp.exe` as its parent is an investigation lead. It does not independently establish malicious execution.

### Step 3 — Review FTP-Specific Behavior

#### A. Parent-child relationship

Investigate:

`ftp.exe` → `cmd.exe`

The Windows FTP client's `!` command can invoke a local command interpreter from an FTP session.

Determine:
- Whether the relationship is supported by the original process event.
- Whether the command interpreter executed additional commands.
- Whether the activity matches an approved administrative task.
- Whether other unexpected processes followed.

#### B. Script execution (`-s:`)

The FTP client supports:

`ftp.exe -s:<filename>`

This option reads FTP commands from a script file.

Review:
- The complete command line.
- The referenced script path.
- Script ownership and location.
- File creation or modification timestamps.
- Whether the script is documented and approved.
- The FTP destination and commands recorded in available evidence.

Script-based FTP activity is not automatically malicious. Scheduled administration and legacy applications may use this feature.

#### C. Local shell escape (`!`)

The `!` command provides access to the local command interpreter during an FTP session.

Review available command-line, process and endpoint telemetry to establish whether local shell activity occurred.

Do not conclude that the shell escape was used solely because `cmd.exe` has `ftp.exe` as its parent. Corroborate the behavior with available records.

### Step 4 — Review Sysmon Event ID 1

Sysmon Event ID 1 records process creation and can provide useful parent-child process information.

Review these fields:

| Field | Investigation purpose |
|---|---|
| Image | Executable path of the new process |
| ParentImage | Executable path of the parent |
| CommandLine | Available process arguments |
| ProcessId | New process ID |
| ParentProcessId | Parent process ID |
| ProcessGuid | Unique process identifier |
| ParentProcessGuid | Unique parent process identifier |
| User | Associated account |
| UtcTime | Event timestamp |

**Parent relationship to investigate:**

- `Image` ends with `\cmd.exe`
- `ParentImage` ends with `\ftp.exe`

Example PowerShell filter:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
} | ForEach-Object {
    $event = [xml]$_.ToXml()
    $data = @{}
    $event.Event.EventData.Data | ForEach-Object {
        $data[$_.Name] = $_.InnerText
    }

    if ($data['Image'] -match '\\cmd\.exe$' -and
        $data['ParentImage'] -match '\\ftp\.exe$') {
        [pscustomobject]@{
            TimeCreated = $_.TimeCreated
            Image = $data['Image']
            ParentImage = $data['ParentImage']
            CommandLine = $data['CommandLine']
            ProcessId = $data['ProcessId']
            ParentProcessId = $data['ParentProcessId']
            ProcessGuid = $data['ProcessGuid']
            ParentProcessGuid = $data['ParentProcessGuid']
            User = $data['User']
        }
    }
}
```

Review the original event records and correlate the process GUIDs where available.

### Step 5 — Review Windows Security Event ID 4688

Windows Security Event ID 4688 records process creation when the relevant audit policy is enabled.

Review:
- `NewProcessName`
- `NewProcessId`
- `ProcessId`
- `CommandLine`, when command-line auditing is enabled
- `SubjectUserName`
- `SubjectDomainName`
- Event timestamp

First identify events where the new process is `cmd.exe`:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4688
} | Where-Object {
    $_.Message -match '\\cmd\.exe'
} | Select-Object TimeCreated, Id, Message
```

Then investigate the creator process relationship.

Where the event schema provides `CreatorProcessName`, check whether it identifies `ftp.exe`.

If the creator process name is unavailable, correlate the creator process ID with the `NewProcessId` of earlier 4688 events on the same host.

A PID match must be checked against timestamps because Windows can reuse process IDs.

**Important limitations:**
- Command-line recording depends on audit configuration.
- Parent-process information varies with event version and available fields.
- A 4688 record alone may not provide enough information to establish the complete process tree.

Do not interpret missing fields as proof that the relationship did not occur.

### Step 6 — Establish User and Host Context

- Determine whether the account is expected to perform file-transfer activity.
- Check whether the host has a documented business or administrative purpose.
- Review available authentication events around the alert time.
- Compare the activity with known maintenance or deployment work.
- Check whether similar activity occurred on other hosts.
- Determine whether the FTP destination is approved.

An authorized account does not automatically make every action legitimate. Review the activity and surrounding context.

### Step 7 — Correlate Network and File Evidence

Use available telemetry to determine whether the process was associated with network activity.

Potential evidence includes:
- Endpoint network-connection events.
- Firewall or proxy records.
- DNS activity.
- FTP server logs, where available.
- Relevant file-creation or modification events.
- Authentication records.
- Subsequent process execution.

Correlate records using timestamps, host identity, process identifiers and other available fields.

A process event alone does not prove a successful FTP connection or transfer.

A network connection alone does not prove that a file was successfully transferred.

### Step 8 — Assess Possible Impact

Determine whether the available evidence supports any of the following:

- Expected administrative or application activity.
- An attempted but unconfirmed FTP operation.
- A confirmed connection to an FTP service.
- A transfer supported by relevant network or file evidence.
- Subsequent execution of a transferred file.
- Additional suspicious activity requiring escalation.

Keep each conclusion limited to what the evidence establishes.

Do not claim data theft, malware delivery or system compromise without supporting evidence.

- Project tool reference: `docs/tools.md`.

## 4. False-Positive Considerations

FTP-related process activity can be legitimate.

Consider these possible explanations:

- Approved administrators using the Windows FTP client.
- Documented legacy applications requiring FTP.
- Scheduled jobs using approved `-s:` scripts.
- Authorized maintenance, backup or deployment activity.
- Expected interactive FTP sessions.
- Approved local shell commands associated with an administrative task.

Validate:
- Account and user authorization.
- Host purpose.
- Script location and ownership.
- FTP destination.
- Activity timing.
- Relevant change or maintenance records.
- Whether the process relationship is expected.

Confirm the explanation with the system owner where necessary.

An authorized account or known script does not automatically establish that the observed activity is benign.

## 5. Decision Guide

| Finding | Suggested disposition |
|---|---|
| Activity explained by approved administrative work | Benign, with supporting evidence |
| Test or experimental rule matched without suspicious supporting activity | Detection lead; document rule limitation |
| FTP-related process observed, but transfer is unconfirmed | Inconclusive; continue investigation as appropriate |
| Unexpected FTP script or unexplained child process | Investigate further |
| Unexpected network activity or unexplained transfer evidence | Escalate for further investigation |
| Transfer followed by suspicious execution or other compromise indicators | High-priority escalation according to organizational policy |

Severity and confidence should be recorded separately.

## 6. Evidence to Preserve

Preserve relevant records according to organizational procedures:

- Original alert and detection-rule details.
- Relevant Windows and Sysmon event records.
- Process tree and command-line evidence.
- FTP script metadata, where available.
- Available authentication records.
- Network, firewall and FTP server records.
- Relevant file-event metadata.
- Collection timestamps and timezone.
- Source, collection method and integrity information.

Avoid collecting unrelated personal or business data. Store sensitive evidence in approved locations.

## 7. ATT&CK Candidate Mappings

| Technique | Name | Relevance | Evidence qualification |
|---|---|---|---|
| T1202 | Indirect Command Execution | Possible indirect command execution involving FTP client functionality. | Require evidence of the relevant behavior; a parent-child relationship alone is insufficient. |
| T1059.003 | Windows Command Shell | `cmd.exe` execution associated with FTP activity. | Confirm the command line and execution context. |
| T1105 | Ingress Tool Transfer | Possible transfer of files into a host. | Use only when evidence supports an inbound transfer. |

These are candidate mappings, not automatic conclusions.

Do not assign a technique simply because a detection rule references it. Record only techniques supported by the available evidence.

Technique IDs and names checked against MITRE ATT&CK Enterprise v20.1 on 1 December 2026.

## 8. Escalation Criteria

Escalate when:
- The process is unexpected for the host or user.
- FTP script execution cannot be explained by approved administration.
- The `ftp.exe` → `cmd.exe` relationship is unexplained.
- Network or file evidence supports an unexplained transfer.
- A transferred file is associated with suspicious execution.
- Related authentication, persistence or endpoint alerts are present.
- Multiple hosts show a related suspicious pattern.

### L2 Handoff

Include:
- Alert name and detection source.
- Hostname and affected account.
- Event timestamps and timezone.
- Process tree and relevant command-line evidence.
- FTP script path and relevant arguments, if present.
- Supporting network and file records.
- Confirmed findings and unresolved questions.
- Actions already taken under organizational policy.
- Evidence locations and collection limitations.

## 9. Closure Guidance

Close as benign only when the available evidence adequately explains the activity and the closure reason is documented.

If the transfer outcome or process purpose remains uncertain, state that limitation. Do not convert missing telemetry into a clean finding.

A process-creation alert alone does not confirm an FTP transfer or compromise.

### Closure Note Template

**Alert:**  
**Host:**  
**User:**  
**Detection rule:**  
**Event timestamp and timezone:**  

**Observed activity:**  
**FTP process and parent process:**
**Child process and command line:**
**FTP script (`-s:`), if present:**
**Network evidence:**  
**File evidence:**  
**User and host context:**  

**Assessment:**  
**Severity:**  
**Confidence:**  
**Disposition:**  

**Evidence preserved:**  
**Limitations:**  
**Escalation or closure reason:**  

## 10. CASE-002 Example

See [CASE-002 — Windows Process Investigation](../cases/CASE-002-windows-process/README.md) for the related portfolio investigation.

The CASE-002 public sample contained four unique Sysmon Event ID 1 process-creation events. Hayabusa generated a Medium detection named `Potential Arbitrary Command Execution Via FTP.EXE`.

The matching event was Record ID 16513:

| Field | Observed value |
|---|---|
| Child process | `cmd.exe` |
| Parent process | `ftp.exe` |
| Child PID | 2392 |
| Parent PID | 3668 |

The available records did not include a process-creation event for `ftp.exe` (PID 3668). Its own parent process, creation time and launch context therefore could not be established.

The rule was marked `test`. The rule match supported investigation of the process relationship, but did not independently prove successful file transfer or compromise.

The case evidence and its conclusions should be interpreted separately from this general workflow.

## 11. Metadata and Changelog

| Version | Date | Change |
|---|---|---|
| 1.0 | 2 December 2026 | Standardized metadata and added FTP-specific process investigation, Windows event review, false-positive guidance and ATT&CK candidate mappings. |
| 1.1 | 3 December 2026 | Added ATT&CK Enterprise version reference. |

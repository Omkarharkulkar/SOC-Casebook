# PB-003: Benign Admin Discovery and False-Positive Closure

| Field | Value |
|---|---|
| Playbook ID | PB-003 |
| Version | 1.1 |
| Status | Final |
| Related Case | CASE-003 |
| Category | Windows process investigation |
| Intended Audience | SOC L1 |
| Owner | SOC-Casebook |
| Last Updated | 2 December 2026 |

## 1. Purpose and Scope

This playbook helps a SOC L1 analyst investigate Windows administrative and system-discovery commands that may trigger security detections.

Commands such as `whoami`, `hostname`, `ipconfig`, `systeminfo`, `tasklist`, and `net user` can be part of normal IT administration, troubleshooting, or support activity. They can also appear during suspicious activity.

The objective is to determine whether observed activity is consistent with expected administrative activity by reviewing process-creation evidence, user and host context, parent-child relationships, authorization, and related events.

A command name alone does not establish malicious intent. Close an alert as benign only when the available evidence supports that conclusion.

## 2. Prerequisites and Logging Limitations

Before relying on Windows Security Event ID 4688, verify that process-creation auditing is enabled.

The following policy settings are relevant:

- **Audit Process Creation:** Success auditing must be enabled.
- **Include command line in process creation events:** This additional policy must be enabled if the investigation requires command-line arguments.

The second setting is important. Without it, Event ID 4688 may record process creation without recording the command line.

If command-line auditing was not enabled at the time of the event:

- Do not claim that the complete command line was verified.
- Use available process name, parent process, account, timestamp, and other telemetry.
- Check Sysmon Event ID 1 or another approved endpoint telemetry source if available.
- Record the logging limitation in the investigation.
- Do not treat missing command-line data as proof that no arguments were used.

Enabling these policies after an event does not recover command-line details for historical events.

## 3. Quick Triage

For each alert, establish:

1. Which executable or command triggered the detection?
2. What was the complete command line, if recorded?
3. Which process launched it?
4. Which user account and logon session were involved?
5. Which host generated the event?
6. When did the activity occur?
7. Is the activity associated with an approved administrative task?
8. Is there a change ticket, maintenance record, or other approval?
9. Are there related events that change the assessment?

Do not close an alert solely because the command is commonly used by administrators.

## 4. Common Administrative and Discovery Commands

| Command or executable | Typical administrative purpose | Investigation consideration |
|---|---|---|
| `whoami.exe` | Identify the current user and privileges | Check account and parent process |
| `hostname.exe` | Identify the computer name | Check whether the host context is expected |
| `systeminfo.exe` | Review operating-system and system details | Check the task and execution context |
| `ipconfig.exe` | Review network configuration | Correlate with troubleshooting activity |
| `tasklist.exe` | List running processes | Check whether process review was authorized |
| `net.exe` / `net1.exe` | Review users, groups, shares, and other network settings | Review the exact subcommand and related process events |
| `sc.exe` | Query or manage Windows services | Determine whether service inspection or modification was expected |
| `qwinsta.exe` | Review terminal sessions | Check support or administration context |
| `netstat.exe` | Review network connections | Correlate with the host's operational role |

These commands are not inherently malicious. Their meaning depends on the command line, process relationship, account, host, timing, authorization, and surrounding activity.

## 5. Investigation Workflow

### Step 1 — Validate the Alert

Record:

- Detection name and source.
- Hostname and affected device.
- Event timestamp and timezone.
- Executable and command line, if available.
- User account and logon context.
- Process ID and parent process ID, if available.
- Event record ID and relevant detection details.

Confirm that the alert refers to an actual process-creation event rather than relying only on a detection summary.

### Step 2 — Verify Event 4688 Logging

Check whether process-creation auditing and command-line inclusion were enabled when the event occurred.

If command-line data is absent, identify whether it was not logged or whether the available event source simply does not expose it.

Do not reconstruct an unknown command line from the executable name alone.

### Step 3 — Review Process-Creation Events

Use Windows Security Event ID 4688 to review process creation.

Example PowerShell query for the previous 24 hours:

```powershell
$StartTime = (Get-Date).AddHours(-24)

Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    Id        = 4688
    StartTime = $StartTime
} -MaxEvents 500 |
Select-Object TimeCreated, Id, RecordId, Message |
Format-List
```

Review the event message for:

- New Process Name.
- Creator Process Name or parent process information, where available.
- Process ID and creator process ID, where available.
- Subject account and logon ID.
- Process command line, if command-line inclusion was enabled.

The exact fields depend on the Windows event version and audit configuration. Check the original event XML when a field is unclear.

For larger investigations, narrow the time range and inspect relevant records rather than assuming the first 500 events represent the complete activity.

### Step 4 — Establish User and Host Context

Determine:

- Whether the account belongs to an administrator, support technician, service, or standard user.
- Whether the account was expected to perform the observed task.
- Whether the host is a workstation, server, jump host, or administrative system.
- Whether the activity occurred during an expected support or maintenance period.
- Whether the account or host context differs from normal activity.

An administrator account does not automatically make an event benign. Confirm that the specific activity was expected and authorized.

### Step 5 — Check the Change Ticket or Approval

Check the relevant change ticket, incident record, maintenance window, support request, or written approval.

Where possible, verify:

- Ticket or approval reference.
- Approved user or responsible team.
- Affected host or system.
- Approved activity and expected commands.
- Scheduled date and time.
- Whether the observed activity matches the approved scope.

If no ticket is required for the activity, document the applicable approval process and the person or team that confirmed it.

Do not assume that an activity was approved merely because it occurred during business hours.

### Step 6 — Review Parent and Child Process Relationships

Review the process tree and determine whether the parent-child relationship is consistent with the reported task.

Examples of context that may be expected:

- An administrator launching a command shell during an approved support session.
- A support tool launching a system-information command.
- A management agent executing an inventory or monitoring command.
- An approved script collecting host configuration details.

Investigate unexpected parent processes, unusual execution paths, unrelated child processes, or activity that does not match the approved task.

A parent-child relationship provides context; it does not independently prove authorization.

### Step 7 — Correlate Related Activity

Where available, review:

- Nearby Event ID 4688 records.
- Sysmon Event ID 1 process-creation records.
- Logon and authentication events.
- Relevant service or scheduled-task activity.
- Endpoint detection alerts.
- Network and file activity associated with the same host and time window.

Use timestamps, process identifiers, account information, and other available fields to correlate events.

Do not assume that events belong to the same activity based only on similar command names or close timestamps.

## 6. ATT&CK Discovery Technique Candidates

The following techniques may describe observed discovery activity. Map a technique only when the recorded behavior supports it.

| Technique | ATT&CK name | Example evidence to look for |
|---|---|---|
| T1033 | System Owner/User Discovery | `whoami.exe` or commands identifying the current user |
| T1082 | System Information Discovery | `systeminfo.exe`, hostname, OS or hardware information queries |
| T1016 | System Network Configuration Discovery | `ipconfig.exe` or commands reviewing network configuration |
| T1057 | Process Discovery | `tasklist.exe` or other process-listing activity |
| T1007 | System Service Discovery | `sc.exe query` or service enumeration |
| T1049 | System Network Connections Discovery | `netstat.exe` or commands reviewing network connections |
| T1087.001 | Account Discovery: Local Account | Commands or queries enumerating local accounts |

**Mapping guidance:**

- These are candidate mappings, not automatic classifications.
- A command's presence alone may be insufficient to establish the full technique.
- Record the specific event or command evidence supporting each mapping.
- Do not map techniques that were not observed.
- Discovery activity does not by itself establish compromise or malicious intent.

Technique IDs and names checked against MITRE ATT&CK Enterprise v20.1 on 1 December 2026.

## 7. Severity and Confidence Assessment

Assess severity and confidence separately. Severity reflects potential impact; confidence reflects how strongly the available evidence supports the assessment.

| Assessment | Guidance |
|---|---|
| Informational / Low severity | Expected administrative discovery with a verified task, appropriate account, and no concerning related activity |
| Medium severity | Unexpected or insufficiently explained discovery activity, unusual process relationships, or incomplete authorization evidence |
| High severity | Discovery activity associated with additional suspicious execution, unauthorized account activity, persistence, or other evidence of potential compromise |
| Low confidence | Limited telemetry, missing command-line data, incomplete process relationships, or unresolved context |
| Medium confidence | Some supporting evidence exists, but authorization or important event details remain unverified |
| High confidence | Multiple consistent evidence sources support the assessment, and relevant user, host, process, and authorization context has been verified |

Do not raise severity solely because several discovery commands were executed. Consider the full activity and potential impact.

Do not assign high confidence when important evidence is unavailable or the activity remains unexplained.

## 8. Decision Guide

| Finding | Recommended action |
|---|---|
| Activity matches an approved administrative task and available evidence is consistent | Document evidence and close as benign |
| Activity appears administrative, but approval or ownership is not confirmed | Keep open and seek confirmation |
| Command-line auditing was unavailable and important execution details cannot be verified | Document the limitation and continue with other available telemetry |
| Parent-child relationship or account context is unexpected | Continue investigation and consider escalation |
| Discovery is accompanied by suspicious execution, unauthorized access, or other concerning activity | Escalate to L2 |
| Evidence is insufficient to determine whether activity was authorized | Do not force a benign closure |

Use the wording **“consistent with expected administrative activity”** when the evidence supports that assessment. Avoid claiming certainty beyond what the records establish.

## 9. False-Positive Closure Requirements

Before closing an alert as benign, document:

- The command or executable observed.
- The relevant process and parent-process information.
- The account and affected host.
- The event timestamp and source.
- Whether command-line auditing was enabled and whether the command line was available.
- The administrative purpose confirmed.
- The change ticket, support request, or approval reference, where applicable.
- The person or team that confirmed the activity, if confirmation was obtained.
- Any relevant related events reviewed.
- Why the observed activity is consistent with expected administrative activity.
- Any telemetry limitations.

Do not close as benign solely because:

- The command is commonly used by administrators.
- The account has administrative privileges.
- The activity occurred during business hours.
- No additional alert was generated.
- The command appears in a known list of administrative utilities.

If approval or context cannot be verified, retain the uncertainty and follow the escalation process.

## 10. Escalation and L2 Handoff

Escalate when:

- The activity is not recognized by the responsible system owner.
- The account or host context is inconsistent with the reported task.
- Process relationships are unusual or unexplained.
- Discovery activity is associated with suspicious execution or other concerning events.
- There is evidence of unauthorized account or system activity.
- Required evidence is unavailable and the remaining telemetry cannot support a safe conclusion.

Include in the handoff:

1. Alert and detection details.
2. Host, account, timestamp, and timezone.
3. Relevant Event ID 4688 or Sysmon records.
4. Command line and process relationships, where available.
5. Change ticket or approval status.
6. Related events and supporting evidence.
7. Severity and confidence assessment.
8. Logging limitations and unresolved questions.
9. Reason for escalation.

## 11. Closure Note Template

**Alert:**
**Host:**
**User/account:**
**Date and time:**
**Observed command/process:**
**Parent process:**
**Event source and record ID:**
**Command-line auditing status:**
**Administrative purpose:**
**Change ticket / approval reference:**
**Related evidence reviewed:**
**Severity:**
**Confidence:**
**Assessment:**
**Logging limitations:**
**Disposition:**
**Analyst notes:**

Suggested assessment wording:

“Reviewed the available process-creation and host-context evidence. The observed activity is consistent with expected administrative activity based on the verified task and available approval information. Relevant evidence and any logging limitations are documented. No unsupported conclusion about compromise has been made.”

## 12. CASE-003 Reference

CASE-003 contains a limited review of Windows Security Event ID 4688 records collected from an authorized Windows environment.

The reviewed evidence included:

- 13 Event ID 4688 records.
- Seven known administrative-command matches.
- A related `net1.exe` child process.
- Five background events that remained unresolved.
- Three low-severity detections.

The case demonstrates why command names should be assessed with process relationships and host context rather than treated as malicious by default.

The available evidence supported identifying known administrative activity, but unresolved background events were not automatically classified as benign. The findings should not be generalized beyond the records reviewed.

## 13. References

- Microsoft documentation: Audit Process Creation.
- Microsoft documentation: Include command line in process creation events.
- Microsoft documentation: Event 4688 — A new process has been created.
- MITRE ATT&CK Enterprise techniques listed in Section 6.

- Project tool reference: `docs/tools.md`.

## 14. Metadata and Changelog

| Version | Date | Change |
|---|---|---|
| 1.0 | 1 December 2026 | Initial release |
| 1.1 | 2 December 2026 | Added Event ID 4688 command-line auditing prerequisite, discovery ATT&CK mappings, severity and confidence guidance, PowerShell event query, and change-ticket/approval verification. |

**Status:** Final

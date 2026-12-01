# PB-002: FTP-Related Process Activity Investigation

## 1. Purpose and Scope

This playbook provides a SOC L1 workflow for investigating Windows process-creation alerts involving FTP clients, FTP-related command-line activity, or rules that identify possible FTP file transfers.

The presence of an FTP-related process or command does not independently prove that a file was transferred, that the transfer succeeded, or that the activity was malicious.

**Primary objectives:**
- Validate the alert and its detection logic.
- Establish the process, user, host and time context.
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
| Event | Event ID or record identifier |
| Rule | Rule name, version and status |

Check whether the detection rule is experimental, disabled, or marked `test`.

A test rule can be useful for investigation, but its alert should not be treated as a confirmed detection of malicious activity.

## 3. Investigation Workflow

### Step 1 — Validate the detection

- Review the rule name, description, conditions and available metadata.
- Identify the exact process relationship or command pattern that triggered it.
- Confirm the event timestamp, hostname and event record ID.
- Check whether the rule is intended for production detection or testing.
- Identify missing or unavailable telemetry.

Do not assume that a rule match establishes the full activity described by its name.

### Step 2 — Review process activity

Examine the process event and its surrounding process tree.

Collect, where available:
- Process image and full executable path.
- Command-line arguments.
- Parent and child process relationships.
- Process ID and parent process ID.
- User and logon context.
- Event timestamp.
- File hash and signature information, if available through approved internal tools.

Consider whether the parent process is consistent with expected administration or application behavior.

Review the command line as evidence, not as proof that the requested operation completed successfully.

Protect usernames, internal paths and other sensitive host information in reports shared outside the organization.

### Step 3 — Establish user and host context

- Determine whether the account is expected to perform file-transfer activity.
- Check whether the host has a documented business or administrative purpose.
- Review available authentication events around the alert time.
- Compare the activity with known maintenance or deployment work.
- Check whether similar activity occurred on other hosts.

An authorized account does not automatically make every action legitimate. Review the activity and surrounding context.

### Step 4 — Correlate network and file evidence

Use available telemetry to determine whether the process was associated with network activity.

Potential evidence includes:
- Endpoint network-connection events.
- Firewall or proxy records.
- DNS activity.
- Relevant file-creation or modification events.
- Authentication records.
- Subsequent process execution.

Correlate records using timestamps, host identity, process identifiers and other available fields.

A process event alone does not prove a successful FTP connection or transfer. A network connection alone does not prove that a file was successfully transferred.

### Step 5 — Assess possible impact

Determine whether the available evidence supports any of the following:

- Expected administrative or application activity.
- An attempted but unconfirmed file transfer.
- A confirmed connection to an FTP service.
- A transfer supported by relevant network or file evidence.
- Subsequent execution of a transferred file.
- Additional suspicious activity requiring escalation.

Keep each conclusion limited to what the evidence establishes.

Do not claim data theft, malware delivery or system compromise without supporting evidence.

## 4. Decision Guide

| Finding | Suggested disposition |
|---|---|
| Activity explained by approved administrative work | Benign, with supporting evidence |
| Test or experimental rule matched without suspicious supporting activity | Detection lead; document rule limitation |
| FTP-related process observed, but transfer is unconfirmed | Inconclusive; continue investigation as appropriate |
| Unexpected network activity or unexplained transfer evidence | Escalate for further investigation |
| Transfer followed by suspicious execution or other compromise indicators | High-priority escalation according to organizational policy |

Severity and confidence should be recorded separately.

## 5. Evidence to Preserve

Preserve relevant records according to organizational procedures:

- Original alert and detection-rule details.
- Relevant Windows and Sysmon event records.
- Process tree and command-line evidence.
- Available authentication records.
- Network, firewall and proxy records.
- Relevant file-event metadata.
- Collection timestamps and timezone.
- Source, collection method and integrity information.

Avoid collecting unrelated personal or business data. Store sensitive evidence in approved locations.

## 6. Escalation Criteria

Escalate when:
- The process is unexpected for the host or user.
- The activity cannot be explained by approved administration.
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
- Supporting network and file records.
- Confirmed findings and unresolved questions.
- Actions already taken under organizational policy.
- Evidence locations and collection limitations.

## 7. Closure Guidance

Close as benign only when the available evidence adequately explains the activity and the closure reason is documented.

If the transfer outcome or process purpose remains uncertain, state that limitation. Do not convert missing telemetry into a clean finding.

A process-creation alert alone does not confirm an FTP transfer or compromise.

## 8. Closure Note Template

**Alert:**  
**Host:**  
**User:**  
**Detection rule:**  
**Event timestamp and timezone:**  

**Observed activity:**  
**Process and parent process:**  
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

## 9. Case Reference

See [CASE-002 — Windows Process Investigation](../cases/CASE-002-windows-process/README.md) for the related portfolio investigation.

The case evidence and its conclusions should be interpreted separately from this general workflow.

## 10. Metadata

- Playbook ID: PB-002
- Category: Windows process investigation
- Intended audience: SOC L1
- Status: Portfolio playbook
- 

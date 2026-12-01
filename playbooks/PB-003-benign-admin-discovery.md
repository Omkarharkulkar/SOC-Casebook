# PB-003: Benign Admin Discovery and False-Positive Closure

| Field | Value |
|---|---|
| Playbook ID | PB-003 |
| Version | 1.0 |
| Status | Initial release |
| Scope | Windows process-creation investigations |
| Primary telemetry | Windows Security Event ID 4688 |
| Audience | SOC L1 |

## 1. Purpose

Help an L1 analyst review alerts involving common Windows administrative and discovery commands, distinguish expected activity from suspicious behaviour, and document false-positive closures without assuming that every familiar process is benign.

## 2. Quick Triage

1. Identify the alert, detection rule, severity and affected host.
2. Review the process name, executable path and full command line.
3. Check the parent process and available process ancestry.
4. Review the user account, logon ID and execution context.
5. Compare the activity with an approved administrative task or known ground truth.
6. Check surrounding process, network and file activity where available.
7. Record the evidence and either close with justification or escalate.

## 3. Common Administrative Commands

Examples of commands that may appear during routine Windows administration include:

- `whoami` — identifies the current user.
- `systeminfo` — displays system configuration information.
- `ipconfig` — displays network configuration.
- `hostname` — displays the computer name.
- `tasklist` — lists running processes.
- `net user` — displays or manages local user accounts.
- `netstat` — displays network connections and listening ports.

These commands are not inherently malicious. Their purpose depends on context, execution chain and surrounding activity.

## 4. Investigation Checklist

### Process details

Review:

- Process name and executable image path.
- Full command line.
- Process ID and parent process ID.
- Parent process name and path.
- Event timestamp and available sequence information.

### User and host context

Review:

- Hostname and asset role.
- User account and logon ID.
- Whether the account is expected to perform administration.
- Whether the activity matches an approved task or maintenance window.

### Related activity

Where telemetry is available, check for:

- Unexpected child processes.
- Unusual network connections.
- Files created or modified around the event.
- New services, scheduled tasks or account changes.
- Additional suspicious activity involving the same host or account.

A single Event ID 4688 record does not establish user intent or business purpose.

## 5. Decision Table

| Observation | Interpretation | L1 action |
|---|---|---|
| Command matches an approved task and expected account | Consistent with authorised administration | Document and consider closure |
| Command is familiar but account or parent process is unexpected | Context requires review | Investigate further |
| Detection triggered by a broad process-name condition | Possible rule false positive | Review the exact rule condition |
| Several discovery commands execute in an unusual sequence | Could indicate reconnaissance | Review surrounding activity and escalate if unexplained |
| Unexpected child process or suspicious network activity follows | Additional risk indicator | Escalate for L2 review |
| Evidence is incomplete or timestamps cannot be verified | Insufficient context | Keep unresolved; do not assume benign |

## 6. False-Positive Closure Requirements

Before closing an alert as benign, document:

- The alert and detection rule reviewed.
- The process name, path and command line.
- The parent process and account context.
- The approved administrative purpose or other supporting explanation.
- The evidence used to reach the decision.
- Any remaining limitations.

Do not close an alert solely because a process is a standard Windows executable or because a detection rule did not trigger.

If the activity is consistent with known administration but its purpose cannot be independently verified, use cautious wording such as **consistent with expected administrative activity** rather than confirmed benign.

## 7. Escalation Criteria

Escalate to L2 when:

- The process or command line is unexpected for the host or account.
- Parent-child relationships are unexplained.
- Discovery commands are followed by suspicious execution or network activity.
- There are unexplained account, service or scheduled-task changes.
- Available evidence is insufficient to support a defensible closure.

### L2 Handoff

Include:

- Host and affected account.
- Alert name, rule ID and severity.
- Relevant process details and timestamps.
- Parent-child process relationships.
- Related network or file activity.
- Actions already taken.
- Evidence gaps and reason for escalation.

## 8. Closure Note Template

**Disposition:** Benign / False Positive / Unresolved / Escalated

**Summary:** Describe the process activity and detection condition.

**Evidence reviewed:** List the process details, account context, parent process and related telemetry.

**Assessment:** Explain why the activity is consistent with authorised administration, or why the evidence is insufficient.

**Limitations:** Record missing telemetry or unverified context.

**Action:** State whether the alert was closed or escalated.

## 9. Case Example — CASE-003

CASE-003 reviewed 13 unique Windows Security Event ID 4688 records against seven known administrative commands.

The comparison identified seven direct command matches, one related `net1.exe` child process and five concurrent background events. Three low-severity detections were explained by the detection rule's conditions, including a broad process-name suffix match.

The five background events were not directly attributable to the controlled commands. Their recorded paths, parent processes and SYSTEM context were consistent with standard Windows components, but their origin and purpose were not independently established.

The case therefore demonstrates the importance of separating explained detection matches from unresolved background activity. It does not establish that every observed event was benign.

## 10. References

- Windows Security Auditing — Event ID 4688: A new process has been created.
- MITRE ATT&CK Enterprise — use technique mappings as behavioural context, not proof of adversary activity.
- CASE-003 incident report — detailed evidence and investigation findings.

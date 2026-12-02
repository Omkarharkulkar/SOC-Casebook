# SOC Investigation Methodology

## 1. Purpose

This document describes the general investigation methodology followed in SOC-Casebook.

It provides a consistent approach for identifying suspicious activity, collecting and examining evidence, correlating events, assessing risk, and documenting investigation results.

The methodology is intended for SOC Level 1 investigation and initial incident triage.

## 2. Investigation Lifecycle

The investigation process follows these stages:

1. Alert identification and initial triage.
2. Investigation scope definition.
3. Evidence collection and preservation.
4. Log, host, email, or network analysis.
5. Event correlation and timeline construction.
6. Indicator assessment and enrichment.
7. Severity and confidence assessment.
8. Verdict determination.
9. Response recommendations and escalation.
10. Investigation documentation and closure.

Not every investigation requires every stage. The workflow depends on the available evidence and investigation scope.

## 3. Alert Identification and Initial Triage

The analyst begins by identifying the alert or suspicious activity that triggered the investigation.

Initial triage includes:

- Identifying the alert name and detection source.
- Recording the alert timestamp and timezone.
- Identifying the affected host, account, application, or network endpoint.
- Reviewing the detection description and associated indicators.
- Determining whether the activity requires further investigation.
- Checking for related alerts or previous activity.

An alert is an investigative starting point, not proof of malicious activity.

## 4. Investigation Scope

Before analyzing evidence, establish the investigation boundaries.

Record:

- Investigation start and end times.
- Relevant timestamps and timezone information.
- Affected systems and applications.
- Relevant user accounts.
- Source and destination addresses.
- Available evidence sources.
- Known gaps in telemetry.

A clearly defined scope helps prevent unrelated events from being included in the investigation.

## 5. Evidence Collection and Preservation

Collect relevant evidence from available and authorized sources.

Examples include:

- Linux authentication and system logs.
- Windows EVTX and Sysmon records.
- Email messages and headers.
- PCAP and network protocol records.
- Web-server access logs.
- Application and security logs.

### Evidence Handling

For each evidence item:

1. Assign a unique evidence identifier.
2. Record its source and description.
3. Preserve the original file where possible.
4. Record acquisition details and timestamps.
5. Calculate a SHA-256 hash when appropriate.
6. Store derived analysis separately from source evidence.

Do not modify original evidence during analysis.

Private or sensitive information must be protected and excluded from public repository commits unless appropriately sanitized and authorized for publication.

## 6. Evidence Analysis

Analyze evidence according to its source and the investigation requirements.

### 6.1 Authentication Analysis

Review authentication activity for:

- Successful and failed logins.
- Unusual login times.
- Unexpected source addresses.
- Repeated authentication failures.
- Activity involving unexpected accounts.
- Relevant activity following successful authentication.

### 6.2 Process Analysis

Review process-event data for:

- Process names and executable paths.
- Parent and child process relationships.
- Command-line information.
- User context.
- Process creation timestamps.
- Related service or scheduled-task activity.

A suspicious command or process relationship should be assessed in context rather than treated as automatically malicious.

### 6.3 Email Analysis

Review relevant email properties, including:

- Sender and recipient information.
- Message headers.
- Authentication results such as SPF, DKIM, and DMARC.
- URLs and attachment references.
- Sender-domain and link-domain relationships.
- Message content and impersonation indicators.

Email authentication results provide useful context but do not independently establish whether a message is safe or malicious.

### 6.4 Network Analysis

Review network evidence for:

- Source and destination addresses.
- Ports and protocols.
- DNS requests and responses.
- HTTP and TLS activity.
- SMB and remote service operations.
- Unusual communication patterns.
- Relevant timestamps and connection relationships.

Distinguish observed network operations from actions confirmed on the destination host.

### 6.5 Web-Server Analysis

Review web-server and host telemetry for:

- Unusual HTTP requests.
- Access to sensitive paths.
- Unexpected executable files in web directories.
- Web application process activity.
- Child processes spawned by web-server processes.
- Related outbound network connections.

Correlate web requests with host-level events before determining the likely cause or scope of a compromise.

## 7. Event Correlation and Timeline Construction

Correlate relevant events using available attributes, such as:

- Timestamp.
- Hostname and IP address.
- Username or security context.
- Process ID and parent process ID.
- File identifiers and network connection details.
- Event IDs and source logs.

Construct a chronological timeline of relevant activity.

Preserve original timestamps and timezone information. Clearly document any timezone conversion.

Avoid assuming that events are related solely because they occurred close together in time.

## 8. Indicator Assessment and Enrichment

Identify relevant indicators, where applicable:

- IP addresses.
- Domains and hostnames.
- URLs.
- File hashes.
- Email addresses.
- Executable filenames and paths.

Assess each indicator using available evidence and reliable contextual information.

Enrichment can help identify reputation, ownership, hosting context, or previously reported activity.

However:

- A reputation result is not proof of malicious activity.
- Shared hosting and cloud infrastructure may serve legitimate and malicious purposes.
- An indicator may be outdated or incorrectly classified.
- An unavailable enrichment source does not establish that an indicator is safe.

Record the source and context of enrichment results.

## 9. Severity and Confidence Assessment

### Severity

Severity represents the potential risk and operational impact of the investigated activity.

| Severity | General Meaning |
|---|---|
| Informational | Routine activity or useful security context |
| Low | Limited suspicious activity with minimal apparent impact |
| Medium | Suspicious activity requiring additional investigation |
| High | Strong evidence of compromise or significant security risk |
| Critical | Severe or widespread impact requiring urgent response |

Severity should reflect the available evidence, affected assets, potential impact, and urgency.

### Confidence

Confidence represents how strongly the available evidence supports the investigation assessment.

| Confidence | General Meaning |
|---|---|
| Low | Limited or incomplete supporting evidence |
| Medium | Multiple relevant observations, but important uncertainties remain |
| High | Strong and consistent supporting evidence |

Severity and confidence are separate assessments. High severity does not automatically mean high confidence.

## 10. Investigation Verdict

Select the verdict that best represents the available evidence.

| Verdict | Meaning |
|---|---|
| True Positive | The detection correctly identified genuinely suspicious or malicious activity |
| False Positive | The detection incorrectly classified activity as suspicious |
| Benign | The activity was legitimate, even if it triggered an alert |
| Inconclusive | Available evidence is insufficient for a reliable conclusion |

Document the reasoning and supporting evidence.

Do not label activity as confirmed malicious when the available evidence only establishes suspicious behavior.

## 11. Response Recommendations and Escalation

Depending on the findings, recommended actions may include:

- Monitoring additional activity.
- Reviewing related accounts and systems.
- Preserving additional logs and artifacts.
- Requesting endpoint or network investigation.
- Validating activity with the responsible system owner.
- Quarantining confirmed malicious files or messages through authorized procedures.
- Blocking confirmed malicious indicators through approved security processes.
- Escalating suspected compromise to SOC L2 or the appropriate incident response team.

SOC L1 analysts should follow organizational authorization and escalation procedures.

Do not perform disruptive containment actions without the required approval.

## 12. Investigation Documentation

Each investigation should document:

- Case information and scope.
- Alert details.
- Evidence sources and identifiers.
- Investigation timeline.
- Analysis and event correlation.
- Relevant indicators.
- Severity and confidence.
- Verdict and supporting reasoning.
- Response recommendations.
- Limitations and unresolved questions.
- References and supporting materials.

Use `docs/incident-report-template.md` as the common reporting structure.

## 13. Limitations and Uncertainty

Investigations may be constrained by:

- Missing or incomplete logs.
- Limited event retention.
- Disabled audit policies.
- Incomplete network captures.
- Missing process command-line information.
- Incomplete timestamps.
- Public dataset limitations.
- Unavailable enrichment sources.
- Lack of endpoint or application-level confirmation.

Document these limitations explicitly.

An absence of evidence should not automatically be interpreted as evidence that an event did not occur.

## 14. Investigation Closure

Before closing an investigation:

1. Confirm that the investigation scope is documented.
2. Ensure relevant evidence and analysis are recorded.
3. Verify that the verdict is supported by available evidence.
4. Document severity and confidence.
5. Record recommended actions and escalation status.
6. Identify outstanding questions and limitations.
7. Ensure the case report and supporting references are complete.

If significant uncertainty remains, document the reason and recommend further investigation rather than forcing a definitive conclusion.

## 15. Conclusion

SOC-Casebook follows an evidence-led investigation methodology focused on repeatable analysis, accurate event correlation, appropriate risk assessment, and clear documentation.

The objective is to demonstrate sound SOC L1 judgement: identifying suspicious activity, distinguishing legitimate behavior from potential threats, recognizing investigative limitations, and escalating when further analysis is required.

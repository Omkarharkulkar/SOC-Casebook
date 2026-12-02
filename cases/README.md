# SOC-Casebook Investigation Catalogue

This directory contains six completed cybersecurity investigations demonstrating selected SOC L1 activities across Linux, Windows, email security, network traffic, and web-server telemetry.

Each case documents its investigation objective, data sources, analysis approach, findings, evidence references, and limitations.

## Case Catalogue

| Case ID | Investigation | Main focus | Status |
|---|---|---|---|
| CASE-001 | [SSH Authentication and Honeypot Investigation](CASE-001-linux-ssh/) | Linux authentication logs and SSH honeypot activity | Complete |
| CASE-002 | [Suspicious Windows Process Execution](CASE-002-windows-process/) | Windows process creation and FTP-related activity | Complete |
| CASE-003 | [Legitimate Administrative Activity](CASE-003-legitimate-admin/) | Windows administrative discovery and false-positive assessment | Complete |
| CASE-004 | [Phishing Email Investigation](CASE-004-phishing/) | Email authentication, suspicious links, and phishing indicators | Complete |
| CASE-005 | [Network Traffic Investigation](CASE-005-network-traffic/) | DNS/HTTPS baseline and suspicious SMB remote service activity | Complete |
| CASE-006 | [Web-server Compromise Investigation](CASE-006-web-server-compromise/) | Joomla/PHP web activity, process execution, and network correlation | Complete |

## Investigation Summaries

### CASE-001 — SSH Authentication and Honeypot Investigation

Investigates Ubuntu SSH authentication activity and a public SSH honeypot dataset. Includes evidence documentation, an incident report, and a supporting Python SSH log parser with unit tests.

### CASE-002 — Suspicious Windows Process Execution

Investigates Windows process creation using local Windows Security logs and a public Sysmon EVTX sample. Includes timeline analysis, Hayabusa detection validation, and documented evidence limitations.

### CASE-003 — Legitimate Administrative Activity

Analyzes controlled Windows administrative activity using Security Event ID 4688. Includes ground-truth comparison, process timeline analysis, and false-positive assessment.

### CASE-004 — Phishing Email Investigation

Investigates a real security notification and a public phishing sample. Includes email-header analysis, authentication results, URL assessment, and sanitized evidence.

### CASE-005 — Network Traffic Investigation

Documents a controlled DNS/HTTPS baseline and a blind investigation of a public synthetic network capture. The assessment identifies suspicious remote service execution and lateral movement for L2 validation. Malicious intent and full impact are not treated as confirmed.

### CASE-006 — Web-server Compromise Investigation

Investigates suspicious activity against a Joomla/PHP web application using selected IIS, Stream HTTP, and Sysmon telemetry from the public Splunk BOTS v1 dataset.

The evidence supports a confirmed web-server compromise and command execution. Splunk was assessed but not installed or used. Command-and-control and data exfiltration remain unconfirmed.

## Investigation Standards

The cases use the following principles where applicable:

1. Identify the investigation objective and scope.
2. Document data provenance and collection details.
3. Preserve source evidence and record integrity information.
4. Analyze events and establish a timeline.
5. Correlate independent telemetry sources.
6. Separate confirmed observations from hypotheses.
7. Assess verdict, severity, and confidence.
8. Document limitations and unresolved questions.
9. Provide appropriate response recommendations.

Not every case has identical data sources or telemetry coverage. Findings are limited to the evidence available for each investigation.

## Evidence and Data Handling

- Public datasets and authorized lab-generated events are used for analysis.
- Private or sensitive information is sanitized or excluded from published material.
- Raw datasets and large captures may remain in private local storage.
- Evidence manifests and source registers document relevant provenance and integrity information where available.
- Derived analysis outputs are kept distinct from original evidence.

## Related Playbooks

The [`playbooks/`](../playbooks/) directory contains six corresponding SOC L1 investigation guides:

| Case | Playbook |
|---|---|
| CASE-001 | [PB-001 — SSH Authentication](../playbooks/PB-001-ssh-authentication-investigation.md) |
| CASE-002 | [PB-002 — FTP-Related Process Activity](../playbooks/PB-002-ftp-process-investigation.md) |
| CASE-003 | [PB-003 — Benign Admin Discovery](../playbooks/PB-003-benign-admin-discovery.md) |
| CASE-004 | [PB-004 — Phishing Email Triage](../playbooks/PB-004-phishing-triage.md) |
| CASE-005 | [PB-005 — Remote Service Execution over SMB](../playbooks/PB-005-remote-service-execution-smb.md) |
| CASE-006 | [PB-006 — Web-server Compromise](../playbooks/PB-006-web-server-compromise.md) |

## Project Navigation

- [Project Overview](../README.md)
- [SOC Investigation Playbooks](../playbooks/README.md)
- [Playbook Template](../playbooks/TEMPLATE.md)

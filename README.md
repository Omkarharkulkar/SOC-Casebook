# SOC-Casebook
### SOC L1 Investigation & Incident Response Portfolio

SOC-Casebook is a hands-on cybersecurity portfolio focused on security alert triage, evidence analysis, investigation, and incident documentation.

The project demonstrates selected responsibilities of a Level 1 Security Operations Center (SOC) analyst using public security datasets, sanitized security artifacts, and controlled lab-generated events.

The investigations cover Linux authentication, Windows process activity, administrative behavior, phishing, network traffic, and web-server compromise.

## Project Objectives

- Investigate suspicious security events from different data sources.
- Analyze Linux authentication and system activity.
- Examine Windows event logs and process activity.
- Investigate phishing indicators and suspicious network traffic.
- Correlate endpoint, network, and application telemetry.
- Assess findings using evidence, severity, and confidence.
- Document investigation limitations and response recommendations.
- Develop repeatable SOC L1 investigation playbooks.
- Build supporting Python tools for selected analysis tasks.

## Investigation Cases

| Case ID | Investigation | Main focus | Status |
|---|---|---|---|
| [CASE-001](cases/CASE-001-linux-ssh/) | SSH Authentication and Honeypot Investigation | Linux authentication logs and SSH honeypot activity | Complete |
| [CASE-002](cases/CASE-002-windows-process/) | Suspicious Windows Process Execution | Windows process creation and FTP-related activity | Complete |
| [CASE-003](cases/CASE-003-legitimate-admin/) | Legitimate Administrative Activity | Windows administrative discovery and false-positive assessment | Complete |
| [CASE-004](cases/CASE-004-phishing/) | Phishing Email Investigation | Email authentication, suspicious links, and phishing indicators | Complete |
| [CASE-005](cases/CASE-005-network-traffic/) | Network Traffic Investigation | DNS/HTTPS baseline and suspicious SMB remote service activity | Complete |
| [CASE-006](cases/CASE-006-web-server-compromise/) | Web-server Compromise Investigation | Joomla/PHP web activity, process execution, and network correlation | Complete |

**Case verdicts are based on collected evidence rather than predetermined assumptions.** Confirmed observations are distinguished from hypotheses and unresolved questions.

## Investigation Highlights

### CASE-001 — Linux SSH Authentication

Investigates Ubuntu SSH authentication activity and a public SSH honeypot dataset. Includes evidence documentation, an incident report, and a lightweight Python SSH log parser with unit tests.

### CASE-002 — Windows Process Execution

Investigates Windows process creation using local Windows Security logs and a public Sysmon EVTX sample. Includes timeline analysis, Hayabusa detection validation, and documented evidence limitations.

### CASE-003 — Legitimate Administrative Activity

Analyzes controlled Windows administrative activity using Security Event ID 4688. Includes ground-truth comparison, process timeline analysis, and false-positive assessment.

### CASE-004 — Phishing Email

Investigates a real security notification and a public phishing sample. Includes email-header analysis, authentication results, URL assessment, and sanitized evidence.

### CASE-005 — Network Traffic

Documents a controlled DNS/HTTPS baseline and a blind investigation of a public synthetic network capture. The assessment identifies suspicious remote service execution and lateral movement for L2 validation. Malicious intent and full impact are not treated as confirmed.

### CASE-006 — Web-server Compromise

Investigates suspicious activity against a Joomla/PHP web application using selected IIS, Stream HTTP, and Sysmon telemetry from the public Splunk BOTS v1 dataset.

The evidence supports a confirmed web-server compromise and command execution. Splunk was assessed but not installed or used; analysis was performed using exported telemetry and Python. Command-and-control and data exfiltration remain unconfirmed.

## SOC Investigation Playbooks

The playbook library contains six practical guides for repeatable SOC L1 investigation tasks.

| ID | Playbook | Related case | Version | Status |
|---|---|---|---|---|
| [PB-001](playbooks/PB-001-ssh-authentication-investigation.md) | SSH Authentication Investigation | CASE-001 | 1.1 | Final |
| [PB-002](playbooks/PB-002-ftp-process-investigation.md) | FTP-Related Process Activity Investigation | CASE-002 | 1.0 | Final |
| [PB-003](playbooks/PB-003-benign-admin-discovery.md) | Benign Admin Discovery and False-Positive Closure | CASE-003 | 1.1 | Final |
| [PB-004](playbooks/PB-004-phishing-triage.md) | Phishing Email Triage | CASE-004 | 1.1 | Final |
| [PB-005](playbooks/PB-005-remote-service-execution-smb.md) | Remote Service Execution over SMB | CASE-005 | 1.1 | Final |
| [PB-006](playbooks/PB-006-web-server-compromise.md) | Web-server Compromise Investigation | CASE-006 | 1.1 | Final |

See the [Playbook Library](playbooks/README.md) for common investigation principles and usage guidance.

The playbooks cover alert validation, evidence collection, event correlation, severity and confidence assessment, false-positive handling, escalation, and closure documentation.

## Project Components

### 1. Security Investigations

Six completed case studies covering Linux, Windows, email security, network traffic, and web-server compromise.

Each case contains relevant investigation documentation, evidence references, analysis outputs, and an incident report where applicable.

### 2. MiniSOC

A lightweight Python SSH log parser supporting the portfolio's Linux authentication investigation.

It is a supporting project component, not a full SOC platform or SIEM replacement.

### 3. Case-related Automation

Reusable Python tools support selected investigation tasks:

- **Windows Process Analyzer:** Analyzes selected Windows Event ID 4688 process-creation records.
- **IOC Enrichment:** Normalizes indicators and supports optional passive VirusTotal lookups.
- **Case-specific scripts:** Perform focused parsing, profiling, and analysis within their respective case directories.

### 4. Investigation Documentation

The repository includes incident reports, evidence registers, manifests, analysis notes, timelines, playbooks, and supporting documentation.

## Tools and Technologies

Tools were selected according to each investigation.

| Area | Tools and technologies |
|---|---|
| Operating systems | Linux, Windows |
| Scripting and analysis | Python 3, Bash, PowerShell |
| Windows telemetry | Windows Event Logs, EVTX, Sysmon |
| Detection analysis | Hayabusa |
| Network analysis | Wireshark, TShark |
| Data handling | CSV, SQLite |
| Development and version control | Git, GitHub |

Splunk was evaluated for CASE-006 but was not deployed. The case uses selected exported BOTS v1 telemetry and Python-based analysis; no Splunk deployment or SPL-based investigation is claimed.

## Investigation Methodology

Investigations follow a consistent process where applicable:

1. **Alert identification** — Understand the alert, detection source, or investigation objective.
2. **Initial triage** — Establish affected systems, users, indicators, and time window.
3. **Evidence collection** — Identify and preserve relevant logs and artifacts.
4. **Timeline analysis** — Normalize timestamps and establish event sequence.
5. **Investigation and correlation** — Compare independent sources and validate observations.
6. **Assessment** — Record verdict, severity, and confidence separately.
7. **Response recommendations** — Identify appropriate escalation and follow-up actions.
8. **Documentation** — Record findings, evidence references, limitations, and lessons learned.

Not every case has identical telemetry or supports every investigation step. Missing evidence is documented as a limitation rather than treated as proof that an event did not occur.

## Evidence and Data Sources

The project uses:

- Public security datasets.
- Controlled lab-generated events.
- Sanitized security artifacts.
- Local Windows and Linux event records.

Each case documents its data provenance and relevant collection or analysis details.

Private information, credentials, and sensitive artifacts are sanitized or excluded from published evidence. Raw datasets and large packet captures are not necessarily committed to the repository; manifests and evidence documentation identify relevant sources and integrity details where applicable.

## Repository Structure

```text
SOC-Casebook/
├── automation/       # Reusable investigation tools
├── cases/
│   ├── CASE-001-linux-ssh/
│   ├── CASE-002-windows-process/
│   ├── CASE-003-legitimate-admin/
│   ├── CASE-004-phishing/
│   ├── CASE-005-network-traffic/
│   └── CASE-006-web-server-compromise/
├── playbooks/
│   ├── PB-001-ssh-authentication-investigation.md
│   ├── PB-002-ftp-process-investigation.md
│   ├── PB-003-benign-admin-discovery.md
│   ├── PB-004-phishing-triage.md
│   ├── PB-005-remote-service-execution-smb.md
│   ├── PB-006-web-server-compromise.md
│   ├── TEMPLATE.md
│   └── README.md
└── README.md
```

## Project Status

- **Investigation cases:** 6 completed.
- **Investigation playbooks:** 6 documented.
- **Supporting automation:** Python-based investigation utilities.
- **Documentation:** Case reports, evidence records, analysis notes, and playbook library.

The project is maintained as a defensive cybersecurity learning and portfolio resource. Findings are limited to the evidence and telemetry available in each investigation.

## Disclaimer

This project is intended for cybersecurity education and defensive security analysis.

All lab activities are performed in controlled environments or against authorized data sources. The playbooks are investigation guides and do not replace an organization's incident-response policies, approval requirements, or escalation procedures.

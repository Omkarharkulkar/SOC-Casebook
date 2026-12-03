# SOC-Casebook
[![SOC-Casebook Checks](https://github.com/Omkarharkulkar/SOC-Casebook/actions/workflows/soc-casebook-checks.yml/badge.svg?branch=main&label=SOC-Casebook%20Checks)](https://github.com/Omkarharkulkar/SOC-Casebook/actions/workflows/python-tests.yml)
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

### Case Outcomes and Key Tools

| Case | Investigation | Verdict / assessment | Severity / priority | Key tools |
|---|---|---|---|---|
| CASE-001 | Part A — Ubuntu lab | Inconclusive; no confirmed attack | Informational | Python, MiniSOC SSH parser, Linux CLI |
| CASE-001 | Part B — Public honeypot | True Positive for suspicious activity; payload retrieval and execution unconfirmed | Medium | Python, MiniSOC SSH parser |
| CASE-002 | Part A — Local Windows PC | Collection validated; no alert generated and no incident verdict required | Informational | Windows Security Event Logs, Hayabusa |
| CASE-002 | Part B — Public Sysmon sample | True Positive for the rule match; real-world impact remains inconclusive | Medium | Sysmon EVTX, Hayabusa |
| CASE-003 | Windows administrative activity | Expected administrative activity; no malicious activity established; background events unresolved | Informational | Hayabusa, Event ID 4688, PowerShell |
| CASE-004 | Part A — Google notification | Authentic notification; reported authorization recognized by account holder | Informational | Python standard library, EML/header inspection, SHA-256 |
| CASE-004 | Part B — Public phishing sample | High-confidence phishing attempt; no victim interaction or compromise established | Medium | Python standard library, EML/header inspection, SHA-256 |
| CASE-005 | Network traffic | Suspicious remote service execution and lateral movement; recommended for L2 validation | High priority | TShark 4.2.2 |
| CASE-006 | Web-server telemetry | Confirmed web-server compromise; escalation for incident response | High priority | Python 3, Linux CLI, BOTS v1 Sysmon telemetry |

These assessments reflect the available evidence. A True Positive detection or suspicious activity finding does not automatically establish successful compromise or real-world impact.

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

### 3. Supporting Python Utilities

The repository includes independently reusable Python utilities developed to support selected analysis tasks. Their inclusion does not mean they were used in the completed case investigations; each case report identifies the tools actually used.

- **Windows Process Analyzer:** Processes selected Windows Event ID 4688 records.
- **IOC Enrichment:** Normalizes indicators and supports optional passive VirusTotal lookups.
- **Case-specific scripts:** Perform focused parsing, profiling, and analysis within their respective case directories.

### 4. Investigation Documentation

The repository includes incident reports, evidence registers, manifests, analysis notes, timelines, playbooks, and supporting documentation.

Detailed project documentation:

- [Investigation Methodology](docs/investigation-methodology.md) — Describes the investigation lifecycle, evidence handling, analysis, assessment, and escalation approach.
- [IOC Enrichment](docs/ioc-enrichment.md) — Documents the IOC enrichment utility, supported indicators, enrichment functionality, and limitations.

## Tools and Technologies

Tools were selected according to each investigation.

| Area | Tools and technologies |
|---|---|
| Operating systems | Linux, Windows |
| Scripting and analysis | Python 3, Bash, PowerShell |
| Windows telemetry | Windows Event Logs, EVTX, Sysmon |
| Detection analysis | Hayabusa |
| Network analysis | Wireshark, TShark |
| Data handling | CSV |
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
├── .github/
│   └── workflows/
│       └── python-tests.yml
├── automation/
│   ├── ioc_enrichment/
│   └── windows_process_analyzer/
├── cases/
│   ├── CASE-001-linux-ssh/
│   ├── CASE-002-windows-process/
│   ├── CASE-003-legitimate-admin/
│   ├── CASE-004-phishing/
│   ├── CASE-005-network-traffic/
│   └── CASE-006-web-server-compromise/
├── docs/
│   ├── architecture.md
│   ├── incident-report-template.md
│   ├── investigation-methodology.md
│   ├── ioc-enrichment.md
│   └── tools.md
├── minisoc/
│   └── normalizer/
├── playbooks/
│   ├── PB-001 through PB-006
│   ├── README.md
│   └── TEMPLATE.md
├── supplementary/
│   ├── SUPP-001-synthetic-windows-events/
├── tests/
│   ├── test_ioc_enrichment.py
│   ├── test_ssh_parser.py
│   └── test_windows_process_analyzer.py
└── README.md
```

## Project Status

- **Investigation cases:** 6 completed.
- **Investigation playbooks:** 6 documented.
- **Supporting automation:** Python-based investigation utilities.
- **Documentation:** Case reports, evidence records, analysis notes, and playbook library.

The project is maintained as a defensive cybersecurity learning and portfolio resource. Findings are limited to the evidence and telemetry available in each investigation.

## How to Verify

Run the unit tests from the repository root:

```bash
python -m unittest discover -s tests
```

To verify evidence and analysis files against their checksum manifests, run:

```bash
find cases supplementary -type f \( -name SHA256SUMS -o -name SOURCE-SHA256SUMS \) -execdir sha256sum --ignore-missing -c {} \;
```

The checksum command checks each manifest from its own directory. Some raw datasets and private evidence are excluded from the repository, so a fresh clone may not contain every file referenced by every manifest. A missing file should be treated as unavailable evidence, not as a checksum mismatch.

## AI Assistance

AI tools were used as supporting aids for documentation, code review, and troubleshooting. Investigation scoping, evidence collection and review, interpretation of findings, and final assessment decisions were performed by the project author.

Custom-built components include the MiniSOC SSH parser, Python automation utilities, and case-specific analysis scripts. The repository also uses established third-party tools; individual case reports identify the tools actually used in each investigation.

## Disclaimer

This project is intended for cybersecurity education and defensive security analysis.

All lab activities are performed in controlled environments or against authorized data sources. The playbooks are investigation guides and do not replace an organization's incident-response policies, approval requirements, or escalation procedures.

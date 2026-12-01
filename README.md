# SOC Casebook
### SOC L1 Investigation & Incident Response Portfolio

SOC Casebook is a hands-on cybersecurity portfolio project focused on security alert triage, investigation, evidence analysis, and incident documentation.

The project simulates selected responsibilities of a Level 1 Security Operations Center (SOC) analyst using public security datasets, sanitized security artifacts, and controlled lab-generated events.

## Project Objectives

- Investigate suspicious security events from different data sources.
- Analyze Linux authentication and system activity.
- Examine Windows event logs and process activity.
- Investigate phishing indicators and suspicious network traffic.
- Practice SIEM alert investigation.
- Document findings, assess severity, and recommend response actions.
- Develop practical, case-specific SOC investigation playbooks.

## Investigation Cases

| Case ID | Investigation | Status |
|---|---|---|
| CASE-001 | SSH Authentication and Honeypot Investigation | Complete |
| CASE-002 | Suspicious Windows Process Execution | Complete |
| CASE-003 | Legitimate Administrative Activity | Complete |
| CASE-004 | Phishing Email Investigation | Complete |
| CASE-005 | Network Traffic Investigation: Alert Triage | Complete |
| CASE-006 | SIEM-Style Web Server Compromise Investigation | Complete |

Case verdicts will be based on collected evidence rather than predetermined assumptions.

## Project Components

### 1. Security Investigations
The portfolio contains six completed investigations across Linux, Windows, phishing, network traffic, and SIEM-style alert analysis. CASE-001 through CASE-006 are complete.

### 2. MiniSOC
A lightweight Python SSH log parser with 16 unit tests. It is a supporting portfolio component, not a full SOC platform.

### 3. Case-Related Automation
Two reusable Python tools support investigation tasks:
- **Windows Process Analyzer:** Analyses selected Windows Event ID 4688 process-creation records.
- **IOC Enrichment:** Normalizes indicators and supports optional passive VirusTotal lookups.

Case-specific analysis scripts are maintained within their respective case directories.

### 4. SOC Playbooks
Case-specific investigation checklists are included with CASE-002 and CASE-004.

## Tools and Technologies

Tools were selected according to each investigation. Technologies used or evaluated include:

- Linux and Python
- Windows Event Logs (EVTX)
- Hayabusa
- Wireshark
- Splunk (evaluated for CASE-006 but not deployed due to resource constraints)
- SQLite
- Git and GitHub

## Investigation Methodology

Investigations follow a consistent process where applicable:

1. Alert identification
2. Initial triage
3. Evidence collection
4. Timeline analysis
5. Investigation and correlation
6. Verdict and severity assessment
7. Response recommendations
8. Documentation and lessons learned

## Evidence and Data Sources

Investigations use public security datasets, controlled lab-generated events, and sanitized security artifacts.

Each case identifies its data provenance. Private information and sensitive details are sanitized or excluded from published evidence.

## Project Status

All six investigation cases are complete. Each case documents its scope, evidence sources, analysis, assessment, and relevant limitations.

CASE-001 covers Ubuntu SSH authentication activity and a public SSH honeypot dataset. It includes an incident report, evidence documentation, and a lightweight Python SSH log parser with unit tests.

CASE-002 investigates Windows process creation activity using local Windows Security logs and a public Sysmon EVTX sample. It includes timeline analysis, detection validation using Hayabusa, an incident report, and documented evidence limitations.

CASE-003 documents controlled Windows administrative activity using local Windows Security Event ID 4688 logs. It includes ground-truth comparison, process timeline analysis, Hayabusa detection review, and documented evidence limitations.

CASE-004 investigates phishing indicators using a real security notification and a public phishing sample, with private information sanitized before publication.

CASE-005 documents a controlled DNS/HTTPS baseline and a blind investigation of a public synthetic network capture. Its assessment identifies suspicious remote service execution and lateral movement for L2 validation; malicious intent is not treated as confirmed.

CASE-006 investigates suspicious activity against a Joomla web application using selected IIS, Stream HTTP, and Sysmon telemetry from the public Splunk BOTS v1 dataset. Splunk was evaluated but not installed; the analysis uses Python and exported telemetry. The evidence supports a confirmed web-server compromise, while command-and-control and data exfiltration remain unconfirmed.

SUPP-001 contains a separate review of a synthetic Windows event-log dataset. It is supplementary training work and is not counted among the six investigation cases.

The MiniSOC is a supporting Python component of the portfolio, not a separate investigation case.


## Disclaimer

This project is intended for cybersecurity education and defensive security analysis. All lab activities are performed in controlled environments or against authorized data sources.

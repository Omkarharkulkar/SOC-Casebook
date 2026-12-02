# Tools and Technologies

## 1. Overview

SOC-Casebook uses a combination of Linux utilities, Python scripts, Windows event-log tools, and network-analysis tools to investigate security events.

Tools are selected according to the evidence source and investigation requirements. Not every tool is used in every case.

This document describes the main tools and their roles in the project.

## 2. Operating Systems and Environments

| Technology | Purpose |
|---|---|
| Ubuntu Linux | Linux-based investigation environment and Python development |
| Kali Linux | Network-analysis lab environment |
| Windows event data | Investigation of Windows process and security activity |
| Virtual machines | Isolated environments for controlled lab exercises |

The specific environment and configuration used are documented in the relevant case reports.

## 3. Log Analysis and Investigation Tools

### 3.1 Linux Command-Line Utilities

Linux utilities support evidence inspection, file management, text processing, hashing, and investigation automation.

Examples include:

- `grep` and `awk` for searching and processing text.
- `find` for locating files.
- `less` and `cat` for inspecting logs and documentation.
- `sha256sum` for calculating and verifying file hashes.
- `journalctl` for examining systemd journal records.
- `getent` for checking name resolution.

These utilities support investigations such as Linux SSH authentication analysis.

### 3.2 Python

Python is used for parsing, normalizing, analyzing, and automating selected investigation tasks.

Project components include:

- MiniSOC SSH log parser.
- Windows process analyzer.
- IOC enrichment utility.
- Case-specific analysis scripts.
- Automated tests for selected functionality.

Python supports repeatable analysis, but automated output must be reviewed against the original evidence.

### 3.3 Windows Event Logs and Sysmon

Windows event data provides information about authentication, process creation, service installation, and other system activity.

Relevant sources include:

- Windows Security event logs.
- System event logs.
- Sysmon operational logs.
- Exported Windows Event Log (`.evtx`) files.

Examples of useful event identifiers include:

| Event ID | Source | Investigation Use |
|---|---|---|
| 4688 | Windows Security | Process creation |
| 4697 | Windows Security | Service installation |
| 7045 | Windows System | Service installation |
| 1 | Sysmon | Process creation |

Event availability depends on audit policy, logging configuration, and the data collected.

The presence of an event does not independently establish malicious intent.

### 3.4 Hayabusa

Hayabusa is used for threat-hunting and timeline-oriented analysis of Windows event logs.

In CASE-002, Hayabusa was used to examine Windows event data and identify activity requiring further investigation.

Generated detections must be validated against the underlying event records and investigation context.

### 3.5 Wireshark and TShark

Wireshark provides graphical network protocol analysis, while TShark provides command-line packet analysis.

They support examination of:

- DNS queries and responses.
- HTTP traffic.
- TLS connections.
- SMB2 activity.
- DCE/RPC communication.
- Network endpoints and timestamps.

In CASE-005, TShark was used to examine network traffic and correlate SMB and service-control activity.

Packet-level observations should not be overstated. For example, observing a service-start operation in network traffic does not by itself prove that the service executed successfully on the destination host.

## 4. Project Automation Utilities

### 4.1 MiniSOC SSH Parser

Location:

`minisoc/normalizer/ssh_parser.py`

Purpose:

- Supports SSH authentication log parsing and normalization.
- Provides structured data for further investigation.
- Has associated automated tests under `tests/`.

### 4.2 Windows Process Analyzer

Location:

`automation/windows_process_analyzer/analyzer.py`

Purpose:

- Supports analysis of Windows process-event data.
- Helps examine process relationships and relevant event information.

Refer to `automation/windows_process_analyzer/README.md` for implementation and usage details.

### 4.3 IOC Enrichment Utility

Location:

`automation/ioc_enrichment/ioc_enricher.py`

Purpose:

- Supports enrichment of indicators of compromise.
- Provides additional context for investigation and triage.

Enrichment results are supporting information, not proof that an indicator is malicious.

Refer to `automation/ioc_enrichment/README.md` for supported functionality and limitations.

## 5. Data and Evidence Utilities

| Tool | Purpose |
|---|---|
| `sha256sum` | Evidence integrity verification |
| `capinfos` | PCAP metadata and capture statistics |
| `tshark` | Packet inspection and protocol analysis |
| `grep`, `awk`, `sed` | Text searching and processing |
| Git | Version control and change tracking |
| GitHub | Repository hosting and project publication |

SQLite is also used for structured data storage or analysis where applicable.

## 6. SIEM Technology

### Splunk

Splunk was assessed during CASE-006 as a possible SIEM platform.

It was not installed or used for the final investigation because of environment resource constraints.

The CASE-006 analysis instead used exported telemetry and Python-based analysis.

Therefore, this project should not be interpreted as demonstrating a deployed Splunk environment or a production SIEM workflow.

## 7. Tool Selection by Investigation

| Case | Main Tools and Evidence |
|---|---|
| CASE-001 | Linux authentication logs, Python SSH parser, Linux utilities |
| CASE-002 | Windows event data, Hayabusa, process-event analysis |
| CASE-003 | Windows EVTX data and event-log analysis |
| CASE-004 | Email headers, EML files, Python analysis and IOC enrichment |
| CASE-005 | Wireshark, TShark, PCAP analysis and protocol correlation |
| CASE-006 | Exported web-server and host telemetry, Python analysis |

The exact tools, versions, commands, and evidence sources are recorded in individual case documentation where relevant.

## 8. Tool Limitations and Investigation Principles

- Tools can produce incomplete or misleading results when source data is missing or improperly configured.
- Detection output should be validated against original evidence.
- A suspicious indicator does not automatically establish compromise.
- Network traffic may demonstrate an attempted operation without proving its success.
- Missing telemetry limits the conclusions an analyst can reach.
- Enrichment services may return incomplete, outdated, or unavailable information.
- Tool output should be preserved and interpreted within the investigation timeline.

## 9. Conclusion

The tools in SOC-Casebook support practical SOC L1 activities, including log review, event correlation, network analysis, evidence validation, and basic investigation automation.

The emphasis is on selecting appropriate tools, understanding their limitations, and producing evidence-based investigation conclusions.

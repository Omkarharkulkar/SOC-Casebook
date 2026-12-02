# SOC-Casebook Architecture

## 1. Overview

SOC-Casebook is a practical Security Operations Center (SOC) Level 1 investigation and incident response portfolio.

The repository is organized around six investigation cases, supporting investigation playbooks, reusable Python utilities, supplementary learning material, and project documentation.

The architecture separates investigation evidence and findings from reusable tools and procedures.

## 2. Repository Structure

```text
SOC-Casebook/
├── .github/
│   └── workflows/
│       └── python-tests.yml
├── automation/
│   ├── README.md
│   ├── ioc_enrichment/
│   │   ├── ioc_enricher.py
│   │   └── README.md
│   └── windows_process_analyzer/
│       ├── analyzer.py
│       ├── __init__.py
│       └── README.md
├── cases/
│   ├── README.md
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
│   ├── README.md
│   └── normalizer/
│       ├── __init__.py
│       └── ssh_parser.py
├── playbooks/
│   ├── PB-001-ssh-authentication-investigation.md
│   ├── PB-002-ftp-process-investigation.md
│   ├── PB-003-benign-admin-discovery.md
│   ├── PB-004-phishing-triage.md
│   ├── PB-005-remote-service-execution-smb.md
│   ├── PB-006-web-server-compromise.md
│   ├── README.md
│   └── TEMPLATE.md
├── supplementary/
│   ├── SUPP-001-synthetic-windows-events/
│   └── SUPP-002-synthetic-phishing-tutorial/
├── tests/
│   ├── test_ioc_enrichment.py
│   ├── test_ssh_parser.py
│   └── test_windows_process_analyzer.py
└── README.md
```
```

Individual case directories contain their own investigation reports, evidence references, analysis outputs, and case-specific supporting scripts where applicable.

## 3. Investigation Cases

The `cases/` directory contains the six primary investigations:

| Case | Investigation |
|---|---|
| CASE-001 | Linux SSH authentication and honeypot investigation |
| CASE-002 | Windows process investigation |
| CASE-003 | Legitimate administrative activity investigation |
| CASE-004 | Phishing investigation |
| CASE-005 | Network traffic and remote service execution investigation |
| CASE-006 | Web-server compromise investigation |

Each case documents its investigation scope, evidence sources, analysis, findings, verdict, limitations, and recommendations.

## 4. Investigation Playbooks

The `playbooks/` directory contains reusable SOC L1 investigation procedures.

The six playbooks cover SSH authentication, FTP-related process activity, benign administrative discovery, phishing, SMB remote service execution, and web-server compromise.

They provide repeatable investigation steps and help maintain consistency across cases.

## 5. Supporting Components

### 5.1 MiniSOC

The `minisoc/` directory contains supporting Python functionality.

The current SSH parser is located at:

`minisoc/normalizer/ssh_parser.py`

It supports normalization and analysis of SSH authentication log data.

The associated test file is:

`tests/test_ssh_parser.py`

MiniSOC is a supporting project component, not a standalone investigation case.

### 5.2 IOC Enrichment

The reusable IOC enrichment utility is located at:

`automation/ioc_enrichment/ioc_enricher.py`

It supports indicator enrichment as part of investigation workflows. Its implementation documentation describes supported sources and operational limitations.

### 5.3 Windows Process Analyzer

The Windows process analyzer is located at:

`automation/windows_process_analyzer/analyzer.py`

It provides supporting functionality for examining Windows process-event data.

Its local README documents usage and implementation details.

## 6. Supplementary Learning Material

The `supplementary/` directory contains supporting datasets and tutorials that complement the primary investigations.

| Resource | Purpose |
|---|---|
| SUPP-001 | Synthetic Windows event material |
| SUPP-002 | Synthetic phishing tutorial with benign and suspicious email samples |

Supplementary resources are learning and testing material; they are not counted as primary investigation cases.

## 7. Documentation

The `docs/` directory contains project-wide reference documents.

- `incident-report-template.md`: Reusable structure for documenting security investigations.
- `architecture.md`: Describes the repository structure and relationships between project components.

Case-specific findings remain in their respective case directories.

## 8. Investigation Workflow

The project follows a consistent investigation approach:

1. Identify an alert or suspicious activity.
2. Establish the investigation scope and relevant time window.
3. Collect and preserve available evidence.
4. Examine relevant logs, process activity, email artifacts, or network traffic.
5. Correlate events and establish a timeline.
6. Identify and assess relevant indicators.
7. Determine severity, confidence, and investigation verdict.
8. Document limitations and unresolved questions.
9. Recommend response actions or escalation.
10. Record findings and supporting evidence in the case report.

## 9. Evidence and Data Handling

Investigation evidence is maintained within the relevant case directory wherever practical.

The project distinguishes between source evidence, derived analysis outputs, and documented findings.

Private or sensitive source data should not be committed to the public repository. Evidence integrity should be supported through cryptographic hashes and source documentation where applicable.

Public datasets and synthetic samples should retain their source attribution and relevant acquisition details.

## 10. Project Scope and Limitations

SOC-Casebook is a learning and portfolio project demonstrating SOC L1 investigation practices.

It is not a production SIEM, endpoint detection platform, or automated incident response system.

Individual investigations use different evidence sources and tools depending on their scope. Tool availability and dataset limitations are documented within the relevant case reports.

The project emphasizes evidence-based conclusions, appropriate confidence levels, and escalation when the available information is insufficient for a definitive assessment.

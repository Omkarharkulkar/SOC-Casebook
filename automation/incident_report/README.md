# Incident Report Generator

## Overview

A lightweight Python utility that generates structured Markdown incident reports from investigation data.

Designed to help SOC L1 analysts organize findings and document investigation results consistently.

## Features

- Generates Markdown incident reports.
- Includes case overview, severity, and investigation status.
- Documents affected assets and event timelines.
- Organizes evidence and investigation findings.
- Records recommended next steps and analyst assessments.
- Preserves missing information as `Not provided`.
- Validates input data and list fields.
- Exports reports to Markdown files.
- Uses Python standard libraries only.

## Usage

```python
from automation.incident_report.report_generator import generate_report

case_data = {
    "case_id": "CASE-001",
    "title": "Suspicious Login Activity",
    "severity": "Medium",
    "status": "Under investigation",
    "summary": "Unusual login activity requires review.",
    "affected_assets": ["WS-01"],
    "timeline": ["2026-12-01 10:00 UTC - Alert generated"],
    "evidence": ["E-001 - Authentication log"],
    "findings": ["Repeated login failures"],
    "recommended_next_steps": ["Review authentication logs"],
    "analyst_assessment": "Further investigation is required.",
    "limitations": ["Source attribution is unconfirmed"]
}

report = generate_report(case_data)
print(report)
```

## Exporting a Report

```python
from automation.incident_report.report_generator import export_report

export_report(report, "incident-report.md")
```

## Report Sections

- Case Overview
- Executive Summary
- Affected Assets
- Timeline
- Evidence Collected
- Investigation Findings
- Recommended Next Steps
- Analyst Assessment
- Limitations and Review Notes

## Validation

The generator checks that:
- Input case data is a dictionary.
- List fields contain lists of strings.
- Invalid list values are rejected.
- Missing fields are represented without inventing information.

## Limitations

- Does not determine whether an incident is malicious.
- Does not independently verify supplied evidence.
- Does not assign severity automatically.
- Generated reports require analyst review before final classification or action.

## Testing

Run the complete project test suite:

```bash
python3 -m unittest discover -s tests -v
```

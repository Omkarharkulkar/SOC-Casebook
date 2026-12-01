# CASE-004 — Email Authenticity and Phishing Investigation

**Status:** Completed
**Analyst:** Omkar Harkulkar

## Investigation results

This case contains two separate email investigations:

- **Part A — Google security notification:** Authentic Google notification, High confidence. The account holder recognized the reported Microsoft authorization. Severity: Informational.
- **Part B — Public phishing sample:** High-confidence phishing attempt impersonating a Brazilian traffic authority. Severity: Medium for potential production impact. No victim interaction or compromise established.

The two investigations are independent and have separate findings and dispositions.

## Incident report

See [incident-report.md](incident-report.md) for the consolidated investigation, timeline, evidence register, findings, impact assessment, limitations and conclusions.

## Analysis artifacts

- `analysis/analyze_email.py` — Offline email analyzer
- `analysis/part-b-analysis.json` — Structured Part B analysis
- `analysis/part-b-indicators.csv` — Defanged indicators
- `analysis/enrichment-results.csv` — Passive enrichment records
- `analysis/header-analysis.csv` — Header analysis
- `analysis/indicator-inventory.csv` — Indicator inventory
- `analysis/tests/test_analyze_email.py` — Analyzer tests
- `analysis/part-a-log-assessment.md` — Pointer to the canonical report and Part A technical notes

## Evidence

- `evidence/README-part-a.md` — Part A provenance, sanitization and integrity
- `evidence/part-b/README.md` — Part B source, provenance and reproducibility
- `evidence/control-google-security-alert-sanitized.eml` — Sanitized Part A email

Original emails are retained outside the repository.

## Playbook

See [Phishing Email Triage — Quick Playbook](../../playbooks/phishing-triage.md).

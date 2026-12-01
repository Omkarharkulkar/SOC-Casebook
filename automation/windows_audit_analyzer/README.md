# Windows Audit Policy Analyzer

A Python utility for reviewing Windows Security Event ID 4719 (System Audit Policy Changed).

## Features
- Identifies Event ID 4719.
- Extracts timestamp, computer, subject account, and logon ID.
- Extracts audit policy category, subcategory, and change details.
- Preserves the original event and flags matching events for analyst review.
- Ignores unrelated event IDs.

## Usage
```python
from automation.windows_audit_analyzer.analyzer import analyze_audit_events
results = analyze_audit_events(events)
```

## Analyst considerations
Review the account, host, timestamp, category, subcategory, and recorded change. Correlate the event with approved change records and relevant activity.
A policy change is not automatically evidence of malicious activity. Analyst review is required.

## Limitations
- Accepts normalized event dictionaries; it does not parse raw EVTX files.
- Field availability depends on the event source and normalization.
- Does not independently verify policy configuration or determine authorization.

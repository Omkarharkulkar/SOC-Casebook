# Windows Account and Privilege Analyzer

## Overview

A lightweight Python utility that reviews selected Windows Security events related to account creation, group membership changes, privilege assignments, and account lockouts.

Designed as a SOC L1 triage aid.

## Supported Events

| Event ID | Activity | Review Priority |
|---|---|---|
| 4672 | Special Privileges Assigned | Medium |
| 4720 | User Account Created | Medium |
| 4728 | Member Added to Global Security Group | High |
| 4732 | Member Added to Local Security Group | High |
| 4740 | Account Locked Out | Medium |

## Features

- Identifies selected account and privilege-related events.
- Extracts actor and target account information when available.
- Records computer name and timestamp.
- Preserves original event details.
- Provides investigation notes and review priorities.
- Uses Python standard libraries only.

## Input Format

Accepts a list of normalized Windows event dictionaries.

```python
events = [
    {
        "event_id": 4720,
        "timestamp": "2026-12-01T10:00:00Z",
        "computer": "DC-01",
        "event_data": {
            "SubjectUserName": "admin",
            "TargetUserName": "alice"
        }
    }
]
```

## Python Usage

```python
from automation.windows_account_analyzer.analyzer import (
    analyze_account_events
)

findings = analyze_account_events(events)

for finding in findings:
    print(finding)
```

## Limitations

- Accepts normalized event dictionaries, not raw EVTX files.
- Covers only the five event IDs listed above.
- Some event fields may be unavailable depending on the event and audit configuration.
- Group membership details require validation against the original event data.
- Event severity represents review priority, not a confirmed incident classification.
- Findings require investigation and organizational context.

## Testing

Run the complete project test suite:

```bash
python3 -m unittest discover -s tests -v
```

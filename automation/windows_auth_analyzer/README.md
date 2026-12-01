# Windows Authentication Activity Analyzer

## Overview

A lightweight Python utility that analyzes normalized Windows Security events and identifies authentication patterns requiring SOC L1 review.

## Features

- Identifies repeated failed logons (Event ID 4625).
- Detects successful logons following failures for the same account and computer.
- Identifies account lockouts (Event ID 4740).
- Supports configurable failure thresholds and time windows.
- Provides supporting event details and analyst review notes.
- Uses Python standard libraries only.

## Input Format

The analyzer accepts a list of normalized Windows event dictionaries.

Example:

```python
events = [
    {
        "event_id": 4625,
        "timestamp": "2026-12-01T10:00:00Z",
        "computer": "WS-01",
        "event_data": {
            "TargetUserName": "alice"
        }
    }
]
```

## Python Usage

```python
from automation.windows_auth_analyzer.analyzer import (
    analyze_authentication
)

findings = analyze_authentication(
    events,
    failure_threshold=5,
    window_minutes=10
)

for finding in findings:
    print(finding)
```

## Detection Logic

| Event ID | Activity | Review purpose |
|---|---|---|
| 4625 | Failed Logon | Identify repeated authentication failures |
| 4624 | Successful Logon | Check for success following failures |
| 4740 | Account Lockout | Review account lockout activity |

The default repeated-failure threshold is five events. The default correlation window is ten minutes.

## Limitations

- This tool analyzes normalized event dictionaries, not raw EVTX files.
- Correlation uses account and computer names; it does not establish a common source IP or device.
- Invalid timestamps are excluded from time-based correlation.
- Event patterns are investigation leads, not proof of compromise.
- Results require validation against surrounding logs and organizational context.

## Testing

Run the complete project test suite:

```bash
python3 -m unittest discover -s tests -v
```

# Windows Logon Source Analyzer

## Overview

A lightweight Python utility that analyzes normalized Windows Security authentication events and extracts logon source and authentication context for SOC L1 investigations.

## Supported Events

| Event ID | Activity |
|---|---|
| 4624 | Successful Logon |
| 4625 | Failed Logon |

## Features

- Extracts account and computer information.
- Identifies Windows logon types.
- Validates and normalizes IPv4 and IPv6 addresses.
- Extracts source workstation names.
- Identifies authentication packages.
- Extracts failure status and substatus when available.
- Preserves original event details.
- Provides investigation notes.

## Supported Logon Types

| Type | Description |
|---|---|
| 0 | System |
| 2 | Interactive |
| 3 | Network |
| 4 | Batch |
| 5 | Service |
| 7 | Unlock |
| 8 | NetworkCleartext |
| 9 | NewCredentials |
| 10 | RemoteInteractive |
| 11 | CachedInteractive |
| 12 | CachedRemoteInteractive |
| 13 | CachedUnlock |

## Python Usage

```python
from automation.windows_logon_analyzer.analyzer import (
    analyze_logon_events
)

findings = analyze_logon_events(events)

for finding in findings:
    print(finding)
```

## Input Format

Accepts normalized Windows event dictionaries containing `event_id`, `timestamp`, `computer`, and `event_data`.

## Limitations

- Accepts normalized event dictionaries, not raw EVTX files.
- Supports only Event IDs 4624 and 4625.
- Source IP and workstation information may be unavailable.
- Invalid IP addresses are not treated as valid source addresses.
- Logon type descriptions provide context, not a security verdict.
- Findings require validation against surrounding events and organizational context.

## Testing

Run the complete project test suite:

```bash
python3 -m unittest discover -s tests -v
```

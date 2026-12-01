# Windows Security Event ID Reference

## Overview

A lightweight Python reference tool for looking up common Windows Security Event IDs and understanding their relevance during SOC L1 investigations.

## Features

- Looks up common Windows Security Event IDs.
- Displays event names and descriptions.
- Provides basic SOC investigation guidance.
- Searches event names, descriptions, and investigation notes.
- Supports command-line lookup and keyword search.
- Works offline using a local reference dataset.
- Uses Python standard libraries only.

## Supported Event IDs

| Event ID | Description |
|---|---|
| 4624 | Successful Logon |
| 4625 | Failed Logon |
| 4634 | Account Logoff |
| 4648 | Explicit Credentials Used |
| 4672 | Special Privileges Assigned |
| 4688 | Process Creation |
| 4697 | Service Installed |
| 4720 | User Account Created |
| 4728 | Member Added to Global Security Group |
| 4732 | Member Added to Local Security Group |
| 4740 | Account Locked Out |
| 1102 | Audit Log Cleared |

## Command-Line Usage

### Look up an event ID

```bash
python3 -m automation.windows_event_reference.reference 4624
```

### Search by keyword

```bash
python3 -m automation.windows_event_reference.reference --search logon
```

### Search for process-related events

```bash
python3 -m automation.windows_event_reference.reference --search process
```

## Python Usage

```python
from automation.windows_event_reference.reference import (
    lookup_event,
    search_events
)

event = lookup_event(4624)
results = search_events("logon")

print(event)
print(results)
```

## Limitations

- This is a curated starter reference, not a complete Windows event catalogue.
- Event availability and details depend on Windows versions and audit policies.
- Event IDs alone do not establish malicious activity.
- Investigation guidance is a starting point; analysts must review the surrounding evidence.
- The tool does not parse EVTX files.

## Testing

Run the complete project test suite:

```bash
python3 -m unittest discover -s tests -v
```

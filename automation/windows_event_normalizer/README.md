# Windows Event Log Normalizer

## Overview

A lightweight Python utility that converts parsed Windows Event Log JSON records into a consistent structure for SOC investigation and analysis.

## Features

- Normalizes Windows event fields.
- Extracts Event ID, timestamp, computer, channel, provider, and event record ID.
- Preserves original EventData fields.
- Processes individual events or lists of events.
- Handles missing optional fields.
- Validates input structures.
- Exports normalized records as JSON.
- Provides a command-line interface.
- Uses Python standard libraries only.

## Input Format

The tool accepts parsed Windows Event Log JSON.

Example:

```json
{
    "System": {
        "Provider": {
            "Name": "Microsoft-Windows-Security-Auditing"
        },
        "EventID": 4624,
        "TimeCreated": {
            "SystemTime": "2026-12-01T10:30:00.000Z"
        },
        "Computer": "WORKSTATION-01",
        "Channel": "Security",
        "EventRecordID": 12345
    },
    "EventData": {
        "TargetUserName": "analyst",
        "LogonType": "2"
    }
}
```

## Command-Line Usage

```bash
python3 -m automation.windows_event_normalizer.normalizer input.json -o normalized.json
```

The output defaults to `normalized-events.json` if no output path is specified.

## Python Usage

```python
from automation.windows_event_normalizer.normalizer import (
    normalize_event,
    normalize_events,
    export_json
)

record = normalize_event(event)
records = normalize_events(events)
export_json(records, "normalized.json")
```

## Normalized Fields

| Field | Description |
|---|---|
| event_id | Windows Event ID |
| timestamp | Original event timestamp |
| computer | Source computer |
| channel | Windows event channel |
| provider | Event provider name |
| event_record_id | Event record identifier |
| event_data | Original event-specific data |

## Testing

Run the complete project test suite:

```bash
python3 -m unittest discover -s tests -v
```

## Limitations

- Accepts parsed JSON, not raw EVTX files.
- Does not independently validate event authenticity.
- Does not determine whether an event is malicious.
- Missing optional fields remain empty.
- Event interpretation requires analyst review.

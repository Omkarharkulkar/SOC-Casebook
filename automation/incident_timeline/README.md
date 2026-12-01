# Incident Timeline Builder

## Purpose

A Python utility that organizes security investigation events into a chronological timeline.

It helps SOC L1 analysts review events collected from different sources using normalized UTC timestamps.

## Features

- Parses ISO 8601 timestamps.
- Normalizes timestamps to UTC.
- Sorts valid events chronologically.
- Preserves events with missing or invalid timestamps separately.
- Exports timeline results to JSON and CSV.
- Validates input data.

## Input Fields

The module supports event fields such as:

- `timestamp`
- `source`
- `hostname`
- `user`
- `event_id`
- `description`

## Usage

```python
from automation.incident_timeline.timeline import build_timeline

result = build_timeline(events)
print(result)
```

## Export

JSON export:

```python
from automation.incident_timeline.timeline import export_json

export_json(result, "incident-timeline.json")
```

CSV export:

```python
from automation.incident_timeline.timeline import export_csv

export_csv(result, "incident-timeline.csv")
```

## Output

The result includes:

- `total_events`
- `valid_timestamp_events`
- `invalid_timestamp_events`
- `timeline`
- `events_without_valid_timestamps`

## Limitations

- Events are organized by timestamp only.
- Missing or invalid timestamps are not included in chronological sorting.
- Timestamp ordering does not establish causation.
- Analyst review is required to interpret the timeline.
- The tool does not determine whether an incident is malicious.

## Testing

Run the complete test suite:

```bash
python3 -m unittest discover -s tests -v
```

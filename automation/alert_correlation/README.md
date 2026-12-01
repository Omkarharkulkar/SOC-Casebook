# Alert Correlation

## Purpose

Groups potentially related security alerts using shared hostnames or usernames within a configurable time window.

This is a basic SOC L1 investigation aid. Correlation does not confirm malicious activity or prove that an incident has occurred.

## Features

- Correlates alerts sharing a hostname or username.
- Configurable time window (default: 30 minutes).
- Supports transitive relationships between alerts.
- Handles ISO timestamps, including UTC offsets.
- Keeps alerts with missing or invalid timestamps uncorrelated.
- Validates input and reports correlated groups separately.

## Usage

```python
from automation.alert_correlation.correlate import correlate_alerts

result = correlate_alerts(alerts, window_minutes=30)
print(result)
```

## Output

The result includes:

- `time_window_minutes`
- `correlated_groups`
- `uncorrelated_alerts`
- `total_alerts`

Each correlated group includes a group ID, alert count, hostnames, users, alerts, and a `correlation_review_required` status.

## Limitations

- Correlation uses shared hostnames or usernames and timestamps.
- Shared identifiers do not establish a common root cause.
- Missing or invalid timestamps prevent correlation.
- Analyst review is required before assigning incident severity or disposition.

## Testing

Run the project test suite:

```bash
python3 -m unittest discover -s tests -v
```

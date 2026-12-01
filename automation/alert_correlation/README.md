# Alert Correlation

## Overview

A lightweight Python tool that groups related security alerts using shared hostnames or usernames within a configurable time window.

## Features

- Accepts a list of alert JSON objects.
- Correlates alerts sharing a hostname or username.
- Uses a configurable time window (default: 30 minutes).
- Supports transitive relationships between alerts.
- Handles ISO 8601 timestamps, including timezone offsets.
- Separates correlated groups from uncorrelated alerts.
- Does not determine whether an incident is malicious or confirmed.

## Usage

Import the function:

```python
from automation.alert_correlation.correlate import correlate_alerts

result = correlate_alerts(alerts, window_minutes=30)
```

Each correlated group is marked `correlation_review_required`. Alerts without a valid timestamp or a qualifying relationship remain uncorrelated.

## Limitations

- Correlation is based only on shared hostnames or usernames.
- Missing or invalid timestamps prevent time-based correlation.
- Shared identifiers indicate a relationship for investigation, not proof of malicious activity.
- Analyst review is required before drawing incident conclusions.

## Testing

Run the project test suite:

```bash
python3 -m unittest discover -s tests -v
```

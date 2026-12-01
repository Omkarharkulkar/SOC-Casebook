# SOC Alert Triage

A lightweight Python standard-library tool for SOC L1 alert triage.

## Features
- Accepts one JSON alert or a list of alerts.
- Normalizes severity, host and alert ID fields.
- Preserves unknown severity instead of guessing.
- Generates an L1 investigation checklist and triage summary.

## Usage
    python3 automation/alert_triage/triage.py alerts.json

Optional output path:
    python3 automation/alert_triage/triage.py alerts.json --output results.json

## Limitations
This tool provides initial triage guidance only. It does not confirm compromise, correlate external telemetry or perform containment.

## Tests
    python3 -m unittest discover -s tests -v

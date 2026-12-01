#!/usr/bin/env python3
"""Rule-based SOC L1 alert triage. Python standard library only."""

import argparse
import json
from pathlib import Path


SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "informational": "informational",
    "info": "informational",
}

INVESTIGATION_STEPS = [
    "Validate the alert timestamp, source and detection rule.",
    "Identify the affected host, user and relevant asset context.",
    "Review related events before and after the alert.",
    "Check whether the activity matches approved administrative activity.",
    "Document supporting evidence and escalate unresolved suspicious activity.",
]


def triage_alert(alert):
    if not isinstance(alert, dict):
        raise ValueError("Each alert must be a JSON object")

    title = str(alert.get("title") or alert.get("name") or "Untitled alert").strip()
    raw_severity = str(
        alert.get("severity") or alert.get("priority") or ""
    ).strip().lower()

    severity = SEVERITY_MAP.get(raw_severity, "unknown")

    return {
        "alert_id": alert.get("alert_id") or alert.get("id") or "not_provided",
        "timestamp": alert.get("timestamp") or "not_provided",
        "hostname": alert.get("hostname") or alert.get("host") or "not_provided",
        "user": alert.get("user") or "not_provided",
        "source": alert.get("source") or "not_provided",
        "title": title,
        "severity": severity,
        "status": "review_required",
        "summary": (
            f"{title} | Severity: {severity} | "
            f"Host: {alert.get('hostname') or alert.get('host') or 'not provided'}. "
            "Validate the alert using supporting telemetry."
        ),
        "investigation_steps": INVESTIGATION_STEPS.copy(),
        "analyst_note": (
            "Severity is normalized from the supplied alert. "
            "Unknown severity is not automatically inferred."
        ),
    }


def main():
    parser = argparse.ArgumentParser(description="SOC L1 alert triage")
    parser.add_argument("input", help="JSON file containing one alert or a list")
    parser.add_argument("--output", default="triage-results.json")
    args = parser.parse_args()

    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        alerts = data if isinstance(data, list) else [data]
        results = [triage_alert(alert) for alert in alerts]
        Path(args.output).write_text(
            json.dumps(results, indent=2), encoding="utf-8"
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))

    print(f"Processed: {len(results)}")
    print(f"Output: {args.output}")


if __name__ == "__main__":
    main()

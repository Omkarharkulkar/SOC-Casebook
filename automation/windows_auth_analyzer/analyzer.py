"""Analyze normalized Windows authentication events."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone


FAILED_LOGON = 4625
SUCCESSFUL_LOGON = 4624
ACCOUNT_LOCKOUT = 4740


def parse_timestamp(value):
    """Parse an ISO timestamp and normalize it to UTC."""
    if not isinstance(value, str) or not value.strip():
        return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        return None


def analyze_authentication(events, failure_threshold=5, window_minutes=10):
    """Return authentication patterns that require analyst review."""
    if not isinstance(events, list):
        raise ValueError("Events must be provided as a list")

    if (
        not isinstance(failure_threshold, int)
        or isinstance(failure_threshold, bool)
        or failure_threshold < 1
    ):
        raise ValueError("Failure threshold must be a positive integer")

    if (
        not isinstance(window_minutes, int)
        or isinstance(window_minutes, bool)
        or window_minutes < 1
    ):
        raise ValueError("Window must be a positive integer")

    failures = defaultdict(list)
    successes = defaultdict(list)
    findings = []

    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError(f"Event at index {index} must be a dictionary")

        event_id = event.get("event_id")
        if not isinstance(event_id, int) or isinstance(event_id, bool):
            continue

        event_data = event.get("event_data", {})
        if not isinstance(event_data, dict):
            event_data = {}

        account = (
            event_data.get("TargetUserName")
            or event_data.get("SubjectUserName")
            or event.get("user")
            or "Unknown"
        )
        computer = event.get("computer") or event.get("hostname") or "Unknown"
        timestamp = parse_timestamp(event.get("timestamp"))

        record = {
            "account": str(account),
            "computer": str(computer),
            "timestamp": event.get("timestamp"),
            "event_id": event_id,
            "event_record_id": event.get("event_record_id"),
        }

        key = (str(account).casefold(), str(computer).casefold())

        if event_id == FAILED_LOGON:
            failures[key].append(record)
        elif event_id == SUCCESSFUL_LOGON:
            successes[key].append(record)
        elif event_id == ACCOUNT_LOCKOUT:
            findings.append({
                "type": "account_lockout",
                "severity": "medium",
                "account": str(account),
                "computer": str(computer),
                "supporting_events": [record],
                "analyst_note": (
                    "Review the account, caller computer, and nearby "
                    "authentication activity."
                ),
            })

    window = timedelta(minutes=window_minutes)

    for key, records in failures.items():
        valid_records = [
            item for item in records
            if parse_timestamp(item["timestamp"]) is not None
        ]

        if len(valid_records) >= failure_threshold:
            findings.append({
                "type": "repeated_failed_logons",
                "severity": "medium",
                "account": valid_records[0]["account"],
                "computer": valid_records[0]["computer"],
                "supporting_events": valid_records,
                "analyst_note": (
                    "Review failure reasons, source addresses, and "
                    "whether the activity is expected."
                ),
            })

        for success in successes.get(key, []):
            success_time = parse_timestamp(success["timestamp"])
            if success_time is None:
                continue

            related = [
                failure for failure in valid_records
                if (
                    parse_timestamp(failure["timestamp"]) <= success_time
                    and success_time - parse_timestamp(
                        failure["timestamp"]
                    ) <= window
                )
            ]

            if related:
                findings.append({
                    "type": "successful_logon_after_failures",
                    "severity": "high",
                    "account": success["account"],
                    "computer": success["computer"],
                    "supporting_events": related + [success],
                    "analyst_note": (
                        "Review the preceding failures, successful "
                        "logon details, source address, and user activity."
                    ),
                })

    return findings

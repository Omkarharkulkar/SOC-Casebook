#!/usr/bin/env python3
"""Group related SOC alerts using host, user and timestamp."""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path


def parse_timestamp(value):
    if not value or value == "not_provided":
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, TypeError, AttributeError):
        return None


def correlate_alerts(alerts, window_minutes=30):
    if window_minutes < 0:
        raise ValueError("Time window cannot be negative")

    if not isinstance(alerts, list):
        raise ValueError("Alerts must be a list")

    if any(not isinstance(alert, dict) for alert in alerts):
        raise ValueError("Each alert must be a JSON object")

    count = len(alerts)
    parents = list(range(count))
    timestamps = [parse_timestamp(a.get("timestamp")) for a in alerts]

    def find(index):
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    def union(left, right):
        left_root, right_root = find(left), find(right)
        if left_root != right_root:
            parents[right_root] = left_root

    def identity(alert, field):
        value = alert.get(field) or alert.get(
            "hostname" if field == "host" else field
        )
        if not value or value == "not_provided":
            return None
        return str(value).strip().casefold()

    for i in range(count):
        if timestamps[i] is None:
            continue

        for j in range(i + 1, count):
            if timestamps[j] is None:
                continue

            elapsed = abs((timestamps[i] - timestamps[j]).total_seconds())
            if elapsed > window_minutes * 60:
                continue

            same_host = identity(alerts[i], "host") == identity(alerts[j], "host")
            same_user = identity(alerts[i], "user") == identity(alerts[j], "user")

            if (same_host and identity(alerts[i], "host")) or (
                same_user and identity(alerts[i], "user")
            ):
                union(i, j)

    clusters = {}
    for index in range(count):
        clusters.setdefault(find(index), []).append(index)

    groups = []
    uncorrelated = []

    for indexes in clusters.values():
        if len(indexes) == 1:
            uncorrelated.append(alerts[indexes[0]])
            continue

        members = [alerts[index] for index in indexes]
        groups.append({
            "group_id": f"CORR-{len(groups) + 1:03d}",
            "alert_count": len(members),
            "hostnames": sorted({
                str(a.get("hostname") or a.get("host"))
                for a in members if a.get("hostname") or a.get("host")
            }),
            "users": sorted({
                str(a.get("user")) for a in members if a.get("user")
            }),
            "alerts": members,
            "status": "correlation_review_required",
        })

    return {
        "time_window_minutes": window_minutes,
        "correlated_groups": groups,
        "uncorrelated_alerts": uncorrelated,
        "total_alerts": count,
    }


def main():
    parser = argparse.ArgumentParser(description="SOC alert correlation")
    parser.add_argument("input", help="JSON file containing an alert list")
    parser.add_argument("--window", type=int, default=30)
    parser.add_argument("--output", default="correlation-results.json")
    args = parser.parse_args()

    try:
        alerts = json.loads(Path(args.input).read_text(encoding="utf-8"))
        result = correlate_alerts(alerts, args.window)
        Path(args.output).write_text(json.dumps(result, indent=2), encoding="utf-8")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))

    print(f"Processed: {result['total_alerts']}")
    print(f"Correlated groups: {len(result['correlated_groups'])}")
    print(f"Uncorrelated alerts: {len(result['uncorrelated_alerts'])}")
    print(f"Output: {args.output}")


if __name__ == "__main__":
    main()

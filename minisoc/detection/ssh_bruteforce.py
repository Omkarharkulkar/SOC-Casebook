#!/usr/bin/env python3
"""Detect repeated failed SSH authentication attempts by source IP."""

import ipaddress
from collections import defaultdict
from datetime import datetime


FAILED_EVENTS = {"failed_password", "failed_publickey"}


def detect_ssh_brute_force(events, threshold=5, window_seconds=300):
    """Detect threshold-level SSH failures in a rolling time window."""

    if threshold < 1 or window_seconds < 1:
        raise ValueError("threshold and window_seconds must be positive")

    grouped = defaultdict(list)

    for event in events:
        if event.get("event_type") not in FAILED_EVENTS:
            continue

        source_ip = event.get("source_ip")
        timestamp = event.get("timestamp_utc")

        if not source_ip or not timestamp:
            continue

        try:
            ipaddress.ip_address(source_ip)
            parsed = datetime.fromisoformat(timestamp)
        except (ValueError, TypeError):
            continue

        if parsed.utcoffset() is None:
            continue

        grouped[source_ip].append(parsed)

    alerts = []

    for source_ip, timestamps in grouped.items():
        timestamps.sort()
        left = 0
        alert_active = False

        for right, current_time in enumerate(timestamps):
            while (
                current_time - timestamps[left]
            ).total_seconds() > window_seconds:
                left += 1

            count = right - left + 1

            if count < threshold:
                alert_active = False
                continue

            if not alert_active:
                alerts.append({
                    "rule_id": "SSH-BRUTE-FORCE-001",
                    "rule_name": "SSH repeated authentication failures",
                    "severity": "high",
                    "source_ip": source_ip,
                    "event_count": count,
                    "failure_count": count,
                    "threshold": threshold,
                    "window_seconds": window_seconds,
                    "first_seen": timestamps[left].isoformat(),
                    "last_seen": current_time.isoformat(),
                })
                alert_active = True

    return sorted(
        alerts,
        key=lambda alert: (alert["first_seen"], alert["source_ip"]),
    )


# Backward-compatible name used by the initial detector tests.
detect_brute_force = detect_ssh_brute_force

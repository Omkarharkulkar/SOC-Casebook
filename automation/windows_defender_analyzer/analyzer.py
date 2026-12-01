"""Review Microsoft Defender event records."""

DEFENDER_EVENTS = {
    1116: "Threat detected",
    1117: "Threat action taken",
    5007: "Defender configuration changed",
}


def analyze_defender_events(events):
    """Extract review information from normalized Defender events."""
    if not isinstance(events, list):
        raise ValueError("events must be a list")

    results = []

    for event in events:
        if not isinstance(event, dict):
            raise ValueError("each event must be a dictionary")

        event_id = event.get("event_id", event.get("EventID"))
        if isinstance(event_id, bool) or event_id not in DEFENDER_EVENTS:
            continue

        data = event.get("event_data", event.get("EventData", {}))
        if not isinstance(data, dict):
            data = {}

        results.append({
            "event_id": event_id,
            "activity": DEFENDER_EVENTS[event_id],
            "timestamp": event.get("timestamp", event.get("TimeCreated")),
            "computer": event.get("computer", event.get("Computer")),
            "threat_name": data.get("ThreatName"),
            "severity": data.get("SeverityName"),
            "resource": data.get("Path", data.get("Resources")),
            "detection_source": data.get("DetectionSourceTypeID"),
            "action": data.get("ActionName"),
            "user": data.get("User"),
            "analyst_note": (
                "Review the detection or configuration change. Verify the affected "
                "resource, action result, host, and related Defender activity."
            ),
            "review_required": True,
            "original_event": event,
        })

    return results

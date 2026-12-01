"""Review Windows service installation events."""


SERVICE_EVENTS = {
    4697: "Service installed",
    7045: "New service installed",
}


def analyze_service_events(events):
    """Extract review information from service installation events."""
    if not isinstance(events, list):
        raise ValueError("events must be a list")

    results = []
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("each event must be a dictionary")

        event_id = event.get("event_id", event.get("EventID"))
        if isinstance(event_id, bool) or event_id not in SERVICE_EVENTS:
            continue

        data = event.get("event_data", event.get("EventData", {}))
        if not isinstance(data, dict):
            data = {}

        results.append({
            "event_id": event_id,
            "activity": SERVICE_EVENTS[event_id],
            "timestamp": event.get("timestamp", event.get("TimeCreated")),
            "computer": event.get("computer", event.get("Computer")),
            "subject_user": data.get("SubjectUserName"),
            "service_name": data.get("ServiceName"),
            "service_file_name": data.get("ServiceFileName"),
            "service_type": data.get("ServiceType"),
            "start_type": data.get("ServiceStartType"),
            "account": data.get("ServiceAccount"),
            "analyst_note": "Review the service path, account, and installation authorization.",
            "review_required": True,
            "original_event": event,
        })

    return results

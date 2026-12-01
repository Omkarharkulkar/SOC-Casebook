EVENTS = {
    5156: "Connection permitted",
    5157: "Connection blocked",
    5158: "Local port bind",
}


def _get(data, *names):
    if not isinstance(data, dict):
        return None
    normalized = {str(key).lower().replace("_", "").replace(" ", ""): value for key, value in data.items()}
    for name in names:
        value = normalized.get(name.lower().replace("_", "").replace(" ", ""))
        if value is not None:
            return value
    return None


def analyze_firewall_events(events):
    if not isinstance(events, list):
        raise ValueError("events must be a list")

    results = []
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("each event must be a dictionary")

        event_id = event.get("event_id", event.get("EventID"))
        if isinstance(event_id, bool):
            continue
        try:
            event_id = int(event_id)
        except (TypeError, ValueError):
            continue

        if event_id not in EVENTS:
            continue

        data = event.get("event_data", event.get("EventData", {}))
        if not isinstance(data, dict):
            data = {}

        results.append({
            "event_id": event_id,
            "activity": EVENTS[event_id],
            "timestamp": event.get("timestamp"),
            "computer": event.get("computer"),
            "application": _get(data, "Application", "ApplicationName"),
            "direction": _get(data, "Direction"),
            "source_address": _get(data, "SourceAddress"),
            "source_port": _get(data, "SourcePort"),
            "destination_address": _get(data, "DestAddress", "DestinationAddress"),
            "destination_port": _get(data, "DestPort", "DestinationPort"),
            "protocol": _get(data, "Protocol"),
            "filter_id": _get(data, "FilterRTID"),
            "layer_id": _get(data, "LayerRTID"),
            "analyst_note": "Review the connection context, application, endpoints, and related events.",
            "review_required": True,
            "original_event": event,
        })

    return results

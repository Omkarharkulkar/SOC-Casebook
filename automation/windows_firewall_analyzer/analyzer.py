FIREWALL_EVENTS = {
    4946: "Firewall rule added",
    4947: "Firewall rule modified",
    4948: "Firewall rule deleted",
    5156: "Connection permitted",
    5157: "Connection blocked",
}


def analyze_firewall_events(events):
    if not isinstance(events, list):
        raise ValueError("events must be a list")

    results = []

    for event in events:
        if not isinstance(event, dict):
            raise ValueError("each event must be a dictionary")

        event_id = event.get("event_id", event.get("EventID"))

        if isinstance(event_id, bool) or event_id not in FIREWALL_EVENTS:
            continue

        data = event.get("event_data", event.get("EventData", {}))
        if not isinstance(data, dict):
            data = {}

        results.append({
            "event_id": event_id,
            "activity": FIREWALL_EVENTS[event_id],
            "timestamp": event.get("timestamp"),
            "computer": event.get("computer"),
            "rule_name": data.get("RuleName"),
            "application": data.get("Application"),
            "direction": data.get("Direction"),
            "source_address": data.get("SourceAddress"),
            "source_port": data.get("SourcePort"),
            "destination_address": data.get("DestAddress"),
            "destination_port": data.get("DestPort"),
            "protocol": data.get("Protocol"),
            "user": data.get("User"),
            "review_required": True,
            "analyst_note": "Review firewall rule changes or connection activity in context.",
            "original_event": event,
        })

    return results

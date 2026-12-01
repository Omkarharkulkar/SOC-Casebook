NETWORK_EVENTS = {
    10000: "Network connected",
    10001: "Network disconnected",
    10002: "Network connection failed",
    4004: "Network profile changed",
}


def analyze_network_events(events):
    if not isinstance(events, list):
        raise ValueError("events must be a list")

    results = []
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("each event must be a dictionary")

        event_id = event.get("event_id", event.get("EventID"))
        if isinstance(event_id, bool) or event_id not in NETWORK_EVENTS:
            continue

        data = event.get("event_data", event.get("EventData", {}))
        if not isinstance(data, dict):
            data = {}

        results.append({
            "event_id": event_id,
            "activity": NETWORK_EVENTS[event_id],
            "timestamp": event.get("timestamp"),
            "computer": event.get("computer"),
            "profile_name": data.get("Name"),
            "profile_guid": data.get("Guid"),
            "category": data.get("Category"),
            "interface_name": data.get("InterfaceName"),
            "interface_guid": data.get("InterfaceGuid"),
            "user": data.get("User"),
            "review_required": True,
            "analyst_note": "Correlate network profile changes with host and network activity.",
            "original_event": event,
        })

    return results

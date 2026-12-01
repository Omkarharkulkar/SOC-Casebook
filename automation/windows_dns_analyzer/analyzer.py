DNS_EVENTS = {
    3006: "DNS query",
    3008: "DNS query completed",
}


def analyze_dns_events(events):
    if not isinstance(events, list):
        raise ValueError("events must be a list")

    results = []
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("each event must be a dictionary")

        event_id = event.get("event_id", event.get("EventID"))
        if isinstance(event_id, bool) or event_id not in DNS_EVENTS:
            continue

        data = event.get("event_data", event.get("EventData", {}))
        if not isinstance(data, dict):
            data = {}

        results.append({
            "event_id": event_id,
            "activity": DNS_EVENTS[event_id],
            "timestamp": event.get("timestamp"),
            "computer": event.get("computer"),
            "query_name": data.get("QueryName"),
            "query_type": data.get("QueryType"),
            "query_options": data.get("QueryOptions"),
            "status": data.get("Status"),
            "results": data.get("Results"),
            "user": data.get("User"),
            "review_required": True,
            "analyst_note": "Correlate DNS activity with endpoint processes and network telemetry.",
            "original_event": event,
        })

    return results

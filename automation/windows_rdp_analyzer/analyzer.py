RDP_EVENTS = {
    4624: "Successful logon",
    4625: "Failed logon",
    4778: "RDP session reconnected",
    4779: "RDP session disconnected",
}


def analyze_rdp_events(events):
    if not isinstance(events, list):
        raise ValueError("events must be a list")

    results = []
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("each event must be a dictionary")

        event_id = event.get("event_id", event.get("EventID"))
        if isinstance(event_id, bool) or event_id not in RDP_EVENTS:
            continue

        data = event.get("event_data", event.get("EventData", {}))
        if not isinstance(data, dict):
            data = {}

        logon_type = data.get("LogonType")
        is_rdp = event_id in (4778, 4779) or str(logon_type) == "10"
        if not is_rdp:
            continue

        results.append({
            "event_id": event_id,
            "activity": RDP_EVENTS[event_id],
            "timestamp": event.get("timestamp"),
            "computer": event.get("computer"),
            "user": data.get("TargetUserName"),
            "domain": data.get("TargetDomainName"),
            "source_address": data.get("IpAddress"),
            "source_port": data.get("IpPort"),
            "logon_type": logon_type,
            "session_name": data.get("SessionName"),
            "review_required": True,
            "analyst_note": "Correlate RDP activity with account, source address, and endpoint evidence.",
            "original_event": event,
        })

    return results

"""Review Windows PowerShell logging events 4103 and 4104."""

POWERSHELL_EVENTS = {
    4103: "PowerShell Module Logging",
    4104: "PowerShell Script Block Logging",
}


def analyze_powershell_events(events):
    """Extract review information from normalized PowerShell events."""
    if not isinstance(events, list):
        raise ValueError("events must be a list")

    results = []

    for event in events:
        if not isinstance(event, dict):
            raise ValueError("each event must be a dictionary")

        event_id = event.get("event_id", event.get("EventID"))
        if isinstance(event_id, bool) or event_id not in POWERSHELL_EVENTS:
            continue

        data = event.get("event_data", event.get("EventData", {}))
        if not isinstance(data, dict):
            data = {}

        results.append({
            "event_id": event_id,
            "activity": POWERSHELL_EVENTS[event_id],
            "timestamp": event.get("timestamp", event.get("TimeCreated")),
            "computer": event.get("computer", event.get("Computer")),
            "user": data.get("User", data.get("UserId")),
            "script_block_id": data.get("ScriptBlockId"),
            "message_number": data.get("MessageNumber"),
            "message_total": data.get("MessageTotal"),
            "script_content": data.get("ScriptBlockText", data.get("Payload")),
            "analyst_note": (
                "Review the PowerShell activity in context. Correlate the user, "
                "host, timestamp, and script content with approved activity."
            ),
            "review_required": True,
            "original_event": event,
        })

    return results

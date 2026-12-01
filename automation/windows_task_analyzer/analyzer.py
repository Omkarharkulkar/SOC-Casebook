"""Review Windows scheduled-task lifecycle events."""

TASK_EVENTS = {
    4698: "Scheduled task created",
    4699: "Scheduled task deleted",
    4700: "Scheduled task enabled",
    4701: "Scheduled task disabled",
    4702: "Scheduled task updated",
}


def analyze_task_events(events):
    """Extract review information from scheduled-task events."""
    if not isinstance(events, list):
        raise ValueError("events must be a list")

    results = []
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("each event must be a dictionary")

        event_id = event.get("event_id", event.get("EventID"))
        if isinstance(event_id, bool) or event_id not in TASK_EVENTS:
            continue

        event_data = event.get("event_data", event.get("EventData", {}))
        if not isinstance(event_data, dict):
            event_data = {}

        results.append({
            "event_id": event_id,
            "activity": TASK_EVENTS[event_id],
            "timestamp": event.get("timestamp", event.get("TimeCreated")),
            "computer": event.get("computer", event.get("Computer")),
            "subject_user": event_data.get("SubjectUserName"),
            "subject_domain": event_data.get("SubjectDomainName"),
            "subject_logon_id": event_data.get("SubjectLogonId"),
            "task_name": event_data.get("TaskName"),
            "task_content": event_data.get("TaskContent"),
            "analyst_note": (
                "Review the task change, task path, account, and authorization. "
                "Correlate with change records and related host activity."
            ),
            "review_required": True,
            "original_event": event,
        })

    return results

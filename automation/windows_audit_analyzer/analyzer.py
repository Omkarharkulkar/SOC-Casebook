"""Review Windows Event ID 4719 audit policy changes."""

EVENT_ID = 4719


def analyze_audit_events(events):
    """Extract review information from Windows audit policy change events."""
    if not isinstance(events, list):
        raise ValueError("events must be a list")

    results = []

    for event in events:
        if not isinstance(event, dict):
            raise ValueError("each event must be a dictionary")

        event_id = event.get("event_id", event.get("EventID"))

        if isinstance(event_id, bool) or event_id != EVENT_ID:
            continue

        event_data = event.get("event_data", event.get("EventData", {}))
        if not isinstance(event_data, dict):
            event_data = {}

        results.append({
            "event_id": EVENT_ID,
            "timestamp": event.get("timestamp", event.get("TimeCreated")),
            "computer": event.get("computer", event.get("Computer")),
            "subject_user": event_data.get("SubjectUserName"),
            "subject_domain": event_data.get("SubjectDomainName"),
            "subject_logon_id": event_data.get("SubjectLogonId"),
            "category": event_data.get("CategoryId"),
            "subcategory": event_data.get("SubcategoryId"),
            "changes": event_data.get("AuditPolicyChanges"),
            "analyst_note": (
                "Review the audit policy change. Verify whether it was "
                "authorized and consistent with the system's expected policy."
            ),
            "review_required": True,
            "original_event": event,
        })

    return results

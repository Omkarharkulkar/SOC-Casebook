"""Review Windows account and privilege-related security events."""


EVENT_TYPES = {
    4672: {
        "name": "special_privileges_assigned",
        "description": "Special privileges assigned to a new logon.",
        "severity": "medium",
        "review": "Verify whether the account requires these privileges.",
    },
    4720: {
        "name": "user_account_created",
        "description": "A user account was created.",
        "severity": "medium",
        "review": "Verify the account creation request and initiating actor.",
    },
    4728: {
        "name": "global_group_membership_changed",
        "description": "A member was added to a global security group.",
        "severity": "high",
        "review": "Verify the group change and whether it was authorized.",
    },
    4732: {
        "name": "local_group_membership_changed",
        "description": "A member was added to a local security group.",
        "severity": "high",
        "review": "Verify the group change and whether it was authorized.",
    },
    4740: {
        "name": "account_locked_out",
        "description": "A user account was locked out.",
        "severity": "medium",
        "review": "Review the account, caller computer, and nearby logon failures.",
    },
}


def analyze_account_events(events):
    """Return review findings for selected Windows Security events."""
    if not isinstance(events, list):
        raise ValueError("Events must be provided as a list")

    findings = []

    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError(
                f"Event at index {index} must be a dictionary"
            )

        event_id = event.get("event_id")

        if not isinstance(event_id, int) or isinstance(event_id, bool):
            continue

        event_type = EVENT_TYPES.get(event_id)
        if event_type is None:
            continue

        event_data = event.get("event_data", {})
        if not isinstance(event_data, dict):
            event_data = {}

        actor = (
            event_data.get("SubjectUserName")
            or event.get("user")
            or "Unknown"
        )

        target = (
            event_data.get("TargetUserName")
            or event_data.get("MemberName")
            or "Not provided"
        )

        group = (
            event_data.get("TargetUserName")
            if event_id in (4728, 4732)
            else None
        )

        findings.append({
            "type": event_type["name"],
            "event_id": event_id,
            "description": event_type["description"],
            "severity": event_type["severity"],
            "timestamp": event.get("timestamp"),
            "computer": event.get("computer") or "Unknown",
            "actor": str(actor),
            "target": str(target),
            "group": str(group) if group else None,
            "event_data": event_data.copy(),
            "original_event": event,
            "analyst_note": event_type["review"],
        })

    return findings

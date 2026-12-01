"""Analyze Windows logon source and authentication context."""

import ipaddress


LOGON_TYPES = {
    0: "System",
    2: "Interactive",
    3: "Network",
    4: "Batch",
    5: "Service",
    7: "Unlock",
    8: "NetworkCleartext",
    9: "NewCredentials",
    10: "RemoteInteractive",
    11: "CachedInteractive",
    12: "CachedRemoteInteractive",
    13: "CachedUnlock",
}


def normalize_ip(value):
    """Validate an IP address and return its normalized representation."""
    if not isinstance(value, str) or not value.strip():
        return None

    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def analyze_logon_events(events):
    """Extract logon source and authentication details for review."""
    if not isinstance(events, list):
        raise ValueError("Events must be provided as a list")

    findings = []

    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError(
                f"Event at index {index} must be a dictionary"
            )

        event_id = event.get("event_id")
        if event_id not in (4624, 4625) or isinstance(event_id, bool):
            continue

        event_data = event.get("event_data", {})
        if not isinstance(event_data, dict):
            event_data = {}

        raw_logon_type = event_data.get("LogonType")
        try:
            logon_type = int(raw_logon_type)
        except (TypeError, ValueError):
            logon_type = None

        source_ip_raw = event_data.get("IpAddress")
        source_ip = normalize_ip(source_ip_raw)

        source_workstation = (
            event_data.get("WorkstationName") or "Not provided"
        )
        authentication_package = (
            event_data.get("AuthenticationPackageName")
            or "Not provided"
        )

        account = (
            event_data.get("TargetUserName")
            or event.get("user")
            or "Unknown"
        )

        if event_id == 4624:
            activity = "successful_logon"
            severity = "informational"
            review_note = (
                "Review the account, logon type, source address, "
                "workstation, and whether the access was expected."
            )
        else:
            activity = "failed_logon"
            severity = "medium"
            review_note = (
                "Review the failure status, source address, account, "
                "and nearby authentication events."
            )

        findings.append({
            "type": activity,
            "event_id": event_id,
            "severity": severity,
            "timestamp": event.get("timestamp"),
            "computer": event.get("computer") or "Unknown",
            "account": str(account),
            "logon_type": logon_type,
            "logon_type_name": LOGON_TYPES.get(
                logon_type, "Unknown"
            ),
            "source_ip": source_ip,
            "source_ip_raw": source_ip_raw,
            "source_workstation": str(source_workstation),
            "authentication_package": str(authentication_package),
            "failure_status": event_data.get("Status"),
            "failure_substatus": event_data.get("SubStatus"),
            "original_event": event,
            "analyst_note": review_note,
        })

    return findings

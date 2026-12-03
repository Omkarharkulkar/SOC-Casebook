"""Review normalized Windows process creation events."""

import re


EVENT_ID_PROCESS_CREATION = 4688

SUSPICIOUS_INDICATORS = {
    "powershell": "PowerShell execution requires review.",
    "pwsh": "PowerShell Core execution requires review.",
    "wscript": "Windows Script Host execution requires review.",
    "cscript": "Command Script Host execution requires review.",
    "mshta": "MSHTA execution requires review.",
    "rundll32": "Rundll32 execution requires review.",
    "regsvr32": "Regsvr32 execution requires review.",
    "whoami": "Account or privilege discovery command requires review.",
    "auditpol": "Audit policy query or change requires review.",
    "systeminfo": "System information discovery command requires review.",
}


def _basename(path):
    """Return a Windows executable basename from either slash style."""
    return re.split(r"[\\/]", path)[-1].casefold()



def analyze_process_events(events):
    """Return review findings for selected process creation events."""
    if not isinstance(events, list):
        raise ValueError("Events must be provided as a list")

    findings = []

    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError(
                f"Event at index {index} must be a dictionary"
            )

        event_id = event.get("event_id")

        if event_id != EVENT_ID_PROCESS_CREATION:
            continue

        event_data = event.get("event_data", {})
        if not isinstance(event_data, dict):
            event_data = {}

        process_name = (
            event_data.get("NewProcessName")
            or event_data.get("ProcessName")
            or ""
        )
        command_line = event_data.get("CommandLine") or ""
        parent_process = event_data.get("ParentProcessName") or ""
        user = (
            event_data.get("SubjectUserName")
            or event_data.get("TargetUserName")
            or event.get("user")
            or "Unknown"
        )

        if not isinstance(process_name, str):
            process_name = ""
        if not isinstance(command_line, str):
            command_line = ""
        if not isinstance(parent_process, str):
            parent_process = ""

        searchable = (
            f"{process_name} {command_line}"
        ).casefold()

        matched = [
            (indicator, description)
            for indicator, description in SUSPICIOUS_INDICATORS.items()
            if re.search(
                rf"(?<![a-z0-9_]){re.escape(indicator)}"
                rf"(?![a-z0-9_])",
                searchable,
            )
        ]

        # Review this specific parent-child relationship.
        if (
            _basename(parent_process) == "ftp.exe"
            and _basename(process_name) == "cmd.exe"
        ):
            matched.append((
                "ftp_parent_cmd_child",
                "Command shell launched by FTP client requires review.",
            ))

        if not matched:
            continue

        findings.append({
            "type": "process_execution_review",
            "severity": "medium",
            "event_id": EVENT_ID_PROCESS_CREATION,
            "timestamp": event.get("timestamp"),
            "computer": event.get("computer") or "Unknown",
            "user": str(user),
            "process_name": process_name,
            "command_line": command_line,
            "parent_process": parent_process,
            "indicators": [
                {
                    "name": name,
                    "reason": description,
                }
                for name, description in matched
            ],
            "original_event": event,
            "analyst_note": (
                "Review the process purpose, parent-child relationship, "
                "command line, user context, and surrounding events. "
                "This indicator alone does not establish malicious activity."
            ),
        })

    return findings

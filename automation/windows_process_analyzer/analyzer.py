#!/usr/bin/env python3
"""Review normalized Windows process creation events."""

import argparse
import csv
import json
import re
import sys


PROCESS_CREATION_EVENT_IDS = {4688, 1}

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
    return re.split(r"[\\/]", str(path))[-1].casefold()


def _parse_hayabusa_details(details):
    """Extract selected fields from a Hayabusa timeline Details value."""
    fields = {}
    for item in (details or "").split(" ¦ "):
        key, separator, value = item.partition(":")
        if separator:
            fields[key.strip()] = value.strip()
    return fields


def load_process_events_csv(path):
    """Load supported normalized, CASE-002 and CASE-003 process CSVs."""
    events = []

    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)

        if not reader.fieldnames:
            raise ValueError("CSV file has no header")

        columns = set(reader.fieldnames)

        normalized = {
            "event_id", "process", "parent_process",
            "command_line", "timestamp",
        }
        sysmon_timeline = {"Timestamp", "EventID", "Details"}
        windows_4688 = {
            "Timestamp", "EventID", "ProcessName", "ParentProcess",
        }

        if normalized.issubset(columns):
            source_format = "normalized"
        elif sysmon_timeline.issubset(columns):
            source_format = "sysmon_timeline"
        elif windows_4688.issubset(columns):
            source_format = "windows_4688"
        else:
            raise ValueError(
                "CSV columns do not match a supported process-event format"
            )

        for row_number, row in enumerate(reader, start=2):
            if source_format == "normalized":
                event_id_value = row.get("event_id")
                timestamp = row.get("timestamp")
                computer = row.get("computer") or row.get("host") or "Unknown"
                user = row.get("account_ref") or row.get("user") or "Unknown"
                process = row.get("image_path") or row.get("process") or ""
                parent = row.get("parent_process") or ""
                command_line = row.get("command_line") or ""

            elif source_format == "sysmon_timeline":
                event_id_value = row.get("EventID")
                timestamp = row.get("Timestamp")
                computer = row.get("Computer") or "Unknown"
                details = _parse_hayabusa_details(row.get("Details"))
                process = details.get("Proc", "")
                parent = details.get("ParentCmdline", "")
                command_line = details.get("Cmdline", "")
                user = details.get("User", "Unknown")

            else:
                event_id_value = row.get("EventID")
                timestamp = row.get("Timestamp")
                computer = row.get("Computer") or "Unknown"
                process = row.get("ProcessName") or ""
                parent = row.get("ParentProcess") or ""
                command_line = ""
                user = row.get("User") or "Unknown"

            try:
                event_id = int(event_id_value)
            except (TypeError, ValueError):
                raise ValueError(
                    f"Invalid event_id at CSV row {row_number}"
                ) from None

            events.append({
                "event_id": event_id,
                "timestamp": timestamp,
                "computer": computer,
                "user": user,
                "event_data": {
                    "NewProcessName": process,
                    "ProcessName": process,
                    "CommandLine": command_line,
                    "ParentProcessName": parent,
                    "SubjectUserName": user,
                },
                "source_row": row,
            })

    return events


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

        try:
            event_id = int(event.get("event_id"))
        except (TypeError, ValueError):
            continue

        if event_id not in PROCESS_CREATION_EVENT_IDS:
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

        searchable = f"{process_name} {command_line}".casefold()

        matched = [
            (indicator, description)
            for indicator, description in SUSPICIOUS_INDICATORS.items()
            if re.search(
                rf"(?<![a-z0-9_]){re.escape(indicator)}"
                rf"(?![a-z0-9_])",
                searchable,
            )
        ]

        if (
            _basename(parent_process) == "ftp.exe"
            and _basename(process_name) == "cmd.exe"
        ):
            matched.append((
                "ftp_parent_cmd_child",
                "Command shell launched by FTP client requires review.",
            ))

        if (
            _basename(process_name) == "cmd.exe"
            and _basename(parent_process) in {"services.exe", "svchost.exe"}
            and re.search(r"(?i)(?:^|\s)/c(?:\s|$)", command_line)
        ):
            matched.append((
                "service_parent_cmd_execution",
                "Command shell launched by a Windows service process "
                "with /c requires review.",
            ))

        if not matched:
            continue

        findings.append({
            "type": "process_execution_review",
            "severity": "medium",
            "event_id": event_id,
            "timestamp": event.get("timestamp"),
            "computer": event.get("computer") or "Unknown",
            "user": str(user),
            "process_name": process_name,
            "command_line": command_line,
            "parent_process": parent_process,
            "indicators": [
                {"name": name, "reason": description}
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


def main():
    parser = argparse.ArgumentParser(
        description="Review Windows process creation events from CSV."
    )
    parser.add_argument(
        "--input", required=True,
        help="Path to a supported normalized or Windows process timeline CSV."
    )
    parser.add_argument(
        "--output",
        help="Optional JSON output path. Defaults to standard output."
    )
    args = parser.parse_args()

    try:
        events = load_process_events_csv(args.input)
        findings = analyze_process_events(events)
        output = json.dumps(findings, indent=2)

        if args.output:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(output + "\n")
        else:
            print(output)

        print(
            f"Reviewed {len(events)} events; "
            f"generated {len(findings)} review findings.",
            file=sys.stderr,
        )
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

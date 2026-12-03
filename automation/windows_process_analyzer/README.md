# Windows Process Activity Analyzer

## Overview

A lightweight Python utility that reviews selected Windows process creation
events and identifies process execution patterns requiring SOC L1
investigation.

The analyzer supports normalized Windows Security Event ID 4688 records
and Sysmon Process Create events (Event ID 1). It produces medium-severity
review findings. A finding is an investigation lead, not proof of malicious
activity.

## Features

- Analyzes Windows Security Event ID 4688.
- Analyzes Sysmon Process Create Event ID 1.
- Identifies PowerShell, PowerShell Core, WScript, CScript, MSHTA,
  Rundll32 and Regsvr32 execution.
- Reviews selected discovery commands: whoami, auditpol and systeminfo.
- Reviews the specific ftp.exe parent to cmd.exe child relationship.
- Reviews cmd.exe launched by services.exe or svchost.exe with /c.
- Extracts available process name, command line, parent process, user,
  timestamp and computer context.
- Preserves the original event and source CSV row in each finding.
- Uses Python standard libraries only.

## Supported CSV Input

The CSV loader supports three input formats.

### 1. Normalized process timeline

Required columns:

- event_id
- timestamp
- process
- parent_process
- command_line

Optional context columns include image_path, account_ref, user, computer
and host.

The CASE-003 sanitized-timeline.csv export uses this format.

### 2. Hayabusa Sysmon timeline

Required columns:

- Timestamp
- EventID
- Details

The loader extracts Cmdline, Proc, User and ParentCmdline from the
Hayabusa Details field.

The CASE-002 rerun-2026-11-15/timeline.csv export uses this format.
Sysmon Event ID 1 is retained as Event ID 1 in the findings.

### 3. Windows Security Event 4688 export

Required columns:

- Timestamp
- EventID
- ProcessName
- ParentProcess

The CASE-002 part-a-windows-4688.csv export uses this format.

This export does not contain command-line data. The analyzer therefore
cannot perform command-line indicator checks on these records.

## Command-Line Usage

Run from the repository root.

CASE-003 normalized timeline:

    python3 -m automation.windows_process_analyzer.analyzer --input cases/CASE-003-legitimate-admin/analysis/sanitized-timeline.csv --output /tmp/case003-process-findings.json

CASE-002 Sysmon timeline:

    python3 -m automation.windows_process_analyzer.analyzer --input cases/CASE-002-windows-process/analysis/rerun-2026-11-15/timeline.csv --output /tmp/case002-sysmon-findings.json

CASE-002 Windows 4688 export:

    python3 -m automation.windows_process_analyzer.analyzer --input cases/CASE-002-windows-process/evidence/part-a-windows-4688.csv --output /tmp/case002-4688-findings.json

Omit --output to print JSON findings to standard output.

The utility prints the number of events reviewed and findings generated
to standard error.

## Python Usage

    from automation.windows_process_analyzer.analyzer import (
        analyze_process_events,
        load_process_events_csv,
    )

    events = load_process_events_csv(
        "cases/CASE-003-legitimate-admin/analysis/sanitized-timeline.csv"
    )

    findings = analyze_process_events(events)

    for finding in findings:
        print(finding)

The analyzer also accepts a list of normalized event dictionaries
containing event_id and event_data fields.

## Detection Approach

The analyzer searches process names and command lines for selected
executable names. It also checks specific parent-child relationships.

A matching executable or relationship produces a medium-severity review
finding containing the available event context.

The service-parent rule requires a cmd.exe process, a services.exe or
svchost.exe parent, and /c in the command line.

## Limitations

- Accepts supported CSV exports or normalized event dictionaries; it does
  not read raw EVTX files.
- Supports Event ID 4688 and Sysmon Event ID 1.
- The indicator list is a small curated starter set.
- The CASE-002 process-tree.csv, basic timeline.csv and CASE-005 network
  and service-correlation CSVs are not supported input formats.
- The CASE-002 Windows 4688 export has no command-line field, limiting
  analysis to the available process and parent-process information.
- Legitimate administrative activity may trigger findings and must be
  assessed in context.
- Event ID 4688 does not always contain command-line information;
  availability depends on audit configuration.
- A matching process name or parent-child relationship does not establish
  malicious activity.
- The service-parent rule is a review indicator, not proof of unauthorized
  service execution.

## Testing

Run the analyzer tests:

    python3 -m unittest tests.test_windows_process_analyzer -v

Run the complete project test suite:

    python3 -m unittest discover -s tests -v

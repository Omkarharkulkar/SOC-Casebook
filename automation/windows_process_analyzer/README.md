# Windows Process Activity Analyzer

## Overview

A lightweight Python utility that reviews normalized Windows Security Process Creation events (Event ID 4688) and identifies selected process execution patterns requiring SOC L1 investigation.

## Features

- Analyzes Windows Event ID 4688.
- Identifies selected scripting and system utilities:
  - PowerShell and PowerShell Core
  - Windows Script Host (`wscript`, `cscript`)
  - MSHTA
  - Rundll32
  - Regsvr32
- Selected discovery commands (`whoami`, `auditpol`, `systeminfo`)
- The specific `ftp.exe` parent to `cmd.exe` child relationship
- Extracts process name, command line, parent process, user, and computer.
- Preserves original event details in findings.
- Provides analyst review notes.
- Uses Python standard libraries only.

## Input Format

The analyzer accepts a list of normalized Windows event dictionaries.

```python
events = [
    {
        "event_id": 4688,
        "timestamp": "2026-12-01T10:00:00Z",
        "computer": "WS-01",
        "event_data": {
            "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe",
            "ParentProcessName": "explorer.exe",
            "SubjectUserName": "alice"
        }
    }
]
```

## Python Usage

```python
from automation.windows_process_analyzer.analyzer import (
    analyze_process_events
)

findings = analyze_process_events(events)

for finding in findings:
    print(finding)
```

## Detection Approach

The analyzer searches process names and command lines for selected executable names. It also checks the specific `ftp.exe` parent to `cmd.exe` child relationship using process and parent-process fields.

A matching executable produces a medium-severity review finding containing the original event and investigation context.

## Limitations

- Accepts normalized event dictionaries, not raw EVTX files.
- Only processes Event ID 4688.
- The indicator list is a small curated starter set.
- Legitimate administrative activity, including discovery commands, may trigger findings and must be assessed in context.
- Event ID 4688 does not always contain command-line information; availability depends on audit configuration.
- A matching process name does not establish malicious activity.

## Testing

Run the complete project test suite:

```bash
python3 -m unittest discover -s tests -v
```

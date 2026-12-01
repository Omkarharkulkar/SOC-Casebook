# Windows Scheduled Task Analyzer

A Python utility for reviewing Windows scheduled-task lifecycle events.

## Supported Events
- 4698: Scheduled task created
- 4699: Scheduled task deleted
- 4700: Scheduled task enabled
- 4701: Scheduled task disabled
- 4702: Scheduled task updated

## Features
- Extracts event ID, timestamp, and computer name.
- Extracts subject account and logon ID.
- Extracts task name and task content when available.
- Preserves original event evidence and flags events for analyst review.
- Ignores unrelated event IDs.

## Usage
Import analyze_task_events from automation.windows_task_analyzer.analyzer and pass it a list of normalized event dictionaries.

## Analyst Considerations
Review the task name, task content, subject account, host, and timestamp. Correlate the event with approved change records and related activity.
Scheduled-task activity can be legitimate administration. These events alone do not establish malicious intent or compromise.

## Limitations
- Accepts normalized event dictionaries; it does not parse raw EVTX files.
- Field availability depends on the event source and normalization.
- Does not independently verify whether a task is authorized.
- Analyst review is required before reaching a conclusion.

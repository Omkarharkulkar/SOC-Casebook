# Windows Service Installation Analyzer

A Python utility for reviewing Windows service installation events.

## Supported Events
- 4697: A service was installed (Security log).
- 7045: A new service was installed (System log).

## Features
- Extracts event ID, timestamp, and computer name.
- Extracts subject account and service account when available.
- Extracts service name, file path, service type, and start type.
- Preserves original event evidence.
- Flags matching events for analyst review.

## Usage
Import analyze_service_events from automation.windows_service_analyzer.analyzer and pass it a list of normalized event dictionaries.

## Analyst Considerations
Review the service name, executable path, account, start type, host, and timestamp. Correlate the event with approved change records.
Service installation can be legitimate administration. These events alone do not establish malicious intent or compromise.

## Limitations
- Accepts normalized event dictionaries; it does not parse raw EVTX files.
- Field availability differs between Event IDs 4697 and 7045.
- Does not independently verify whether a service installation is authorized.
- Analyst review is required before reaching a conclusion.

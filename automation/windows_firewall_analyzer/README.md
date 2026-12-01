# Windows Firewall Event Analyzer

Reviews Windows Firewall events 4946, 4947, 4948, 5156, and 5157.
Extracts rule, application, direction, source and destination addresses, ports, protocol, timestamp, and computer when available.
Preserves original events and flags matching records for analyst review.

Analyst considerations: correlate connection events with process, DNS, and authentication evidence. Review rule changes against approved administrative activity.

Limitations: accepts normalized event dictionaries, does not parse raw EVTX, and does not independently determine whether traffic is malicious.

# Windows Firewall Event Analyzer

Reviews Windows Filtering Platform Security events 5156 (connection permitted), 5157 (connection blocked), and 5158 (local port bind).
Extracts application, direction, source and destination endpoints, protocol, filter and layer IDs, and event context when available.
Preserves original event data and flags matching events for analyst review.

A permitted or blocked connection is not, by itself, evidence of malicious activity. Review the application, endpoints, direction, and surrounding events.

Limitations: accepts normalized event dictionaries; it does not parse raw EVTX files or independently determine whether a connection is malicious.

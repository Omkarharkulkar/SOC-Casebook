# Windows Defender Alert Analyzer

Reviews Microsoft Defender events 1116 (threat detected), 1117 (action taken), and 5007 (configuration changed).

Extracts timestamp, computer, threat name, severity, affected resource, detection source, action, and user when available.
Preserves original events and flags matching records for analyst review.

Analyst considerations: review the detection, affected resource, action result, host, and related Defender activity. A detection does not independently establish compromise.

Limitations: accepts normalized event dictionaries, does not parse raw EVTX, and does not independently verify remediation.

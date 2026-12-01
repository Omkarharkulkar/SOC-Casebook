# Windows RDP Activity Analyzer

Reviews Windows Security events 4624 and 4625 for RemoteInteractive logons (Logon Type 10), plus 4778 and 4779 for RDP session reconnects and disconnects.
Extracts account, domain, source address and port, host, timestamp, and session details when available.
Preserves original events and flags matching records for analyst review.

Limitations: accepts normalized event dictionaries, does not parse raw EVTX, and does not independently determine whether an RDP session is malicious.

# Windows DNS Client Activity Analyzer

Reviews Windows DNS Client operational events 3006 and 3008.
Extracts query name, query type, options, status, results, user, timestamp, and computer when available.
Preserves original events and flags matching records for analyst review.

Limitations: accepts normalized event dictionaries, does not parse raw EVTX, and does not independently determine whether a DNS query is malicious.

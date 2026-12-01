# Windows PowerShell Activity Analyzer

Reviews PowerShell Module Logging (4103) and Script Block Logging (4104).

Extracts event metadata, user, computer, script-block ID, message-fragment details, and available content.
Preserves original events and flags matching records for analyst review.

Analyst considerations: correlate script content with the user, host, timestamp, and approved activity. PowerShell use alone does not establish malicious activity.

Limitations: accepts normalized event dictionaries, does not parse raw EVTX, and does not independently determine intent or compromise.

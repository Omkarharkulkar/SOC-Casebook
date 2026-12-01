# Windows USB Device Activity Analyzer

Reviews selected Windows device setup events: 20001, 20003, 2100, and 2102.
Extracts device instance ID, description, class, manufacturer, driver, user, host, and timestamp when available.
Preserves original events and flags matching records for analyst review.

Limitations: event IDs and fields depend on the Windows provider and version. This utility accepts normalized event dictionaries and does not parse raw EVTX or independently establish unauthorized device use.

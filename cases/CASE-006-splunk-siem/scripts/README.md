# CASE-006 Analysis Scripts

These scripts support analysis of selected Splunk BOTS v1 CSV exports.
Raw dataset files are stored outside this repository.

## profile_bots.py

Purpose: Initial profiling of IIS and Stream HTTP telemetry.

Inputs:
- botsv1.iis.csv.gz
- botsv1.stream-http.csv.gz

Processing:
- Counts records and reports time ranges.
- Profiles IIS methods, status codes, client IPs and URIs.
- Parses JSON from Stream HTTP _raw fields.
- Profiles HTTP sites, methods, statuses, IPs and URI paths.
- Counts malformed JSON records.

Run from the CASE-006 directory:

    python3 scripts/profile_bots.py

Recorded output: analysis/initial-profile.txt

## Reproducibility

The script documents the initial profiling stage. Further analysis steps are documented in analysis/methodology.md.

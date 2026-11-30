# CASE-006 Evidence Handling

The case uses selected exports from the public Splunk BOTS v1 dataset.
The source files are stored privately outside the Git repository.

- `manifest.csv` records evidence IDs, source names, SHA256 hashes and
  storage descriptions.
- `source-register.md` records the dataset source, licence information
  and acquisition metadata limitations.
- The raw CSV exports and focused intermediate extracts are not committed.

The analysis uses selected records from IIS, Stream HTTP and Sysmon
telemetry. Derived observations are documented in the analysis and
incident-report files.

No claim is made that Splunk was installed or used to perform this case.

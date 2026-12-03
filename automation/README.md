# Automation

Small Python utilities developed to support SOC L1 investigation and triage.

## Tools

### IOC Enrichment

Path: `automation/ioc_enrichment/`

Normalizes common indicators of compromise and supports optional passive reputation lookups through the VirusTotal API.

- Supports IP addresses, domains, URLs and file hashes.
- Can run in normalization-only mode without an API key.
- Includes response caching and retry handling.
- Does not treat an absence of detections as proof that an indicator is benign.

See [IOC Enrichment documentation](../docs/ioc-enrichment.md).

### Windows Process Analyzer

Path: `automation/windows_process_analyzer/`

Reviews normalized Windows process-creation events (Event ID 4688) and identifies selected executable names for analyst review.

- Extracts process, command-line, parent-process and event context.
- Preserves the original event in the finding.
- Produces review findings rather than definitive malware verdicts.

See [Windows Process Analyzer README](windows_process_analyzer/README.md).

## Tests

The utilities have dedicated tests:

- `tests/test_ioc_enrichment.py`
- `tests/test_windows_process_analyzer.py`

Run the project test suite from the repository root:

```bash
python3 -m unittest discover -s tests -v
```

## Scope and Limitations

These tools are intended as small investigation aids, not replacements for a SIEM, endpoint detection platform or analyst review.

- IOC reputation depends on the availability and response of the configured external service.
- Windows process analysis expects normalized event data; it is not a raw EVTX parser.
- Findings require validation against the wider host, user and network context.

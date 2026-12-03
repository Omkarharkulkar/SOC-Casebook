# IOC Enrichment

## 1. Overview

SOC-Casebook includes a Python-based IOC enrichment utility for validating, normalizing, and optionally retrieving external reputation information about common indicators of compromise.

The utility is designed to support SOC L1 investigation and initial indicator triage.

Location:

`automation/ioc_enrichment/ioc_enricher.py`

It uses Python's standard library and supports optional passive lookups through the VirusTotal API v3.

## 2. Supported Indicators

The utility supports the following indicator types:

| Indicator Type | Supported Format |
|---|---|
| IPv4 | IPv4 addresses |
| IPv6 | IPv6 addresses |
| Domain | Valid domain names |
| URL | HTTP and HTTPS URLs |
| File Hash | MD5, SHA1 and SHA256 |

### Normalization

The utility performs normalization before enrichment:

- IP addresses are validated and converted to their standard representation.
- Domains are converted to lowercase and IDNA-compatible ASCII.
- URLs have their scheme and hostname normalized.
- URL fragments are removed.
- File hashes are validated and converted to lowercase.
- Original input is retained separately from the normalized indicator.

### Defanged Indicator Support

The utility supports common defanged formats and converts them before validation:

| Defanged Format | Normalized Format |
|---|---|
| `example[.]com` | `example.com` |
| `example(.)com` | `example.com` |
| `example[dot]com` | `example.com` |
| `hxxp://example.com` | `http://example.com` |
| `hxxps://example.com` | `https://example.com` |
| `hxxps[:]//example[dot]com` | `https://example.com` |

URLs containing embedded username or password credentials are rejected.

Unsupported URL schemes and invalid indicator formats are rejected.

## 3. Requirements

- Python 3.12 or later.
- VirusTotal API key for live enrichment.
- Internet connectivity for VirusTotal lookups.

The utility uses Python standard-library modules and does not require additional Python packages.

Without an API key, the utility can still validate and normalize indicators without making external requests.

## 4. Input Format

The input is a text file containing one indicator per line.

Example:

```text
192.0.2.10
2001:db8::1
example.com
https://example.com/login
d41d8cd98f00b204e9800998ecf8427e
```

Blank lines and lines beginning with `#` are ignored.

The example indicators above are documentation examples, not confirmed malicious indicators.

## 5. Configuration

The VirusTotal API key is read from the environment variable:

`VIRUSTOTAL_API_KEY`

Configure it in the local shell environment before running the utility.

Do not hardcode API keys in source files or commit them to the repository.

The utility does not require an API key for normalization-only operation.

## 6. Usage

Run the utility from the repository root:

```bash
python3 automation/ioc_enrichment/ioc_enricher.py iocs.txt
```

The default output file is:

`ioc-enrichment.json`

A custom output filename can be specified using:

```bash
python3 automation/ioc_enrichment/ioc_enricher.py iocs.txt --output results.json
```

The request delay can be configured using:

```bash
python3 automation/ioc_enrichment/ioc_enricher.py iocs.txt --delay 20
```

The default delay is 16 seconds.

The utility rejects delays below 15 seconds to respect its configured public API request-rate limit.

### Custom Cache Location

The persistent cache location can be changed using `--cache`:

```bash
python3 automation/ioc_enrichment/ioc_enricher.py iocs.txt \
    --cache ./local-virustotal-cache.json
```

The default cache location is:

`~/.cache/soc-casebook/virustotal-cache.json`

## 7. Enrichment Provider

### VirusTotal API v3

The current implementation supports VirusTotal as its external enrichment provider.

The utility uses the appropriate API resource for each indicator:

| Indicator | VirusTotal Resource |
|---|---|
| IPv4 / IPv6 | IP address |
| Domain | Domain |
| URL | URL |
| MD5 / SHA1 / SHA256 | File hash |

The enrichment response extracts available information including:

- Malicious detection count.
- Suspicious detection count.
- Harmless detection count.
- Undetected count.
- Reputation.
- Last analysis date.

### Verdict Mapping

The utility maps available analysis statistics into the following verdicts:

| Verdict | Condition |
|---|---|
| Malicious | Malicious detection count is greater than zero |
| Suspicious | No malicious detections, but suspicious detection count is greater than zero |
| No detections | Analysis statistics exist, but neither malicious nor suspicious detections are present |
| Unknown | No usable analysis statistics are available |

These are reputation-based classifications, not definitive incident verdicts.

## 8. Caching and Error Handling

### Persistent Caching

Successful VirusTotal lookups are stored in a local JSON cache.

The cache provides the following behavior:

- Cache entries are associated with the normalized indicator type and value.
- Cached results remain valid for 24 hours.
- Repeated lookups can reuse valid cached results.
- Expired entries are not reused.
- Only successful provider lookups are stored.
- API keys are not written to the cache.

The default cache location is:

`~/.cache/soc-casebook/virustotal-cache.json`

The utility creates the cache directory with restricted permissions and writes the cache file with owner-only permissions (`0600`).

Cache updates use a temporary file followed by an atomic replacement to reduce the risk of incomplete cache files.

Cache read or write errors are ignored so that cache problems do not prevent an otherwise valid provider lookup.

The cache is local to the environment where the utility runs. Users should protect it and avoid committing it to the repository.

### Retry Handling

The VirusTotal provider supports up to two retries after the initial request.

Selected HTTP responses are eligible for retry:

- HTTP 429
- HTTP 500
- HTTP 502
- HTTP 503
- HTTP 504

The implementation respects the `Retry-After` header when supplied, subject to a maximum wait of 30 seconds. Otherwise, it uses exponential backoff.

Other HTTP errors are returned without retrying.

### Result Status

The utility records the following general result states:

| Status | Meaning |
|---|---|
| success | Provider lookup completed |
| invalid | Indicator validation or normalization failed |
| error | Provider lookup failed |
| unknown | Indicator was normalized, but no live enrichment provider was configured |

Error details are included where applicable.

## 9. Output Format

Results are written as an indented JSON array.

Depending on the result, records can contain:

- Original input.
- Indicator type.
- Normalized indicator.
- Enrichment source.
- Check timestamp in UTC.
- Processing status.
- Verdict.
- Detection statistics.
- Reputation information.
- Error or informational message.

The output provides structured information that can be reviewed during an investigation.

## 10. Privacy and Safe Handling

Indicators may contain confidential or internal infrastructure information.

Before submitting indicators to an external service:

- Confirm that external enrichment is authorized.
- Do not submit confidential or internal indicators without approval.
- Protect API keys and local environment variables.
- Protect the local cache file and its contents.
- Avoid committing sensitive input files, cache files, or enrichment results.
- Review external service terms and data-handling practices.

The utility performs passive reputation lookups. Its results should be treated as external intelligence signals rather than proof of compromise.

## 11. Limitations

- Only the implemented indicator formats are supported.
- VirusTotal is the currently implemented external provider.
- Live enrichment requires a valid API key and network connectivity.
- API rate limits may delay processing.
- Provider errors or unavailable analysis results can produce incomplete information.
- Cached results may be up to 24 hours old.
- Reputation information may be incomplete, outdated, or inconsistent.
- A malicious or suspicious reputation result does not independently establish malicious activity in the investigated environment.
- A lack of detections does not establish that an indicator is safe.

Analysts must correlate enrichment results with original evidence and investigation context.

## 12. Testing

Run the project test suite from the repository root:

```bash
python3 -m unittest discover -s tests -v
```

IOC enrichment tests cover indicator normalization, defanged input handling, invalid input, provider responses, error handling, retry behavior, and persistent cache behavior.

## 13. Related Documentation

- `automation/README.md`
- `automation/ioc_enrichment/ioc_enricher.py`
- `docs/investigation-methodology.md`
- `docs/incident-report-template.md`

## 14. Conclusion

The IOC enrichment utility provides reusable indicator validation, normalization, and optional external reputation lookups.

It supports SOC L1 triage by organizing indicator information into structured results while keeping analyst validation and investigation context central to the final assessment.

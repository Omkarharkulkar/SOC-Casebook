# MiniSOC

MiniSOC is a lightweight Python-based supporting component for the SOC-Casebook investigations. It provides basic log normalization and SSH authentication detection capabilities.

## Features

- Parses selected Ubuntu OpenSSH authentication and session log entries.
- Extracts event types, usernames, source IP addresses, ports, process IDs and timestamps where available.
- Normalizes timezone-aware ISO timestamps to UTC.
- Tracks recognized and unrecognized log entries.
- Detects repeated failed SSH authentication attempts from the same source IP.
- Provides structured event data for further investigation and analysis.

## SSH Brute-Force Detection

MiniSOC includes a detection rule for identifying repeated failed SSH authentication attempts.

| Attribute | Value |
|---|---|
| Rule ID | `SSH-BRUTE-FORCE-001` |
| Rule name | SSH repeated authentication failures |
| Severity | High |
| Threshold | 5 failed attempts |
| Time window | 300 seconds (5 minutes) |
| Grouping | Source IP address |
| Counted events | `failed_password`, `failed_publickey` |

The detector uses a rolling time window. It generates an alert when the same valid source IP reaches five failed authentication attempts within 300 seconds.

Successful authentication events are not counted. Events with missing or invalid source IP addresses, missing timestamps or timezone-naive timestamps are ignored.

### Usage

The detector accepts normalized events returned by the SSH parser:

```python
from minisoc.normalizer.ssh_parser import parse_file
from minisoc.detection.ssh_bruteforce import detect_ssh_brute_force

events = parse_file("/path/to/auth.log")
alerts = detect_ssh_brute_force(events)

for alert in alerts:
    print(alert)
```

The detector returns an empty list when no source IP meets the configured threshold. The default threshold and time window can be changed using the `threshold` and `window_seconds` arguments.

An alert is a triage signal for further investigation. It does not independently establish malicious activity or prove that an account was compromised.

## Scope and Limitations

MiniSOC is a lightweight supporting component for the SOC-Casebook investigations. It is not a complete SOC platform or SIEM replacement.

- Supports selected Ubuntu OpenSSH authentication and session log formats.
- Extracts event types, usernames, source IP addresses, ports, process IDs and timestamps where available.
- Converts timezone-aware ISO timestamps to UTC. Classic syslog timestamps do not contain timezone information and are not converted.
- Does not parse every possible SSH, Linux authentication or system log format.
- Unrecognized log entries are counted but are not classified.
- Parsed events provide investigation context; they do not independently establish malicious activity.
- Results require analyst review and correlation with other available evidence.
- Detection results depend on the quality, completeness and timestamp consistency of the input logs.
- The SSH detection rule identifies repeated authentication failures; it does not establish whether the activity was authorized or malicious.

## Project Structure

```text
minisoc/
├── normalizer/
│   └── ssh_parser.py
├── detection/
│   └── ssh_bruteforce.py
└── README.md
```

## Testing

Run the complete project test suite from the repository root:

```bash
python3 -m unittest discover -s tests -v
```

Run the SSH detection tests separately:

```bash
python3 -m unittest tests.test_ssh_bruteforce tests.test_ssh_detection -v
```

The test suite covers supported authentication events, session activity, timestamp handling, invalid input, source IP validation, detection thresholds and time-window boundaries.

## Related Investigation

**CASE-001 — Linux SSH Authentication and Honeypot Investigation**

The parser and detection rule support the analysis of SSH authentication evidence documented in CASE-001.

The tracked `ssh-auth-events.txt` evidence produced:

- Parsed SSH events: 21
- Detection alerts: 0

The evidence contains only one failed-password event and therefore does not meet the five-failures-in-five-minutes threshold.

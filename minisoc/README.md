# MiniSOC

MiniSOC is a lightweight Python component developed to support the SOC-Casebook Linux authentication investigation.

It provides a focused parser for common Ubuntu OpenSSH authentication and session log entries. The parser converts recognized log messages into structured events that can be used for investigation and analysis.

## Features

- Parses common OpenSSH authentication events.
- Identifies successful and failed authentication attempts.
- Extracts usernames, source IP addresses and ports.
- Recognizes PAM authentication failures and session events.
- Extracts SSH process IDs and hostnames.
- Converts timezone-aware timestamps to UTC.
- Preserves original log messages for investigation.
- Reports recognized events and unrecognized input lines.

## Project Structure

```text
minisoc/
└── normalizer/
    └── ssh_parser.py
```

## Usage

Run the parser against an authorized SSH authentication log:

```bash
python3 minisoc/normalizer/ssh_parser.py /path/to/auth.log
```

The parser displays a summary containing:

- Total input lines.
- Recognized events.
- Unrecognized lines.
- Counts grouped by event type.

## Testing

Run the SSH parser unit tests from the repository root:

```bash
python3 -m unittest tests.test_ssh_parser -v
```

Tests cover supported authentication events, session activity, timestamp handling and unrelated log entries.

## Scope and Limitations

MiniSOC is a supporting investigation component, not a complete SOC platform or SIEM replacement.

- Supports selected Ubuntu OpenSSH log formats.
- Does not parse every possible authentication or system log event.
- Classic syslog timestamps do not contain timezone information, so UTC conversion is not performed for those entries.
- Unrecognized lines are counted but not classified.
- Parsed events require analyst review and correlation with other evidence.

## Related Investigation

**CASE-001 — Linux SSH Authentication and Honeypot Investigation**

The parser supports the analysis of SSH authentication evidence documented in CASE-001.

# CASE-006 Targeted Analysis

## 1. Stream HTTP investigation

The Stream HTTP export contained JSON records inside the `_raw` field.

Targeted analysis selected events associated with:
- Source IP: `40.80.148.42`
- Site: `imreallynotbatman.com`
- Destination: `192.168.250.70`

The selected activity contained 20,882 matching events.

Reviewed:
- HTTP methods and request paths.
- Request parameters and scanner indicators.
- File and path-access probes.
- XSS test patterns.
- PHP and command-execution-related probes.
- HTTP response status codes.

Acunetix indicators and unusual request patterns supported the assessment
of automated vulnerability scanning and attempted exploitation.

HTTP 200 and 303 responses were not treated as proof of successful
exploitation.

## 2. IIS and HTTP correlation

Compared the IIS and Stream HTTP records using source IP, destination,
request path, HTTP method, user-agent and timestamps.

The matching activity provided cross-source support for the concentrated
requests against the Joomla search component.

## 3. Sysmon investigation

Reviewed Sysmon Event ID 1 (Process Creation) and Event ID 3 (Network
Connection) records for the web server.

The analysis identified:
- `php-cgi.exe` spawning `cmd.exe`.
- `3791.exe` executing from the Joomla web directory.
- Child command-shell processes spawned by `3791.exe`.
- Outbound connections initiated by `php-cgi.exe`.
- An outbound connection initiated by `3791.exe`.

The executable's SHA256 was recorded from Sysmon telemetry:

`EC78C938D8453739CA2A370B9C275971EC46CAF6E479DE2B2D04E97CC47FA45D`

## 4. Interpretation

The combined evidence supports confirmed web-server compromise and
application-associated command execution.

The outbound connections are suspicious, but their purpose is not
established. Command-and-control is therefore classified as suspected,
not confirmed.

## 5. Reproducibility note

The initial profiling script is preserved in `scripts/profile_bots.py`.
The targeted investigations also used exploratory Python and command-line
analysis. Temporary commands and private intermediate extracts are not
represented as standalone scripts because they were not preserved as
reusable scripts during the investigation.

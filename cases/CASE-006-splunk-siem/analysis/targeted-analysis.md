# CASE-006 Targeted Analysis

## 1. Stream HTTP investigation

The Stream HTTP export contained JSON records inside the `_raw` field.

Targeted analysis selected 20,882 events associated with:
- Source IP: `40.80.148.42`
- Site: `imreallynotbatman.com`
- Destination: `192.168.250.70`

Reviewed HTTP methods, request paths and parameters, scanner indicators,
file/path-access probes, XSS test patterns, PHP/command-execution-related
probes and response status codes.

Acunetix indicators and unusual request patterns support automated
vulnerability scanning and attempted exploitation. HTTP 200 and 303
responses were not treated as proof of successful exploitation.

A notable event occurred at `2016-08-10 21:52:47.246 UTC`. A POST request
from `40.80.148.42` to `/joomla/administrator/index.php` invoked the
`com_extplorer` file-manager action `getdircontents` for `/joomla`.
The HTTP response returned a directory listing containing:
- `3791.exe` — executable file, 72.07 KB, listed as readable and writable.
- `agent.php` — PHP script, also listed as readable and writable.

The response was HTTP 200. This establishes that both files were present
and visible in the directory listing at that time. It does not establish
who placed them there or how they arrived.

## 2. IIS and HTTP correlation

Compared IIS and Stream HTTP records using source IP, destination, request
path, HTTP method, user-agent and timestamps.

Matching activity provided cross-source support for concentrated requests
against the Joomla search component.

A separate IIS pivot identified 1,430 requests from `23.22.63.114`:
- 1,236 requests to `/joomla/administrator/index.php`.
- 194 requests to `/joomla/agent.php`.
- 1,018 GET requests and 412 POST requests.
- 1,017 responses with status 200, 412 with status 303 and one with
  status 500.

This client's IIS activity ran from `21:45:10 UTC` to `22:21:34 UTC`.
The same IP also appears as an outbound destination in Sysmon telemetry
on ports 1337 and 3791. This is a noteworthy cross-source relationship,
but it does not by itself establish that the address controlled the
server or acted as a command-and-control endpoint.

## 3. Sysmon investigation

Reviewed Sysmon Event ID 1 (Process Creation) and Event ID 3 (Network
Connection) records for the web server.

The analysis identified:
- `php-cgi.exe` spawning `cmd.exe`.
- `3791.exe` executing from the Joomla web directory.
- Child command-shell processes spawned by `3791.exe`.
- Outbound connections initiated by `php-cgi.exe`.
- An outbound connection initiated by `3791.exe`.

At `21:56:18.142 UTC`, Sysmon recorded `3791.exe` executing from:

`C:\inetpub\wwwroot\joomla\3791.exe`

The process ran as `NT AUTHORITY\IUSR`, with `cmd.exe` as its parent.
This was approximately 3 minutes and 31 seconds after the HTTP response
listed the executable in the Joomla directory.

The executable subsequently spawned command shells at:
- `21:58:23.896 UTC`
- `22:08:13.902 UTC`

Its SHA256 recorded by Sysmon was:

`EC78C938D8453739CA2A370B9C275971EC46CAF6E479DE2B2D04E97CC47FA45D`

Selected PHP-CGI child commands included `dir`, `ls`, `ifconfig`,
`net user`, `net view /domain`, `net session`, `net share`, `nslookup`,
`ping` and `tasklist`. These support an assessment of host and network
discovery activity. Repeated routine commands are not exhaustively
listed here.

## 4. Interpretation

The HTTP directory listing and subsequent Sysmon process creation provide
a strong temporal link between the presence of `3791.exe` in the Joomla
web root and its execution. The available evidence does not establish
the executable's upload method, original source or operator.

The combined evidence supports confirmed web-server compromise and
application-associated command execution.

Outbound connections are suspicious, but their purpose is not established.
Command-and-control is therefore classified as suspected, not confirmed.

## 5. Reproducibility note

The initial profiling script is preserved in `scripts/profile_bots.py`,
and targeted pivot logic is preserved in `scripts/pivot_bots.py`.

The investigation also used exploratory Python and command-line analysis.
Not every exploratory command was preserved as a reusable script.
Private source exports and temporary intermediate extracts remain outside
the Git repository.

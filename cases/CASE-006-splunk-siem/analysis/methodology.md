# CASE-006 Analysis Methodology

## 1. Initial profiling
Used `scripts/profile_bots.py` to inspect the selected IIS and Stream HTTP
exports, including record counts, time ranges and field distributions.

## 2. Web activity investigation
Filtered HTTP telemetry for activity involving:
- Source IP: 40.80.148.42
- Site: imreallynotbatman.com
- Web server: 192.168.250.70

Reviewed request methods, paths, parameters, response statuses and scanner
indicators. Correlated relevant HTTP records with IIS logs using timestamps
and request attributes.

## 3. Host telemetry investigation
Reviewed Sysmon process-creation and network-connection events for the
web server. Examined process ancestry, executable paths, command execution
and outbound connection direction.

## 4. Evidence correlation
Correlated web activity with host-level process and network telemetry.
Distinguished confirmed command execution and compromise from suspected
command-and-control activity.

## 5. Limitations
Analysis used selected public BOTS v1 exports and Python-based processing.
Splunk was not installed or used. The available evidence does not establish
the full scope of compromise, data exfiltration or actor attribution.

## Timestamp handling
IIS and Stream HTTP timestamps use MDT (UTC-6). Sysmon timestamps use UTC.

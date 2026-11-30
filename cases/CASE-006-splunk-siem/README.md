# CASE-006 — SIEM-Style Web Server Compromise Investigation

## Overview

Investigation of suspicious web activity and subsequent host-level activity
using selected telemetry from the public Splunk BOTS v1 dataset.

**Status:** Completed
**Verdict:** Confirmed web-server compromise
**Priority:** High
**Confidence:** High for compromise and command execution.

## Objective

Investigate suspicious HTTP activity against a Joomla/PHP web application
and determine whether the available host telemetry supports evidence of
successful compromise.

## Dataset and Evidence Sources

Selected BOTS v1 CSV-by-sourcetype exports:

- IIS web-server logs.
- Stream HTTP telemetry.
- Sysmon operational events.

Raw exports and focused extracts are retained outside this repository.
They are not committed because of their size and because the case only
requires selected, documented findings.

## Tools and Approach

- Python 3 — CSV, gzip, JSON parsing and analysis.
- Linux command-line utilities.
- Selected BOTS v1 telemetry.
- Cross-source correlation of web, process and network events.

Splunk was considered but not installed. A local resource assessment found
insufficient available RAM for a reliable deployment. The investigation
therefore used exported telemetry and Python-based analysis. No Splunk
deployment or SPL queries are claimed.

## Key Findings

1. Concentrated automated vulnerability scanning against the Joomla
   application, including Acunetix indicators and file/path probes.
2. Sysmon evidence of `php-cgi.exe` spawning Windows command-shell processes.
3. Execution of `3791.exe` from the Joomla web directory.
4. Further command-shell activity spawned by the executable.
5. Suspicious outbound connections initiated by the application process
   and the executable.

The evidence supports confirmed web-server compromise. Command-and-control
is suspected but not confirmed. Full impact and data exfiltration remain
undetermined.

## Investigation Files

- `scripts/profile_bots.py` — initial IIS and Stream HTTP profiling.
- `scripts/README.md` — script purpose, inputs and execution.
- `analysis/initial-profile.txt` — recorded profiling output.
- `analysis/methodology.md` — investigation workflow.
- `analysis/targeted-analysis.md` — targeted HTTP and Sysmon findings.
- `analysis/findings.md` — finding summary and evidence assessment.
- `analysis/timeline.csv` — selected event timeline.
- `report/incident-report.md` — final incident report.

## Final Assessment

**Confirmed web-server compromise — High priority.**

The available evidence supports escalation for incident response. The
investigation does not establish confirmed command-and-control, data
exfiltration, actor attribution or the full scope of compromise.

# CASE-006 — Web Server Compromise Investigation

## Overview

Investigation of suspicious web activity and subsequent host-level activity
using selected telemetry from the public Splunk BOTS v1 dataset.

**Status:** Completed  
**Verdict:** Confirmed web-server compromise  
**Priority:** High  
**Confidence:** High for compromise and command execution.

## Objective

Investigate suspicious HTTP activity against a Joomla/PHP web application
and assess whether host telemetry supports successful compromise.

## Dataset and Evidence Sources

Selected BOTS v1 CSV-by-sourcetype exports:

- IIS web-server logs.
- Stream HTTP telemetry.
- Sysmon operational events.

Raw exports and focused extracts remain in private local storage and are
not committed to this repository.

Generated CSV files in `analysis/output/` also remain private and are not committed to the repository.

## Tools and Approach

- Python 3 — CSV, gzip, JSON parsing and analysis.
- Linux command-line utilities.
- Cross-source correlation of web, process and network telemetry.

Splunk was evaluated but not installed because available RAM was insufficient
for a reliable deployment. No Splunk deployment or SPL queries are claimed.

## Key Findings

1. Automated vulnerability scanning against the Joomla application,
   including Acunetix indicators and file/path probes.
2. `23.22.63.114` generated 1,430 IIS requests, including activity against
   the administrator endpoint and `agent.php`.
3. A `com_extplorer` directory listing exposed `3791.exe` in the web root.
4. Sysmon confirmed execution of `3791.exe` under `NT AUTHORITY\IUSR`,
   followed by further command-shell activity.
5. `php-cgi.exe` and `3791.exe` initiated suspicious outbound connections.

The evidence supports confirmed web-server compromise. Command-and-control
remains suspected, not confirmed. Full impact and data exfiltration remain
undetermined.

## Investigation Files

- `scripts/profile_bots.py` — initial IIS and Stream HTTP profiling.
- `scripts/pivot_bots.py` — targeted IIS, HTTP and Sysmon pivots.
- `scripts/README.md` — script usage and output documentation.
- `evidence/README.md` — evidence handling.
- `evidence/source-register.md` — dataset provenance and export hashes.
- `evidence/manifest.csv` — evidence inventory.
- `analysis/initial-profile.txt` — initial profiling output.
- `analysis/methodology.md` — investigation workflow.
- `analysis/targeted-analysis.md` — targeted HTTP and Sysmon findings.
- `analysis/findings.md` — finding summary and evidence assessment.
- `analysis/timeline.csv` — selected UTC event timeline.
- [Incident report](report/incident-report.md) — final incident report.
- [PB-006 Web-server compromise playbook](../../playbooks/PB-006-web-server-compromise.md) — L1 investigation workflow.

## Final Assessment

**Confirmed web-server compromise — High priority.**

Escalation for incident response is recommended. The available evidence does
not establish confirmed command-and-control, data exfiltration, actor
attribution or the full scope of compromise.

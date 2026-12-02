# PB-001: SSH Authentication Investigation

| Field | Value |
|---|---|
| Playbook ID | PB-001 |
| Version | 1.1 |
| Status | Reviewed |
| Related Case | CASE-001 — SSH Authentication and Honeypot Investigation |
| Category | Linux / SSH |
| Intended Audience | SOC L1 |
| Owner | SOC-Casebook |
| Last Reviewed | 2 December 2026 |

## 1. Purpose and Scope

This playbook provides a repeatable procedure for investigating suspicious SSH authentication activity on Linux systems.

It covers:

- Repeated authentication failures and possible brute-force activity.
- Invalid usernames and account enumeration indicators.
- Successful authentication following failed attempts.
- Unfamiliar password or public-key authentication.
- Suspicious activity after an SSH login.
- Possible persistence through account, SSH key or system configuration changes.

The analyst should establish what the logs actually demonstrate, check legitimate explanations, preserve evidence and escalate when required.

## 2. Quick Triage

**Use this checklist when an SSH alert is received.**

1. Identify the affected host, source IP, username and event time.
2. Count failed attempts and check their frequency.
3. Check whether multiple usernames or multiple source IPs are involved.
4. Look for successful authentication following failures.
5. Verify whether the source, account and authentication method are expected.
6. Check for suspicious activity after successful authentication, including processes, file changes and outbound connections.
7. Decide whether to close as benign, continue monitoring or escalate to L2.

**Initial disposition:**

- **Close:** Activity is explained and validated, with no remaining suspicious indicators.
- **Monitor / investigate:** Activity is unusual or incomplete, but unauthorised access is not established.
- **Escalate:** Evidence supports suspicious successful access, possible compromise or persistence.

Do not classify an event as malicious solely because an authentication failure occurred.

## 3. Decision Table

| Observed pattern | Possible interpretation | Next check | Suggested disposition |
|---|---|---|---|
| One failed login | User error or isolated attempt | Check account and surrounding events | Informational if explained |
| One failure followed by success in the same connection | Possible authentication retry | Validate with account owner and session context | Close if confirmed benign |
| Repeated failures from one source | Possible password guessing | Count attempts, review usernames and source history | Medium if unexplained |
| Repeated failures followed by success from an unfamiliar source | Possible account compromise | Validate login and review post-login activity | High; escalate if unauthorised |
| Many usernames targeted from one source | Possible account enumeration or password spraying | Check username distribution and timing | Medium; escalate if suspicious |
| One account targeted slowly from many source IPs | Possible distributed or low-rate guessing | Correlate across sources and a longer time window | Escalate to L2 if unexplained |
| Successful login followed by unusual shell commands or outbound connections | Possible post-login compromise activity | Correlate endpoint, network and session evidence | High; escalate |
| Unexpected changes to SSH keys, accounts or startup configuration | Possible persistence | Validate changes with system owner and preserve evidence | High; escalate |

These are investigation guides, not automatic verdicts. Severity should reflect the evidence and potential impact.

## 4. Detection Thresholds and Patterns

### 4.1 Single-source threshold

A possible starting detection threshold is:

**Five or more failed SSH authentication attempts from the same source IP within five minutes.**

This is a proposed threshold, not a validated detection rule.

A busy jump host, shared NAT address or scanner may generate many failures during legitimate activity. Validate the threshold against normal environment behaviour before deployment.

### 4.2 Distributed and low-rate activity

A single-source threshold will not identify every possible guessing pattern.

Also investigate:

- Many source IPs attempting the same account.
- One source IP attempting several usernames.
- A low number of failures spread across a longer period.
- Repeated activity against multiple SSH servers.
- Failed attempts followed by a successful login from a related or unfamiliar source.

Correlate source IP, username, destination host and time window rather than relying only on a single threshold.

## 5. Detailed Investigation Steps

### Step 1 — Identify Authentication Events

Record:

- Timestamp and timezone.
- Source and destination IP addresses.
- Username.
- Authentication method.
- Success or failure.
- SSH process ID or session identifier, where available.

Distinguish between:

- `Failed password`
- `Invalid user`
- `Accepted password`
- `Accepted publickey`
- PAM authentication failures.
- Session opening and closing.
- SSH connection closures and disconnections.

A connection closure alone does not establish failed authentication.

### Step 2 — Review Authentication Logs

On Ubuntu systems using `/var/log/auth.log`:

```bash
sudo grep -E \
'Failed password|Accepted password|Accepted publickey|Invalid user|pam_unix\(sshd:auth\)|maximum authentication attempts' \
/var/log/auth.log
```

The following command counts failed attempts by source IP across the current and common rotated logs:

```bash
{
  grep -h 'Failed password' \
    /var/log/auth.log /var/log/auth.log.1 2>/dev/null
  zgrep -h 'Failed password' \
    /var/log/auth.log.*.gz 2>/dev/null
} | awk '{
  for (i=1; i<=NF; i++)
    if ($i=="from") { print $(i+1); break }
}' | sort | uniq -c | sort -nr
```

To identify distinct usernames appearing in failed-password records:

```bash
{
  grep -h 'Failed password' \
    /var/log/auth.log /var/log/auth.log.1 2>/dev/null
  zgrep -h 'Failed password' \
    /var/log/auth.log.*.gz 2>/dev/null
} | awk '{
  for (i=1; i<=NF; i++)
    if ($i=="for") {
      if ($(i+1)=="invalid") print $(i+3);
      else print $(i+1);
      break
    }
}' | sort -u
```

These commands provide an initial summary. Review the original records before drawing conclusions.

For structured event parsing, run:

```bash
python3 minisoc/normalizer/ssh_parser.py /var/log/auth.log
```

The parser recognizes selected Ubuntu/OpenSSH formats. It summarizes events; it does not detect attacks or determine whether activity is malicious. Review the original records and investigate unrecognized lines. Unit tests: `tests/test_ssh_parser.py`.

### Step 3 — Review Login History

Review successful login history:

```bash
last -i
```

Review recorded failed login history where the system maintains `/var/log/btmp`:

```bash
sudo lastb -i
```

Check whether the account, source address and login time match expected activity.

The availability and completeness of these records depend on system configuration and log retention.

### Step 4 — Review the Systemd Journal

For Ubuntu systems using the `ssh` service unit:

```bash
sudo journalctl -u ssh \
  --since "2026-12-01 10:00:00" \
  --until "2026-12-01 11:00:00"
```

Use the actual incident time window. On other distributions, the service may be named `sshd`.

Review PAM messages and SSH connection-limit messages as well. Examples include:

- `pam_unix(sshd:auth)`
- `maximum authentication attempts exceeded`

These records may provide context that is not included in a narrow failed-password filter.

### Step 5 — Investigate Successful Authentication

For every suspicious successful login, check:

- Whether the account is expected to use SSH.
- Whether the source address is known and authorised.
- Whether the authentication method is expected.
- Whether the login time is normal.
- Whether the account owner can validate the activity.
- Whether the session is associated with unusual processes or network connections.

For public-key authentication, compare the key with authorised key-management records where available.

A successful login proves that the SSH service accepted authentication. It does not independently prove malicious intent.

### Step 6 — Review Post-Login Activity

If endpoint telemetry or process auditing is available, correlate activity with the SSH session.

Review for:

- Unexpected shell commands.
- Unusual process execution.
- Remote file retrieval.
- Writes to temporary or unusual directories.
- Permission changes to unexpected files.
- Unexpected outbound connections.
- Unusual use of `sudo`.

A command recorded in a log does not prove that its requested operation succeeded. Seek independent process, file-system or network evidence.

### Step 7 — Check for Persistence and Configuration Changes

When a successful login is suspicious, check for unexpected changes to:

| Area | What to Review |
|---|---|
| SSH keys | Unexpected additions or modifications to `authorized_keys` |
| SSH configuration | Changes to `/etc/ssh/sshd_config` and included configuration files |
| User accounts | Unexpected new accounts or changes to existing accounts |
| Privileges | Unexpected sudo access or group membership changes |
| Scheduled tasks | Unexpected cron jobs |
| Systemd | Unfamiliar or recently modified service units |
| File system | Unexpected files in temporary or startup locations |

Useful read-only review commands include:

```bash
sudo stat /etc/ssh/sshd_config
sudo grep -nE \
'^(PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|AllowUsers|AllowGroups)' \
/etc/ssh/sshd_config
```

List SSH authorised-key files:

```bash
sudo find /root /home \
  -type f -path '*/.ssh/authorized_keys' \
  -printf '%TY-%Tm-%Td %TH:%TM %p\n' 2>/dev/null
```

Review accounts and groups:

```bash
getent passwd
getent group sudo
```

Review sudo-related records:

```bash
sudo grep -E 'sudo|COMMAND=' /var/log/auth.log
```

Review scheduled-task and systemd configuration locations:

```bash
sudo find /etc/cron.d /etc/cron.daily /etc/cron.hourly \
  /etc/systemd/system \
  -type f -printf '%TY-%Tm-%Td %TH:%TM %p\n' 2>/dev/null
```

These commands identify locations and metadata for review. They do not independently establish that a change is malicious. Compare results with a known-good baseline or administrator records.

### Step 8 — Consider Benign Explanations

Common false positives include:

- A vulnerability scanner performing authorised checks.
- A jump host used by several administrators.
- A shared NAT address representing multiple users.
- Backup or CI automation.
- Monitoring and management systems.
- An administrator entering an incorrect password.
- An authorised user connecting from a new workstation.

Validate these explanations with the relevant system owner or administrator.

Review available shell history, process accounting, system logs and relevant network records where authorised. Correlate activity with the suspicious login time and account. Remember that shell history may be incomplete and is not proof of every command executed.

### Step 9 — Passive IOC Context

Where permitted, perform passive reputation or ownership lookups on relevant source IP addresses.

Record:

- Indicator.
- Lookup date and time.
- Provider or source.
- Query performed.
- Result.
- Any limitations.

A result of "not found" does not mean an address is clean. Reputation data is supporting context, not proof of malicious activity.

Do not actively probe an unfamiliar external system as part of routine L1 triage.

For passive IOC enrichment, create a text file with one indicator per line and run:

```bash
python3 automation/ioc_enrichment/ioc_enricher.py ssh-iocs.txt
```

Without `VIRUSTOTAL_API_KEY`, the tool only validates and normalizes indicators. With an authorized API key, it can query VirusTotal. Default output: `ioc-enrichment.json`. Do not submit confidential indicators without authorization. Reputation results are supporting context, not proof.

## 6. Evidence to Preserve

Preserve relevant evidence before it is rotated or lost.

Record:

- Original log source and file path.
- Collection date and time.
- Relevant timestamps and timezone.
- Source and destination addresses.
- Account and authentication method.
- Relevant session and process identifiers.
- Related process, network and file-system evidence.
- Collection method.
- File hashes where appropriate.
- Analyst observations and limitations.

Keep original evidence unchanged. Perform filtering and analysis on working copies.

Do not include passwords, private keys, tokens or unnecessary personal information in case notes or public repositories.

## 7. Severity, Confidence and Escalation

Use the organisation's severity definitions. The following guidance aligns with the labels used in SOC-Casebook.

| Severity | Guidance | Action |
|---|---|---|
| Informational | Isolated or explained activity without evidence of unauthorised access or impact | Document and close or monitor |
| Medium | Repeated or unusual activity requiring further investigation; unauthorised access is not established | Continue correlation and seek validation |
| High | Evidence supports unauthorised successful access, suspicious execution or possible persistence | Escalate to L2 / incident response |

### Confidence

Record confidence separately from severity:

- **Low:** Evidence is incomplete or alternative explanations remain plausible.
- **Medium:** Multiple records support the assessment, but important details remain unconfirmed.
- **High:** Multiple reliable sources support the assessment and key facts have been corroborated.

### Escalate when

- Successful access is confirmed as unauthorised.
- A privileged account has unexpected access.
- Suspicious post-login execution is identified.
- Unexpected SSH keys or account changes are found.
- Evidence suggests payload retrieval or persistence.
- Several indicators together suggest possible compromise.

Do not independently disable accounts, block addresses or modify SSH configuration unless authorised by the organisation's incident-response procedure.

## 8. L2 Handoff Template

```text
Case ID:
Severity:
Confidence:

Affected host:
Affected account:
Source IP:
Destination IP:

Timeline:
Authentication activity:
Successful login details:
Post-login activity:
Persistence indicators:

Evidence collected:
Evidence file references:
IOC lookup results:

Benign explanations checked:
Actions already taken:
Outstanding questions:

Reason for escalation:
```

Include original timestamps and timezone information. Separate confirmed observations from assumptions.

## 9. Closure Note Template

```text
Case ID:
Affected host:
Affected account:
Source IP:
Investigation period:

Observed activity:
Evidence reviewed:

Benign explanation:
Validation performed:

Final assessment:
Severity:
Confidence:

Reason for closure:
Remaining limitations:
Recommended monitoring or follow-up:
```

Close only when the available evidence supports the disposition and remaining limitations are documented.

## 10. Hardening and Detection Improvements

Recommendations for system owners and security administrators may include:

- Prefer SSH public-key authentication where appropriate.
- Disable password authentication where operationally suitable and tested.
- Set `PermitRootLogin no` where direct root SSH access is not required.
- Restrict SSH access to approved users, groups or network sources.
- Use multi-factor authentication where supported.
- Apply appropriate rate limiting or an approved tool such as Fail2ban.
- Monitor changes to `authorized_keys` and SSH configuration.
- Alert on unexpected account creation and privilege changes.
- Correlate SSH authentication with process and network telemetry.
- Retain authentication logs centrally with appropriate access controls.

Changes should be tested and approved before deployment. Disabling an authentication method without confirming alternative access can lock out legitimate administrators.

## 11. ATT&CK Candidate Mappings

These are candidate mappings for investigation and detection design. Do not apply a mapping simply because an SSH event exists.

| Technique | Name | When it may apply |
|---|---|---|
| T1110 | Brute Force | Evidence supports repeated credential-guessing behaviour |
| T1110.001 | Password Guessing | Evidence supports attempts to guess account passwords |
| T1110.003 | Password Spraying | Multiple accounts show a pattern consistent with password spraying; authentication logs alone may not establish the password strategy |
| T1110.004 | Credential Stuffing | Activity is consistent with use of previously exposed credential pairs; SSH authentication logs alone cannot prove the credentials came from an external breach |
| T1078 | Valid Accounts | Evidence supports abuse of valid account credentials |
| T1021.004 | Remote Services: SSH | SSH is used for remote access or lateral movement in the observed behaviour |
| T1098.004 | Account Manipulation: SSH Authorized Keys | Evidence supports unauthorised SSH authorised-key modification |
| T1105 | Ingress Tool Transfer | Evidence supports transfer of tools or files into the environment |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Evidence supports execution of Unix shell commands |

Technique IDs and names checked against MITRE ATT&CK Enterprise v20.1 on 1 December 2026.

## 12. CASE-001 Example

CASE-001 contains two separate evidence sources:

- **Part A:** Ubuntu lab authentication and SSH journal records. The review did not establish confirmed brute-force activity or compromise.
- **Part B:** A public SSH honeypot session containing commands consistent with attempted remote file retrieval and execution. The dataset did not establish successful retrieval, execution or production-host compromise.

The case demonstrates why authentication failures, successful logins, connection closures and recorded commands must be assessed in context.

The lab and honeypot findings must not be treated as events from the same environment.

See:

- `cases/CASE-001-linux-ssh/incident-report.md`
- `cases/CASE-001-linux-ssh/evidence/README.md`

## 13. Metadata and Changelog

| Version | Date | Change |
|---|---|---|
| 1.0 | 1 December 2026 | Initial operational draft based on CASE-001 review and subsequent playbook improvements |
| 1.1 | 2 December 2026 | Added parser and IOC enrichment guidance; corrected ATT&CK mappings |

**Review status:** Pending technical review and repository validation.

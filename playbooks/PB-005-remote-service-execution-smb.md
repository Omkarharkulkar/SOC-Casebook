# PB-005: Remote Service Execution over SMB

| Field | Value |
|---|---|
| Playbook ID | PB-005 |
| Version | 1.1 |
| Status | Final |
| Scope | Windows SMB and remote service-management investigations |
| Audience | SOC L1 |
| Related Case | CASE-005 |
| Last Updated | 2 December 2026 |

## 1. Purpose

Provide an L1 workflow for investigating suspicious SMB file operations and remote Service Control Manager (SCM) activity.

The objective is to determine whether a host is performing unusual remote administration, identify evidence of possible lateral movement, and preserve enough context for L2 validation.

SMB access, file transfer, service creation and service-start responses are separate observations. Assess each independently and correlate them before reaching a conclusion.

## 2. Quick Triage

1. Identify the source host and all destination hosts.
2. Establish the activity time window and whether the destinations are expected.
3. Review SMB administrative-share access, including ADMIN$ and IPC$.
4. Examine file creation and write activity where packet or endpoint evidence is available.
5. Review DCE/RPC SCM operations and correlate requests with responses.
6. Record service names, binary paths and service-start results.
7. Correlate network activity with Windows service and process-creation events.
8. Escalate repeated unexplained service creation across multiple hosts.

Do not treat SMB access or service creation alone as proof of compromise.

## 3. Important Evidence

### 3.1 SMB Activity

Review:

- Source and destination IP addresses.
- Administrative shares accessed.
- File and directory names.
- SMB CREATE, WRITE and related operations.
- File identifiers and available transfer metadata.
- Timing and destination count.
- Relevant SMB session and tree identifiers.

Correlate file operations using the relevant SMB identifiers and protocol context. Do not assume that activity in the same TCP stream necessarily refers to the same file.

A successful SMB file operation does not establish that the transferred file was executed.

### 3.2 Remote Service Control Manager Activity

Review available DCE/RPC operations, including:

- `ROpenSCManagerW`
- `RCreateServiceW`
- `RStartServiceW`

Record:

- Source and destination.
- Service name.
- Service binary path.
- Operation sequence.
- Request and response results.
- Relevant timestamps and correlation identifiers.

A successful service-creation response establishes that the request succeeded at the protocol level. It does not independently prove that the service executed successfully or performed its intended action.

Likewise, a successful service-start response should be correlated with endpoint service and process telemetry before claiming that the expected process executed.

### 3.3 Protocol and Packet Analysis

Use Wireshark or TShark to review packet evidence from an authorized capture.

Useful display filters:

| Filter | Purpose |
|---|---|
| `smb2` | Display SMB2/SMB3 protocol traffic |
| `dcerpc` | Display DCE/RPC traffic |
| `dcerpc.cn_bind_to_uuid` | Review DCE/RPC bind activity where decoded |
| `smb2.cmd == 5` | Review SMB2 CREATE operations |
| `smb2.cmd == 9` | Review SMB2 WRITE operations |
| `ip.addr == 10.42.10.21 && smb2` | Restrict SMB2 traffic to a specific host |
| `ip.addr == 10.42.10.21 && dcerpc` | Review DCE/RPC traffic involving a specific host |

The exact field availability depends on Wireshark version and packet decoding. Confirm field names in the installed version before relying on a filter.

For SCM-specific traffic, inspect the DCE/RPC interface and operation details. The `svcctl` interface refers to the Service Control Manager Remote Protocol.

Where supported by the installed Wireshark version, use:

```text
dcerpc.cn_uuid == 367abb81-9844-35f1-ad32-98f038001003
```

This UUID identifies the Service Control Manager Remote Protocol interface. Confirm the decoded interface and operation before classifying traffic as service management.

Useful TShark commands:

```bash
# Summarize SMB2 traffic
tshark -r capture.pcapng -Y 'smb2' \
-T fields -e frame.time -e ip.src -e ip.dst -e smb2.cmd

# Review DCE/RPC traffic
tshark -r capture.pcapng -Y 'dcerpc' \
-T fields -e frame.time -e ip.src -e ip.dst -e dcerpc.opnum

# Review SMB2 CREATE and WRITE operations
tshark -r capture.pcapng \
-Y 'smb2.cmd == 5 || smb2.cmd == 9' \
-T fields -e frame.time -e ip.src -e ip.dst -e smb2.cmd
```

For a specific capture, first confirm that the required protocol fields are decoded. Encrypted or incomplete traffic may limit visibility.

Packet filters are investigation aids, not complete detection rules. A filter matching DCE/RPC does not automatically establish SCM activity.

## 4. Decision Table

| Observation | Interpretation | L1 action |
|---|---|---|
| SMB access to an administrative share | May be routine administration | Identify source, destination and account context |
| Repeated file operations across several hosts | Potentially unusual remote activity | Compare destinations, timing and file metadata |
| Remote SCM manager access | Remote service management activity | Review subsequent service operations |
| Service creation followed by service start | Possible remote execution activity | Record service path and response results |
| Service binary path references a command interpreter or temporary directory | Suspicious indicator requiring context | Escalate for endpoint validation |
| Service-start response indicates timeout | Start outcome is not established by that response | Correlate with endpoint service and process events |
| Repeated service creation across multiple destinations | Possible lateral movement | Escalate to L2 |

## 5. Investigation Workflow

### Step 1 — Establish Scope

Identify the initiating host, destinations, time window and relevant network protocols.

Determine whether the source is an approved management server, deployment system or administrator workstation.

Record the relevant account and any available logon context.

### Step 2 — Review SMB File Operations

Document administrative-share access and relevant file operations.

Identify whether files were created or written, and preserve available file names, sizes, identifiers and timestamps.

Do not infer successful execution from file transfer activity alone.

### Step 3 — Correlate SCM Operations

Review the sequence of remote service-management operations.

Correlate requests and responses using available protocol identifiers, timestamps and endpoints.

Record incomplete sequences and distinguish service creation from service start.

### Step 4 — Review Service Details

Capture service names and configured binary paths.

Prioritise unusual paths, temporary-directory executables, command-interpreter references and unexpected service names for further review.

Check whether the service configuration matches the organization's expected software and administration practices.

Network evidence should be supplemented with endpoint telemetry wherever possible.

### Step 5 — Correlate Endpoint Evidence

Request relevant Windows telemetry:

- Security Event ID 4697, where available, for service installation.
- System Event ID 7045 for service installation.
- Sysmon Event ID 1 for process creation, if configured.
- Service Control Manager operational events.
- Relevant account and logon records.

#### Windows System Event ID 7045

Event ID 7045 records that a service was installed.

Example PowerShell query for the previous 24 hours:

```powershell
$StartTime = (Get-Date).AddHours(-24)

Get-WinEvent -FilterHashtable @{
    LogName   = 'System'
    Id        = 7045
    StartTime = $StartTime
} | Select-Object TimeCreated, Id, RecordId, Message |
Format-List
```

Review the service name, service file name or binary path, service type, start type and account information where available.

#### Windows Security Event ID 4697

Event ID 4697 records service installation when the relevant auditing is configured.

```powershell
$StartTime = (Get-Date).AddHours(-24)

Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    Id        = 4697
    StartTime = $StartTime
} | Select-Object TimeCreated, Id, RecordId, Message |
Format-List
```

Review the service name, service file name, service type, start type and subject account fields available in the event.

**Logging limitations:**

- Event ID 4697 availability depends on the relevant audit configuration.
- Event ID 7045 is useful System log evidence, but log retention and collection settings may affect availability.
- Missing events do not prove that no remote service operation occurred.
- Event 7045 and 4697 indicate service installation, not necessarily successful execution of the configured binary.
- Correlate service installation with process-creation telemetry such as Sysmon Event ID 1 or available Security Event ID 4688 records.

### Step 6 — Validate Execution and Impact

Determine whether the service actually started and whether the expected process was created.

Review:

- Service state and relevant Service Control Manager events.
- Process-creation events.
- Executable path and file metadata.
- Parent process and process command line, where available.
- Account and logon context.
- Subsequent network or file activity.

A protocol response alone is not sufficient to claim successful execution.

If endpoint telemetry is unavailable, explicitly record that execution could not be independently verified.

## 6. False Positives and Legitimate Administration

Potential legitimate explanations include:

- Approved software deployment.
- Centralised endpoint management.
- System administration.
- Patch management.
- Backup or maintenance software.

Validate:

- Source host and its administrative role.
- Account and authorization.
- Destination scope.
- Maintenance window.
- Service name and binary path.
- Approved change records or deployment tickets.

Do not close solely because the service name appears legitimate or the source is an internal IP address.

## 7. Severity and Confidence Assessment

Assess severity and confidence separately.

| Assessment | Guidance |
|---|---|
| Low severity | SMB or SCM activity consistent with approved administration, with no concerning endpoint evidence |
| Medium severity | Unexpected administrative-share activity or remote service management that remains unexplained |
| High severity | Repeated service creation across hosts, suspicious service paths, or correlated process execution requiring incident response |
| Critical / highest organizational priority | Strong evidence of widespread unauthorized remote execution or significant organizational impact, according to policy |
| Low confidence | Incomplete packet capture, missing endpoint logs or insufficient correlation |
| Medium confidence | Multiple relevant network or endpoint observations exist, but execution or authorization remains unverified |
| High confidence | Correlated network, service and process evidence supports the assessment, with relevant authorization context checked |

Severity should reflect potential business impact and scope.

Confidence should reflect the quality and completeness of the evidence.

Do not assign high confidence based only on SMB traffic or a successful SCM protocol response.

## 8. ATT&CK Candidate Mappings

The following MITRE ATT&CK Enterprise techniques may be relevant when supported by observed evidence.

| Technique | Name | Evidence to consider |
|---|---|---|
| T1021.002 | SMB/Windows Admin Shares | Remote access to SMB administrative shares such as ADMIN$ |
| T1569.002 | Service Execution | Remote service creation or start activity supported by correlated evidence |
| T1543.003 | Windows Service | Creation or modification of a Windows service, supported by service configuration or endpoint evidence |

Mapping guidance:

- These are candidate mappings, not automatic classifications.
- T1021.002 requires evidence of remote SMB or administrative-share use consistent with the technique.
- T1569.002 requires evidence supporting service execution, not merely SMB connectivity.
- T1543.003 requires evidence of Windows service creation or modification.
- A successful service-creation response does not independently prove successful execution.
- Record the event, packet or endpoint evidence supporting each mapping.
- Do not map techniques that were not observed.

Technique IDs and names checked against MITRE ATT&CK Enterprise v20.1 on 1 December 2026.

## 9. Detection Improvement

Use investigation findings to improve future detection quality and reduce false positives.

### 9.1 Correlate Multiple Evidence Sources

Avoid alerting on SMB administrative-share access alone.

Where telemetry permits, correlate:

- SMB access to administrative shares.
- File creation or write activity.
- Remote SCM manager access.
- Service creation and start operations.
- Windows Event ID 7045 or 4697.
- Sysmon Event ID 1 or Security Event ID 4688 process creation.

A combination of related observations provides stronger context than a single protocol event.

### 9.2 Build Source and Destination Context

Maintain approved context for:

- Software deployment servers.
- Endpoint-management systems.
- Backup infrastructure.
- Administrative workstations.
- Known maintenance accounts.
- Expected destination groups.

Use this context to prioritize unusual activity without automatically excluding internal systems.

### 9.3 Improve Service-Creation Detection

Prioritize service installations with contextual indicators such as:

- Unexpected source hosts.
- Unusual destination counts.
- Temporary-directory binary paths.
- Unexpected command-interpreter references.
- Unrecognized service names.
- Unexpected service accounts.
- Activity outside approved maintenance windows.

Do not treat a temporary path or unfamiliar service name as proof of malicious activity by itself.

### 9.4 Validate Detection Coverage

Confirm that the environment collects the required telemetry:

- SMB and DCE/RPC network visibility.
- Windows System Event ID 7045.
- Security Event ID 4697, where configured.
- Process-creation telemetry.
- Relevant service and account information.

Document collection gaps and their impact on detection confidence.

### 9.5 Test Against Legitimate Administration

Compare detection results with approved deployment, backup, patching and management activity.

Document known false positives and the evidence needed to distinguish them from suspicious behavior.

Detection improvements should be validated against representative benign and suspicious records before deployment.

## 10. Escalation Criteria

Escalate to L2 when evidence includes:

- Repeated unexplained remote service creation across multiple hosts.
- Unexpected administrative-share file operations.
- Service paths referencing unusual locations.
- Command-interpreter service configurations.
- Unexpected service starts or associated process activity.
- Activity inconsistent with approved administration.
- Evidence of possible lateral movement.
- Incomplete evidence where the potential impact warrants further investigation.

### L2 Handoff

Include:

- Source and destination hosts.
- Activity time window and timezone.
- SMB share and file-operation evidence.
- Service names and binary paths.
- SCM operation sequence and response results.
- Relevant packet or endpoint evidence references.
- Windows Event ID 7045 and 4697 records, where available.
- Process-creation evidence, where available.
- Known administrative context and approval status.
- Severity, confidence and outstanding questions.

## 11. Closure Note Template

**Disposition:** Benign / Suspicious / Unresolved / Escalated

**Summary:** Describe the SMB and remote service-management activity.

**Source host:**
**Destination hosts:**
**Activity time window:**

**SMB evidence:**
**File operations:**
**SCM operations:**
**Service names and binary paths:**
**Event ID 7045 findings:**
**Event ID 4697 findings:**
**Process-creation findings:**

**Severity:**
**Confidence:**
**ATT&CK mapping:**

**Assessment:** Explain whether the activity matches approved administration or remains suspicious.

**Limitations:** Record missing endpoint evidence or unverified execution outcomes.

**Action:** Document closure reasoning or L2 escalation.

## 12. Case Example — CASE-005

CASE-005 identified two correlated remote SCM activity waves from HOST-1 (`10.42.10.21`) to six internal destinations.

Both waves contained manager-open, service-creation and service-start operations.

The first wave created `WinHostSvc`, configured with a command-interpreter binary path. Service creation returned `WERR_OK` across the six destinations, while service-start responses returned `WERR_SERVICE_REQUEST_TIMEOUT`.

The second wave created `WinUpdateSvc`, referencing `C:\Windows\Temp\WinUpdateSvc.exe`. Service creation and service-start responses returned `WERR_OK` across all six destinations.

The repeated multi-host activity, unusual service configurations and related SMB operations support escalation for L2 validation.

The network evidence does not independently establish successful process execution, attacker identity or compromise of every destination.

## 13. References

- CASE-005 incident report — detailed network findings and evidence.
- Microsoft Windows Event ID 7045 documentation.
- Microsoft Windows Security Event ID 4697 documentation.
- Microsoft Sysmon documentation — Event ID 1.
- Wireshark display-filter reference.
- Microsoft Service Control Manager Remote Protocol documentation.
- MITRE ATT&CK Enterprise techniques listed in Section 8.

ATT&CK mappings are investigative context and do not independently prove adversary activity.

- Project tool reference: `docs/tools.md`.
- Network analysis: Wireshark and TShark for SMB2 and DCE/RPC packet inspection; `capinfos` for capture metadata.
- Evidence integrity: `sha256sum` for checking evidence manifests.
- Validate network observations against available Windows Security and System event data.

## 14. Metadata and Changelog

| Version | Date | Change |
|---|---|---|
| 1.0 | 1 December 2026 | Initial release |
| 1.1 | 2 December 2026 | Added severity and confidence guidance, SMB/DCE-RPC packet filters, Windows Event ID 7045 and 4697 queries, ATT&CK candidate mappings, and detection-improvement guidance. |

**Status:** Final

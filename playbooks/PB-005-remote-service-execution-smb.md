# PB-005: Remote Service Execution over SMB

| Field | Value |
|---|---|
| Playbook ID | PB-005 |
| Version | 1.0 |
| Status | Initial release |
| Scope | Windows SMB and remote service-management investigations |
| Audience | SOC L1 |

## 1. Purpose

Provide an L1 workflow for investigating suspicious SMB file operations and remote Service Control Manager (SCM) activity.

The objective is to determine whether a host is performing unusual remote administration, identify evidence of possible lateral movement, and preserve enough context for L2 validation.

## 2. Quick Triage

1. Identify the source host and all destination hosts.
2. Establish the activity time window and whether the destinations are expected.
3. Review SMB administrative-share access, including ADMIN$ and IPC$.
4. Examine file creation and write activity where packet or endpoint evidence is available.
5. Review DCE/RPC SCM operations and correlate requests with responses.
6. Record service names, binary paths and service-start results.
7. Escalate repeated unexplained service creation across multiple hosts.

Do not treat SMB access or service creation alone as proof of compromise.

## 3. Important Evidence

### SMB activity

Review:

- Source and destination IP addresses.
- Administrative shares accessed.
- File and directory names.
- SMB CREATE, WRITE and related operations.
- File identifiers and available transfer metadata.
- Timing and destination count.

Correlate file operations using the relevant SMB identifiers and protocol context. Do not assume that activity in the same TCP stream necessarily refers to the same file.

### Remote Service Control Manager activity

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

### Step 1 — Establish scope

Identify the initiating host, destinations, time window and relevant network protocols.

Determine whether the source is an approved management server, deployment system or administrator workstation.

### Step 2 — Review SMB file operations

Document administrative-share access and relevant file operations.

Identify whether files were created or written, and preserve available file names, sizes, identifiers and timestamps.

Do not infer successful execution from file transfer activity alone.

### Step 3 — Correlate SCM operations

Review the sequence of remote service-management operations.

Correlate requests and responses using available protocol identifiers, timestamps and endpoints.

Record incomplete sequences and distinguish service creation from service start.

### Step 4 — Review service details

Capture service names and configured binary paths.

Prioritise unusual paths, temporary-directory executables, command-interpreter references and unexpected service names for further review.

Network evidence should be supplemented with endpoint telemetry wherever possible.

### Step 5 — Correlate endpoint evidence

Request relevant Windows telemetry:

- Security Event ID 4697, where available, for service installation.
- System Event ID 7045 for service installation.
- Sysmon Event ID 1 for process creation, if configured.
- Service Control Manager operational events.
- Relevant account and logon records.

Check whether the service process actually started and what activity followed.

## 6. False Positives and Legitimate Administration

Potential legitimate explanations include:

- Approved software deployment.
- Centralised endpoint management.
- System administration.
- Patch management.
- Backup or maintenance software.

Validate the source host, account, destination scope, maintenance window and approved change records.

Do not close solely because the service name appears legitimate or the source is an internal IP address.

## 7. Escalation Criteria

Escalate to L2 when evidence includes:

- Repeated unexplained remote service creation across multiple hosts.
- Unexpected administrative-share file operations.
- Service paths referencing unusual locations.
- Command-interpreter service configurations.
- Unexpected service starts or associated process activity.
- Activity inconsistent with approved administration.

### L2 Handoff

Include:

- Source and destination hosts.
- Activity time window.
- SMB share and file-operation evidence.
- Service names and binary paths.
- SCM operation sequence and response results.
- Relevant packet or endpoint evidence references.
- Known administrative context and outstanding questions.

## 8. Closure Note Template

**Disposition:** Benign / Suspicious / Unresolved / Escalated

**Summary:** Describe the SMB and remote service-management activity.

**Evidence reviewed:** Identify hosts, shares, file operations, SCM operations and service details.

**Assessment:** Explain whether the activity matches approved administration or remains suspicious.

**Limitations:** Record missing endpoint evidence or unverified execution outcomes.

**Action:** Document closure reasoning or L2 escalation.

## 9. Case Example — CASE-005

CASE-005 identified two correlated remote SCM activity waves from HOST-1 (`10.42.10.21`) to six internal destinations.

Both waves contained manager-open, service-creation and service-start operations.

The first wave created `WinHostSvc`, configured with a command-interpreter binary path. Service creation returned `WERR_OK` across the six destinations, while service-start responses returned `WERR_SERVICE_REQUEST_TIMEOUT`.

The second wave created `WinUpdateSvc`, referencing `C:\Windows\Temp\WinUpdateSvc.exe`. Service creation and service-start responses returned `WERR_OK` across all six destinations.

The repeated multi-host activity, unusual service configurations and related SMB operations support escalation for L2 validation.

The network evidence does not independently establish successful process execution, attacker identity or compromise of every destination.

## 10. References

- CASE-005 incident report — detailed network findings and evidence.
- Microsoft Windows event documentation — service installation and process creation events.
- MITRE ATT&CK Enterprise — Remote Services and Service Execution techniques.

ATT&CK mappings are investigative context and do not independently prove adversary activity.

# SOC-Casebook Playbook Library

This directory contains six practical playbooks covering common SOC L1 investigation tasks. Each playbook provides a repeatable workflow for alert validation, evidence collection, investigation, assessment, escalation, and documentation.

## Playbook Catalogue

| ID | Playbook | Investigation area | Related case | Version | Status |
|---|---|---|---|---|---|
| PB-001 | [SSH Authentication Investigation](PB-001-ssh-authentication-investigation.md) | Linux authentication activity, suspicious login patterns, and post-login review | CASE-001 | 1.1 | Final |
| PB-002 | [FTP-Related Process Activity Investigation](PB-002-ftp-process-investigation.md) | Windows process alerts and FTP-related activity | CASE-002 | 1.0 | Final |
| PB-003 | [Benign Admin Discovery and False-Positive Closure](PB-003-benign-admin-discovery.md) | Windows administrative commands and false-positive assessment | CASE-003 | 1.1 | Final |
| PB-004 | [Phishing Email Triage](PB-004-phishing-triage.md) | Email authenticity, phishing indicators, and recipient impact | CASE-004 | 1.1 | Final |
| PB-005 | [Remote Service Execution over SMB](PB-005-remote-service-execution-smb.md) | SMB file operations and remote service-control activity | CASE-005 | 1.1 | Final |
| PB-006 | [Web-server Compromise Investigation](PB-006-web-server-compromise.md) | Web-server activity, process execution, and possible compromise | CASE-006 | 1.1 | Final |

## Common Investigation Principles

All playbooks follow these principles:

1. **Validate the alert:** Understand the detection source, rule logic, and available event details.
2. **Preserve evidence:** Retain relevant source records, timestamps, and integrity information.
3. **Establish context:** Review host, user, process, network, or message context as applicable.
4. **Correlate evidence:** Use independent telemetry to support or challenge an initial finding.
5. **Separate facts from assumptions:** Do not present an unverified hypothesis as an established event.
6. **Assess carefully:** Record verdict, severity, and confidence as separate decisions.
7. **Escalate appropriately:** Provide L2 with a concise handoff and unresolved questions.
8. **Document the outcome:** Record evidence, limitations, disposition, and closure rationale.

## Intended Audience

These playbooks are written for beginner and junior SOC analysts performing initial alert triage and investigation.

They are portfolio investigation guides, not replacements for an organization's incident-response policy, approval process, or escalation procedures.

## Evidence and Safety

- Use only systems, logs, and datasets authorized for investigation.
- Preserve original evidence and work from analysis copies where possible.
- Protect credentials, personal information, and internal organizational details.
- Do not execute suspicious files or interact with suspicious destinations during routine L1 triage.
- Follow organizational procedures for containment and other response actions.
- Document unavailable telemetry and unresolved findings.

## Relationship to the Casebook

Each playbook is paired with a corresponding investigation in the [`cases/`](../cases/) directory. The case studies demonstrate how selected procedures were applied to specific evidence.

A case example does not establish that every step in a general playbook was performed or that its findings apply to other environments.

## Template

Use [`TEMPLATE.md`](TEMPLATE.md) when creating additional investigation playbooks. New playbooks should maintain consistent metadata, investigation steps, evidence requirements, assessment guidance, escalation criteria, and documentation.

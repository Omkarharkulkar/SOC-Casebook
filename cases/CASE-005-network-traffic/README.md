# CASE-005 — Network Traffic Investigation: Alert Triage

**Status:** Complete.

- **Part A:** Controlled DNS and HTTPS baseline — finalized.
- **Part B:** Blind investigation of a public synthetic network capture — report completed.

Part B uses a simulated analyst alert prompt. The dataset is
NetMetria-generated post-compromise scenario traffic. Conclusions are evidence-supported hypotheses; public ground truth is unavailable.

Original PCAP files are stored outside the repository. Only derived observations, documentation, and defanged indicators are included in the repository.

## Part B — Investigation Status

- Dataset: NM-SAMPLE-002 — Multi-Behavior Scenario
- Assessment: Suspicious remote service execution and lateral movement observed — escalate to L2.
- Priority: High priority for L2 validation
- Confidence: High in decoded network operations; moderate to high in the remote-execution/lateral-movement pattern; low in determining whether the activity was unauthorized.
- Confirmed compromise: No.
- Report: `incident-report.md`
- Raw PCAP: Retained privately; excluded from Git.
- Integrity: Local SHA-256 verified against publisher checksum file.
- Hash discrepancy between the publisher page and checksum file remains unresolved.

See the consolidated incident report for evidence, methodology, limitations,
and recommendations. Case is **Complete**.


## Related Playbook

[PB-005: Remote Service Execution over SMB](../../playbooks/PB-005-remote-service-execution-smb.md)

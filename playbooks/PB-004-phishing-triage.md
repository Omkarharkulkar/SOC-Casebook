# PB-004: Phishing Email Triage

## 1. Purpose and Scope

This playbook provides a SOC L1 workflow for reviewing suspicious emails, including suspected phishing, impersonation, credential lures and malicious links or attachments.

The analyst should preserve the original message, assess its technical and contextual evidence, identify potentially affected recipients, and escalate according to organizational procedures.

An unusual email is not automatically phishing. Authentication results, sender identity, content, URLs and recipient impact must be considered together.

## 2. Quick Triage

Record the following:

| Field | Information to collect |
|---|---|
| Source | Mailbox, reporting channel or dataset |
| Collection | Collection timestamp and timezone |
| Recipient | Intended recipient or affected mailbox |
| Sender | From, Reply-To and Return-Path |
| Subject | Original subject |
| Date | Message Date and receiving timestamp |
| Message ID | Original Message-ID |
| Authentication | Trusted SPF, DKIM and DMARC results |
| Links | Defanged URLs and observed hostnames |
| Attachments | Names, types and available hashes |
| Verdict | Current assessment and confidence |

Preserve the original message and its relevant metadata before analysis.

## 3. Investigation Workflow

### Step 1 — Preserve the original email

- Retain the original message in an approved evidence location.
- Record its source and collection timestamp.
- Calculate a cryptographic hash where supported.
- Preserve relevant headers and message metadata.
- Work from a separate analysis copy when possible.
- Document any sanitization or transformation applied to a derivative.

Do not overwrite the original evidence with an edited or sanitized copy.

Protect personal information, internal email addresses and sensitive message content when preparing public portfolio material.

### Step 2 — Review sender and header information

Compare:
- From
- Reply-To
- Return-Path
- Message-ID
- Received headers
- Authentication-Results

Review the Received chain cautiously. Individual headers can be supplied or manipulated by untrusted systems. Establish which receiving system added the trusted authentication results.

Consider:
- Whether the sender domain matches the claimed organization.
- Whether the Reply-To differs unexpectedly from the visible sender.
- Whether the Return-Path is consistent with the sending service.
- Whether the Message-ID domain provides useful context.
- Whether the connecting host and mail route are consistent with the claimed sender.

A display name alone is not reliable proof of sender identity.

### Step 3 — Assess email authentication

Review SPF, DKIM and DMARC results when available.

- **SPF:** Indicates whether the connecting sending host was authorized by the evaluated sender domain's policy.
- **DKIM:** Indicates whether a message signature validated for the signing domain.
- **DMARC:** Evaluates alignment between the visible From domain and SPF or DKIM authentication.

Important limitations:
- A passing authentication result does not prove that the message content is safe.
- A legitimate compromised account can send malicious messages.
- A failed result is not, by itself, proof of phishing.
- Missing or unavailable results should be documented as unknown.
- Interpret results in the context of the trusted receiving system and the domain being evaluated.

### Step 4 — Review message content

Look for:
- Urgent deadlines or threats.
- Account-security or password-reset lures.
- Payment, invoice or delivery requests.
- Legal, government or authority impersonation.
- Requests for credentials or sensitive information.
- Unexpected instructions to open links or attachments.
- Mismatches between the claimed organization and sender identity.

Separate directly observed content from assumptions about the sender's intent.

### Step 5 — Review URLs safely

- Extract URLs from the message without opening them.
- Record the original URL in protected evidence.
- Defang URLs in reports and shared documentation.
- Identify the actual hostname separately from displayed link text.
- Check for misleading subdomains, URL user-information fields and unusual hostnames.
- Record redirects or destination behavior only if they were established through an approved analysis process.

Do not visit suspicious destinations from a normal workstation or interact with them using personal accounts.

A cloud-hosted domain or unfamiliar hosting provider is not automatically malicious. Record the evidence and its limitations.

### Step 6 — Review attachments safely

- Record attachment names, file types and sizes.
- Preserve hashes where available.
- Review available metadata using approved tools.
- Do not open or execute suspicious attachments during initial triage.
- Escalate files requiring controlled malware analysis to the appropriate team.

The presence of an attachment does not prove that it was opened or executed.

### Step 7 — Determine recipient impact

For real organizational incidents, establish:
- Which mailboxes received the message.
- Whether similar messages were delivered to other recipients.
- Whether the message was reported, quarantined or forwarded.
- Whether recipients interacted with a link or attachment, if telemetry is available.
- Whether credentials or sensitive information may have been submitted.
- Whether endpoint or identity alerts correlate with the email.

Do not assume recipient interaction or account compromise without supporting evidence.

## 4. Assessment and Decision Guide

| Finding | Suggested assessment |
|---|---|
| Sender and content are consistent with a legitimate message | Likely benign, subject to available evidence |
| Suspicious content but insufficient technical evidence | Suspicious or inconclusive; continue review |
| Clear impersonation, deceptive link or credential lure | Phishing assessment supported |
| Recipient interaction or possible credential exposure | Escalate for impact assessment |
| Correlated endpoint or identity compromise evidence | High-priority incident escalation according to policy |

Record three separate assessment dimensions:

- **Verdict:** Benign, suspicious, phishing or inconclusive.
- **Severity:** Potential or observed business impact.
- **Confidence:** Strength and completeness of the supporting evidence.

A high-confidence phishing verdict does not automatically mean that a recipient was compromised.

## 5. Evidence to Preserve

Preserve relevant evidence according to organizational policy:

- Original email and full headers.
- Original file hash and collection details.
- Sanitized analysis copy, if created.
- Sender authentication results.
- Defanged URL and indicator records.
- Attachment metadata and hashes.
- Mail gateway and delivery records.
- Recipient and mailbox search results.
- Relevant identity, browser, proxy and endpoint telemetry.
- Analyst notes, tools and collection limitations.

Keep sensitive originals in approved storage. Do not publish private messages or personal information in a public portfolio.

## 6. Escalation and Response

Escalate when:
- The message convincingly impersonates a trusted organization.
- A credential or payment request appears deceptive.
- Multiple recipients may have received the message.
- A recipient reports interacting with a suspicious link or attachment.
- Credentials or sensitive information may have been exposed.
- Correlated identity or endpoint telemetry suggests compromise.
- The scope or impact cannot be established at L1.

Follow the organization's incident process for mailbox searches, message quarantine, blocking, account protection and endpoint investigation.

Do not independently delete evidence or take disruptive containment actions outside assigned authority.

### L2 Handoff

Include:
- Original message location and hash.
- Sender, recipient and message identifiers.
- Relevant authentication and header findings.
- Defanged URLs and attachment metadata.
- Number of potentially affected recipients, if established.
- Available interaction and endpoint evidence.
- Confirmed findings and unresolved questions.
- Actions already taken.
- Evidence locations and collection limitations.

## 7. Closure Guidance

Close as benign only when the available evidence supports a legitimate explanation.

For phishing, document the indicators that support the verdict and distinguish the email's malicious nature from any unconfirmed recipient impact.

If recipient interaction, delivery scope or destination behavior is unknown, state that explicitly.

Do not treat missing reputation results as proof that an indicator is clean.

## 8. Closure Note Template

**Source:**  
**Collection timestamp and timezone:**  
**Sender:**  
**Recipient or affected mailbox:**  
**Subject:**  
**Message-ID:**  

**Header findings:**  
**SPF / DKIM / DMARC:**  
**Content findings:**  
**URL findings:**  
**Attachment findings:**  
**Recipient impact:**  

**Verdict:**  
**Severity:**  
**Confidence:**  
**Evidence preserved:**  
**Limitations:**  
**Escalation or closure reason:**  

## 9. Case Reference

See [CASE-004 — Email Authenticity and Phishing Investigation](../cases/CASE-004-phishing/README.md).

That case contains two separate investigations:
- An authentic Google security notification reviewed in its account context.
- A public phishing sample impersonating a Brazilian traffic authority.

The two findings have separate evidence, assessments and dispositions.

## 10. Metadata

- Playbook ID: PB-004
- Category: Email security investigation
- Intended audience: SOC L1
- Status: Portfolio playbook

# PB-004: Phishing Email Triage

| Field | Value |
|---|---|
| Playbook ID | PB-004 |
| Version | 1.1 |
| Status | Final |
| Related Case | CASE-004 |
| Category | Email security investigation |
| Intended Audience | SOC L1 |
| Owner | SOC-Casebook |
| Last Updated | 2 December 2026 |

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

### Step 1 — Preserve the Original Email

- Retain the original message in an approved evidence location.
- Record its source and collection timestamp.
- Calculate a cryptographic hash where supported.
- Preserve relevant headers and message metadata.
- Work from a separate analysis copy when possible.
- Document any sanitization or transformation applied to a derivative.

Do not overwrite the original evidence with an edited or sanitized copy.

Protect personal information, internal email addresses and sensitive message content when preparing public portfolio material.

### Step 2 — Review Sender and Header Information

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
- Whether the sender domain is syntactically unusual or lacks an expected public suffix.

A display name alone is not reliable proof of sender identity.

**Important indicator — sender domain without a TLD:**

A sender address using an unusual domain without an expected public top-level domain can be suspicious, particularly when it claims to represent a well-known organization.

Record the exact sender address and domain. Do not automatically classify every domain without a familiar suffix as malicious; consider the sending environment and available evidence.

### Step 3 — Assess Email Authentication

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

Do not trust authentication results copied into an email body or supplied by an untrusted source. Prefer results added by the organization's trusted receiving mail infrastructure.

### Step 4 — Review Message Content

Look for:

- Urgent deadlines or threats.
- Account-security or password-reset lures.
- Payment, invoice or delivery requests.
- Legal, government or authority impersonation.
- Requests for credentials or sensitive information.
- Unexpected instructions to open links or attachments.
- Mismatches between the claimed organization and sender identity.

Separate directly observed content from assumptions about the sender's intent.

### Step 5 — Review URLs Safely

- Extract URLs from the message without opening them.
- Record the original URL in protected evidence.
- Defang URLs in reports and shared documentation.
- Identify the actual hostname separately from displayed link text.
- Check for misleading subdomains, URL user-information fields and unusual hostnames.
- Record redirects or destination behavior only if they were established through an approved analysis process.

Do not visit suspicious destinations from a normal workstation or interact with them using personal accounts.

Review these CASE-004 indicators carefully:

**1. Link and sender-domain mismatch**

A link may use a domain unrelated to the visible sender or claimed organization. Compare the actual URL hostname with the sender domain and claimed brand.

A mismatch is an indicator requiring investigation, not automatic proof of phishing.

**2. IP-literal HELO/EHLO**

An SMTP server may identify itself using an IP address in its HELO/EHLO greeting rather than a normal hostname.

Record the observed greeting and compare it with the connecting host and other mail-header evidence. An IP-literal greeting can be suspicious in context, but it is not independently conclusive.

**3. URL user-information trick**

Some URLs contain a user-information section before the `@` character. This can make a malicious hostname appear to belong to a trusted organization.

Always identify the actual hostname according to URL structure. Do not rely on the displayed text or the first recognizable domain string.

**4. Cloud-hosted links**

Phishing links may use cloud hosting platforms or application deployment services.

Record the complete hostname, relevant path and observed hosting context. A legitimate cloud provider can host both benign and malicious content, so cloud hosting alone does not establish a phishing verdict.

Do not visit suspicious destinations directly to confirm their behavior. Use approved analysis procedures and tools.

### Step 6 — Review Attachments Safely

- Record attachment names, file types and sizes.
- Preserve hashes where available.
- Review available metadata using approved tools.
- Do not open or execute suspicious attachments during initial triage.
- Escalate files requiring controlled malware analysis to the appropriate team.

The presence of an attachment does not prove that it was opened or executed.

### Step 7 — Determine Recipient Impact

For real organizational incidents, establish:

- Which mailboxes received the message.
- Whether similar messages were delivered to other recipients.
- Whether the message was reported, quarantined or forwarded.
- Whether recipients interacted with a link or attachment, if telemetry is available.
- Whether credentials or sensitive information may have been submitted.
- Whether endpoint or identity alerts correlate with the email.

Do not assume recipient interaction or account compromise without supporting evidence.

### Step 8 — Verify Account-Security Alerts Independently

For emails claiming that an account has a security problem, suspicious sign-in, password reset or unusual activity:

- Do not use the email's links or buttons to verify the alert.
- Navigate independently to the organization's known official website or open its official application.
- Sign in through the normal trusted route.
- Review the account's security activity and notifications directly.
- Compare the account-side information with the email's claims.
- Report suspicious messages through the organization's approved reporting process.

An authentic security notification can still contain information that needs independent verification. The email itself should not be treated as the trusted route to the account.

This approach was demonstrated in CASE-004 Part A: the security alert was assessed in its account context rather than by following links contained in the message.

### False Positive: Legitimate Security Notification Resembling Phishing

A genuine account-security notification may contain urgent wording, unfamiliar sign-in details or security links that resemble a phishing message. Do not classify it as phishing solely because it uses urgent language or asks the recipient to review account activity.

- Validate the sender address and sending domain against the organization's known notification channels.
- Review available SPF, DKIM and DMARC results as supporting evidence; authentication passes alone do not prove that a message is safe.
- Check whether the notification is consistent with the account's security activity by navigating independently to the official website or application.
- Do not follow links or open attachments merely to verify the notification.
- If the evidence remains inconsistent or incomplete, retain a suspicious or inconclusive assessment and escalate as appropriate.

CASE-004 Part A demonstrates this distinction: the Google security notification was reviewed in its account context and was not treated as phishing merely because it was a security alert.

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

## 5. Response and Containment

When phishing is confirmed or sufficiently supported, follow the organization's incident-response process and assigned authority.

Potential response actions include:

### 1. Search for Other Recipients

- Search the mail environment for the Message-ID, sender, subject and relevant indicators.
- Identify other mailboxes that received the same or similar message.
- Record delivery, quarantine and reporting status.
- Preserve the search scope and results.

Do not rely on the subject alone because similar phishing messages may use different subjects or message identifiers.

### 2. Quarantine the Message

- Request or perform quarantine through the approved mail-security process.
- Preserve the original message and relevant metadata.
- Record affected mailboxes and the action timestamp.
- Confirm the quarantine result where possible.

Do not destroy original evidence while carrying out containment.

### 3. Block Confirmed Malicious Indicators

Where supported by evidence and authorized:

- Submit confirmed malicious sender addresses or domains for blocking.
- Submit malicious URLs or hostnames to the appropriate security controls.
- Follow the organization's change and approval process.
- Consider the possibility of shared hosting or legitimate services before applying broad blocks.
- Record the indicator, reason, scope and action taken.

Do not block an entire cloud provider or shared service based only on one suspicious URL.

### 4. Notify Affected Users

Use the organization's approved communication process to:

- Notify users that a suspicious message was identified.
- Provide instructions not to interact with the message.
- Explain the reporting process.
- Request confirmation if they interacted with the message.
- Provide appropriate next steps if credentials or sensitive information may have been exposed.

Avoid including clickable malicious URLs in user notifications.

### 5. Report Abuse

Where appropriate, submit an abuse report to the relevant hosting provider, email provider or domain registrar using its official abuse-reporting process.

Include only the information necessary to support the report, such as:

- Relevant timestamps.
- Defanged or safely represented indicators.
- Message and header evidence.
- A concise explanation of the observed abuse.

Protect recipient information and other sensitive data.

### 6. Escalate for Account or Endpoint Impact

If a recipient interacted with a suspicious link or attachment, or may have disclosed credentials:

- Escalate to the identity or endpoint response team.
- Preserve relevant authentication, endpoint and browser telemetry.
- Follow the organization's account-protection process.
- Do not assume compromise without supporting evidence.

Record which actions were completed, requested, unavailable or outside L1 authority.

## 6. ATT&CK Mapping

The following MITRE ATT&CK Enterprise technique family is relevant to phishing investigations.

| Technique | Name | Evidence to consider |
|---|---|---|
| T1566 | Phishing | Overall phishing activity supported by the investigation |
| T1566.001 | Spearphishing Attachment | A malicious attachment delivered through a phishing message |
| T1566.002 | Spearphishing Link | A deceptive or malicious link delivered through a phishing message |
| T1566.003 | Spearphishing via Service | Phishing conducted through a third-party service, where supported by evidence |

Mapping guidance:

- Use the parent technique when the evidence supports phishing but does not establish a specific sub-technique.
- Map a sub-technique only when the delivery method is supported by evidence.
- Do not map attachment execution or credential access merely because an attachment or credential lure was present.
- Record the specific email, URL, attachment or recipient evidence supporting the mapping.
- ATT&CK mapping describes observed behavior; it does not replace the phishing verdict or severity assessment.

Technique IDs and names checked against MITRE ATT&CK Enterprise v20.1 on 1 December 2026.

## 7. Severity and Confidence

Assess severity and confidence separately.

| Assessment | Guidance |
|---|---|
| Low severity | Suspicious message with no known delivery beyond a limited scope and no evidence of interaction or impact |
| Medium severity | Confirmed phishing delivered to recipients, with interaction or impact still unknown |
| High severity | Confirmed interaction, possible credential exposure, multiple affected users or correlated security events |
| Critical / highest organizational priority | Confirmed or strongly supported account compromise, sensitive-data exposure or broader organizational impact, according to policy |
| Low confidence | Limited headers, missing authentication results or incomplete recipient and URL evidence |
| Medium confidence | Multiple indicators support the assessment, but important details remain unverified |
| High confidence | Trusted header evidence, corroborating indicators and consistent contextual evidence support the verdict |

Severity should reflect the organization's risk and impact criteria. Do not assign high severity solely because an email contains a suspicious URL.

## 8. Analysis Tools

Use approved local analysis tools to support the investigation.

### Email Analysis — `analyze_email.py`

Use the repository's `analyze_email.py` script to assist with structured email analysis.

Depending on the script's supported options, use it to help review:

- Email headers.
- Sender and recipient information.
- Authentication results.
- Message content.
- Extracted URLs and attachments.

Example invocation, from the repository root:

```bash
python3 path/to/analyze_email.py --help
```

Check the script's actual location and supported arguments before running it. Do not assume that automated output is a final phishing verdict.

Preserve the original message and analyze a working copy where possible.

### IOC Enrichment — `ioc_enricher.py`

The repository IOC enrichment tool is:

`automation/ioc_enrichment/ioc_enricher.py`

Example:

```bash
python3 automation/ioc_enrichment/ioc_enricher.py iocs.txt
```

Use it to support investigation of extracted indicators where appropriate.

Important limitations:

- Confirm that indicators are correctly extracted and normalized before enrichment.
- Reputation results are supporting evidence, not proof.
- A missing reputation result does not mean an indicator is safe.
- Do not submit confidential or personal indicators to external services without authorization.
- Protect API keys and follow organizational data-handling requirements.

## 9. Evidence to Preserve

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
- Quarantine, blocking, notification and abuse-report actions, where applicable.

Keep sensitive originals in approved storage. Do not publish private messages or personal information in a public portfolio.

## 10. Escalation and L2 Handoff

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

## 11. Closure Guidance

Close as benign only when the available evidence supports a legitimate explanation.

For phishing, document the indicators that support the verdict and distinguish the email's malicious nature from any unconfirmed recipient impact.

If recipient interaction, delivery scope or destination behavior is unknown, state that explicitly.

Do not treat missing reputation results as proof that an indicator is clean.

Record any response actions, including recipient searches, quarantine, blocking, user notification and abuse reporting, with their status and timestamps.

## 12. Closure Note Template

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
**ATT&CK mapping:**
**Evidence preserved:**
**Response actions:**
**Limitations:**
**Escalation or closure reason:**

## 13. Case Reference

See [CASE-004 — Email Authenticity and Phishing Investigation](../cases/CASE-004-phishing/README.md).

That case contains two separate investigations:

- An authentic Google security notification reviewed in its account context.
- A public phishing sample impersonating a Brazilian traffic authority.

The two findings have separate evidence, assessments and dispositions.

Lessons from CASE-004 include:

- A genuine security notification should be verified through the account's official route, not through links in the email.
- SPF, DKIM and DMARC results must be interpreted using trusted receiving-system evidence.
- A sender domain without an expected TLD can be a useful indicator for further investigation.
- The visible sender domain and actual URL hostname may differ.
- An IP-literal HELO/EHLO greeting can provide additional mail-routing context.
- URL user-information fields can make a misleading URL appear trustworthy.
- Cloud-hosted links require contextual assessment and are not automatically malicious.
- Email verdict, severity, confidence and recipient impact must remain separate assessments.

## 14. Metadata and Changelog

| Version | Date | Change |
|---|---|---|
| 1.0 | 1 December 2026 | Initial release |
| 1.1 | 2 December 2026 | Added standardized metadata, CASE-004 indicators, independent account-security alert verification, response actions, ATT&CK T1566 mappings, and analysis-tool references. |

**Status:** Final

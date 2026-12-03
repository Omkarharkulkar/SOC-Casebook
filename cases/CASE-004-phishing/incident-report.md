# CASE-004 — Email Authenticity and Phishing Investigation

**Analyst:** Omkar Harkulkar
**Status:** Completed
**Scope:** Google security notification assessment and public phishing sample triage
**Overall assessment:** Two separate email investigations with different outcomes. Part A is an authentic Google security notification assessed as Informational. Part B is a high-confidence phishing sample assessed as Medium severity for potential production impact.

## 1. Executive Summary

CASE-004 contains two separate investigations:

- **Part A — Google security notification:** Email headers, provider-reported authentication results, routing information, MIME structure and link destinations strongly support that the message was an authentic Google security notification. The account holder subsequently recognized the reported Microsoft apps and services authorization. This recognition is user-reported context, not independent forensic verification. Severity: Informational.
- **Part B — Public phishing sample:** An offline analysis of a Phishing Pot sample identified government/traffic authority impersonation, a fabricated traffic-violation notice, urgency and a deceptive link. The combined evidence supports a high-confidence phishing classification. Severity: Medium, reflecting potential impact if delivered to a production user. No recipient interaction or compromise was established.

The two parts are separate scenarios. The legitimate Google notification is not connected to the phishing sample.

## 2. Scope and Method

### Part A

The original Google security notification was accessed through Gmail's message details / Show original view and reviewed offline.

The examination covered:
- Sender and routing headers.
- Provider-reported SPF, DKIM and DMARC results.
- Message and receiving timestamps.
- MIME structure and decoded content.
- Link destinations and remote-image references.

No links were visited, remote content loaded, attachments executed or reputation lookups performed.

### Part B

A public email sample was retrieved from the Phishing Pot dataset and analyzed offline using Python's email parsing libraries and the CASE-004 analysis script.

The examination covered:
- Sender information and email authentication.
- SMTP routing headers and timestamps.
- Message content and social-engineering techniques.
- URL structure and actual destination hostname.
- Passive enrichment records.

No links were visited and no attachments were executed. The destination's page content, redirects and functionality remain unverified.

## 3. Evidence Register

| Evidence ID | Description | Repository path / location |
|---|---|---|
| E-004-A-01 | Original Google security alert | Private: `~/case004-private/Security alert.eml` |
| E-004-A-02 | Sanitized Google security alert derivative | `evidence/control-google-security-alert-sanitized.eml` |
| E-004-A-03 | Part A email header analysis | `analysis/header-analysis.csv` |
| E-004-A-04 | Part A indicator inventory | `analysis/indicator-inventory.csv` |
| E-004-B-01 | Original Phishing Pot email sample | Retained outside the repository; see `evidence/part-b/README.md` |
| E-004-B-02 | Structured Part B analysis output | `analysis/part-b-analysis.json` |
| E-004-B-03 | Defanged Part B indicator inventory | `analysis/part-b-indicators.csv` |
| E-004-B-04 | Offline email analyzer | `analysis/analyze_email.py` |
| E-004-B-05 | Dataset source and pinned commit documentation | `evidence/part-b/README.md` |
| E-004-B-06 | Passive enrichment results | `analysis/enrichment-results.csv` |
| E-004-B-07 | Analyzer unit tests | `analysis/tests/test_analyze_email.py` |

### Evidence integrity

**Part A original email**

SHA-256: `3a8c614c597672a40f17f7c64f7849f88fbe01261fc8b50c13ab297075983ddb`

**Part A sanitized derivative**

SHA-256: `fffb1e5b7834d8aff0cd92348354dc7d4906657259afa8dca9a87e52fb1b8868`

The original email is retained privately. Only the sanitized derivative is published. The derivative was modified and reserialized; its DKIM signature must not be treated as independently verified.

**Part B original sample**

SHA-256: `69feb34529b2ea44d90d1b3592935c32e22e968f36829e5f322281641c69450a`

The original sample is retained outside the repository and is not redistributed here.

## 4. Part A — Google Security Notification

### 4.1 Scenario

A Google Account security notification reported that Microsoft apps and services had been granted access to some Google Account data.

The investigation assessed whether the notification was authentic and whether the reported authorization was recognized.

### 4.2 Timeline

| Time | Event |
|---|---|
| 19 November 2026, 05:58:50 UTC | Date header recorded on the Google security notification. |
| Approximately 19 November 2026, 05:58:51 UTC | Receiving timestamp recorded by Gmail. |
| 19 November 2026, 13:11:59 IST | Account holder reviewed Google Account third-party connections and recent security activity. |
| 19 November 2026 | Authorization date recorded during the account holder's review. |

The exact local export timestamp was not recorded.

### 4.3 Email authentication and sender review

The receiving Gmail infrastructure reported:

| Mechanism | Result |
|---|---|
| SPF | PASS |
| DKIM | PASS — `d=accounts.google.com` |
| DMARC | PASS — policy `p=REJECT` |

The DKIM signing domain aligned with the From domain. The reported sending infrastructure and receiving timestamps were consistent with Google mail delivery.

Observed sender details:

- From: `no-reply@accounts.google.com`
- Return-Path domain: `gaia.bounces.google.com`
- Message-ID domain: `notifications.google.com`
- Reply-To: Absent
- Sending host: `mail-sor-f73.google.com`
- Receiving host: `mx.google.com`

The message contained no attachment, alternate Reply-To address, payment request or credential-entry form.

### 4.4 Content and link review

The message reported that Microsoft apps and services had been allowed access to Google Account data.

Observed link hosts:
- `accounts.google.com`
- `myaccount.google.com`

The original nested `continue=` destinations were checked before sanitization and pointed to Google account domains. The sanitized derivative does not retain the original URL paths or parameters.

Observed remote-image hosts:
- `www.gstatic.com`
- `lh3.googleusercontent.com`

No links or remote images were accessed during the investigation.

### 4.5 Stage 1 conclusion — Email-only assessment

**Assessment:** Authentic Google security notification — High confidence.

The sender information, provider-reported authentication results, routing information and observed Google destinations strongly support the authenticity of the notification.

The email alone could not establish whether the reported authorization was legitimate.

### 4.6 Stage 2 conclusion — Retrospective account review

On 19 November 2026 at 13:11:59 IST, the account holder reviewed Google Account third-party connections and recent security activity.

The Microsoft apps and services authorization was recognized by the account holder as legitimate. The authorization date recorded during this review was 19 November 2026.

This is user-reported context, not independent forensic verification. No independent account audit, provider-side access log or forensic screenshot was available.

**Assessment:** The reported authorization was recognized by the account holder. No evidence of unauthorized access was identified during this review.

### 4.7 Part A disposition

| Field | Assessment |
|---|---|
| Email authenticity | Authentic Google notification — High confidence |
| Underlying authorization | Recognized by the account holder |
| Severity | Informational |
| Escalation | Not required based on available evidence |

A passing authentication result alone does not prove that an account action was authorized.

The assessment would change if evidence showed authentication failures or misalignment, a lookalike sender, an unexpected external Reply-To address, deceptive destinations, an unexpected attachment, an unrecognized authorization or account activity inconsistent with the account holder's activity.

## 5. Part B — Public Phishing Sample

### 5.1 Source and sample details

The sample was selected from the public Phishing Pot dataset.

- Repository: `https://github.com/rf-peixoto/phishing_pot`
- Dataset commit: `78be141545ed9e56eefb857808ac78e83eb81b81`
- Sample: `email/sample-1000.eml`
- Email date: 21 September 2026, 06:43:52 UTC
- Dataset recipient: `phishing@pot`
- Original SHA-256: `69feb34529b2ea44d90d1b3592935c32e22e968f36829e5f322281641c69450a`

The sample was analyzed offline. The original email is retained outside this repository.

### 5.2 Email summary and social engineering

The message impersonates a Brazilian traffic authority and claims that the recipient has an unresolved traffic violation associated with their driver's licence (CNH).

It claims that suspension proceedings have started and lists consequences including licence suspension, a required course, vehicle-related penalties and renewal restrictions.

The recipient is urged to regularize the alleged violation before a stated deadline using an embedded link.

Pressure tactics include:
- An urgent subject line.
- An alleged active licence suspension.
- Threats of legal and administrative consequences.
- Possible vehicle-related penalties.
- A deadline for resolution.
- A direct link presented as the way to resolve the issue.

The message attempts to make the recipient act quickly rather than independently verify the alleged notice.

The Brazil-specific language and government theme, combined with the dataset honeypot recipient, are consistent with broad phishing distribution. Mass-mailing is an inference; campaign targeting was not established.

### 5.3 Sender analysis

- Display name: `Detran - Aviso Urgente`
- From: `detran@sistemadeinfracao373552`
- Reply-To: Not present
- Return-Path: `detran@sistemadeinfracao373552`

The sender uses a single-label domain without a conventional public DNS suffix or registrable public domain. It does not establish a legitimate relationship with the claimed government authority.

SPF and DMARC rely on domain-based DNS policy records. For this single-label sender name, public SPF and DMARC records are not expected; the recorded `none` results are consistent with that. DKIM was also absent and the message was unsigned.

These results provide no authentication assurance for the claimed sender, but they do not independently prove maliciousness. The impersonation, deceptive link and threat-based content provide stronger contextual evidence.

### 5.4 Email authentication

| Mechanism | Recorded result |
|---|---|
| SPF | None |
| DKIM | None — message unsigned |
| DMARC | None — action none |

DMARC enforcement was not recorded. The message was delivered despite the absence of authentication results.

### 5.5 SMTP routing and timeline

The recorded Received headers show the message entering Microsoft's mail protection infrastructure and passing through Microsoft mail servers.

| Time (UTC) | Event |
|---|---|
| 06:43:52 | Message date and initial connecting-IP hop recorded |
| 06:43:52 | Received by Microsoft protection infrastructure |
| 06:43:53 | Passed through Microsoft mail server |
| 06:43:55 | Subsequent Microsoft HTTPS transport hop |

Approximately three seconds elapsed between the first recorded hop and the last Received timestamp.

The connecting IP recorded by Microsoft's edge was `45[.]32[.]75[.]31`.

The initial HELO/EHLO value was `[127.0.1.1]`. This is a claimed greeting value, not a verified sending hostname. The observed connecting IP is the stronger network evidence.

The routing headers document delivery through Microsoft's infrastructure. They do not independently establish the sender's identity.

### 5.6 Link analysis

Visible link text:

`REGULARIZAR SITUAÇÃO DA CNH`

The URL contains user-information text resembling Hotmail. This is not the actual hostname.

Actual hostname (defanged):

`dete1-489991573399[.]southamerica-east1[.]run[.]app`

The hostname uses the `run.app` cloud-hosted service namespace. It is not an established official traffic-authority domain.

The offline analyzer recorded:
- `userinfo_present: true`
- `userinfo_contains_hotmail: true`
- `userinfo_redacted: [redacted]`

The original user-information text is not reproduced in the published analysis.

User-information formatting can make a URL appear associated with a familiar service while the actual hostname is different. This is a phishing indicator.

The destination was not visited. Its page content, redirects and functionality remain unverified.

### 5.7 Passive enrichment

The original enrichment records are dated 20 November 2026. A follow-up registry and reverse-DNS check was performed on 3 December 2026 and is recorded separately in `analysis/enrichment-results.csv`.

| Indicator | Result | Assessment |
|---|---|---|
| Connecting IP `45[.]32[.]75[.]31` — registry | ARIN RDAP identifies `VULTR-ARIN` / Vultr.com as the registered network contact for `45.32.74.0/23` | Hosting provider identified; operator not established |
| Connecting IP `45[.]32[.]75[.]31` — origin ASN | No origin ASN returned in the ARIN RDAP response | Unconfirmed |
| Connecting IP `45[.]32[.]75[.]31` — reverse DNS | PTR: `45.32.75.31.vultrusercontent.com` | Resolves to a Vultr hostname; does not identify the operator |
| Exact destination hostname | No exact-match reputation result confirmed | Unknown |
| Related Cloud Run hostnames | Reports describe phishing activity on similar hostnames sharing the numeric identifier and region | Context only; not the exact hostname |
| Attribution | No operator attribution established | Not established |

The shared numeric component is consistent with the project-number portion of Google's default Cloud Run hostname format. This is an infrastructure pivot only; it does not establish common ownership, operator identity or malicious activity on the exact hostname.

Reports for other hostnames are context only and are not transferred to this indicator.

No new scans were submitted and the URL was not visited. A missing reputation record is treated as unknown, not clean.

**Enrichment documentation limitation:** The original 20 November IP row records a generic “Passive public search” source and does not preserve the exact query or a verifiable source. The 3 December follow-up records the ARIN RDAP source and the reverse-DNS command. The origin ASN remains unconfirmed because the ARIN RDAP response did not return one. The related-hostname rows record third-party URLs, but those results apply to different hostnames, not the exact destination.

### IOC Normalization

Two indicators were processed using the SOC-Casebook IOC enrichment utility on 3 December 2026. Both indicators were successfully normalized and saved in `analysis/ioc-normalization-2026-12-03.json`.

Live VirusTotal reputation lookups were not performed because an API key was unavailable. The results therefore do not establish the reputation or safety of either indicator.

### 5.8 Indicators

Defanged indicators are maintained in `analysis/part-b-indicators.csv`.

They include:
- Sender address: `detran@sistemadeinfracao373552`
- Sender domain: `sistemadeinfracao373552`
- Connecting IP: `45[.]32[.]75[.]31`
- Destination hostname: `dete1-489991573399[.]southamerica-east1[.]run[.]app`

These are observable indicators and should be evaluated in context. They are not independently proof of compromise.

### 5.9 Impact assessment

- No victim interaction was established.
- No credential submission was established.
- No account compromise was established.
- No attachment delivery was identified.
- No successful redirect or destination-page behavior was observed.

The sample demonstrates a phishing attempt. Actual impact remains unknown.

### 5.10 Severity and escalation

**Severity: Medium — potential production impact**
**Confidence: High**

The severity reflects the potential impact if delivered to a production user, considering the government impersonation, threat-based lure and deceptive link.

In a production SOC, this would warrant email hunting and recipient-impact assessment. The honeypot sample itself does not establish an affected user or successful compromise.

### 5.11 MITRE ATT&CK mapping

- **T1566 — Phishing** (parent technique)
- **T1566.002 — Spearphishing Link** (closest link-based sub-technique)

The link-based delivery behavior is consistent with T1566.002. However, targeting of a specific individual, organization or industry was not established; the sub-technique mapping is contextual rather than a claim of confirmed spearphishing targeting.

Mapping reference recorded in the original analysis: MITRE ATT&CK version 20.

### 5.12 Recommended L1 response

If this email appeared in a production environment:

1. Search mailboxes for the sender, subject and destination hostname.
2. Identify recipients and determine whether anyone interacted with the link.
3. Block or quarantine matching messages and relevant indicators according to organizational policy.
4. Search DNS and proxy logs for destination access.
5. Review browser and endpoint telemetry for affected recipients.
6. Escalate any confirmed credential submission or suspicious activity for incident response.
7. Report the hosting abuse using the appropriate provider channel, with preserved evidence.

### 5.13 Detection improvements

Possible defensive detections include:

- Alert on messages claiming government or traffic authority identity while using an unrelated sender domain.
- Flag urgent legal, licence or payment threats paired with external links.
- Detect URL user-information formatting that disguises the actual hostname.
- Identify links to newly observed or unusual cloud-hosted hostnames.
- Correlate email sender, URL and DNS/proxy activity.

These are suggested detection opportunities, not tested production rules.

### 5.14 What would change the verdict?

The phishing assessment would be strengthened by independently confirming malicious destination behavior, credential harvesting or matching reports for the exact hostname.

The assessment would be weakened if independently verified evidence established that the message and destination were authorized communications from the claimed authority.

## 6. Overall Impact and Disposition

The two investigations have separate outcomes:

| Investigation | Verdict | Severity | Confidence | Disposition |
|---|---|---|---|---|
| Part A — Google security notification | Authentic Google notification; reported authorization recognized by account holder | Informational | High for email authenticity | No escalation based on available evidence |
| Part B — Public phishing sample | Phishing attempt — government/traffic authority impersonation | Medium | High | Would warrant production email hunting and recipient-impact assessment |

No successful compromise was established in either investigation.

Part A does not establish that the account was never compromised. Part B does not establish recipient interaction, credential submission, account compromise or successful destination behavior.

## 7. Detection and Investigation Improvements

The following improvements are relevant to future SOC triage:

1. Preserve original email evidence separately from sanitized derivatives and record hashes for both.
2. Record the source and trust level of authentication results; do not treat authentication as proof that the underlying activity was authorized.
3. Parse URLs into user-information, hostname, path and query components so that a familiar-looking string cannot obscure the actual destination.
4. Record exact enrichment sources, lookup dates and queries. Treat missing results as unknown rather than clean.
5. Correlate sender, URL, DNS/proxy and endpoint telemetry before assessing recipient impact.
6. Keep observed facts, user-reported context and analyst inference clearly separated in incident notes.

The detection ideas in Part B are recommendations only; no production detection rules were implemented or tested as part of this case.

## 8. Limitations

### Part A

- The investigation examined one email and the account holder's subsequent recognition of the reported authorization.
- The exact local export timestamp was not recorded.
- Earlier Received headers may be forged; the receiving-provider-added hop is the strongest routing evidence.
- The sanitized derivative was modified and reserialized, so its DKIM signature cannot be independently verified.
- No independent account audit, provider-side access log or forensic screenshot was available.
- The absence of identified unauthorized activity in this review does not prove that the account was never compromised.

### Part B

- The destination was not visited.
- No independent exact-hostname reputation match was confirmed.
- ARIN RDAP identifies Vultr.com as the registered network contact for the connecting IP's range; reverse DNS resolves to a Vultr hostname. The origin ASN and infrastructure operator remain unconfirmed.
- No campaign attribution was established.
- No recipient interaction or compromise was established.
- The dataset is not statistically representative of all phishing emails.
- Related-hostname reputation reports do not establish malicious activity on the exact destination.

## 9. Conclusion

Part A was assessed as an authentic Google security notification with high confidence. The account holder recognized the reported Microsoft apps and services authorization, but that recognition is user-reported context rather than independent forensic verification. The case was closed as Informational with no escalation based on the available evidence.

Part B was assessed as a high-confidence phishing attempt impersonating a Brazilian traffic authority. The fabricated traffic violation, licence suspension threats, urgency and deceptive URL support the classification. Its Medium severity reflects potential production impact, not an established victim or compromise.

The investigations demonstrate the importance of separating email authenticity, underlying account activity, phishing classification and actual victim impact.

## 10. References and Related Playbook

- Phishing Pot public dataset: `https://github.com/rf-peixoto/phishing_pot`
- Phishing Pot pinned dataset commit: `78be141545ed9e56eefb857808ac78e83eb81b81`
- Phishing Pot dataset licence information: CC BY-NC 4.0, as recorded in `evidence/part-b/README.md`.
- MITRE ATT&CK: T1566 and T1566.002, version 20 as recorded in the Part B analysis.
- Analysis tools: Python 3 standard library, local command-line inspection and SHA-256.
- Related playbook: [`playbooks/PB-004-phishing-triage.md`](../../playbooks/PB-004-phishing-triage.md)

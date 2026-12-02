# Data Sources and Licensing

This document records the provenance, attribution and known usage terms for external datasets and evidence used in SOC-Casebook.

It distinguishes third-party datasets from locally collected evidence and synthetic training material. The presence of a publicly accessible dataset does not automatically grant permission to redistribute its original files.

## External datasets

### CASE-001 — SSH honeypot dataset

- **Dataset:** A 6-Month Dataset of SSH Botnet Interactions and Command Payloads
- **Authors:** Viktor Boiko and Oleksandr Niiakyi
- **Publisher:** Zenodo
- **Record:** 19731615
- **Licence:** Creative Commons Attribution 4.0 International (CC BY 4.0).
- **Use:** Public dataset reviewed using read-only Python analysis scripts.
- **Repository handling:** Original archive and extracted CSV are retained locally and excluded from Git.
- **Attribution:** Credit the dataset authors and link to Zenodo record 19731615.

### CASE-002 — Windows Sysmon sample

- **Dataset:** EVTX-ATTACK-SAMPLES
- **Repository:** `sbousseaden/EVTX-ATTACK-SAMPLES`
- **Sample:** `Execution/exec_sysmon_1_ftp.evtx`
- **Pinned revision:** `4ceed2f4706daf601c212a8f91c113dd85349a2c`
- **Repository licence:** GNU General Public License version 3 (GPL-3.0), as identified by the upstream repository.
- **Sample-specific terms:** A separate licence for the individual EVTX sample has not been established.
- **Use:** Sample analysed locally using Hayabusa.
- **Repository handling:** Original EVTX file is not redistributed in this repository.
- **Attribution:** Credit the upstream EVTX-ATTACK-SAMPLES project and identify the sample path and pinned revision.
- **Caution:** Do not assume that the repository-level licence conclusively resolves all sample-level redistribution questions.

### CASE-004 — Phishing email sample

- **Dataset:** Phishing Pot
- **Repository:** `rf-peixoto/phishing_pot`
- **Pinned revision:** `78be141545ed9e56eefb857808ac78e83eb81b81`
- **Licence stated in dataset documentation:** Creative Commons Attribution-NonCommercial 4.0 International (CC BY-NC 4.0).
- **Use:** One public sample analysed offline using Python email-parsing libraries.
- **Repository handling:** Original email sample is excluded from this repository.
- **Attribution:** Credit Phishing Pot and its maintainer as specified by the dataset documentation.
- **Privacy:** Avoid unnecessary republication of personal information contained in real-world email samples.
- **Caution:** The dataset card identifies CC BY-NC 4.0, but its documentation also notes that the repository's top-level licence should match. The sample is not redistributed here.

### CASE-005 — Network traffic dataset

- **Dataset:** NM-SAMPLE-002 — Multi-Behavior Scenario
- **Publisher:** NetMetria / Metria Data Systems, LLC
- **Source:** NetMetria sample datasets
- **Licence:** No standard open-source or Creative Commons licence has been established.
- **Publisher's stated use:** Technical evaluation, defensive-security research, detection engineering, training and testing.
- **Redistribution:** The publisher states that publication of the samples does not grant rights to repackage or commercially redistribute them as a separate dataset product.
- **Use:** PCAP analysed locally using Wireshark and TShark.
- **Repository handling:** Original PCAP is retained privately and is not redistributed.
- **Attribution:** Credit NetMetria / Metria Data Systems, LLC.
- **Integrity note:** The local PCAP matches the publisher-provided checksum file, but a different SHA-256 is displayed on the dataset webpage. This discrepancy remains unresolved and is documented in the case source register.

### CASE-006 — Web server compromise dataset

- **Dataset:** Splunk Boss of the SOC (BOTS) version 1
- **Publisher:** Splunk
- **Source:** BOTS v1 CSV-by-sourcetype exports
- **Licence:** CC0 1.0 Public Domain Dedication, as identified in the BOTS v1 published materials.
- **Use:** Selected IIS, Stream HTTP and Sysmon CSV exports analysed locally.
- **Repository handling:** Original compressed exports are retained privately and are not redistributed.
- **Attribution:** Credit Splunk and the BOTS v1 project.
- **Scope:** This case uses selected exported telemetry, not a deployed Splunk environment.

### SUPP-001 — Synthetic Windows event dataset

- **Dataset:** Windows Security, System and AD Event Log Test Set
- **Publisher:** DatabaseSample
- **Licence:** CC0 1.0 Public Domain Dedication, as stated on the publisher's dataset page.
- **Use:** Synthetic Windows event records reviewed for defensive SOC training.
- **Repository handling:** Source CSV files and their original checksums are retained in the supplementary evidence directory.
- **Data characteristics:** The publisher describes the records as generated synthetic data, not collected from a live domain.
- **Attribution:** Identify DatabaseSample and the dataset title.

## Locally collected evidence

The following evidence was collected in the author's own lab or system environment. It is not a third-party public dataset.

| Case | Evidence | Provenance |
|---|---|---|
| CASE-001 Part A | Ubuntu SSH authentication and service logs | Locally collected from the author's Ubuntu lab VM |
| CASE-002 Part A | Windows Security Event ID 4688 records | Locally collected from the author's Windows PC |
| CASE-003 | Windows administrative activity logs | Locally collected from a Windows system |
| CASE-004 Part A | Google security notification email | Original email privately received by the author; sanitized evidence derivative prepared by the project maintainer. Original message content remains third-party material. |
| CASE-005 Part A | Controlled network baseline PCAP | Locally generated during a controlled network baseline exercise |

Private source material is handled separately from public repository evidence. Sanitized or derived evidence does not imply that the original private source has been made public.

## Synthetic training material

### SUPP-002 — Synthetic phishing tutorial

- Contains two fictional `.eml` training examples.
- The files were not authored by the project maintainer.
- Original source and applicable licence are currently unknown.
- The files are retained for reference only; no ownership or redistribution rights are claimed.
- They are not covered by the repository's MIT licence.
- Their provenance and permitted use remain unresolved.

## Repository licensing

The repository's root `LICENSE` applies to original project material to the extent that the author holds the relevant rights.

It does not automatically replace or override the licences, terms or restrictions applicable to third-party datasets, software, detection rules or other external material.

Refer to each case's evidence README and source register for detailed acquisition information, pinned revisions, checksums and local storage locations.

## Handling principles

- Preserve attribution and source provenance.
- Record dataset revisions or commits where available.
- Verify downloaded files using publisher checksums or locally recorded hashes.
- Keep private originals and excluded source datasets outside the public repository where documented.
- Do not redistribute third-party datasets merely because they are publicly downloadable.
- Treat unknown or ambiguous licensing as unresolved until the publisher or rights holder clarifies it.
- Keep synthetic training data clearly distinguished from real-world evidence.

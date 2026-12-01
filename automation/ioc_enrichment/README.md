# IOC Enrichment

A Python tool for normalizing and enriching common indicators of compromise.

## Supported indicators
- IPv4 and IPv6 addresses
- Domains
- HTTP and HTTPS URLs
- MD5, SHA1 and SHA256 hashes

## Requirements
- Python 3.12+
- VirusTotal API key for live enrichment

## Usage
Set VIRUSTOTAL_API_KEY in your local environment, then run:

    python3 automation/ioc_enrichment/ioc_enricher.py iocs.txt

The default JSON output is ioc-enrichment.json.

Without an API key, the tool validates and normalizes indicators without live requests.

## Privacy
Do not submit confidential or internal indicators to third-party services unless authorized. Enrichment results are external reputation signals and require analyst validation.

## Tests
    python3 -m unittest discover -s tests -v

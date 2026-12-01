# Evidence Integrity Verifier

## Overview

A Python utility that verifies the integrity of collected evidence files by comparing their calculated SHA-256 hashes against a JSON manifest.

Designed to support evidence handling and integrity checks during SOC investigations.

## Features

- Calculates SHA-256 hashes using Python's standard library.
- Compares actual hashes against recorded manifest hashes.
- Reports `MATCH`, `MISMATCH`, or `MISSING`.
- Processes multiple evidence files.
- Handles invalid manifest entries.
- Reads evidence files without modifying them.
- Provides a command-line interface.
- Returns distinct exit codes for verification results.

## Manifest Format

Create a JSON manifest containing file paths and their recorded SHA-256 hashes.

```json
{
    "files": [
        {
            "path": "evidence/sample.txt",
            "sha256": "REPLACE_WITH_64_CHARACTER_SHA256_HASH"
        }
    ]
}
```

Paths are resolved relative to the manifest's directory.

## Command-Line Usage

```bash
python3 -m automation.evidence_integrity.verifier manifest.json
```

Example output:

```text
[MATCH] evidence/sample.txt

Verification summary:
Total files: 1
MATCH: 1
MISMATCH: 0
MISSING: 0
```

## Verification Status

| Status | Meaning |
|---|---|
| MATCH | Calculated hash matches the recorded hash. |
| MISMATCH | Calculated hash differs from the recorded hash. |
| MISSING | Evidence file does not exist at the specified path. |

## Exit Codes

| Code | Meaning |
|---|---|
| 0 | All evidence files match. |
| 1 | Manifest or file processing error. |
| 2 | At least one file is missing or has a hash mismatch. |

## Testing

Run the complete project test suite:

```bash
python3 -m unittest discover -s tests -v
```

## Limitations

- A matching hash confirms that file content matches the recorded hash; it does not establish authenticity or prove who collected the evidence.
- The manifest itself must be protected and its origin trusted.
- File paths should be reviewed before verification.
- The tool does not modify evidence files.
- Analyst review remains necessary for evidence handling and documentation.

import argparse
import hashlib
import json
import sys
from pathlib import Path


def calculate_sha256(file_path):
    digest = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            digest.update(chunk)

    return digest.hexdigest()


def verify_manifest(manifest_path):
    manifest_path = Path(manifest_path)

    with open(manifest_path, encoding="utf-8") as file:
        manifest = json.load(file)

    if not isinstance(manifest, dict):
        raise ValueError("Manifest must be a JSON object")

    entries = manifest.get("files")

    if not isinstance(entries, list):
        raise ValueError("Manifest must contain a files list")

    results = []

    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Each manifest entry must be an object")

        file_path = entry.get("path")
        expected_hash = entry.get("sha256")

        if not isinstance(file_path, str) or not file_path.strip():
            raise ValueError("Each entry must contain a valid path")

        if not isinstance(expected_hash, str):
            raise ValueError("Each entry must contain a SHA-256 hash")

        expected_hash = expected_hash.lower()

        if (
            len(expected_hash) != 64
            or any(char not in "0123456789abcdef" for char in expected_hash)
        ):
            raise ValueError(f"Invalid SHA-256 hash for {file_path}")

        evidence_path = manifest_path.parent / file_path

        if not evidence_path.is_file():
            status = "MISSING"
            actual_hash = None
        else:
            actual_hash = calculate_sha256(evidence_path)
            status = (
                "MATCH"
                if actual_hash == expected_hash
                else "MISMATCH"
            )

        results.append({
            "path": file_path,
            "expected_sha256": expected_hash,
            "actual_sha256": actual_hash,
            "status": status
        })

    return results



def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Verify evidence files against a SHA-256 manifest."
    )
    parser.add_argument("manifest", help="Path to the JSON evidence manifest")
    args = parser.parse_args(argv)

    try:
        results = verify_manifest(args.manifest)
    except (OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    counts = {"MATCH": 0, "MISMATCH": 0, "MISSING": 0}

    for result in results:
        status = result["status"]
        counts[status] += 1
        print(f"[{status}] {result[chr(112)+chr(97)+chr(116)+chr(104)]}")

    print("\\nVerification summary:")
    print(f"Total files: {len(results)}")
    for status, count in counts.items():
        print(f"{status}: {count}")

    return 0 if counts["MISMATCH"] == 0 and counts["MISSING"] == 0 else 2


if __name__ == "__main__":
    sys.exit(main())

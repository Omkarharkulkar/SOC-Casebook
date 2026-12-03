#!/usr/bin/env python3
"""Check tracked Markdown links and common exposed credentials."""

import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]

LINK = re.compile(r"!?\[[^\]]*\]\((?:<([^>]+)>|([^\s)]+))")
SECRETS = {
    "private key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "AWS access key": r"\bAKIA[0-9A-Z]{16}\b",
    "GitHub token": r"\bgh[pousr]_[A-Za-z0-9]{30,}\b",
    "Google API key": r"\bAIza[0-9A-Za-z_-]{35}\b",
    "Slack token": r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
    "Stripe live key": r"\bsk_live_[A-Za-z0-9]{16,}\b",
}


def tracked_files():
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=ROOT, check=True, capture_output=True,
    )
    return [
        ROOT / item.decode("utf-8", errors="surrogateescape")
        for item in result.stdout.split(b"\0") if item
    ]


def read_text(path):
    try:
        return path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return None


def main():
    files = tracked_files()
    failures = []

    markdown = [p for p in files if p.suffix.lower() == ".md"]
    for source in markdown:
        content = read_text(source)
        if content is None:
            continue
        for match in LINK.finditer(content):
            target = (match.group(1) or match.group(2)).strip()
            parsed = urlsplit(target)
            if not target or parsed.scheme or parsed.netloc or not parsed.path:
                continue
            destination = (source.parent / unquote(parsed.path)).resolve()
            try:
                destination.relative_to(ROOT)
            except ValueError:
                failures.append(f"{source.relative_to(ROOT)}: link escapes repository: {target}")
                continue
            if not destination.exists():
                line = content.count("\n", 0, match.start()) + 1
                failures.append(f"{source.relative_to(ROOT)}:{line}: missing link target: {target}")

    for path in files:
        if not path.is_file():
            continue
        content = read_text(path)
        if content is None:
            continue
        for label, expression in SECRETS.items():
            for match in re.finditer(expression, content):
                line = content.count("\n", 0, match.start()) + 1
                failures.append(f"{path.relative_to(ROOT)}:{line}: possible {label}")

    if failures:
        print("Repository checks FAILED:")
        print("\n".join(failures))
        return 1

    print(f"Markdown link check passed ({len(markdown)} files).")
    print("Credential pattern check passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

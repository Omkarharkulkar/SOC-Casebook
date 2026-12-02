#!/usr/bin/env bash
set -euo pipefail

CASE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$CASE_DIR"

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

find . -type f \
  ! -path "./SHA256SUMS" \
  ! -path "./analysis/output/*" \
  ! -name ".gitkeep" \
  ! -name "*.csv.gz" \
  ! -name "*.gz" \
  ! -name "*.evtx" \
  ! -name "*.pcap" \
  ! -name "*.pcapng" \
  ! -name "*.cap" \
  ! -path "*/__pycache__/*" \
  ! -name "*.pyc" -print0 |
  LC_ALL=C sort -z |
  xargs -0 -r sha256sum > "$tmp"

mv "$tmp" SHA256SUMS
trap - EXIT
echo "Updated CASE-006 SHA256SUMS."
sha256sum -c SHA256SUMS

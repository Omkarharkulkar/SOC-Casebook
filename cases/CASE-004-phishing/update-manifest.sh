#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

find . -type f \
  ! -name 'SHA256SUMS' \
  ! -name 'update-manifest.sh' \
  ! -name '*.pyc' \
  ! -path '*/__pycache__/*' \
  ! -name '*.pcap' \
  ! -name '*.pcapng' \
  ! -name '*.cap' \
  -print0 |
  sort -z |
  xargs -0 -r sha256sum > SHA256SUMS

echo "Updated CASE-004 SHA256SUMS"

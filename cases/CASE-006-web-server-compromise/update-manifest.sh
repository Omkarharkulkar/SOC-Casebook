#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
CASE_REL="cases/CASE-006-web-server-compromise"

cd "$REPO_ROOT"

find "$CASE_REL" -type f \
  ! -name 'SHA256SUMS' \
  ! -name '*.csv.gz' \
  ! -name '*.gz' \
  ! -name '*.evtx' \
  ! -name '*.pcap' \
  ! -name '*.pcapng' \
  ! -name '*.cap' \
  -print |
  LC_ALL=C sort |
  xargs -r sha256sum > "$CASE_REL/SHA256SUMS"

sha256sum -c "$CASE_REL/SHA256SUMS"

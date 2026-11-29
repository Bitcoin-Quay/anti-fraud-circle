#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail
RPC="${AFC_SPIKE_RPC:-http://127.0.0.1:18444}"
USER="${AFC_SPIKE_RPC_USER:-afc}"
PASS="${AFC_SPIKE_RPC_PASS:-afc}"
OUT="$(cd "$(dirname "$0")" && pwd)/RESULTS.md"
{
  echo "# Priority spike"
  echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo
  if ! command -v bitcoin-cli >/dev/null; then
    echo "bitcoin-cli not installed — document manual run"
    exit 0
  fi
  bitcoin-cli -regtest -rpcconnect="${RPC#http://}" -rpcuser="$USER" -rpcpassword="$PASS" getnetworkinfo >/dev/null 2>&1 && \
    echo "node: reachable" || echo "node: unreachable (start docker compose)"
} >"$OUT"
cat "$OUT"